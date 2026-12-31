#!/usr/bin/python3
"""GREYWARD Update Center native DNF5 daemon facade."""
import json
import os
import threading
import shutil
import selectors
import re
import shlex
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

from greyward_security_context.update_center import BUS_NAME, OBJECT_PATH, SCHEMA, ResolutionError, goal_options, solve_upgrades, dnf_upgrade_rows, essential_driver_package_names, load_history, new_operation_id, offline_comment_option, offline_marker_identity, selected_system_provider, snapshot
from greyward_security_context.telemetry import event as telemetry_event
from greyward_security_context.telemetry import boot_id as current_boot_id, record_event
from greyward_security_context import dms_compatibility

STATE_DIR = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "greyward-update-center"
TRANSACTION_PATH = STATE_DIR / "transaction.json"
DNF_BUS = "org.rpm.dnf.v0"
DNF_ROOT = "/org/rpm/dnf/v0"
UPDATE_HELPER = "/usr/libexec/greyward-update-action"
POLKIT_EXEC = "/usr/bin/pkexec"
DNF_DBUS_TIMEOUT = 60
DBUS_CANCEL_TIMEOUT = 10
LOGIN1_DBUS_TIMEOUT = 30
DNF_CLI = "/usr/bin/dnf5"
ACTIVE_PHASES = {
    "RESOLVING", "AUTHENTICATING", "DOWNLOADING", "INSTALLING", "VERIFYING",
    "CHECKPOINTING", "PREPARING_RESTART", "UPDATING_APPLICATIONS",
    "UPDATING_FIRMWARE", "UPDATING_SECURITY", "RESTARTING",
}


def stamp():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def default_transaction():
    return {
        "id": None,
        "provider": "DNF5",
        "backend": "dnf5daemon",
        "operation": None,
        "phase": "IDLE",
        "progress": None,
        "current_item": None,
        "downloaded": 0,
        "download_total": 0,
        "processed": 0,
        "total": 0,
        "summary": None,
        "error": None,
        "details": None,
        "restart_required": "UNKNOWN",
        "restart_marker": None,
        "started_at": None,
        "updated_at": stamp(),
        "finished_at": None,
        "provider_results": [],
        "recovery_point_id": None,
        "recovery_point_status": None,
        "boot_id": None,
        "cancellable": False,
    }


def dnf_offline_history_result(operation_id, started_at):
    """Return the matching post-reboot DNF5 history record, if one exists."""
    try:
        token = offline_comment_option(operation_id)
        started = datetime.fromisoformat(str(started_at or ""))
        if started.tzinfo is None:
            return None
        threshold = int(started.timestamp())
    except (TypeError, ValueError, OverflowError):
        return None
    try:
        completed = subprocess.run(
            [DNF_CLI, "history", "list", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env={**os.environ, "LC_ALL": "C", "LANG": "C"},
        )
        records = json.loads(completed.stdout) if completed.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        return None
    if not isinstance(records, list):
        return None
    matches = []
    for record in records:
        if (not isinstance(record, dict) or type(record.get("user_id")) is not int
                or record["user_id"] != 0 or type(record.get("start_time")) is not int
                or record["start_time"] < threshold or not isinstance(record.get("command_line"), str)):
            continue
        try:
            command = shlex.split(record["command_line"])
        except ValueError:
            continue
        # A maintenance re-arm replays the approved NEVRAs from cache.
        # Accept only that exact invocation alongside our two normal shapes.
        replay = (command[:7] == ["dnf5", "-y", "--no-plugins", "--cacheonly",
                                  "upgrade", "--offline", token] and len(command) > 7
                  and all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9+_.~-]*-[a-zA-Z0-9+_.~^:]+-[a-zA-Z0-9+_.~^]+[.][a-zA-Z0-9_]+", item)
                          for item in command[7:]))
        if not replay and command[:2] not in ([DNF_CLI, "upgrade"], [DNF_CLI, "do"]):
            continue
        comments = [arg for arg in command if arg == "--comment" or arg.startswith("--comment=")]
        if command.count("--offline") == 1 and comments == [token] and "--" not in command:
            if type(record.get("id")) is not int or record["id"] <= 0:
                return None
            matches.append(record)
    return matches[0] if len(matches) == 1 else None


def reconcile_completed_restart(value, *, before=None):
    """Finish a changed-boot transaction only with the expected provider evidence."""
    results = value.get("provider_results")
    dnf_expected = isinstance(results, list) and any(
        str(item.get("provider") or "").upper() == "DNF5"
        and str(item.get("state") or "").upper() == "SUCCESS"
        for item in results if isinstance(item, dict)
    )
    history = dnf_offline_history_result(value.get("id"), value.get("started_at")) if dnf_expected else None
    if before is not None and history and (type(history.get("end_time")) is not int
            or not history["start_time"] <= history["end_time"] <= before):
        history = None
    if history is None or str(history.get("status") or "").lower() != "ok":
        status = str((history or {}).get("status") or "missing").lower()
        value.update({"phase":"FAILED", "current_item":"The prepared system update could not be verified after restart.", "restart_required":"UNKNOWN", "error":"DNF5 history did not confirm this exact offline operation.", "details":f"DNF5 post-restart history status: {status}.", "finished_at":stamp(), "updated_at":stamp(), "cancellable":False, "boot_id":current_boot_id()})
        return value
    detail = f"DNF5 confirmed offline transaction {history['id']} after restart."
    value.update({"phase":"COMPLETE", "current_item":"The prepared update restart completed.", "restart_required":"UNKNOWN", "error":None, "details":detail, "finished_at":stamp(), "updated_at":stamp(), "boot_id":current_boot_id()})
    return value


RESTART_NOT_READY = "No verified offline update is ready to restart. Check for updates again."


def native_restart_verified(transaction):
    from greyward_security_context.update_center import restart_matches
    return restart_matches(transaction, current_boot_id(), offline_marker_identity())


def reconcile_transaction(value):
    """Reconcile disk state when a new service process starts."""
    phase = value.get("phase")
    if not isinstance(phase, str):
        return {**default_transaction(), "phase": "FAILED", "error": "Invalid saved update state."}
    if (phase == "FAILED" and value.get("details") == "DNF5 post-restart history status: missing."
            and value.get("error") == "DNF5 history did not confirm this exact offline operation."
            and value.get("restart_marker") and value.get("operation") in ("scheduled", "apply", "apply_all")):
        # Retry only a missing receipt. Keep the original failure and time
        # on ambiguity, bad timestamps, provider errors or unavailable history.
        try:
            end = datetime.fromisoformat(value["finished_at"])
            if end.tzinfo is not None:
                repaired = reconcile_completed_restart(dict(value), before=int(end.timestamp()))
                if repaired["phase"] == "COMPLETE":
                    return {**repaired, "finished_at": value["finished_at"]}
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            pass
        return value
    if phase not in ACTIVE_PHASES and phase != "READY_TO_RESTART":
        return value
    stored_boot = value.get("boot_id")
    boot_changed = bool(stored_boot and current_boot_id() and stored_boot != current_boot_id())
    # The OS may reboot while an independent application provider is still
    # busy. Only exact root DNF history can complete the earlier transaction.
    if boot_changed and (phase in {"RESTARTING", "READY_TO_RESTART"}
                         or value.get("restart_required") == "REQUIRED" and value.get("restart_marker")):
        return reconcile_completed_restart(value)
    if native_restart_verified(value):
        if phase != "READY_TO_RESTART":
            value.update(phase="READY_TO_RESTART", error=None, details=None,
                         current_item=None, progress=None, cancellable=False,
                         finished_at=stamp(), updated_at=stamp())
        return value
    # This process has no worker for a transaction loaded from disk. An
    # independently running system provider still owns its own native lock.
    message = {
        "RESOLVING": "The update check was interrupted. Check for updates again.",
        "RESTARTING": "The system did not restart to apply the prepared update. Check for updates again.",
        "READY_TO_RESTART": RESTART_NOT_READY,
    }.get(phase, "The update was interrupted before it could be verified. Check for updates again.")
    value.update(phase="FAILED", error=message, details=None, progress=None,
                 current_item=None, restart_required="UNKNOWN", cancellable=False,
                 finished_at=stamp(), updated_at=stamp(), boot_id=current_boot_id())
    return value


def load_transaction():
    try:
        value = json.loads(TRANSACTION_PATH.read_text(encoding="utf-8"))
        result = default_transaction()
        if isinstance(value, dict):
            result.update(value)
        before_reconcile = (result.get("phase"), result.get("finished_at"), result.get("current_item"))
        result = reconcile_transaction(result)
        after_reconcile = (result.get("phase"), result.get("finished_at"), result.get("current_item"))
        if after_reconcile != before_reconcile:
            persist_transaction(result)
        if result.get("error") and result.get("finished_at") and result.get("phase") not in {"FAILED", "CANCELLED", "COMPLETE", "READY_TO_RESTART"}:
            result["phase"] = "FAILED"
            result["progress"] = None
        return result
    except FileNotFoundError:
        return default_transaction()
    except (OSError, ValueError, RecursionError):
        return {**default_transaction(), "phase": "FAILED",
                "error": "Could not read the saved update state. Check for updates again."}


def persist_transaction(value):
    from greyward_security_context.durable import publish_json
    try:
        publish_json(TRANSACTION_PATH, value)
    except OSError:
        # Keep the live marker and provider result intact. The UI can still
        # verify a restart, but must disclose that its history may be lost.
        value["details"] = "Could not save update status. Verify the result in DNF history after restart."
        value["persistence"] = "UNAVAILABLE"


_transaction = load_transaction()
_transaction_lock = threading.Lock()
_native_bus = None
_native_session = None
_native_session_path = None
_native_root = None
_native_lock = threading.Lock()
_cli_process = None
_cli_process_lock = threading.Lock()
_last_snapshot = None
_snapshot_lock = threading.Lock()
# The collectors also publish history. Serialize collection through cache
# publication without blocking D-Bus reads on provider subprocesses.
_collection_lock = threading.Lock()
_snapshot_refreshing = False
_snapshot_refreshed_at = 0.0
SNAPSHOT_TTL = 30.0
TERMINAL_PHASES = {"COMPLETE", "CANCELLED", "FAILED", "READY_TO_RESTART"}


def save_transaction():
    persist_transaction(_transaction)


def transaction_copy():
    with _transaction_lock:
        return dict(_transaction)


def visible_transaction():
    from greyward_security_context.update_center import scheduled_update
    current = transaction_copy()
    if current.get("phase") in ACTIVE_PHASES:
        return current
    ready = current.get("phase") == "READY_TO_RESTART"
    if ready and native_restart_verified(current):
        return current

    # Adopt completed root work even after logout or a lost helper socket.
    # Keep one local copy so the normal DNF history check runs after reboot.
    marker = offline_marker_identity()
    if marker:
        boot = current_boot_id()
        receipt = scheduled_update(boot, marker)
        if receipt:
            identifier, scheduled = receipt
            with _transaction_lock:
                if _transaction != current:
                    return dict(_transaction)
                if marker == offline_marker_identity():
                    _transaction.clear()
                    _transaction.update(default_transaction(), id=identifier, boot_id=boot,
                                        operation="scheduled", phase="READY_TO_RESTART",
                                        started_at=scheduled, finished_at=scheduled,
                                        restart_marker=marker, restart_required="REQUIRED",
                                        provider_results=[{"provider": "DNF5", "state": "SUCCESS",
                                            "reason": "The system prepared an offline update."}])
                    save_transaction()
                    return dict(_transaction)
    if ready:
        current.update(phase="FAILED", restart_required="UNKNOWN", restart_marker=None,
                       error=RESTART_NOT_READY, current_item=None, cancellable=False)
    return current


def set_transaction(**values):
    with _transaction_lock:
        previous_phase = _transaction.get("phase")
        _transaction.update(values)
        phase = str(_transaction.get("phase") or "IDLE").upper()
        if phase in TERMINAL_PHASES:
            _transaction["progress"] = None
            _transaction["cancellable"] = False
            if "current_item" not in values:
                _transaction["current_item"] = None
        _transaction["boot_id"] = current_boot_id()
        _transaction["updated_at"] = stamp()
        # Progress ticks are transient. Publish phase changes and provider
        # evidence durably before emitting the corresponding desktop signal.
        if (phase != previous_phase or _transaction.get("persistence") == "UNAVAILABLE"
                or values.keys() - {"progress", "processed", "total", "downloaded",
                                    "download_total", "current_item"}):
            _transaction.pop("persistence", None)
            save_transaction()
        value = dict(_transaction)
    if value.get("phase") != previous_phase and value.get("id"):
        phase = str(value.get("phase") or "UNKNOWN").upper()
        partial = phase == "COMPLETE" and any(
            isinstance(item, dict) and item.get("state") in {"DEGRADED", "UNAVAILABLE"}
            for item in value.get("provider_results") or []
        )
        outcome = "PARTIAL" if partial else (
            "FAILURE" if phase == "FAILED" else "SUCCESS" if phase == "COMPLETE" else
            "CANCELLED" if phase == "CANCELLED" else "IN_PROGRESS"
        )
        assessment = {"FAILURE": "FAILED", "PARTIAL": "DEGRADED",
                      "SUCCESS": "NOTEWORTHY", "CANCELLED": "NOTEWORTHY"}.get(outcome, "NORMAL")
        record_event(telemetry_event(
            event_id=f"update-{value['id']}-{phase}-{value['updated_at']}",
            occurred_at=value["updated_at"],
            component="greyward-update-center",
            source="greyward-update-center",
            category="UPDATE",
            event_type="UPDATE_PHASE",
            action="UPDATE",
            outcome=outcome,
            severity="ERROR" if outcome == "FAILURE" else "WARNING" if partial else "INFO",
            assessment=assessment,
            correlation={"operation_id": value.get("id"), "transaction_id": value.get("id"), "boot_id": value.get("boot_id")},
            details={"phase": phase, "recovery_point_id": value.get("recovery_point_id"), "recovery_point_status": value.get("recovery_point_status"), "restart_required": value.get("restart_required")},
            quality={"source_state": "AVAILABLE", "attribution": "EXACT", "confidence": "EXACT"},
            retention_class="semantic",
        ))
    return value


def native_session():
    global _native_bus, _native_root, _native_session, _native_session_path
    # Use the same selected desktop hold as the fixed privileged helper.
    # Read/validate it even when reusing a session; invalid policy fails closed.
    held = dms_compatibility.constraints()
    options = goal_options(held)
    with _native_lock:
        if _native_session is not None:
            return _native_session
        _native_bus = dbus.SystemBus()
        _native_root = _native_bus.get_object(DNF_BUS, DNF_ROOT)
        _native_session_path = _native_root.open_session(options, dbus_interface=f"{DNF_BUS}.SessionManager", timeout=DNF_DBUS_TIMEOUT)
        _native_session = _native_bus.get_object(DNF_BUS, _native_session_path)
        register_progress_signals(_native_session_path)
        return _native_session


def close_native_session():
    global _native_session, _native_session_path
    with _native_lock:
        if _native_root is not None and _native_session_path:
            try:
                _native_root.close_session(_native_session_path, dbus_interface=f"{DNF_BUS}.SessionManager", timeout=DNF_DBUS_TIMEOUT)
            except dbus.DBusException:
                pass
        _native_session = None
        _native_session_path = None


def native_daemon_error(error):
    """Return whether a DNF5 daemon failure means the provider is absent."""
    detail = str(error)
    return "ServiceUnknown" in detail or "not activatable" in detail


def run_privileged_update(operation_id, *, system=False, system_flatpak=False, driver_packages=None, timeout=115 * 60):
    """Run the bounded privileged provider plan through one Polkit decision."""
    if not Path(UPDATE_HELPER).exists():
        raise RuntimeError("The GREYWARD update transaction helper is unavailable.")
    command = [POLKIT_EXEC, UPDATE_HELPER, "apply", "--operation-id", str(operation_id)]
    if system:
        command.append("--system")
    if system_flatpak:
        command.append("--system-flatpak")
    for package in driver_packages or []:
        command.extend(("--driver-package", package))
    return run_privileged_action(command, timeout)


class AuthorizationCancelled(RuntimeError):
    """The user dismissed the prompt before the provider started."""


def provider_lines(pipe, deadline):
    """Wait for actual bytes, including when a helper stalls mid-line."""
    pending = b""
    with selectors.DefaultSelector() as selector:
        selector.register(pipe, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise RuntimeError("The privileged update action timed out.")
            chunk = os.read(pipe.fileno(), 16384)
            if not chunk:
                if pending:
                    yield pending.decode("utf-8", errors="replace")
                return
            *lines, pending = (pending + chunk).split(b"\n")
            if len(pending) > 65536 or any(len(line) > 65536 for line in lines):
                raise RuntimeError("The update helper returned an oversized message.")
            for line in lines:
                yield line.decode("utf-8", errors="replace")


def run_privileged_action(command, timeout):
    global _cli_process
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, bufsize=0)
    except OSError as error:
        raise RuntimeError(f"The privileged update action could not start: {type(error).__name__}.") from error
    with _cli_process_lock:
        _cli_process = process
    diagnostics = []
    started = False
    completion = None
    try:
        deadline = time.monotonic() + timeout
        for line in provider_lines(process.stdout, deadline):
            value = None
            try:
                candidate = json.loads(line)
                if isinstance(candidate, dict) and candidate.get("greyward_update_event"):
                    value = candidate
            except json.JSONDecodeError:
                pass
            if value is None:
                diagnostics.append(line.strip())
                diagnostics = diagnostics[-40:]
                continue
            started = True
            event = value.get("greyward_update_event")
            if event == "phase" and value.get("phase") in {"RESOLVING", "DOWNLOADING", "VERIFYING", "CHECKPOINTING", "PREPARING_RESTART", "UPDATING_APPLICATIONS", "UPDATING_FIRMWARE"}:
                set_transaction(phase=value["phase"], current_item=str(value.get("message") or "The update is in progress."), progress=None)
            elif event == "recovery":
                point = value.get("recovery_point") or {}
                if point.get("id") and point.get("status") == "valid":
                    set_transaction(recovery_point_id=point["id"], recovery_point_status="VALID")
            elif event == "provider":
                results = list(transaction_copy().get("provider_results") or [])
                results.append({key: value.get(key) for key in ("provider", "state", "reason")})
                # Persist the verified DNF outcome before another provider can
                # block, time out or lose its session. Never enable restart here.
                marker = value.get("restart_marker")
                if (value.get("provider") == "DNF5" and value.get("state") == "SUCCESS"
                        and marker and marker == offline_marker_identity()):
                    set_transaction(provider_results=results, restart_marker=marker, restart_required="REQUIRED")
                else:
                    set_transaction(provider_results=results)
            elif event == "complete":
                completion = value
        process.wait(timeout=max(0, deadline - time.monotonic()))
    except Exception:
        # Only the local client belongs to us. The system service has its
        # own transaction lock and deadline, including during disconnects.
        try:
            process.kill()
            process.wait(timeout=2)
        except (OSError, subprocess.SubprocessError):
            pass
        raise
    finally:
        process.stdout.close()
        with _cli_process_lock:
            if _cli_process is process:
                _cli_process = None
    if process.returncode != 0:
        if not started and process.returncode == 126:
            raise AuthorizationCancelled("Authorization cancelled. No privileged update was started.")
        if not started and process.returncode == 127:
            raise RuntimeError("Authorization unavailable or denied. No privileged update was started.")
        detail = " ".join(item for item in diagnostics[-8:] if item)[-1000:]
        raise RuntimeError(detail or f"The native update provider exited with status {process.returncode}.")
    if completion is None:
        raise RuntimeError("The update helper finished without a verified completion event.")
    return completion


def register_progress_signals(path):
    if _native_bus is None:
        return
    common = {"bus_name": DNF_BUS, "path": path}
    for name, callback in (
        ("download_add_new", on_download_add),
        ("download_progress", on_download_progress),
        ("transaction_before_begin", on_transaction_begin),
        ("transaction_elem_progress", on_element_progress),
        ("transaction_action_start", on_action_start),
        ("transaction_action_progress", on_action_progress),
        ("transaction_verify_start", on_verify_start),
        ("transaction_verify_progress", on_verify_progress),
        ("transaction_transaction_start", on_transaction_start),
        ("transaction_transaction_progress", on_transaction_progress),
        ("transaction_after_complete", on_transaction_complete),
    ):
        _native_bus.add_signal_receiver(callback, dbus_interface=f"{DNF_BUS}.Base" if name.startswith("download") else f"{DNF_BUS}.rpm.Rpm", signal_name=name, **common)


def same_session(path):
    return _native_session_path is None or str(path) == str(_native_session_path)


def signal_live(path):
    return same_session(path) and transaction_copy().get("phase") not in {"FAILED", "CANCELLED", "COMPLETE", "READY_TO_RESTART"}

def percent(done, total):
    if not total:
        return None
    return max(0, min(100, int((int(done) * 100) / int(total))))


def on_download_add(path, download_id, description, total):
    if signal_live(path):
        set_transaction(phase="DOWNLOADING", current_item=str(description), downloaded=0, download_total=int(total), progress=0, cancellable=_native_session is not None)


def on_download_progress(path, download_id, total, downloaded):
    if signal_live(path):
        set_transaction(phase="DOWNLOADING", downloaded=int(downloaded), download_total=int(total), progress=percent(downloaded, total))


def on_transaction_begin(path, total):
    if signal_live(path):
        set_transaction(phase="INSTALLING", processed=0, total=int(total), progress=0, cancellable=False)


def package_progress_label(nevra):
    """Keep an implementation-specific NEVRA in diagnostics, not the primary UI line."""
    value = str(nevra or "package")
    parts = value.rsplit("-", 3)
    name = parts[0] if len(parts) == 4 and parts[0] else value
    return f"Updating {name}.", f"Package: {value[:240]}"


def on_element_progress(path, nevra, processed, total):
    if signal_live(path):
        label, details = package_progress_label(nevra)
        set_transaction(phase="INSTALLING", current_item=label, details=details, processed=int(processed), total=int(total), progress=percent(processed, total), cancellable=False)


def on_action_start(path, nevra, action, total):
    if signal_live(path):
        label, details = package_progress_label(nevra)
        set_transaction(phase="INSTALLING", current_item=label, details=details, processed=0, total=int(total), progress=0, cancellable=False)


def on_action_progress(path, nevra, processed, total):
    if signal_live(path):
        label, details = package_progress_label(nevra)
        set_transaction(phase="INSTALLING", current_item=label, details=details, processed=int(processed), total=int(total), progress=percent(processed, total), cancellable=False)


def on_verify_start(path, total):
    if signal_live(path):
        set_transaction(phase="VERIFYING", processed=0, total=int(total), progress=0, cancellable=False)


def on_verify_progress(path, processed, total):
    if signal_live(path):
        set_transaction(phase="VERIFYING", processed=int(processed), total=int(total), progress=percent(processed, total), cancellable=False)


def on_transaction_start(path, total):
    if signal_live(path):
        set_transaction(phase="INSTALLING", processed=0, total=int(total), progress=0, cancellable=False)


def on_transaction_progress(path, processed, total):
    if signal_live(path):
        set_transaction(phase="INSTALLING", processed=int(processed), total=int(total), progress=percent(processed, total), cancellable=False)


def on_transaction_complete(path, success):
    if same_session(path) and not bool(success):
        set_transaction(phase="FAILED", error="DNF5 could not complete the transaction.", details="The native DNF5 transaction reported failure.", finished_at=stamp())


def item_dict(item):
    if isinstance(item, dict):
        value = {str(key): item_value for key, item_value in item.items()}
        value.setdefault("action", "upgrade")
        value.setdefault("reason", "available")
        return value
    metadata = dict(item[4]) if len(item) > 4 else {}
    return {"type": str(item[0]), "action": str(item[1]), "reason": str(item[2]), **{str(k): v for k, v in metadata.items()}}


def make_summary(items):
    summary = {"packages": len(items), "upgrades": 0, "installs": 0, "removals": 0, "downgrades": 0, "download_size": 0, "install_size": 0, "security_updates": 0, "restart_required": "REQUIRED", "preview": []}
    for index, item in enumerate(items):
        info = item_dict(item)
        action = info["action"].lower()
        if "remove" in action:
            summary["removals"] += 1
        elif "downgrade" in action:
            summary["downgrades"] += 1
        elif "install" in action:
            summary["installs"] += 1
        else:
            summary["upgrades"] += 1
        summary["download_size"] += int(info.get("download_size") or 0)
        summary["install_size"] += int(info.get("install_size") or 0)
        if index < 30:
            summary["preview"].append({key: info.get(key) for key in ("name", "full_nevra", "action", "reason", "download_size", "install_size", "repo_id")})
    try:
        records = collect_snapshot().get("records", [])
        summary["security_updates"] = len({item.get("name") for item in records
                                           if item.get("security_relevance") == "SECURITY_FIX"
                                           and item.get("update_available") is True})
    except Exception:
        pass
    return summary


def cli_upgrade_items():
    """Resolve updates through dnf5 itself when dnf5daemon is not installed."""
    if shutil.which("dnf5") is None:
        raise RuntimeError("dnf5 command is unavailable")
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        completed = subprocess.run(
            # Metadata keys are separate from RPM keys in DNF5. This fixed
            # read-only command accepts configured repository keys without a
            # TTY; install/apply authorization remains in the native helper.
            ["dnf5", "--assumeyes", "check-upgrade", "--json", *dms_compatibility.dnf_options()],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env=env,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f"dnf5 update check failed to start: {type(error).__name__}") from error
    if completed.returncode not in (0, 100):
        detail = (completed.stderr or completed.stdout or "dnf5 update check failed.").strip()[:240]
        raise RuntimeError(detail)
    try:
        items = dnf_upgrade_rows(json.loads(completed.stdout), completed.returncode)
    except (ValueError, TypeError) as error:
        raise RuntimeError("dnf5 returned malformed update data") from error
    items.extend({
        "name": package,
        "action": "install",
        "reason": "essential-driver",
    } for package in essential_driver_package_names())
    return items


def resolve_cli_worker():
    try:
        set_transaction(backend="dnf5-cli", current_item="Reading DNF5 update metadata.", progress=None)
        items = cli_upgrade_items()
        summary = make_summary(items)
        if not items:
            set_transaction(phase="COMPLETE", summary=summary, current_item=None, progress=None, error=None, details=None, finished_at=stamp())
        else:
            set_transaction(phase="RESOLVED", summary=summary, current_item=None, progress=None, error=None, details="Resolved through the dnf5 command-line backend.")
    except Exception as error:
        set_transaction(phase="FAILED", error="DNF5 could not resolve the update.", details=str(error), finished_at=stamp())


def resolve_native_goal(session):
    """Resolve only. Authorization and execution belong to the system worker."""
    try:
        return solve_upgrades(session, essential_driver_package_names(), DNF_DBUS_TIMEOUT), None
    except ResolutionError:
        pass
    problems = session.get_transaction_problems_string(dbus_interface=f"{DNF_BUS}.Goal", timeout=DNF_DBUS_TIMEOUT)
    detail = problems if isinstance(problems, str) else "; ".join(str(item) for item in problems)
    return None, detail or "DNF5 rejected the transaction."


def resolve_worker():
    try:
        session = native_session()
        set_transaction(backend="dnf5daemon")
        items, detail = resolve_native_goal(session)
        if detail is not None:
            # An unrelated provider can still proceed. A hard DNF failure
            # never authorizes RPMs, and is retained in the provider result.
            data = collect_snapshot()
            records = data.get("records", [])
            if (not provider_has_actionable_update(records, "system")
                    and provider_has_actionable_update(records, "application")):
                set_transaction(phase="RESOLVED", error=None, current_item=None,
                                provider_results=[{"provider": "DNF5", "state": "DEGRADED",
                                                   "reason": detail[:240]}])
                return
            set_transaction(phase="FAILED", error="DNF5 could not resolve the update.", details=detail, finished_at=stamp())
            return
        summary = make_summary(items)
        if not items:
            set_transaction(phase="COMPLETE", summary=summary, current_item=None, progress=None, error=None, details=None, finished_at=stamp())
        else:
            set_transaction(phase="RESOLVED", summary=summary, current_item=None, progress=None, error=None, details=None)
    except dbus.DBusException as error:
        if native_daemon_error(error):
            resolve_cli_worker()
            return
        set_transaction(phase="FAILED", error="DNF5 could not resolve the update.", details=str(error), finished_at=stamp())
    except Exception as error:
        set_transaction(phase="FAILED", error="DNF5 could not resolve the update.", details=str(error), finished_at=stamp())
    finally:
        close_native_session()


def flatpak_readback_complete(reviewed, readback, scope):
    """Absence from a new inventory is not evidence that an app was updated."""
    def references(records, actionable):
        refs = set()
        for item in records:
            metadata = item.get("metadata") or {}
            if item.get("category") != "application" or metadata.get("scope") != scope:
                continue
            if item.get("update_available") is not actionable:
                continue
            ref = tuple(metadata.get(key) for key in ("app_id", "arch", "branch", "remote"))
            ref += (metadata.get("target_commit" if actionable else "active_commit"),)
            if not all(isinstance(part, str) and part for part in ref):
                return set()
            refs.add(ref)
        return refs

    expected = references(reviewed, True)
    return bool(expected) and expected <= references(readback, False)


def run_optional_provider_updates(data, initial_results=None, privileged_plan=None):
    """Finish unprivileged providers and verify every completed provider."""
    records = data.get("records", [])
    results = list(initial_results or [])
    privileged_plan = privileged_plan or {}
    optional = [
        ("Flatpak (user)", ["flatpak", "update", "--user", "--noninteractive"], "application", "UPDATING_APPLICATIONS", "user"),
    ]
    for provider, argv, category, phase, scope in optional:
        actionable = provider_has_actionable_update(records, category, scope)
        if not actionable:
            results.append({"provider": provider, "state": "SKIPPED", "reason": "No actionable update was reported by the provider."})
            continue
        if shutil.which(argv[0]) is None:
            results.append({"provider": provider, "state": "UNAVAILABLE", "reason": f"{argv[0]} is unavailable."})
            continue
        set_transaction(phase=phase, current_item=f"Updating {provider} through its native provider.", progress=None, error=None)
        try:
            completed = subprocess.run(argv, capture_output=True, text=True, timeout=1800, check=False)
        except (OSError, subprocess.SubprocessError):
            results.append({"provider": provider, "state": "DEGRADED", "reason": f"{provider} did not complete."})
            continue
        output_lines = (completed.stdout + "\n" + completed.stderr).strip().splitlines()
        detail = output_lines[-1][:240] if output_lines else None
        if completed.returncode == 0:
            results.append({"provider": provider, "state": "SUCCESS", "reason": f"{provider} completed through its native provider.", "detail": detail})
        else:
            results.append({"provider": provider, "state": "DEGRADED", "reason": f"{provider} reported a failure.", "detail": detail})
    for provider, key, category, scope in (
        ("Flatpak (system)", "system_flatpak", "application", "system"),
    ):
        if not provider_has_actionable_update(records, category, scope):
            results.append({"provider": provider, "state": "SKIPPED", "reason": "No actionable update was reported by the provider."})
        elif not privileged_plan.get(key) and not any(item.get("provider") == provider for item in results):
            results.append({"provider": provider, "state": "UNAVAILABLE", "reason": "The privileged provider plan was not available."})
    results.append({"provider": "freshclam/ClamAV", "state": "SKIPPED", "reason": "No actionable database update was reported."})
    try:
        verify_apps = any(item.get("state") == "SUCCESS" and item.get("provider") in
                          {"Flatpak (system)", "Flatpak (user)"} for item in results)
        readback = collect_snapshot() if verify_apps else None
    except Exception:
        readback = None
    checked_providers = {
        "Flatpak (user)": ("Flatpak", "application", "user"),
        "Flatpak (system)": ("Flatpak", "application", "system"),
    }
    for result in results:
        check = checked_providers.get(result.get("provider"))
        if result.get("state") != "SUCCESS" or not check:
            continue
        provider, category, scope = check
        result["execution"] = "SUCCESS"
        health = (readback or {}).get("providers", {}).get(provider, {})
        if health.get("state") != "AVAILABLE":
            result.update(state="DEGRADED", verification="UNAVAILABLE",
                          reason="The provider completed, but its result could not be verified.")
        elif provider_has_actionable_update(readback.get("records", []), category, scope):
            result.update(state="DEGRADED", verification="UPDATES_REMAIN",
                          reason="The provider still reports an available update after the operation.")
        elif not flatpak_readback_complete(records, readback.get("records", []), scope):
            result.update(state="DEGRADED", verification="UNAVAILABLE",
                          reason="The reviewed applications could not all be confirmed after the update.")
        else:
            result["verification"] = "VERIFIED"
    current = transaction_copy()
    dnf_ready = native_restart_verified({**current, "provider_results": results})
    failure = next((r for r in results if r.get("provider") == "DNF5" and r.get("state") == "DEGRADED"), None)
    if failure and not dnf_ready:
        value = set_transaction(provider_results=results, phase="FAILED", restart_required="UNKNOWN",
                                current_item=None, progress=None, error=failure["reason"], finished_at=stamp())
    elif current.get("restart_required") == "REQUIRED" and not dnf_ready:
        value = set_transaction(provider_results=results, phase="FAILED", restart_required="UNKNOWN",
                                error=RESTART_NOT_READY, finished_at=stamp())
    else:
        value = set_transaction(provider_results=results, phase="READY_TO_RESTART" if dnf_ready else "COMPLETE",
                                current_item=None, progress=None,
                                restart_required="REQUIRED" if dnf_ready else "UNKNOWN", finished_at=stamp())
    request_snapshot_refresh(force=True)
    return value


def provider_has_actionable_update(records, category, scope=None):
    return any(
        item.get("category") == category
        and item.get("update_available") is True
        and (scope is None or item.get("metadata", {}).get("scope") == scope)
        for item in records
    )


def cache_snapshot(value):
    global _last_snapshot, _snapshot_refreshed_at
    with _snapshot_lock:
        _last_snapshot = value
        _snapshot_refreshed_at = time.monotonic()


def collect_snapshot(*, background=False):
    with _collection_lock:
        if background and transaction_copy().get("phase") in ACTIVE_PHASES:
            return None
        try:
            value = snapshot()
        except Exception as error:
            # Never serve stale actionable rows or stale AVAILABLE states,
            # including through GetProviderStatus, which omits snapshot_error.
            value = pending_snapshot()
            value["snapshot_error"] = str(error)[:240] or type(error).__name__
            for provider in value["providers"].values():
                provider.update(state="DEGRADED", reason="Update check failed. Check again.")
            cache_snapshot(value)
            if background:
                return None
            raise
        cache_snapshot(value)
        return value


def apply_all_worker():
    """Apply one reviewed provider plan with at most one Polkit prompt."""
    try:
        set_transaction(backend="native-provider-helper", phase="RESOLVING", current_item="Confirming the reviewed provider plan.", error=None, details=None, provider_results=[])
        data = collect_snapshot()
        records = data.get("records", [])
        system_name, _collector = selected_system_provider()
        system = system_name == "DNF5" and provider_has_actionable_update(records, "system")
        if system_name == "rpm-ostree" and provider_has_actionable_update(records, "system"):
            set_transaction(phase="FAILED", error="The Atomic system update could not be applied.", details="The rpm-ostree mutation path is unavailable in this build.", finished_at=stamp())
            return
        plan = {
            "system": system,
            "system_flatpak": provider_has_actionable_update(records, "application", "system"),
        }
        results = []
        if any(plan.values()):
            set_transaction(phase="AUTHENTICATING", current_item="Enter your account password once to authorize the reviewed system changes.")
            completion = run_privileged_update(
                transaction_copy().get("id"),
                system=plan["system"],
                system_flatpak=plan["system_flatpak"],
                driver_packages=essential_driver_package_names(records) if plan["system"] else [],
            )
            results = list(completion.get("provider_results") or [])
            point = completion.get("recovery_point") or {}
            details = "See individual provider results for this update."
            if completion.get("optional_repo_skipped"):
                details += " The optional OpenH264 repository was unavailable; its codec packages were deferred."
            set_transaction(
                provider_results=results,
                restart_marker=completion.get("restart_marker"),
                recovery_point_id=point.get("id") or transaction_copy().get("recovery_point_id"),
                recovery_point_status="VALID" if point.get("status") == "valid" else transaction_copy().get("recovery_point_status"),
                restart_required="REQUIRED" if completion.get("restart_marker") else "UNKNOWN",
                details=details,
            )
        return run_optional_provider_updates(data, initial_results=results, privileged_plan=plan)
    except AuthorizationCancelled as error:
        set_transaction(phase="CANCELLED", error=None, details=str(error), current_item=None,
                        progress=None, finished_at=stamp())
    except Exception as error:
        if native_restart_verified(transaction_copy()):
            set_transaction(phase="READY_TO_RESTART", error=None,
                            details="System update prepared. Application updates were interrupted. Check them again after restart.",
                            finished_at=stamp())
        else:
            set_transaction(phase="FAILED", error="The update was not completed.", details=str(error), finished_at=stamp())



def firmware_worker(review_id):
    try:
        completion = run_privileged_action([POLKIT_EXEC, "/usr/libexec/greyward-firmware-action", review_id], 115 * 60)
        set_transaction(phase="COMPLETE", current_item=None, progress=None, finished_at=stamp(),
                        provider_results=completion.get("provider_results") or [])
    except RuntimeError as error:
        cancelled = isinstance(error, AuthorizationCancelled)
        set_transaction(phase="CANCELLED" if cancelled else "FAILED", current_item=None,
                        error=None if cancelled else "The firmware update could not be completed.",
                        details=str(error), finished_at=stamp())
    finally:
        request_snapshot_refresh(force=True)


def apply_worker():
    """Compatibility entry point for the provider-agnostic apply workflow."""
    return apply_all_worker()


def refuse_restart(current):
    if current.get("phase") in {"READY_TO_RESTART", "RESTARTING"}:
        return set_transaction(phase="FAILED", restart_required="UNKNOWN", error=RESTART_NOT_READY,
                               details=None, finished_at=stamp())
    return {**current, "error": RESTART_NOT_READY}


def restart_worker(operation_id):
    try:
        system_bus = dbus.SystemBus()
        login1 = system_bus.get_object("org.freedesktop.login1", "/org/freedesktop/login1")
        current = transaction_copy()
        if current.get("id") != operation_id or current.get("phase") != "RESTARTING":
            return
        if not native_restart_verified(current):
            refuse_restart(current)
            return
        login1.Reboot(True, dbus_interface="org.freedesktop.login1.Manager", timeout=LOGIN1_DBUS_TIMEOUT)
    except Exception as error:
        # A denied reboot leaves the same prepared update available for retry.
        current = transaction_copy()
        if current.get("id") == operation_id and current.get("phase") == "RESTARTING":
            if not native_restart_verified(current):
                refuse_restart(current)
            else:
                set_transaction(phase="READY_TO_RESTART", error="The system could not be restarted.",
                                details=str(error), finished_at=stamp())


def recheck_worker(previous):
    # Keep the original boot identity and evidence until DNF confirms
    # cancellation. A lost session can still reconcile the armed update.
    try:
        done = run_privileged_action([POLKIT_EXEC, UPDATE_HELPER, "recheck", "--operation-id",
                                      previous["id"]], timeout=480)
        if done.get("discarded") != previous["id"] or offline_marker_identity():
            raise RuntimeError("The scheduled update changed.")
    except Exception as error:
        if native_restart_verified(previous):
            message = None if isinstance(error, AuthorizationCancelled) else (
                "Could not refresh the update. The original restart is still scheduled.")
            set_transaction(phase="READY_TO_RESTART", error=message, current_item=None,
                            details=str(error)[:400] if message else None)
        else:
            set_transaction(phase="FAILED", restart_required="UNKNOWN", restart_marker=None,
                            error=RESTART_NOT_READY, details=str(error)[:400], finished_at=stamp())
        return
    set_transaction(**{**default_transaction(), "id": new_operation_id(), "operation": "resolve",
                       "phase": "RESOLVING", "started_at": stamp(), "current_item": "Checking for newer updates."})
    try:
        collect_snapshot()
    except Exception:
        set_transaction(phase="FAILED", error="Preparation cancelled. Check for updates again.",
                        finished_at=stamp())
        return
    resolve_worker()


def start_operation(operation, expected_id=None):
    # A restart must use the exact claim already displayed, never silently
    # switch to a newer operation when processing the button click.
    current = transaction_copy() if operation == "reboot" else visible_transaction()
    if operation == "recheck":
        if (current.get("phase") != "READY_TO_RESTART" or current.get("id") != expected_id
                or not native_restart_verified(current)):
            return {**current, "error": RESTART_NOT_READY}
        value = set_transaction(phase="AUTHENTICATING", error=None, details=None,
                                current_item="Authenticate to replace the prepared update.", cancellable=False)
        threading.Thread(target=recheck_worker, args=(current,), daemon=True).start()
        return value
    if operation == "cancel" and current.get("phase") in ACTIVE_PHASES:
        if current.get("cancellable") is not True:
            return current
        try:
            if _native_session is not None:
                _native_session.cancel(dbus_interface=f"{DNF_BUS}.Goal", timeout=DBUS_CANCEL_TIMEOUT)
            else:
                return current
        except Exception:
            return current
        return set_transaction(phase="CANCELLED", error=None, details=None, finished_at=stamp(), cancellable=False)
    if current.get("phase") in ACTIVE_PHASES or (
            operation != "reboot" and current.get("phase") == "READY_TO_RESTART"
            and native_restart_verified(current)):
        return current
    if operation == "resolve":
        value = set_transaction(id=new_operation_id(), operation=operation, phase="RESOLVING", summary=None, progress=None, current_item="Resolving Fedora updates.", error=None, details=None, recovery_point_id=None, recovery_point_status=None, provider_results=[], downloaded=0, download_total=0, processed=0, total=0, restart_required="UNKNOWN", restart_marker=None, started_at=stamp(), finished_at=None, cancellable=False)
        threading.Thread(target=resolve_worker, daemon=True).start()
        return value
    if operation in ("apply", "apply_all"):
        value = set_transaction(id=new_operation_id(), operation=operation, phase="RESOLVING", progress=None, current_item="Confirming the reviewed provider plan.", error=None, details=None, recovery_point_id=None, recovery_point_status=None, provider_results=[], downloaded=0, download_total=0, processed=0, total=0, restart_required="UNKNOWN", restart_marker=None, started_at=stamp(), finished_at=None, cancellable=False)
        worker = apply_all_worker if operation == "apply_all" else apply_worker
        threading.Thread(target=worker, daemon=True).start()
        return value
    if operation == "reboot":
        if current.get("phase") != "READY_TO_RESTART" or not native_restart_verified(current):
            return refuse_restart(current)
        value = set_transaction(phase="RESTARTING", current_item="Restarting through the desktop system service.",
                                error=None, details=None, finished_at=None, cancellable=False)
        threading.Thread(target=restart_worker, args=(current["id"],), daemon=True).start()
        return value
    return current


class UpdateCenter(dbus.service.Object):
    def __init__(self, bus):
        super().__init__(bus, OBJECT_PATH)
        self.bus = bus
        self.firmware_reviews = {}

    def firmware_uid(self, sender):
        if not sender:
            raise RuntimeError("An authenticated desktop peer is required.")
        uid = int(self.bus.get_unix_user(sender))
        if uid != os.getuid():
            raise RuntimeError("The firmware review belongs to the desktop user.")
        return uid

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s", sender_keyword="sender")
    def ReviewFirmwareUpdates(self, sender=None):
        from greyward_security_context.firmware_update import review
        try:
            uid = self.firmware_uid(sender)
            entries = review()[:32]
        except Exception:
            return json.dumps({"ok": False, "detail": "Firmware review is unavailable."})
        expires = time.monotonic() + 300
        self.firmware_reviews = {(uid, entry["id"]): expires for entry in entries}
        return json.dumps({"ok": True, "offers": entries})

    @dbus.service.method(BUS_NAME, in_signature="s", out_signature="s", sender_keyword="sender")
    def ApplyFirmwareUpdate(self, review_id, sender=None):
        from greyward_security_context.firmware_update import REVIEW_ID
        uid = self.firmware_uid(sender)
        current = visible_transaction()
        if current.get("phase") in ACTIVE_PHASES | {"READY_TO_RESTART"}:
            return json.dumps({**current, "error": "Finish the current update before installing firmware."})
        if not REVIEW_ID.fullmatch(str(review_id)) or self.firmware_reviews.pop((uid, str(review_id)), 0) <= time.monotonic():
            return json.dumps({**current, "error": "Review the current firmware release again."})
        value = set_transaction(id=new_operation_id(), operation="firmware", phase="AUTHENTICATING",
                                current_item="Authenticate to install the reviewed firmware release.",
                                summary=None, progress=None, error=None, details=None, provider_results=[],
                                recovery_point_id=None, recovery_point_status=None, restart_marker=None,
                                restart_required="UNKNOWN", started_at=stamp(), finished_at=None, cancellable=False)
        threading.Thread(target=firmware_worker, args=(str(review_id),), daemon=True).start()
        return json.dumps(value)

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def GetSnapshot(self):
        value = read_snapshot()
        value["transaction"] = visible_transaction()
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def GetProviderStatus(self):
        return json.dumps(read_snapshot()["providers"], sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def GetHistory(self):
        return json.dumps(read_snapshot()["history"], sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def CheckForUpdates(self):
        request_snapshot_refresh(force=True)
        value = read_snapshot()
        value["transaction"] = visible_transaction()
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def GetTransactionStatus(self):
        return json.dumps(visible_transaction(), sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def UpdateAll(self):
        # This is the provider-agnostic resolve/check operation.  Provider
        # mutations belong to ApplySystemUpdate and must never occur during a
        # read or resolve request.
        return json.dumps(start_operation("resolve"), sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def ResolveSystemUpdate(self):
        return json.dumps(start_operation("resolve"), sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def ApplySystemUpdate(self):
        return json.dumps(start_operation("apply_all"), sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def PrepareSystemUpdate(self):
        return json.dumps(start_operation("apply_all"), sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def CancelUpdate(self):
        return json.dumps(start_operation("cancel"), sort_keys=True, separators=(",", ":"))

    @dbus.service.method(BUS_NAME, in_signature="s", out_signature="s")
    def RecheckPreparedUpdate(self, operation_id):
        return json.dumps(start_operation("recheck", str(operation_id)))

    @dbus.service.method(BUS_NAME, in_signature="", out_signature="s")
    def RestartAndApply(self):
        return json.dumps(start_operation("reboot"), sort_keys=True, separators=(",", ":"))


def pending_snapshot():
    observed = stamp()
    system_name, _ = selected_system_provider()
    provider_names = (system_name, "Flatpak", "fwupd", "freshclam/ClamAV")
    return {
        "schema": SCHEMA,
        "generated_at": observed,
        "providers": {
            name: {
                "state": "CHECKING",
                "observed_at": observed,
                "last_successful_at": None,
                "reason": "Update source is being checked.",
            }
            for name in provider_names
        },
        "records": [],
        "history": load_history(),
    }


def refresh_snapshot_worker():
    global _snapshot_refreshing
    try:
        collect_snapshot(background=True)
    finally:
        with _snapshot_lock:
            _snapshot_refreshing = False


def request_snapshot_refresh(force=False):
    global _snapshot_refreshing
    with _snapshot_lock:
        stale = _last_snapshot is None or time.monotonic() - _snapshot_refreshed_at >= SNAPSHOT_TTL
        if _snapshot_refreshing or (not force and not stale):
            return
        _snapshot_refreshing = True
    threading.Thread(target=refresh_snapshot_worker, daemon=True).start()


def read_snapshot():
    """Return cached provider data immediately and refresh it outside the D-Bus loop."""
    if transaction_copy().get("phase") not in ACTIVE_PHASES:
        request_snapshot_refresh()
    with _snapshot_lock:
        value = dict(_last_snapshot) if _last_snapshot is not None else pending_snapshot()
        refreshing = _snapshot_refreshing
    value["snapshot_refreshing"] = refreshing
    return value

def main():
    global _native_bus
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    _native_bus = bus
    name = dbus.service.BusName(BUS_NAME, bus=bus)
    UpdateCenter(bus)
    request_snapshot_refresh(force=True)
    GLib.MainLoop().run()


if __name__ == "__main__":
    main()
