"""Read-only provider aggregation for the GREYWARD Update Center.

This module deliberately owns no update transaction.  Every provider query is
read-only and provider metadata is preserved without inventing trust or risk.
"""
import datetime as dt
import json
import os
import re
import uuid
import shutil
import subprocess
import time
from pathlib import Path
from stat import S_ISDIR, S_ISLNK

try:
    import dbus
except ImportError:
    dbus = None

from .clamav import system_status as clamav_status

BUS_NAME = "org.greyward.Update1"
OBJECT_PATH = "/org/greyward/Update1"
SCHEMA = "org.greyward.update/v1"
MAX_HISTORY = 200
COMMAND_TIMEOUT = 8
PCI_DEVICES_ROOT = Path("/sys/bus/pci/devices")
ESSENTIAL_PCI_CLASSES = {"01", "02", "03"}
DRIVER_QUERY_FORMAT = "%{name}|%{evr}|%{arch}|%{repoid}|%{full_nevra}\n"
DRIVER_PACKAGE_LIMIT = 32
OPERATION_ID = re.compile(r"dnf5-[0-9]{1,39}")
OFFLINE_COMMENT_PREFIX = "greyward-operation-"


def new_operation_id():
    return f"dnf5-{uuid.uuid4().int}"


def offline_comment_option(operation_id):
    if not isinstance(operation_id, str) or not OPERATION_ID.fullmatch(operation_id):
        raise ValueError("invalid update operation id")
    return f"--comment={OFFLINE_COMMENT_PREFIX}{operation_id}"


ALTERNATE_MARKER = Path("/etc/system-update")


def boot_claimed(marker=Path("/system-update")):
    # systemd recognises both locations, including dangling links.
    return _occupied(marker) or _occupied(ALTERNATE_MARKER)


def _occupied(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


# The system worker can finish while no session exists. Publish only the
# opaque operation and marker binding, never the private DNF plan or paths.
SCHEDULE = Path("/run/greyward-offline-ready.json")


def publish_schedule(identifier, marker):
    from .durable import publish_json
    from .telemetry import boot_id
    boot = boot_id()
    if not boot or not OPERATION_ID.fullmatch(identifier):
        raise ValueError("Invalid system update identity")
    publish_json(SCHEDULE, {"id": identifier, "boot": boot, "marker": marker,
                            "scheduled": stamp(now())}, mode=0o644)


def scheduled_update(boot, marker):
    """The public receipt describes one live claim. It cannot authorize DNF."""
    if not boot or not marker:
        return None
    from .offline_integrity import metadata
    try:
        value = json.loads(metadata(SCHEDULE, 1024))
        if (isinstance(value, dict) and value.get("boot") == boot
                and value.get("marker") == marker
                and isinstance(value.get("id"), str) and OPERATION_ID.fullmatch(value["id"])
                and isinstance(value.get("scheduled"), str)
                and stamp(dt.datetime.fromisoformat(value["scheduled"])) == value["scheduled"]):
            return value["id"], value["scheduled"]
    except (OSError, ValueError, RecursionError, OverflowError):
        pass
    return None


def restart_matches(transaction, boot, marker):
    providers = transaction.get("provider_results")
    if transaction.get("operation") == "scheduled":
        receipt = scheduled_update(boot, marker)
        if not receipt or receipt[0] != transaction.get("id"):
            return False
    elif transaction.get("operation") not in ("apply", "apply_all"):
        return False
    return bool(boot and transaction.get("boot_id") == boot
                and transaction.get("id")
                and transaction.get("restart_required") == "REQUIRED"
                and isinstance(providers, list)
                and any(isinstance(item, dict) and item.get("provider") == "DNF5"
                        and item.get("state") == "SUCCESS" for item in providers)
                and marker and transaction.get("restart_marker") == marker)


def offline_marker_identity(marker=Path("/system-update"), target=Path("/usr/lib/sysimage/libdnf5/offline")):
    """Identify the root-owned marker for this native offline preparation."""
    try:
        if _occupied(ALTERNATE_MARKER):
            return None
        info = marker.lstat()
        if not S_ISLNK(info.st_mode) or info.st_uid != 0 or marker.resolve(strict=True) != target:
            return None
        directory = target.stat()
        if not S_ISDIR(directory.st_mode) or directory.st_uid != 0:
            return None
        return [info.st_dev, info.st_ino, info.st_ctime_ns, directory.st_dev, directory.st_ino, directory.st_mtime_ns]
    except (OSError, RuntimeError):
        return None


def now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def stamp(value):
    return value.isoformat().replace("+00:00", "Z")


def provider_state(state, reason, observed, last_successful=None):
    return {
        "state": state,
        "observed_at": stamp(observed),
        "last_successful_at": stamp(last_successful) if last_successful else None,
        "reason": reason,
    }


def dnf_upgrade_rows(payload, status):
    """DNF 5.4.9 omits the upgrades member when the result is empty."""
    if status == 0 and payload == {}:
        return []
    rows = payload.get("upgrades") if isinstance(payload, dict) else None
    if (status not in (0, 100) or not isinstance(rows, list) or (status == 100 and not rows)
            or not all(isinstance(row, dict) and isinstance(row.get("name"), str)
                       and row["name"].strip() for row in rows)):
        raise ValueError("Invalid DNF5 upgrade result")
    return rows


def run_json(argv, accepted_returncodes=(0,), *, decode=None):
    if shutil.which(argv[0]) is None:
        return None, "provider command is unavailable"
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
            check=False,
            env=env,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return None, type(error).__name__
    if result.returncode not in accepted_returncodes:
        return None, (result.stderr.strip() or result.stdout.strip() or f"provider exited with status {result.returncode}")[:240]
    if not result.stdout.strip():
        return None, (result.stderr.strip() or "provider returned no data")[:240]
    try:
        payload = json.loads(result.stdout)
        return (decode(payload, result.returncode) if decode else payload), None
    except ValueError:
        return None, "provider returned malformed JSON"


def record(record_id, category, name, provider, source=None, current=None,
           available=None, update_available=None, reboot="UNKNOWN",
           rollback="UNKNOWN", signature="UNKNOWN", security="UNKNOWN",
           provider_health=None, metadata=None):
    observed = now()
    metadata = metadata or {}
    return {
        "id": record_id,
        "identity": metadata.get("identity") or name,
        "category": category,
        "name": name,
        "provider": provider,
        "source": source,
        "current_version": current,
        "available_version": available,
        "update_available": update_available,
        "reboot_required": reboot,
        "rollback_available": rollback,
        "signature_state": signature,
        "security_relevance": security,
        "observed_at": stamp(observed),
        "provider_health": provider_health,
        "metadata": metadata or {},
    }


class ResolutionError(RuntimeError):
    """The solver rejected the goal. A list of candidates cannot override it."""


def goal_packages(items, result):
    # org.rpm.dnf.v0.Goal: 1 is a resolved transaction with diagnostics.
    # An empty action denotes a skipped candidate, Replaced is the old RPM.
    if int(result) not in (0, 1):
        raise ResolutionError("DNF5 could not resolve the update.")
    return [item for item in items if item[0] == "Package" and item[1] not in ("", "Replaced")]


def goal_options(held):
    options = dbus.Dictionary({}, signature="sv")
    if held:
        options["config"] = dbus.Dictionary(
            {"excludepkgs": ",".join(sorted(held))}, signature="ss")
    return options


def solve_upgrades(session, drivers, timeout):
    opts = dbus.Dictionary({"interactive": dbus.Boolean(False)}, signature="sv")
    if drivers:
        session.install(drivers, opts, dbus_interface="org.rpm.dnf.v0.rpm.Rpm", timeout=timeout)
    session.upgrade(["*"], opts, dbus_interface="org.rpm.dnf.v0.rpm.Rpm", timeout=timeout)
    opts["allow_erasing"] = dbus.Boolean(False)
    items, result = session.resolve(opts, dbus_interface="org.rpm.dnf.v0.Goal", timeout=timeout)
    return goal_packages(items, result)


def candidate_key(item):
    repository = item.get("repo_id") or item.get("repository")
    if not repository:
        raise ResolutionError("Incomplete package source for compatibility check.")
    return (str(item["name"]), str(item["arch"]), str(item["evr"]), str(repository))


def mark_unscheduled(rows, plan):
    selected = {candidate_key(item[4]) for item in plan if item[1] in ("Upgrade", "Install")}
    for row in rows:
        if candidate_key(row) not in selected:
            row["solver_hold"] = True


def compatibility_plan(held=None, drivers=()):
    """The same read-only pinned solve for automated and desktop checks."""
    if held is None:
        from .dms_compatibility import constraints
        held = constraints()
    bus = dbus.SystemBus()
    root = bus.get_object("org.rpm.dnf.v0", "/org/rpm/dnf/v0")
    manager = "org.rpm.dnf.v0.SessionManager"
    path = root.open_session(goal_options(held), dbus_interface=manager, timeout=COMMAND_TIMEOUT)
    try:
        goal = bus.get_object("org.rpm.dnf.v0", path)
        return solve_upgrades(goal, drivers, COMMAND_TIMEOUT)
    finally:
        root.close_session(path, dbus_interface=manager, timeout=COMMAND_TIMEOUT)


def dnf5_daemon_upgrades():
    if dbus is None:
        raise RuntimeError("python-dbus is unavailable")
    bus = dbus.SystemBus()
    root = bus.get_object("org.rpm.dnf.v0", "/org/rpm/dnf/v0")
    session_path = root.open_session({}, dbus_interface="org.rpm.dnf.v0.SessionManager", timeout=COMMAND_TIMEOUT)
    try:
        session = bus.get_object("org.rpm.dnf.v0", session_path)
        attrs = dbus.Array(
            [dbus.String(name) for name in ("name", "evr", "arch", "repo_id", "download_size", "is_installed", "full_nevra")],
            signature="s",
        )
        options = dbus.Dictionary({"scope": dbus.String("upgrades"), "package_attrs": attrs}, signature="sv")
        packages = session.list(options, dbus_interface="org.rpm.dnf.v0.rpm.Rpm", timeout=COMMAND_TIMEOUT)
        rows = [{str(key): value for key, value in item.items()} for item in packages]
        return rows
    finally:
        try:
            root.close_session(session_path, dbus_interface="org.rpm.dnf.v0.SessionManager", timeout=COMMAND_TIMEOUT)
        except dbus.DBusException:
            pass


def installed_rpm_versions():
    """Read installed package versions in one bounded rpm query."""
    text, error = run_text([
        "rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n",
    ])
    if error or not text.strip():
        return None
    versions = {}
    for line in text.splitlines():
        name, separator, version_arch = line.partition("\t")
        if not separator or not name or "." not in version_arch:
            continue
        version, arch = version_arch.rsplit(".", 1)
        versions[(name, arch)] = version
    return versions


def _read_sysfs(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def essential_pci_devices(root=PCI_DEVICES_ROOT):
    """Return essential PCI devices whose kernel driver is not bound.

    PCI class codes are stable kernel ABI data: 01 is mass storage, 02 is
    network, and 03 is display.  A bound driver is deliberately treated as
    handled without trying to judge whether another driver would be better.
    """
    try:
        devices = sorted(path for path in root.iterdir() if path.is_dir())
    except OSError:
        return []
    missing = []
    for device in devices:
        class_code = _read_sysfs(device / "class")
        if not class_code or len(class_code) < 4 or class_code[2:4].lower() not in ESSENTIAL_PCI_CLASSES:
            continue
        if (device / "driver").is_symlink():
            continue
        modalias = _read_sysfs(device / "modalias")
        missing.append({
            "sysfs_name": device.name,
            "class_code": class_code,
            "modalias": modalias,
            "vendor": _read_sysfs(device / "vendor"),
            "device": _read_sysfs(device / "device"),
            "label": _read_sysfs(device / "label"),
        })
    return missing


def driver_device_name(device):
    label = device.get("label")
    if label:
        return label
    vendor = device.get("vendor") or "unknown-vendor"
    product = device.get("device") or "unknown-device"
    return f"PCI device {vendor}:{product}"


def dnf5_driver_candidates(modalias):
    """Find available RPMs advertising a kernel modalias capability."""
    if not modalias:
        return [], None
    if shutil.which("dnf5") is None:
        return [], "DNF5 modalias lookup is unavailable"
    text, error = run_text([
        "dnf5", "--assumeyes", "repoquery", "--available",
        "--whatprovides", f"modalias({modalias})",
        "--latest-limit=1", "--qf", DRIVER_QUERY_FORMAT,
    ])
    if error:
        return [], error
    candidates = []
    for line in text.splitlines():
        fields = line.split("|", 4)
        if len(fields) != 5 or not fields[0].strip() or not fields[2].strip():
            continue
        name, evr, arch, repo_id, full_nevra = (field.strip() for field in fields)
        # Debug module packages are not a usable runtime driver payload.
        if any(token in name.lower() for token in ("debug", "debuginfo", "debugsource")):
            continue
        candidates.append({
            "name": name,
            "evr": evr or None,
            "arch": arch,
            "repo_id": repo_id or None,
            "full_nevra": full_nevra or None,
        })
    return candidates, None


def essential_driver_records(installed=None):
    """Normalize missing essential PCI driver support into DNF5 records."""
    installed_names = {name for name, _arch in (installed or {}).keys()}
    records = []
    lookup_errors = []
    if installed is None:
        return [], ["Installed RPM inventory unavailable. Driver suggestions withheld."]
    lookups = {}
    for device in essential_pci_devices():
        modalias = device.get("modalias")
        # Multiple functions and ports can share the same kernel alias.
        if modalias not in lookups:
            lookups[modalias] = dnf5_driver_candidates(modalias)
        candidates, error = lookups[modalias]
        if error:
            lookup_errors.append(error)
            candidates = []
        candidate = next((item for item in candidates
                          if item.get("name") not in installed_names
                          and not any(token in item.get("name", "").lower()
                                      for token in ("debug", "debuginfo", "debugsource"))), None)
        package = candidate["name"] if candidate else None
        resolution = "AVAILABLE" if package else "UNRESOLVED"
        reason = "Driver lookup failed. Check again." if error else "A configured repository provides a matching driver package." if package else (
            "No suitable driver package was found in configured repositories."
            if not candidates else
            "A matching package is already installed; the unbound device may need review."
        )
        metadata = {
            "driver_support": True,
            "device": driver_device_name(device),
            "sysfs_name": device.get("sysfs_name"),
            "class_code": device.get("class_code"),
            "modalias": modalias,
            "resolution": resolution,
            "reason": reason,
            "package_name": package,
            "package_version": candidate.get("evr") if candidate else None,
            "package_arch": candidate.get("arch") if candidate else None,
            "package_repo": candidate.get("repo_id") if candidate else None,
        }
        records.append(record(
            f"system.driver.{device.get('sysfs_name') or 'unknown'}",
            "system",
            driver_device_name(device),
            "DNF5",
            candidate.get("repo_id") if candidate else None,
            None,
            candidate.get("evr") if candidate else None,
            package is not None,
            "REQUIRED" if package else "UNKNOWN",
            "UNKNOWN",
            "UNKNOWN",
            "UNKNOWN",
            None,
            metadata,
        ))
    return records, lookup_errors


def essential_driver_package_names(records=None):
    if records is None:
        records, _errors = essential_driver_records(installed_rpm_versions())
    return list(dict.fromkeys(
        item["metadata"]["package_name"]
        for item in records
        if item.get("update_available") is True and item.get("category") == "system"
        and item.get("metadata", {}).get("driver_support") is True and item["metadata"].get("package_name")
    ))[:DRIVER_PACKAGE_LIMIT]

def _evr(text):
    epoch, _, version = str(text).rpartition(":")
    version, _, release = version.rpartition("-")
    return (epoch or "0", version, release)


def _upgrade_candidates(rows):
    # The daemon can list several builds for one package. A lower version
    # actually selected by the solver takes precedence over a held newer one.
    selected = {}
    for row in rows:
        key = (row.get("name"), row.get("arch"))
        old = selected.get(key)
        if old is not None:
            if bool(old.get("solver_hold")) != bool(row.get("solver_hold")):
                if row.get("solver_hold"):
                    continue
            else:
                import rpm
                if rpm.labelCompare(_evr(row.get("evr")), _evr(old.get("evr"))) <= 0:
                    continue
        selected[key] = row
    return list(selected.values())


def _applicable_advisories(advisories, current, target):
    # A later enhancement can supersede an earlier security advisory.
    # DNF5 uses the range (installed, candidate] for the same name and arch.
    result = []
    for version, advisory in advisories:
        if version == target:
            result.append(advisory)
        elif current and target and advisory.get("type") == "security":
            import rpm
            if (rpm.labelCompare(_evr(current), _evr(version)) < 0
                    and rpm.labelCompare(_evr(version), _evr(target)) <= 0):
                result.append(advisory)
    return result


def dnf5():
    """Collect normal Fedora system updates through DNF5, read-only."""
    observed = now()
    from .dms_compatibility import constraints
    try:
        desktop_constraints = constraints()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return provider_state('DEGRADED', 'Desktop compatibility policy unavailable: ' + str(error), observed), []
    if shutil.which("dnf5") is None:
        return provider_state("UNAVAILABLE", "dnf5 command is unavailable", observed), []
    installed = installed_rpm_versions()
    driver_records, driver_lookup_errors = essential_driver_records(installed)
    installed = installed or {}
    try:
        upgrades = dnf5_daemon_upgrades()
    except Exception:
        # Only consult metadata. Accept keys from root-configured repositories
        # noninteractively, as the native provider does; GPG checks remain on.
        upgrades, error = run_json(["dnf5", "--assumeyes", "check-upgrade", "--json"],
                                   accepted_returncodes=(0, 100), decode=dnf_upgrade_rows)
        if error:
            return provider_state("DEGRADED", error, observed), []
    if not isinstance(upgrades, list):
        return provider_state("DEGRADED", "DNF5 returned no upgrade list", observed), []
    if upgrades and desktop_constraints:
        # check-upgrade lists candidates without resolving the desktop pins.
        # Never turn a failed solve into an offer to install the same packages.
        try:
            plan = compatibility_plan(desktop_constraints, essential_driver_package_names(driver_records))
            mark_unscheduled(upgrades, plan)
        except ResolutionError as error:
            return provider_state("DEGRADED", str(error), observed), []
        except Exception:
            return provider_state("DEGRADED", "DNF5 desktop compatibility check unavailable", observed), []
    advisories_payload, advisories_error = run_json(["dnf5", "--assumeyes", "updateinfo", "list", "--json"])
    by_package = {}
    if isinstance(advisories_payload, list):
        for advisory in advisories_payload:
            if isinstance(advisory, dict) and isinstance(advisory.get("nevra"), str):
                try:
                    nvr, arch = advisory["nevra"].rsplit(".", 1)
                    name, version, release = nvr.rsplit("-", 2)
                except ValueError:
                    advisories_error = "Invalid advisory identity"
                    continue
                by_package.setdefault((name, arch), []).append((version + "-" + release, advisory))
            else:
                advisories_error = "Invalid advisory"
    else:
        advisories_error = "Invalid advisory list"
    health = provider_state("AVAILABLE", "DNF5 update metadata collected", observed, observed)
    records = []
    upgrades = _upgrade_candidates(upgrades)
    for item in upgrades[:512]:
        name = item.get("name") or "System package"
        arch = item.get("arch") or "unknown"
        available = item.get("evr") or item.get("available_version")
        if name in desktop_constraints:
            # The same exclusion is enforced by the fixed update helper.
            # Retain a visible explanation instead of advertising an action
            # that the transaction will intentionally skip.
            held = True
        else:
            held = item.get("solver_hold") is True
        # A release and architecture can be shared by unrelated packages.
        package_advisories = _applicable_advisories(
            by_package.get((name, arch), ()), installed.get((name, arch)), available)
        security = "SECURITY_FIX" if any(a.get("type") == "security" for a in package_advisories) else "UNKNOWN"
        current = installed.get((name, arch))
        records.append(record(
            f"system.dnf5.{name}.{arch}",
            "system",
            name,
            "DNF5",
            item.get("repository") or item.get("repo_id"),
            current,
            available,
            not held,
            "UNKNOWN",
            "UNKNOWN",
            "UNKNOWN",
            security,
            health,
            {
                "arch": arch,
                "compatibility_hold": held,
                "hold_source": ("DESKTOP" if name in desktop_constraints else "DNF5") if held else None,
                "compatibility_reason": ('Held by the desktop compatibility policy' if name in desktop_constraints else 'Not selected by the dependency solver') if held else None,
                "download_size": int(item.get("download_size") or 0),
                "install_size": int(item.get("install_size") or 0),
                "advisories": package_advisories,
            },
        ))
    if not records:
        current = installed.get(("fedora-release", "x86_64"))
        records.append(record(
            "system.dnf5", "system", "Fedora system", "DNF5", None,
            current,
            None, False, "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", health,
            {},
        ))
    records.extend(driver_records)
    held_count = sum(bool(item.get('metadata', {}).get('compatibility_hold')) for item in records)
    if held_count:
        health = provider_state('AVAILABLE', f'DNF5 metadata collected; {held_count} packages held for compatibility', observed, observed)
    issues = sorted(set(driver_lookup_errors))
    if advisories_error:
        issues.append("Security advisory data incomplete")
    if len(upgrades) > 512:
        issues.append("Only the first 512 upgrades are shown")
    if issues:
        health = provider_state("DEGRADED", "; ".join(issues)[:240], observed, observed)
    for item in records:
        item["provider_health"] = health
    return health, records

def rpm_ostree():
    observed = now()
    payload, error = run_json(["rpm-ostree", "status", "--json"])
    if error:
        return provider_state("UNAVAILABLE", error, observed), []
    deployments = payload.get("deployments") or []
    booted = next((item for item in deployments if item.get("booted")), None)
    pending = next((item for item in deployments if not item.get("booted") and item.get("staged")), None)
    if pending is None and len(deployments) > 1:
        pending = next((item for item in deployments if not item.get("booted")), None)
    current = (booted or {}).get("version") or (booted or {}).get("checksum")
    available = (pending or {}).get("version") or (pending or {}).get("checksum")
    source = (booted or {}).get("origin") or (pending or {}).get("origin")
    health = provider_state("AVAILABLE", "rpm-ostree status collected", observed, observed)
    item = record(
        "system.rpm-ostree",
        "system",
        "GREYWARD OS",
        "rpm-ostree",
        source,
        current,
        available,
        pending is not None,
        "REQUIRED" if pending is not None else "NOT_REQUIRED",
        "AVAILABLE" if len(deployments) > 1 else "UNKNOWN",
        "UNKNOWN",
        "UNKNOWN",
        health,
        {
            "deployment_count": len(deployments),
            "pending_deployment": pending is not None,
            "deployments": [
                {"checksum": item.get("checksum"), "version": item.get("version"), "booted": bool(item.get("booted"))}
                for item in deployments[:8]
            ],
        },
    )
    return health, [item]


def is_ostree_host():
    """Return whether the running system is an ostree deployment.

    Fedora can have DNF5 and rpm-ostree tooling available in the same package
    universe, but only the booted deployment owns the system-update boundary.
    The boot marker is the authoritative host distinction; a missing
    rpm-ostree command on a normal Fedora installation is therefore not a
    provider failure.
    """
    return Path("/run/ostree-booted").exists()


def selected_system_provider():
    """Select the one authoritative system update provider for this host."""
    if is_ostree_host():
        return "rpm-ostree", rpm_ostree
    return "DNF5", dnf5


def flatpak():
    """Collect user and system Flatpak application state through fixed native queries."""
    observed = now()
    if shutil.which("flatpak") is None:
        return provider_state("UNAVAILABLE", "flatpak command is unavailable", observed), []
    apps = {}
    updates = {}
    errors = []
    # Query only origins which actually supply an installed ref. A configured
    # but unused OCI remote may require an active local seat to read metadata.
    # Include runtimes, translations and codecs because update acts on all refs.
    columns = "application,name,version,origin,arch,branch,runtime,"
    for scope in ("user", "system"):
        scope_flag = f"--{scope}"
        listing, error = run_text(["flatpak", "list", "--all", scope_flag,
                                   f"--columns={columns}active"], accepted_returncodes=(0,))
        if error:
            errors.append(f"{scope} list: {error}")
            continue
        origins = set()
        try:
            for item in parse_flatpak_lines(listing, scope):
                ref = (scope, item["app_id"], item["arch"], item["branch"])
                if ref in apps:
                    raise ValueError("Duplicate Flatpak reference")
                apps[ref] = item
                origins.add(item["origin"])
        except ValueError as error:
            errors.append(f"{scope} list: {error}")
            continue
        # Keep the original per-scope remote query budget even with many origins.
        deadline = time.monotonic() + COMMAND_TIMEOUT
        for origin in sorted(origins):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                errors.append(f"{scope} Flatpak remote check timed out")
                break
            rows, error = run_text(["flatpak", "remote-ls", "--updates", "--all", scope_flag,
                                    f"--columns={columns}commit", "--", origin], accepted_returncodes=(0,),
                                   timeout=remaining)
            if error:
                errors.append(f"{scope} {origin}: {error}")
                continue
            try:
                for item in parse_flatpak_lines(rows, scope):
                    ref = (scope, item["app_id"], item["arch"], item["branch"])
                    installed = apps.get(ref)
                    if (not installed or item["origin"] != origin or installed["origin"] != origin
                            or ref in updates or installed["commit"] == item["commit"]):
                        raise ValueError("Flatpak update does not match the installed reference")
                    updates[ref] = item
            except ValueError as error:
                errors.append(f"{scope} {origin}: {error}")
    if len(apps) > 512:
        errors.append("Only the first 512 installed applications are shown")
    records = []
    health = provider_state("DEGRADED" if errors else "AVAILABLE",
                            "; ".join(errors)[:240] if errors else "Flatpak applications and runtimes checked",
                            observed, None if errors else observed)
    for ref, item in list(apps.items())[:512]:
        update = updates.get(ref)
        records.append(record(
            f"application.flatpak.{item['scope']}.{item['app_id']}/{item['arch']}/{item['branch']}",
            "application",
            item["name"],
            "Flatpak",
            item.get("origin"),
            flatpak_version(item),
            flatpak_version(update) if update else None,
            update is not None,
            "UNKNOWN",
            "UNKNOWN",
            "UNKNOWN",
            "UNKNOWN",
            health,
            {
                "app_id": item["app_id"],
                "active_commit": item["commit"],
                "target_commit": update["commit"] if update else None,
                "scope": item["scope"],
                "arch": item.get("arch"),
                "branch": item.get("branch"),
                "runtime": item.get("runtime"),
                "remote": item.get("origin"),
                "publisher_verification": "UNKNOWN",
            },
        ))
    return health, records

def run_text(argv, accepted_returncodes=(0,), *, timeout=COMMAND_TIMEOUT):
    if shutil.which(argv[0]) is None:
        return "", "provider command is unavailable"
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    except (OSError, subprocess.SubprocessError, UnicodeError) as error:
        return "", type(error).__name__
    if result.returncode not in accepted_returncodes:
        return "", (result.stderr.strip() or "provider failed")[:240]
    return result.stdout, None


def flatpak_version(item):
    # Rebuilds can carry an unchanged app version. CLI commit prefixes are
    # display and change evidence only. Flatpak verifies the actual content.
    return f"{item['version'] or item['branch']} · {item['commit']}"


def parse_flatpak_lines(text, scope):
    for index, line in enumerate(text.splitlines()):
        if index >= 512:
            raise ValueError("Flatpak query exceeded the 512 row limit")
        fields = [field.strip() for field in line.split("\t")]
        if (len(fields) != 8 or not all(fields[i] for i in (0, 4, 5))
                or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,254}", fields[3])
                or not re.fullmatch(r"[a-f0-9]{12,64}", fields[7])):
            raise ValueError("Incomplete Flatpak reference")
        yield {
            "app_id": fields[0],
            "name": fields[1] or fields[0],
            "version": fields[2] or None,
            "origin": fields[3],
            "arch": fields[4],
            "branch": fields[5],
            "runtime": fields[6] or None,
            "commit": fields[7],
            "scope": scope,
        }


def fwupd():
    observed = now()
    payload, error = run_json(["fwupdmgr", "get-updates", "--json"])
    if error:
        if shutil.which("fwupdmgr") is None:
            return provider_state("UNAVAILABLE", error, observed), []
        return provider_state("DEGRADED", error, observed), []
    devices = payload.get("Devices") or payload.get("devices") or []
    records = []
    for device in devices[:128]:
        releases = device.get("Releases") or device.get("releases") or []
        for release in releases[:16]:
            metadata = {}
            for key in ("CVE", "Cves", "Issues", "Description", "TrustFlags"):
                if key in release:
                    metadata[key] = release[key]
            reboot = explicit_reboot_requirement(release, device)
            records.append(record(
                f"firmware.fwupd.{device.get('DeviceId') or device.get('device_id') or device.get('Name', 'device')}",
                "firmware",
                device.get("Name") or device.get("name") or "Firmware device",
                "fwupd",
                release.get("Vendor") or release.get("vendor"),
                device.get("Version") or device.get("version"),
                release.get("Version") or release.get("version"),
                True,
                reboot,
                "UNKNOWN",
                "VERIFIED" if release.get("TrustFlags") == "verified" else "UNKNOWN",
                "SECURITY_FIX" if metadata.get("CVE") or metadata.get("Cves") or metadata.get("Issues") else "UNKNOWN",
                provider_state("AVAILABLE", "fwupd update metadata collected", observed, observed),
                {**metadata, "urgent": release.get("IsUrgent", release.get("is_urgent"))},
            ))
    if not records:
        devices_payload, devices_error = run_json(["fwupdmgr", "get-devices", "--json"])
        devices = (devices_payload or {}).get("Devices") or (devices_payload or {}).get("devices") or []
        for device in devices[:128]:
            device_id = device.get("DeviceId") or device.get("device_id") or device.get("Name") or "device"
            records.append(record(
                f"firmware.fwupd.device.{device_id}",
                "firmware",
                device.get("Name") or device.get("name") or "Firmware device",
                "fwupd",
                device.get("Vendor") or device.get("vendor"),
                device.get("Version") or device.get("version"),
                None,
                False,
                "UNKNOWN",
                "UNKNOWN",
                "UNKNOWN",
                "UNKNOWN",
                provider_state("AVAILABLE", "fwupd device metadata collected", observed, observed),
                {"device_id": device_id, "plugin": device.get("Plugin") or device.get("plugin"), "flags": device.get("Flags") or device.get("flags") or []},
            ))
        if not records and devices_error:
            return provider_state("DEGRADED", devices_error, observed), []
        if not records:
            records.append(record(
                "firmware.fwupd", "firmware", "Firmware", "fwupd", None, None, None, False,
                "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN",
                provider_state("AVAILABLE", "fwupd reports no devices or available updates", observed, observed),
            ))
    return provider_state("AVAILABLE", "fwupd update metadata collected", observed, observed), records


def explicit_reboot_requirement(release, device=None):
    """Use only an explicit provider reboot field; urgency is not reboot state."""
    device = device or {}
    for source in (release, device):
        for key in ("NeedsReboot", "needs_reboot", "RequiresReboot", "requires_reboot"):
            if key not in source:
                continue
            value = source[key]
            if isinstance(value, bool):
                return "REQUIRED" if value else "NOT_REQUIRED"
            if isinstance(value, (int, float)) and value in (0, 1):
                return "REQUIRED" if value else "NOT_REQUIRED"
            normalized = str(value).strip().lower()
            if normalized in {"true", "yes", "required", "1"}:
                return "REQUIRED"
            if normalized in {"false", "no", "not_required", "none", "0"}:
                return "NOT_REQUIRED"
    return "UNKNOWN"


def freshclam():
    observed = now()
    try:
        value = clamav_status()
    except Exception as error:  # provider failures become data, never empty success
        return provider_state("DEGRADED", f"ClamAV status failed: {type(error).__name__}", observed), []
    if value.get("status") == "UNAVAILABLE":
        health = provider_state("UNAVAILABLE", value.get("detail") or value.get("update_failure_state") or "ClamAV database unavailable", observed)
    elif value.get("status") != "CURRENT":
        health = provider_state("DEGRADED", value.get("detail") or "ClamAV definitions are not ready", observed)
    elif value.get("update_failure_state"):
        health = provider_state("DEGRADED", value["update_failure_state"][:240], observed)
    else:
        active = value.get("update_service_state") == "ACTIVE"
        verified = active and value.get("update_result") == "DAILY_CURRENT"
        health = (provider_state("AVAILABLE", "ClamAV database status collected", observed, observed)
                  if verified else provider_state("DEGRADED", "Definitions are current. Automatic updates could not be verified.", observed))
    item = record(
        "security.clamav-database", "security", "ClamAV signature database", "freshclam/ClamAV",
        None, value.get("database_version"), None, None, "NOT_REQUIRED", "UNKNOWN",
        "UNKNOWN", "UNKNOWN", health,
        {"database_age_seconds": value.get("database_age_seconds"), "last_successful_update": value.get("last_successful_update"), "engine_version": value.get("engine_version"), "status": value.get("status"), "update_service_state": value.get("update_service_state")},
    )
    return health, [item]


def history_path():
    root = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state"))
    return root / "greyward-update-center" / "history.json"


def normalize_history_version(value, architecture=None):
    """Keep version transitions separate from optional NEVRA architecture text."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    suffix = f".{architecture}" if architecture else ""
    return text[:-len(suffix)] if suffix and text.endswith(suffix) else text


def load_history():
    try:
        value = json.loads(history_path().read_text(encoding="utf-8"))
        return value if isinstance(value, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def previous_records_path():
    return history_path().with_name("previous-records.json")

def load_previous_records():
    try:
        value = json.loads(previous_records_path().read_text(encoding="utf-8"))
        return value if isinstance(value, list) else []
    except (OSError, json.JSONDecodeError):
        return []

def _dnf_changes():
    # Upgraded packages normally disappear from check-upgrade. Use native
    # history for those rows, never disappearance as proof of installation.
    rows, error = run_json(["dnf5", "history", "info", "last", "--json"])
    if error or not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        return
    tx = rows[0]
    if (tx.get("status") != "Ok" or type(tx.get("user_id")) is not int or tx["user_id"] != 0
            or type(tx.get("id")) is not int or tx["id"] <= 0
            or type(tx.get("end_time")) is not int or not 0 < tx["end_time"] < 253402300800
            or not isinstance(tx.get("packages"), list)):
        return
    finished = stamp(dt.datetime.fromtimestamp(tx["end_time"], dt.timezone.utc))
    pairs = {}
    for item in tx["packages"]:
        if not isinstance(item, dict) or item.get("action") not in ("Upgrade", "Replaced"):
            continue
        nevra = item.get("nevra")
        if not isinstance(nevra, str) or len(nevra) > 512:
            continue
        try:
            nvr, arch = nevra.rsplit(".", 1)
            name, version, release = nvr.rsplit("-", 2)
        except ValueError:
            continue
        if not all((name, version, release, arch)):
            continue
        key = (name, arch)
        pairs.setdefault(key, {}).setdefault(item["action"], []).append(version + "-" + release)
    for (name, arch), pair in pairs.items():
        if len(pair.get("Upgrade", [])) != 1 or len(pair.get("Replaced", [])) != 1:
            continue
        yield {"record_id": f"system.dnf5.{name}.{arch}", "identity": name, "category": "system",
               "name": name, "provider": "DNF5", "previous_version": pair["Replaced"][0],
               "new_version": pair["Upgrade"][0], "timestamp": finished,
               "source": f"DNF5 #{tx['id']} · {arch}", "result": "SUCCESS"}


def update_history(previous, records, native=()):
    history = [item for item in load_history() if isinstance(item, dict)]
    old = {item.get("id"): item for item in previous if isinstance(item, dict)
           and isinstance(item.get("id"), str)}
    native = list(native)[-MAX_HISTORY:]
    observed = {item["record_id"] for item in native}
    for change in native:
        if change not in history:
            history.append(change)
    for item in records:
        if item["id"] in observed:
            continue
        before = old.get(item["id"])
        if (before and item.get("provider") == "Flatpak"
                and (item.get("metadata") or {}).get("active_commit")
                and not (before.get("metadata") or {}).get("active_commit")):
            # First commit-aware inventory is a baseline, not an update.
            continue
        architecture = (item.get("metadata") or {}).get("arch") or (item.get("metadata") or {}).get("architecture")
        previous_version = normalize_history_version(before.get("current_version"), architecture) if before else None
        new_version = normalize_history_version(item.get("current_version"), architecture)
        if not before or not previous_version or not new_version or previous_version == new_version:
            continue
        metadata = item.get("metadata") or {}
        result = str(metadata.get("history_result") or "UNKNOWN").upper()
        if result not in {"SUCCESS", "FAILURE", "UNKNOWN"}:
            result = "UNKNOWN"
        history.append({
            "record_id": item["id"],
            "identity": item.get("identity") or item.get("name") or item["id"],
            "category": item.get("category"),
            "name": item.get("name"),
            "provider": item["provider"],
            "previous_version": previous_version,
            "new_version": new_version,
            "timestamp": item["observed_at"],
            "source": item.get("source"),
            "result": result,
            "provider_transaction_id": metadata.get("transaction_id") or metadata.get("history_id"),
        })
    history = history[-MAX_HISTORY:]
    try:
        from greyward_security_context.durable import publish_json
        if history != load_history():
            publish_json(history_path(), history)
    except OSError:
        pass
    return history


def snapshot():
    previous = load_previous_records()
    health = {}
    records = []
    system_name, system_collector = selected_system_provider()
    for name, collector in ((system_name, system_collector), ("Flatpak", flatpak), ("fwupd", fwupd), ("freshclam/ClamAV", freshclam)):
        state, items = collector()
        health[name] = state
        records.extend(items)
    history = update_history(previous, records, _dnf_changes() if system_name == "DNF5" else ())
    try:
        from greyward_security_context.durable import publish_json
        publish_json(previous_records_path(), records)
    except OSError:
        pass
    generated = now()
    data = {"schema": SCHEMA, "generated_at": stamp(generated), "providers": health,
            "records": records, "history": history}
    if system_name == "DNF5" and any(r.get("provider") == "DNF5" and (
            r.get("update_available") or r.get("metadata", {}).get("compatibility_hold")) for r in records):
        from .update_window import window
        data["update_window"] = window()
    return data
