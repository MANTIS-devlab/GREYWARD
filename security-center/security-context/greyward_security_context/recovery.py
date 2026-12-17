"""Small, defensive local Btrfs recovery-point manager.

This module is intentionally a one-shot command implementation.  It only
creates read-only snapshots and a verified archive of boot files for use
in offline recovery. It never writes to the system being recovered.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import re
import os
import shutil
import stat
import subprocess
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path

from greyward_security_context.telemetry import event as telemetry_event
from greyward_security_context.telemetry import record_event
from greyward_security_context.durable import publish_json, sync_directory

DEFAULT_STATE_DIR = Path("/var/lib/greyward/recovery")
DEFAULT_POINT_DIR = DEFAULT_STATE_DIR / "points"
KEEP_POINTS = 3
SYSTEM_SUBVOLUMES = (("/var/lib/portables", "var-lib-portables"),)
MAX_TEXT = 240
BOOT_ROOT = Path("/boot")
BOOT_ARCHIVE = "boot.tar"
MAX_BOOT_ARCHIVE_BYTES = 3 * 1024**3
BOOT_CAPTURE_TIMEOUT = 300
SNAPSHOT_TIMEOUT = 120


class RecoveryError(RuntimeError):
    pass


def stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def state_dir() -> Path:
    # This helper is root-owned.  Never let inherited environment state
    # redirect snapshot creation or cleanup outside the fixed product area.
    return DEFAULT_STATE_DIR


def point_dir() -> Path:
    return state_dir() / "points"


def run(argv: list[str], *, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env={**os.environ, "LC_ALL": "C", "LANG": "C"})
    except (OSError, subprocess.SubprocessError) as error:
        raise RecoveryError(f"{argv[0]} is unavailable: {type(error).__name__}") from error
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "command failed").strip()[:MAX_TEXT]
        raise RecoveryError(detail)
    return result


def is_subvolume(path: Path) -> bool:
    result = run(["btrfs", "subvolume", "show", str(path)], check=False)
    return result.returncode == 0


def ensure_btrfs_root() -> None:
    if shutil.which("btrfs") is None:
        raise RecoveryError("btrfs-progs is unavailable")
    result = run(["btrfs", "subvolume", "show", "/"], check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "No subvolume evidence was returned").strip()[:MAX_TEXT]
        raise RecoveryError("The root recovery subvolume could not be verified: " + detail)


def atomic_write(path: Path, value: object) -> None:
    publish_json(path, value, 0o644 if path.name == "metadata.json" else 0o600)


def read_metadata(path: Path) -> dict | None:
    try:
        value = json.loads((path / "metadata.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def list_points() -> list[dict]:
    result = []
    root = point_dir()
    if not root.is_dir():
        return result
    for child in root.iterdir():
        if not child.is_dir() or child.is_symlink():
            continue
        metadata = read_metadata(child)
        if metadata and metadata.get("id") == child.name:
            result.append(metadata)
    result.sort(key=lambda item: str(item.get("created_at", "")), reverse=True)
    return result


def inspect_points() -> dict:
    # This query runs as the desktop user. Do not require privileged Btrfs
    # ioctls merely to tell the user which workflow is available.
    if shutil.which("btrfs") is None:
        return {"ok": False, "problem": "SERVICE_UNAVAILABLE", "points": []}
    filesystem = run(["findmnt", "-n", "-o", "FSTYPE", "-T", "/"], timeout=5)
    if filesystem.stdout.strip() != "btrfs":
        return {"ok": False, "problem": "ROOT_NOT_BTRFS", "points": []}
    points = list_points()
    allowed = {"root", *(label for _, label in SYSTEM_SUBVOLUMES)}
    for point in points:
        if point.get("status") != "valid":
            continue
        snapshots = point.get("snapshots")
        names = {
            item.get("path")
            for item in snapshots
            if isinstance(item, dict) and isinstance(item.get("path"), str) and item.get("read_only") is True
        } if isinstance(snapshots, list) else set()
        base = _safe_point_path(point)
        archive = base / BOOT_ARCHIVE
        receipt = point.get("boot_archive")
        point["boot_files"] = "NOT_CAPTURED"
        if receipt is not None:
            try:
                info = archive.lstat()
                present = stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_size == receipt["bytes"]
            except (OSError, KeyError, TypeError):
                present = False
            point["boot_files"] = "CAPTURED" if present else "MISSING"
            if not present:
                point["status"] = "incomplete"
        if (
            not isinstance(snapshots, list) or len(names) != len(snapshots)
            or "root" not in names or not names <= allowed
            or any(not (base / name).is_dir() or (base / name).is_symlink() for name in names)
        ):
            point["status"] = "incomplete"
    return {"ok": True, "points": points}


def _safe_point_path(point: dict) -> Path:
    identifier = point.get("id")
    if not isinstance(identifier, str) or not identifier or Path(identifier).name != identifier:
        raise RecoveryError("Recovery metadata has an invalid point ID")
    unresolved = point_dir() / identifier
    if unresolved.is_symlink():
        raise RecoveryError("Recovery point cannot be a symbolic link.")
    candidate = unresolved.resolve()
    root = point_dir().resolve()
    if candidate.parent != root:
        raise RecoveryError("Recovery point is outside the managed directory")
    return candidate


def _delete_snapshot(path: Path) -> None:
    if not path.exists() or path.is_symlink():
        return
    if not is_subvolume(path):
        raise RecoveryError(f"Refusing to delete a non-subvolume: {path}")
    run(["btrfs", "subvolume", "delete", str(path)], timeout=120)


@contextmanager
def recovery_lock():
    state_dir().mkdir(parents=True, exist_ok=True)
    with (state_dir() / ".lock").open("a", encoding="ascii") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RecoveryError("Another recovery operation is in progress.") from error
        yield


def boot_mounts():
    """Read mount identity so disappearing separate boot volumes fail capture."""
    mounts = {}
    for target in (BOOT_ROOT, BOOT_ROOT / "efi"):
        configured = run(["findmnt", "--fstab", "--mountpoint", str(target)],
                         timeout=5, check=False).returncode == 0
        if target.is_dir():
            current = run(["findmnt", "-n", "-o", "ID,SOURCE,FSTYPE", "--target", str(target)],
                          timeout=5).stdout.strip()
        else:
            current = ""
        if configured:
            exact = run(["findmnt", "-n", "-o", "ID,SOURCE,FSTYPE", "--mountpoint", str(target)],
                        timeout=5, check=False)
            if exact.returncode or not current or exact.stdout.strip() != current:
                raise RecoveryError(f"The configured boot filesystem is not mounted at {target}.")
        if current:
            mounts[str(target)] = current
    return mounts


def boot_digest(archive: Path) -> str:
    descriptor = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
                or not 0 < info.st_size <= MAX_BOOT_ARCHIVE_BYTES):
            raise RecoveryError("Invalid boot archive.")
        return hashlib.file_digest(stream, "sha256").hexdigest()


def capture_boot(destination: Path) -> dict:
    if not BOOT_ROOT.is_dir() or BOOT_ROOT.is_symlink():
        raise RecoveryError("The boot directory is unavailable.")
    mounts = boot_mounts()
    if not mounts.get(str(BOOT_ROOT)):
        raise RecoveryError("The boot filesystem could not be identified.")
    entries = [BOOT_ROOT.name]
    efi_mount = mounts.get(str(BOOT_ROOT / "efi"))
    if efi_mount and efi_mount != mounts[str(BOOT_ROOT)]:
        entries.append(f"{BOOT_ROOT.name}/efi")
    archive = destination / BOOT_ARCHIVE
    # File size is enforced during creation, including sparse expansion.
    with os.fdopen(
            os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
        # The archive is root-only and the output limit is local to this child.
        with tempfile.TemporaryFile() as errors:
            try:
                result = subprocess.run(
                    ["/usr/bin/prlimit", f"--fsize={MAX_BOOT_ARCHIVE_BYTES}:{MAX_BOOT_ARCHIVE_BYTES}",
                     "--", "/usr/bin/tar", "--create", "--file=-", "--numeric-owner",
                     "--acls", "--xattrs", "--selinux", "--one-file-system",
                     "--directory", str(BOOT_ROOT.parent), *entries],
                    stdout=output, stderr=errors, timeout=BOOT_CAPTURE_TIMEOUT, check=False,
                )
            except (OSError, subprocess.SubprocessError) as error:
                raise RecoveryError("Boot files could not be archived.") from error
            if result.returncode:
                errors.seek(0)
                detail = errors.read(MAX_TEXT).decode(errors="replace").strip()
                raise RecoveryError("Boot file archive failed: " + (detail or str(result.returncode)))
        output.flush()
        os.fsync(output.fileno())
    if boot_mounts() != mounts:
        raise RecoveryError("A boot filesystem changed during capture.")
    return {"sha256": boot_digest(archive), "bytes": archive.stat().st_size}


def verify_boot(point: dict) -> dict:
    receipt = point.get("boot_archive")
    if not isinstance(receipt, dict):
        raise RecoveryError("This recovery point predates boot file capture.")
    archive = _safe_point_path(point) / BOOT_ARCHIVE
    if boot_digest(archive) != receipt.get("sha256") or archive.stat().st_size != receipt.get("bytes"):
        raise RecoveryError("The boot archive does not match its recovery point.")
    return {"ok": True, "id": point["id"], "archive": str(archive), **receipt}


def create(reason: str, operation_id: str | None = None) -> dict:
    with recovery_lock():
        return _create(reason, operation_id)


def _create(reason: str, operation_id: str | None = None) -> dict:
    if reason not in {"manual", "pre-update"}:
        raise RecoveryError("Recovery point reason must be manual or pre-update")
    if operation_id and len(operation_id) > 160:
        raise RecoveryError("Update operation ID is too long")
    ensure_btrfs_root()
    identifier = f"{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    destination = point_dir() / identifier
    point_dir().mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir(), 0o755)
    os.chmod(point_dir(), 0o755)
    destination.mkdir(parents=True, exist_ok=False)
    os.chmod(destination, 0o755)
    sync_directory(point_dir())
    snapshots: list[dict] = []
    metadata = {
        "schema": "greyward.recovery-point/v1",
        "id": identifier,
        "created_at": stamp(),
        "reason": reason,
        "operation_id": operation_id,
        "dnf_transaction_id": None,
        "status": "creating",
        "cleanup": "retained",
        "excluded": ["/home"],
        "snapshots": snapshots,
    }
    try:
        atomic_write(destination / "metadata.json", metadata)
        root_destination = destination / "root"
        run(["btrfs", "subvolume", "snapshot", "-r", "/", str(root_destination)], timeout=SNAPSHOT_TIMEOUT)
        snapshots.append({"source": "/", "path": "root", "read_only": True})
        for source_text, label in SYSTEM_SUBVOLUMES:
            source = Path(source_text)
            if not is_subvolume(source):
                continue
            target = destination / label
            run(["btrfs", "subvolume", "snapshot", "-r", str(source), str(target)], timeout=SNAPSHOT_TIMEOUT)
            snapshots.append({"source": source_text, "path": label, "read_only": True})
        metadata["boot_archive"] = capture_boot(destination)
        metadata["continuity"] = record_continuity(metadata)
        metadata["status"] = "valid"
        atomic_write(destination / "metadata.json", metadata)
        record_event(telemetry_event(
            event_id=f"recovery-{identifier}-valid",
            occurred_at=metadata["created_at"],
            component="greyward-recovery",
            source="greyward-recovery-point",
            category="RECOVERY",
            event_type="RECOVERY_POINT_CREATED",
            action="CREATE",
            outcome="SUCCESS",
            severity="NOTICE",
            assessment="NOTEWORTHY",
            correlation={"operation_id": operation_id} if operation_id else {},
            details={"recovery_point_id": identifier, "reason": reason, "included_subvolumes": [item["source"] for item in snapshots], "excluded": metadata["excluded"]},
            quality={"source_state": "AVAILABLE", "attribution": "EXACT", "confidence": "EXACT"},
            retention_class="semantic",
        ))
    except Exception as error:
        metadata["status"] = "failed"
        metadata["cleanup"] = "pending"
        metadata["error"] = str(error)[:MAX_TEXT]
        try:
            atomic_write(destination / "metadata.json", metadata)
        except OSError:
            pass
        record_event(telemetry_event(
            event_id=f"recovery-{identifier}-failed",
            occurred_at=metadata["created_at"],
            component="greyward-recovery",
            source="greyward-recovery-point",
            category="RECOVERY",
            event_type="RECOVERY_POINT_CREATED",
            action="CREATE",
            outcome="FAILURE",
            severity="ERROR",
            assessment="FAILED",
            correlation={"operation_id": operation_id} if operation_id else {},
            details={"recovery_point_id": identifier, "reason": reason, "error": "Recovery point creation failed"},
            quality={"source_state": "AVAILABLE", "attribution": "EXACT", "confidence": "EXACT"},
            retention_class="semantic",
        ))
        raise
    # Retention happens after the point is usable. A failed deletion of an
    # older point must not invalidate a newly created point or abort updates.
    try:
        _cleanup()
    except (RecoveryError, OSError):
        return {**metadata, "cleanup": "pending"}
    return metadata


def cleanup() -> dict:
    with recovery_lock():
        return _cleanup()


def _verify_retained_point(point: dict) -> None:
    """Never evict a fallback based only on the newer point's success label."""
    base = _safe_point_path(point)
    snapshots = point.get("snapshots")
    allowed = {"root", *(label for _, label in SYSTEM_SUBVOLUMES)}
    seen = set()
    if not isinstance(snapshots, list):
        raise RecoveryError("Recovery snapshot inventory unavailable.")
    for item in snapshots:
        name = item.get("path") if isinstance(item, dict) else None
        if not isinstance(name, str) or name not in allowed or name in seen or item.get("read_only") is not True:
            raise RecoveryError("Invalid snapshot inventory. Keeping older recovery points.")
        seen.add(name)
        path = base / name
        if path.is_symlink() or not path.is_dir() or run(
                ["btrfs", "property", "get", "-t", "s", str(path), "ro"], timeout=10).stdout.strip() != "ro=true":
            raise RecoveryError("A retained snapshot cannot be verified as read-only.")
    if "root" not in seen:
        raise RecoveryError("Missing recovery root. Keeping older recovery points.")
    verify_boot(point)


def _cleanup() -> dict:
    points = list_points()
    valid = [item for item in points if item.get("status") == "valid"]
    if len(valid) > KEEP_POINTS:
        for point in valid[:KEEP_POINTS]:
            _verify_retained_point(point)
    failed = [item for item in points if item.get("status") in ("failed", "creating")]
    removed = []
    for point in failed + valid[KEEP_POINTS:]:
        base = _safe_point_path(point)
        if not isinstance(point.get("snapshots"), list):
            raise RecoveryError("Invalid recovery snapshot inventory.")
        for snapshot in reversed(point["snapshots"]):
            relative = snapshot.get("path") if isinstance(snapshot, dict) else None
            if not isinstance(relative, str) or Path(relative).name != relative:
                raise RecoveryError("Recovery metadata has an invalid snapshot path")
            if relative not in {"root", *(label for _, label in SYSTEM_SUBVOLUMES)}:
                raise RecoveryError("Recovery metadata has an unexpected snapshot name.")
        vault = _vault()[0] if point.get("continuity") in ("PARTIAL", "RECORDED") else None
        for name in [*(label for _, label in reversed(SYSTEM_SUBVOLUMES)), "root"]:
            _delete_snapshot(base / name)
        (base / BOOT_ARCHIVE).unlink(missing_ok=True)
        if vault is not None:
            (vault / (base.name + ".json")).unlink(missing_ok=True)
            sync_directory(vault)
        metadata = base / "metadata.json"
        if metadata.exists():
            metadata.unlink()
        try:
            base.rmdir()
        except OSError as error:
            raise RecoveryError(f"Recovery point cleanup could not remove {base.name}: {error}") from error
        removed.append(point["id"])
    return {"ok": True, "kept": [item["id"] for item in valid[:KEEP_POINTS]], "removed": removed}


def associate(operation_id: str, dnf_transaction_id: str) -> dict:
    if not operation_id or len(operation_id) > 160 or not dnf_transaction_id or len(dnf_transaction_id) > 160:
        raise RecoveryError("Invalid transaction association")
    for point in list_points():
        if point.get("operation_id") != operation_id:
            continue
        point["dnf_transaction_id"] = dnf_transaction_id
        atomic_write(_safe_point_path(point) / "metadata.json", point)
        record_event(telemetry_event(
            event_id=f"recovery-{point['id']}-associated",
            component="greyward-recovery",
            source="greyward-recovery-point",
            category="RECOVERY",
            event_type="RECOVERY_POINT_ASSOCIATED",
            action="ASSOCIATE",
            outcome="SUCCESS",
            severity="INFO",
            assessment="NOTEWORTHY",
            correlation={"operation_id": operation_id, "transaction_id": dnf_transaction_id},
            details={"recovery_point_id": point["id"]},
            quality={"source_state": "AVAILABLE", "attribution": "EXACT", "confidence": "EXACT"},
            retention_class="semantic",
        ))
        return point
    raise RecoveryError("No recovery point matches that update operation")


# Compare only fixed system files. Never execute binaries or load SQLite
# extensions from a retained point. Differences are a veto, never an approval.
CONTINUITY_INPUTS = {
    "desktop": "usr/lib/greyward/application-security/desktop/desktop.json",
    "administration": "usr/lib/greyward/application-security/administration/manifest.json",
    "application_access": "var/lib/greyward/application-security/policy.sqlite3",
    "network_rules": "etc/greyward/opensnitch-policy.json",
    "dns": "var/lib/greyward/secure-dns/policy.json",
    "usb": "etc/usbguard/rules.conf",
    "packages": "usr/lib/sysimage/rpm/rpmdb.sqlite",
}


# Keys outside the original receipt must never get implicit coverage.
LEGACY_INPUTS = frozenset(CONTINUITY_INPUTS)
CONTINUITY_INPUTS.update({
    "firewall": "etc/firewalld/",
    "usb_policy": "etc/usbguard/",
    "flatpak": "var/lib/flatpak/overrides/",
    "detections": "var/lib/greyward/telemetry/events.sqlite3",
    "folder_locks": "var/lib/greyward-locked-folders/ledger.sqlite",
})


def _policy_tree(parent, remaining, depth=0, versions=None):
    """Hash a bounded root-owned configuration tree without following links."""
    info = os.fstat(parent)
    if depth > 4 or info.st_uid or info.st_mode & 0o022:
        raise RecoveryError("Untrusted configuration directory")
    if versions is not None:
        versions.append((info.st_ino, info.st_ctime_ns))
    rows = []
    with os.scandir(parent) as entries:
        for entry in entries:
            remaining[0] -= 1
            if remaining[0] < 0:
                raise RecoveryError("Too many policy files")
            name = entry.name
            meta = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if versions is not None:
                versions.append((meta.st_ino, meta.st_ctime_ns))
            if meta.st_uid:
                raise RecoveryError("Untrusted configuration entry")
            if stat.S_ISDIR(meta.st_mode):
                child = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    value = _policy_tree(child, remaining, depth+1, versions)
                finally:
                    os.close(child)
            elif stat.S_ISLNK(meta.st_mode) and not depth and name == "firewalld.conf":
                # Fedora ships a selector. Its sibling file is hashed independently.
                value = os.readlink(name, dir_fd=parent)
                if (not re.fullmatch(r"firewalld-[a-z]+[.]conf", value) or not
                        stat.S_ISREG(os.stat(value, dir_fd=parent, follow_symlinks=False).st_mode)):
                    raise RecoveryError("Untrusted firewalld selector")
            else:
                remaining[1] -= meta.st_size
                if remaining[1] < 0:
                    raise RecoveryError("Configuration exceeds review limit")
                value = _continuity_digest(parent, name).hex()
            rows.append((name, meta.st_mode, meta.st_gid, value, meta.st_ctime_ns))
    # Recheck entries after the walk, including in-place writes to earlier files.
    for name, _, _, _, changed in rows:
        if os.stat(name, dir_fd=parent, follow_symlinks=False).st_ctime_ns != changed:
            raise RecoveryError("Policy changed during review")
    if os.fstat(parent).st_ctime_ns != info.st_ctime_ns:
        raise RecoveryError("Directory changed during review")
    body = json.dumps(sorted(row[:-1] for row in rows), separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def _continuity_digest(root, relative, *, read_limit=None, versions=None):
    parent = os.dup(root) if type(root) is int else os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parts = relative.split("/")
        for component in parts[:-1]:
            child = os.open(component, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
            directory = os.fstat(parent)
            if directory.st_uid or directory.st_mode & 0o022:
                raise RecoveryError("Continuity input directory is not trusted")
        name = parts[-1]
        if not name:
            return bytes.fromhex(_policy_tree(parent, [1024, 32 * 1024**2], versions=versions))
        def identity():
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 512 * 1024**2:
                raise RecoveryError("Continuity input is unavailable")
            if name.endswith((".sqlite", ".sqlite3")):
                for suffix in ("-wal", "-journal"):
                    try:
                        sidecar = os.stat(name + suffix, dir_fd=parent, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if sidecar.st_size or not stat.S_ISREG(sidecar.st_mode):
                        raise RecoveryError("Database has pending state")
            return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size
        before = identity()
        if versions is not None:
            versions.append(before[1:3])
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as source:
            meta = os.fstat(fd)
            if (meta.st_dev, meta.st_ino, meta.st_ctime_ns, meta.st_size) != before:
                raise RecoveryError("Continuity input changed")
            digest = (hashlib.file_digest(source, "sha256").digest() if read_limit is None
                      else source.read(read_limit + 1))
            if identity() != before:
                raise RecoveryError("Continuity input changed")
            return digest
    finally:
        os.close(parent)


def _encrypted_volume(path):
    """Support only a single Btrfs device directly on a LUKS mapping."""
    fields = run(["findmnt", "-rn", "-o", "FSTYPE,UUID", "-T", str(path)], timeout=5).stdout.split()
    if len(fields) != 2 or fields[0] != "btrfs" or str(uuid.UUID(fields[1])) != fields[1]:
        raise RecoveryError("Unsupported continuity volume")
    devices = list((Path("/sys/fs/btrfs") / fields[1] / "devices").iterdir())
    if len(devices) != 1:
        raise RecoveryError("Cannot establish encryption for every device")
    members = list((devices[0].parent.parent / "devinfo").iterdir())
    if len(members) != 1 or any((members[0] / name).read_text().strip() != "0"
                                 for name in ("missing", "replace_target")):
        raise RecoveryError("Incomplete or changing Btrfs device set")
    mapping = (devices[0] / "dm/uuid").read_text().strip()
    if not re.fullmatch(r"CRYPT-LUKS[12]-[0-9a-fA-F]{32}-.+", mapping):
        raise RecoveryError("Continuity requires a verified LUKS device")
    return fields[1]


def _vault(create=False):
    base = state_dir()
    volume = _encrypted_volume(Path("/"))
    if base.resolve(strict=True) != base or _encrypted_volume(base) != volume:
        raise RecoveryError("Recovery path is outside the encrypted root")
    for parent in (base, *base.parents):
        info = parent.stat()
        if info.st_uid or info.st_mode & 0o022:
            raise RecoveryError("Untrusted continuity directory")
    path = base / "continuity"
    if create and not path.exists() and not path.is_symlink():
        run(["btrfs", "subvolume", "create", str(path)], timeout=15)
        path.chmod(0o700)
        sync_directory(base)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o077
            or info.st_ino != 256 or _encrypted_volume(path) != volume or not is_subvolume(path)):
        raise RecoveryError("Continuity subvolume cannot be verified")
    return path, volume


def _fingerprints(root, generations=None):
    result = {}
    for kind, relative in CONTINUITY_INPUTS.items():
        try:
            versions = [] if generations is not None else None
            result[kind] = _continuity_digest(root, relative, versions=versions).hex()
            if generations is not None:
                # A Btrfs snapshot preserves inode numbers and change times.
                # A byte-identical rewrite on the live root still invalidates
                # the earlier generation. Device IDs vary across subvolumes.
                data = json.dumps([result[kind], sorted(versions)]).encode()
                generations[kind] = hashlib.sha256(data).hexdigest()
        except (OSError, RecoveryError):
            result[kind] = None
            if generations is not None:
                generations[kind] = None
    return result


def _read_receipt(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o077 or info.st_size > 8192:
        raise RecoveryError("Untrusted continuity receipt")
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict):
        raise RecoveryError("Malformed continuity receipt")
    return value


def _observe_epochs(vault, volume, hashes, *, initialize=False):
    """Rotate a veto on change or uncertainty. Never copy a policy back.

    Only called under the recovery lock. One compact file outside retained
    roots. Missing state during review cannot enroll an old snapshot.
    """
    path = vault / "policy-epochs.json"
    try:
        prior = _read_receipt(path)
    except FileNotFoundError:
        if not initialize:
            raise
        prior = {"schema": 1, "volume": volume, "inputs": {}}
    inputs = prior.get("inputs")
    if prior.get("schema") != 1 or prior.get("volume") != volume or not isinstance(inputs, dict):
        raise RecoveryError("Untrusted continuity epochs")
    updated = {}
    for key, digest in hashes.items():
        entry = inputs.get(key, {})
        token = entry.get("epoch") if isinstance(entry, dict) else None
        if not (digest and isinstance(token, str) and re.fullmatch("[0-9a-f]{32}", token)
                and entry.get("digest") == digest):
            # A gap is itself a boundary. Repeated unknowns need no more writes.
            token = uuid.uuid4().hex if digest else None
        updated[key] = {"digest": digest, "epoch": token}
    if inputs != updated:
        expected = {"schema": 1, "volume": volume, "inputs": updated}
        atomic_write(path, expected)
        if _read_receipt(path) != expected:
            raise RecoveryError("Continuity epochs readback failed")
    return {key: item["epoch"] for key, item in updated.items()}


def record_continuity(point):
    # This is an encrypted comparison witness. It contains no grants, user
    # documents, key material, or runnable code and cannot authorize rollback.
    try:
        base = _safe_point_path(point)
        vault, volume = _vault(create=True)
        path = vault / (point["id"] + ".json")
        if path.exists() or path.is_symlink():
            raise RecoveryError("Receipt already exists")
        generations = {}
        hashes = _fingerprints(base / "root", generations)
        epochs = _observe_epochs(vault, volume, generations, initialize=True)
        receipt = {"schema": "greyward.continuity/v4", "epochs": epochs,
                   "point": point["id"], "volume": volume,
                   "boot": point["boot_archive"]["sha256"], "snapshot": hashes}
        atomic_write(path, receipt)
        if _read_receipt(path) != receipt:
            raise RecoveryError("Continuity readback failed")
        return "RECORDED" if all(hashes.values()) else "PARTIAL"
    except (OSError, RecoveryError, ValueError, KeyError, TypeError, RecursionError):
        return "UNAVAILABLE"


def _checkpoint_volume(directory):
    info = directory.lstat()
    return (directory.resolve(strict=True) == directory and not info.st_uid and not info.st_mode & 0o077
            and info.st_ino == 256 and is_subvolume(directory)
            and _encrypted_volume(directory) == _encrypted_volume(Path("/")))


def _network_checkpoint(retained, captured):
    """Compare the snapshot itself with the committed, independent writer record."""
    from greyward_security_context import network_rules as rules
    if not captured.get("network_rules"):
        return "UNKNOWN"
    try:
        # Never pass snapshot paths to PolicyStore.read, which can read backups.
        data = _continuity_digest(retained, CONTINUITY_INPUTS["network_rules"], read_limit=rules.MAX_BYTES)
        if len(data) > rules.MAX_BYTES or hashlib.sha256(data).hexdigest() != captured["network_rules"]:
            return "UNKNOWN"
        decoded = json.loads(data)
        if not isinstance(decoded, dict) or "rules" not in decoded or "recovery_sha256" in decoded:
            return "UNKNOWN"
        policy = rules.migrate(decoded)
        if not _checkpoint_volume(rules.NETWORK_CHECKPOINT.parent):
            return "UNKNOWN"
        rules.PolicyStore(rules.POLICY_PATH).verify_checkpoint(policy)
        return "MATCH"
    except rules.ContinuityConflict:
        return "CONFLICT"
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError, KeyError, OverflowError):
        return "UNKNOWN"


DNS_CHECKPOINT = Path("/var/lib/greyward/dns-continuity/current.json")


def _dns_checkpoint(captured):
    if not captured.get("dns"):
        return "UNKNOWN"
    try:
        if not _checkpoint_volume(DNS_CHECKPOINT.parent):
            return "UNKNOWN"
        raw = _continuity_digest(DNS_CHECKPOINT.parent, DNS_CHECKPOINT.name, read_limit=16384)
        if len(raw) > 16384:
            return "UNKNOWN"
        value = json.loads(raw)
        if not isinstance(value, dict) or value.get("continuity") != "dns-v1":
            return "UNKNOWN"
        return "MATCH" if hashlib.sha256(raw).hexdigest() == captured["dns"] else "CONFLICT"
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
        return "UNKNOWN"


def compare_continuity(retained, live=Path("/"), *, point=None):
    generations = {}
    captured, current = _fingerprints(retained), _fingerprints(live, generations)
    checks = {key: ("UNKNOWN" if not digest or not current[key] else
                    "MATCH" if digest == current[key] else "CHANGED")
              for key, digest in captured.items()}
    witness = "UNAVAILABLE"
    if point:
        epochs, tokens = {}, {}
        try:
            vault, volume = _vault()
            # A missing or damaged receipt must not hide a live change or
            # observation gap from later reviews of other recovery points.
            try:
                epochs = _observe_epochs(vault, volume, generations)
            except (OSError, RecoveryError, ValueError, KeyError, TypeError, RecursionError):
                # Still report a definite receipt mismatch, never a match.
                epochs = {}
            receipt = _read_receipt(vault / (_safe_point_path(point).name + ".json"))
            version = receipt.get("schema")
            legacy = version == "greyward.continuity/v1"
            covered = {key: captured[key] for key in LEGACY_INPUTS} if legacy else captured
            # A pre-lock receipt can veto a change for its original inputs.
            # It can never attest to locks, even when both ledgers look empty.
            if version in ("greyward.continuity/v2", "greyward.continuity/v3"):
                covered = {k: v for k, v in captured.items() if k != "folder_locks"}
            expected = {"schema": version,
                        "point": point["id"], "volume": volume,
                        "boot": point["boot_archive"]["sha256"], "snapshot": covered}
            if version in ("greyward.continuity/v3", "greyward.continuity/v4"):
                tokens = receipt.get("epochs")
                if not isinstance(tokens, dict) or tokens.keys() != covered.keys():
                    raise RecoveryError("Incomplete continuity epochs")
                expected["epochs"] = tokens
            elif not legacy and version != "greyward.continuity/v2":
                raise RecoveryError("Unknown continuity version")
            if receipt != expected:
                witness = "MISMATCH"
            elif epochs:
                witness = "PARTIAL" if covered.keys() != captured.keys() or "epochs" not in expected or not all(captured.values()) else "VERIFIED"
        except (OSError, RecoveryError, ValueError, KeyError, TypeError, RecursionError):
            pass
        for key, status in checks.items():
            if status != "MATCH":
                continue
            if witness not in ("VERIFIED", "PARTIAL") or key not in tokens or not epochs.get(key):
                checks[key] = "UNKNOWN"
            elif tokens[key] != epochs[key]:
                checks[key] = "SUPERSEDED"
    return {"schema": "greyward.recovery.review/v1", "checks": checks,
            "dns_checkpoint": _dns_checkpoint(captured) if point else "UNKNOWN",
            "network_checkpoint": _network_checkpoint(retained, captured) if point else "UNKNOWN",
            "encrypted_receipt": witness, "automatic_restore": False,
            "requires_reconciliation": True, "advisory_status": "UNVERIFIED"}


def desktop_request(args):
    """Fixed Polkit operations only. No path, transaction or restore arguments."""
    return (args == ["cleanup"] or args == ["create", "--reason", "manual"]
            or (len(args) == 2 and args[0] == "review-restore"
                and isinstance(args[1], str)
                and re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", args[1]) is not None))


def command_line(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GREYWARD local Btrfs recovery points")
    sub = parser.add_subparsers(dest="command", required=True)
    create_parser = sub.add_parser("create")
    create_parser.add_argument("--reason", required=True, choices=("manual", "pre-update"))
    create_parser.add_argument("--operation-id")
    sub.add_parser("list")
    sub.add_parser("cleanup")
    verify_parser = sub.add_parser("verify-boot")
    verify_parser.add_argument("point_id")
    sub.add_parser("review-restore").add_argument("point_id")
    associate_parser = sub.add_parser("associate")
    associate_parser.add_argument("--operation-id", required=True)
    associate_parser.add_argument("--dnf-transaction-id", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            value = create(args.reason, args.operation_id)
        elif args.command == "list":
            value = inspect_points()
        elif args.command == "cleanup":
            value = cleanup()
        elif args.command in ("verify-boot", "review-restore"):
            if os.geteuid() != 0:
                raise RecoveryError("Boot archive verification requires Administration.")
            with recovery_lock():
                point = next((item for item in list_points() if item["id"] == args.point_id
                              and item.get("status") == "valid"), None)
                if point is None:
                    raise RecoveryError("No valid recovery point matches that ID.")
                if args.command == "review-restore":
                    _verify_retained_point(point)
                    value = compare_continuity(_safe_point_path(point) / "root", point=point)
                else:
                    value = verify_boot(point)
        else:
            value = associate(args.operation_id, args.dnf_transaction_id)
        print(json.dumps(value, sort_keys=True, separators=(",", ":")))
        return 0
    except (RecoveryError, OSError) as error:
        print(json.dumps({"ok": False, "error": str(error)[:MAX_TEXT]}, separators=(",", ":")))
        return 1
