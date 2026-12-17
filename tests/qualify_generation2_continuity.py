#!/usr/bin/python3 -I
"""Exercise the installed continuity reader on disposable encrypted Btrfs trees.

No owner snapshot, policy writes, retention, boot archive, or rollback. The
boot digest is a fixture. Requires a root-owned /var/lib/greyward/rollback.
"""
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, "/usr/lib/greyward-security-context")
from greyward_security_context import recovery as r


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def review(point, origin, retained, expected, witness="VERIFIED"):
    with r.recovery_lock():
        result = r.compare_continuity(retained, live=origin, point=point)
    require(result["automatic_restore"] is False and result["requires_reconciliation"] is True,
            "comparison must never grant restore")
    require(result["encrypted_receipt"] == witness, result["encrypted_receipt"])
    require(result["checks"] == expected, result["checks"])


def replace(path, data):
    new = path.with_name(path.name + ".next")
    with new.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    new.replace(path)
    r.sync_directory(path.parent)


def exercise(origin, retained):
    paths = {}
    for key, name in r.CONTINUITY_INPUTS.items():
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts, key)
        path = origin / relative
        if name.endswith("/"):
            path /= "test.conf"
        path.parent.mkdir(parents=True, exist_ok=True)
        replace(path, b"{}")
        paths[key] = path

    point = {"id": retained.parent.name, "boot_archive": {"sha256": "0" * 64}}
    retained.parent.mkdir(parents=True)
    r.run(["btrfs", "subvolume", "snapshot", "-r", str(origin), str(retained)])
    with r.recovery_lock():
        require(r.record_continuity(point) == "RECORDED", "receipt unavailable")
    initial = dict.fromkeys(paths, "MATCH")
    review(point, origin, retained, initial)

    # Revoke and reinstate identical bytes between observations. End the
    # writer before any reader notification or provider clean-up can run.
    pid = os.fork()
    if pid == 0:
        try:
            for path in paths.values():
                replace(path, b'{"revoked":true}')
                replace(path, b"{}")
        except BaseException:
            os._exit(1)
        os._exit(75)
    require(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 75, "writer failed")
    expired = dict.fromkeys(paths, "SUPERSEDED")
    review(point, origin, retained, expired)
    review(point, origin, retained, expired)
    db = paths["folder_locks"]
    wal = db.with_name(db.name + "-wal")
    replace(wal, b"pending")
    review(point, origin, retained, dict(expired, folder_locks="UNKNOWN"))
    wal.unlink()
    review(point, origin, retained, expired)
    replace(paths["application_access"], b'{"revoked":true}')
    changed = dict(expired, application_access="CHANGED")
    review(point, origin, retained, changed)
    epochs = r.state_dir() / "continuity/policy-epochs.json"
    epochs.unlink()
    review(point, origin, retained, dict(dict.fromkeys(paths, "UNKNOWN"),
                                       application_access="CHANGED"), "UNAVAILABLE")
    require(not epochs.exists(), "review enrolled an old point")
    return sorted(paths)


def main():
    require(os.geteuid() == 0 and sys.flags.isolated, "run as root with python3 -I")
    os.umask(0o077)
    os.environ["PATH"] = "/usr/sbin:/usr/bin"
    base = Path("/var/lib/greyward/rollback")
    require(base.resolve(strict=True) == base and all(
        p.stat().st_uid == 0 and not p.stat().st_mode & 0o022 for p in (base, *base.parents)
    ), "unsafe fixture parent")
    require(r._encrypted_volume(base) == r._encrypted_volume(Path("/")), "expected encrypted root")
    with tempfile.TemporaryDirectory(dir=base, prefix="continuity-qa-") as work:
        root = Path(work)
        origin = root / "origin"
        previous = r.DEFAULT_STATE_DIR
        r.DEFAULT_STATE_DIR = root / "review"
        retained = r.point_dir() / "qa" / "root"
        try:
            require(retained.is_relative_to(root), "unexpected recovery root")
            r.run(["btrfs", "subvolume", "create", str(origin)])
            keys = exercise(origin, retained)
        finally:
            r.DEFAULT_STATE_DIR = previous
            for path in (retained, root / "review/continuity", origin):
                require(path.resolve().is_relative_to(root), "refusing unrelated subvolume")
                r._delete_snapshot(path)
    print(json.dumps({"ok": True, "superseded": keys, "missing_epochs": "veto",
                      "pending_ledger": "unknown", "cleanup": not root.exists()}))


if __name__ == "__main__":
    main()
