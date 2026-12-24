"""One maintenance clock for the desktop, notifications and posture reader.

Only completed, system-wide DNF upgrades count. Never trust a scan timestamp,
a pending restart, a package install or a user-writable transaction receipt.
"""
import json
import shlex
import subprocess
import time

DAY = 86400
# Options used by the desktop and unattended updater, plus common manual flags.
FLAGS = {"-y", "--assumeyes", "--offline", "--refresh", "--security",
         "--best", "--no-best", "--quiet", "-q"}
# Keep the recognised release profiles here: the posture reader executes
# this file with python3 -I, and history survives a desktop migration.
NAMES = frozenset(("dms-greeter", "labwc", "quickshell", "uwsm"))
DUX_NAMES = NAMES | {"qt6-qtbase", "qt6-qtbase-gui", "qt6-qtdeclarative",
                     "qt6-qtwayland", "qt6-qtshadertools"}
DESKTOP_PROFILES = (NAMES, DUX_NAMES)


def system_upgrade(command):
    if not isinstance(command, str) or len(command) > 4096:
        return False
    try:
        args = shlex.split(command)
    except ValueError:
        return False
    if not args or args[0] not in {"dnf", "dnf5", "/usr/bin/dnf", "/usr/bin/dnf5"}:
        return False
    operation = []
    excluded = False
    for arg in args[1:]:
        if arg in FLAGS or arg.startswith(("--comment=", "--setopt=timeout=", "--setopt=retries=")):
            continue
        if arg.startswith("--exclude="):
            names = arg[10:].split(",")
            if excluded or len(set(names)) != len(names) or set(names) not in DESKTOP_PROFILES:
                return False
            excluded = True
            continue
        operation.append(arg)
    if operation[:4] == ["do", "--action=upgrade", "*", "--action=install"]:
        return len(operation) > 4 and all(not pkg.startswith("-") for pkg in operation[4:])
    return operation in (["upgrade"], ["update"])


def classify(rows, now):
    if not isinstance(rows, list):
        return "UNKNOWN"
    latest = max((row["end_time"] for row in rows
                  if isinstance(row, dict) and row.get("status") == "Ok"
                  and type(row.get("end_time")) is int and 0 < row["end_time"] <= now
                  and type(row.get("altered_count")) is int and row["altered_count"] > 0
                  and isinstance(row.get("actions"), list) and "Upgrade" in row["actions"]
                  and system_upgrade(row.get("command_line"))), default=None)
    if latest is None:
        return "UNKNOWN"
    age = now - latest
    return "QUIET" if age < DAY else "NOTIFY" if age < 3 * DAY else "REVIEW"


def window():
    try:
        result = subprocess.run(
            ["/usr/bin/dnf5", "history", "list", "--json", "last-99..last"],
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=3)
        return classify(json.loads(result.stdout), time.time())
    except (OSError, ValueError, subprocess.SubprocessError):
        return "UNKNOWN"


if __name__ == "__main__":
    print(window())
