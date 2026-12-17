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
DESKTOP = {"dms-greeter", "labwc", "quickshell", "uwsm"}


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
    for arg in args[1:]:
        if arg in FLAGS or arg.startswith(("--comment=", "--setopt=timeout=", "--setopt=retries=")):
            continue
        if arg.startswith("--exclude=") and set(arg[10:].split(",")) <= DESKTOP:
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
