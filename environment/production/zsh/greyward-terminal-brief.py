#!/usr/bin/python3 -I
"""GREYWARD interactive welcome. Read the existing session projection once."""

import datetime as dt
from itertools import zip_longest
import json
import os
import platform
import re
import shutil
import stat
import sys
import time
from pathlib import Path


RELEASE = Path("/usr/share/greyward/production.json")
SUMMARY = "greyward-security-shell-summary.json"

# The split roof, recessed opening and lower return of greyward-symbol.svg.
# Each character cell is roughly twice as tall as it is wide.
MARK = (
    "              .##.",
    "          .##########.",
    "      .###########'   .++.",
    "  .###########'   .++++++++++.",
    ".:::'#####'   .++++++++++++++::.",
    "::::::.'  .++++++++++++++' .::::",
    ":::::::  ++++++++++++' .::::::::",
    ":::::::  :::'++++'  .'   :::::::",
    ":::::::  ::::::. .'      :::::::",
    ":::::::  :::::::       .::::::::",
    ":::::::  '::::::   .::::::::::::",
    "'::::::  ==.'::: .:::::::::::::'",
    "    '::  ======.  '::::::::'",
    "         ==========.  ''",
    "          '=========='",
    "              '=='",
)
SMALL = (
    "        .##.",
    "    .######' .+.",
    ".######' .+++++++++.",
    "::::' .++++++++'.:::",
    "::::  ::'++'.'  ::::",
    "::::  ::::    .:::::",
    "':::  '::: .:::::::'",
    "   '  ====. ':::'",
    "       '====.'",
    "         ''",
)


def _summary():
    uid = os.getuid()
    path = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}") / SUMMARY
    try:
        # Never wait on a pipe, follow a symlink or consume an unbounded cache.
        if not path.is_absolute():
            return {}
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022
                    or info.st_size > 65536):
                return {}
            data = stream.read(65537)
            return json.loads(data.decode("utf-8")) if len(data) <= 65536 else {}
    except (OSError, ValueError, RecursionError):
        return {}


def _release():
    try:
        doc = json.loads(RELEASE.read_text(encoding="utf-8"))
        if doc["schema"] == "greyward.production-system/v1":
            version = doc["release"]["version"]
            name = doc["release"].get("codename", "")
            if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][\w.-]+)?", version, re.ASCII):
                return version + (" " + name if re.fullmatch(r"[A-Za-z0-9 -]{1,24}", name) else "")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        pass
    return "unknown"


def _fedora():
    try:
        fields = platform.freedesktop_os_release()
        version = fields.get("VERSION_ID", "")
        if fields.get("ID") == "fedora" and re.fullmatch(r"[0-9]{1,4}|rawhide", version):
            return version
    except (OSError, ValueError):
        pass
    return "unknown"


def _runtime():
    try:
        seconds = int(time.clock_gettime(time.CLOCK_BOOTTIME))
        hours, minutes = divmod(seconds // 60, 60)
        uptime = f"{hours // 24}d {hours % 24}h" if hours >= 24 else f"{hours}h {minutes:02}m"
        mem = {k: int(v.split()[0]) for k, v in
               (line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
               if k in ("MemTotal", "MemAvailable")}
        used = round(100 * (1 - mem["MemAvailable"] / mem["MemTotal"]))
        return f"Up {uptime}   Memory {used}%"
    except (OSError, KeyError, ValueError, IndexError, ZeroDivisionError, AttributeError):
        return ""


def _security(data):
    """Use only allowlisted display text. A cached status is never authority."""
    unavailable = [("Security Center", "Unavailable")]
    if not isinstance(data, dict) or data.get("schema") != "greyward.security.shell/v1":
        return unavailable
    if data.get("freshness") == "STALE":
        return [("Security Center", "Stale")]
    if data.get("freshness") != "FRESH":
        return unavailable
    try:
        now = dt.datetime.now(dt.timezone.utc)
        generated = dt.datetime.fromisoformat(data["generated_at"])
        expires = dt.datetime.fromisoformat(data["fresh_until"])
        if not generated <= now < expires or (expires - generated).total_seconds() > 40:
            return [("Security Center", "Stale")]
    except (KeyError, TypeError, ValueError, OverflowError):
        return unavailable

    def state(key, allowed):
        node = data.get(key)
        raw = node.get("state") if isinstance(node, dict) else None
        return raw if isinstance(raw, str) and raw in allowed else "UNAVAILABLE"

    posture = state("posture", {"SECURE", "PROTECTED", "REVIEW NEEDED"})
    if posture == "UNAVAILABLE":
        return unavailable
    dns = {"SECUREPROVIDER": "Secure provider", "VPNOWNED": "VPN", "NETWORKDEFAULT": "Network default"}
    resolver = state("secure_dns", dns)
    if resolver in dns and data["secure_dns"].get("available") is not True:
        resolver = "UNAVAILABLE"
    return [
        ("Security Center", posture.capitalize()),
        ("Network", state("network", {"OPERATING", "DEGRADED"}).capitalize()),
        ("DNS", dns.get(resolver, "Unavailable")),
        ("Malware", state("malware", {"CURRENT", "OUTDATED", "THREAT", "INITIALIZING", "UPDATING"}).capitalize()),
        ("USB", state("usb", {"CLEAR", "BLOCKED"}).capitalize()),
    ]


def render(value, color=True, width=80):
    width = max(1, width - 1)

    def paint(text, tone):
        return f"\033[38;5;{tone}m{text}\033[0m" if color and text else text

    def facet(match):
        return paint(match[0], {"#": 255, "+": 152, ":": 110, "=": 67}.get(match[0][0], 146))

    mark = MARK if width >= 70 else SMALL
    size = max(map(len, mark))
    side = width >= size + 38
    available = width - size - 5 if side else width
    rows = []

    def line(text, tone=252):
        # Wrap rather than truncate a warning or a version on small terminals.
        while len(text) > available:
            cut = text.rfind(" ", 0, available + 1)
            if cut <= 0:
                cut = available
            rows.append(paint(text[:cut].rstrip(), tone))
            text = text[cut:].lstrip()
        rows.append(paint(text, tone))

    line("MANTIS SYSTEM", 110)
    line("GREYWARD  " + _release(), 255)
    line("Fedora Linux " + _fedora(), 250)
    line("")
    for label, status in _security(value):
        tone = 209 if status in {"Threat", "Blocked"} else (
            222 if status in {"Review needed", "Stale", "Degraded", "Outdated"} else
            115 if status in {"Protected", "Secure"} else 252)
        if available >= 32:
            rows.append(paint(f"{label:<17}", 249) + paint(status, tone))
        elif len(label) + len(status) + 2 <= available:
            line(f"{label}  {status}", tone)
        else:
            line(label, 249)
            line(status, tone)
    if available >= 32 and mark is MARK:
        line("")
        kernel = re.sub(r"[^a-zA-Z0-9._+-]", "", platform.release())
        line("Kernel " + kernel, 246)
        line(_runtime(), 246)
        host = re.sub(r"[^a-zA-Z0-9._-]", "", platform.node())
        shell = re.sub(r"[^a-zA-Z0-9._-]", "", Path(os.environ.get("SHELL", "zsh")).name)
        line(f"{shell} on {host}", 246)

    def draw(s):
        return re.sub(r"#+|\++|:+|=+|[.']+", facet, s) if color else s

    if side:
        gap = max(0, (len(mark) - len(rows)) // 2)
        return "\n".join(
            ("  " + draw(left.ljust(size)) + "   " + right).rstrip()
            for left, right in zip_longest(mark, [""] * gap + rows, fillvalue="")
        )
    if width >= size:
        rows = [draw(s) for s in mark] + [""] + rows
    return "\n".join(rows)


def main():
    if not sys.stdout.isatty():
        return
    color = os.environ.get("TERM") != "dumb" and "NO_COLOR" not in os.environ
    print(render(_summary(), color=color, width=shutil.get_terminal_size().columns))


if __name__ == "__main__":
    main()
