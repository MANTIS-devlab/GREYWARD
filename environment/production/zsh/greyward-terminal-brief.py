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
        return f"{uptime}   Memory {used}%"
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
        # generated_at belongs to the underlying sample. The user bus starts
        # a separate 30 s lease when publishing its summary. Respect that
        # deadline, reject future samples and bound total age to one minute.
        if (not generated <= now < expires or (now - generated).total_seconds() >= 60
                or (expires - now).total_seconds() > 30):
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
    dns = {"SECUREPROVIDER": "Secure provider", "VPNOWNED": "VPN", "SPLITVPN": "Domain via VPN", "NETWORKDEFAULT": "Network default"}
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


# VTE draws the three adjacent segments of each slope on the cell grid.
# A digit is a solid face, a/b or a\b splits faces a (above) and b (below).
# Face 0 uses the terminal's own background instead of a hardcoded colour.
_FACES = (None, "230;234;236", "145;160;172", "180;195;206", "143;159;172",
          "160;174;185", "75;93;110")
_SLOPES = {"/": (0x1FB48, 0x1FB46, 0x1FB42), "\\": (0x1FB4D, 0x1FB51, 0x1FB3D)}
_FACETS = (
    "  0   0 0/1 0\\1   0   0",
    "  0 0/1   1 1/0   0   0",
    "0/1   1 1/0   0 0/3 0\\3",
    "1\\2 1/0   0 0/3   3 3/0",
    "  2   0 0/3   3 3/0 0/5",
    "  2   0 3\\4 3/0   0   5",
    "  2   0   4   0 0/5   5",
    "2\\0   0 4\\6 0/5   5 5/0",
    "  0   0   6 5\\6 5/0   0",
    "  0   0 6\\0 6/0   0   0",
)


def _facets():
    for row in _FACETS:
        cells = []
        for tile in row.split():
            if tile == "0":
                cells.append("   ")
                continue
            if len(tile) == 1:
                # VTE paints a background in one run. Full block glyphs
                # leave fine seams between cells at fractional scale.
                cells.append(f"\033[48;2;{_FACES[int(tile)]}m   \033[0m")
                continue
            above, below = int(tile[0]), int(tile[2])
            # Reverse video paints an opaque default colour on translucent
            # VTE windows. Draw the coloured half as ink instead. The upper
            # triangles are 22 code points after the lower triangles.
            offset = 0 if below else 22
            glyph = "".join(chr(n + offset) for n in _SLOPES[tile[1]])
            if above and below:
                ink = f"48;2;{_FACES[above]};38;2;{_FACES[below]}"
            else:
                ink = f"49;38;2;{_FACES[below or above]}"
            cells.append(f"\033[{ink}m{glyph}\033[0m")
        yield "".join(cells)


def render(value, color=True, width=80, *, truecolor=False, height=24):
    width = max(1, width - 1)
    rich = color and truecolor
    small = width < 70 or height < 20
    mark = SMALL if small else MARK
    if rich:
        # Black Box can start the PTY at 80x24 before applying its saved
        # geometry. Keep one compact width across first launch and later tabs.
        size = 3 * len(_FACETS[0].split())
        left = list(_facets())
    else:
        size = max(map(len, mark))
        def facet(match):
            tone = {"#": 255, "+": 152, ":": 109, "=": 67}.get(match[0][0], 146)
            return f"\033[38;5;{tone}m{match[0]}\033[0m"
        left = [re.sub(r"#+|\++|:+|=+|[.']+", facet, s.ljust(size))
                if color else s.ljust(size) for s in mark]

    side = width >= size + 38
    available = width - size - 5 if side else width
    rows = []

    def paint(text, tone=252, bold=False):
        if not color or not text:
            return text
        style = "1;" if bold else ""
        return f"\033[{style}38;5;{tone}m{text}\033[0m"

    def line(text, tone=252):
        # Wrap rather than truncate a warning or a version on small terminals.
        while len(text) > available:
            cut = text.rfind(" ", 0, available + 1)
            if cut <= 0:
                cut = available
            rows.append(paint(text[:cut].rstrip(), tone))
            text = text[cut:].lstrip()
        rows.append(paint(text, tone))

    def pair(label, text, tone=253, key=248, align=17):
        if align + len(text) <= available:
            rows.append(paint(f"{label:<{align}}", key) + paint(text, tone))
        elif len(label) + len(text) + 2 <= available:
            rows.append(paint(label + "  ", key) + paint(text, tone))
        else:
            line(label, key)
            line(text, tone)

    version, fedora = _release(), "Fedora Linux " + _fedora()
    if 10 + len(version) <= available:
        rows.append(paint("GREYWARD", 255, True) + paint("  " + version, 152))
    else:
        line("GREYWARD  " + version, 255)
    if 18 + len(fedora) <= available:
        rows.append(paint("MANTIS SYSTEM", 250) + paint("  /  ", 244) + paint(fedora, 250))
    else:
        line("MANTIS SYSTEM", 250)
        line(fedora, 250)
    line("")
    for label, status in _security(value):
        if status in {"Threat", "Blocked"}:
            tone = 210
        elif status in {"Review needed", "Stale", "Degraded", "Outdated", "Unavailable"}:
            tone = 222
        elif status in {"Protected", "Secure"}:
            tone = 115
        else:
            tone = 253
        pair(label, status, tone, 253 if label == "Security Center" else 249)

    if available >= 32 and (not small or (side and height >= 16)):
        line("")
        kernel = re.sub(r"[^a-zA-Z0-9._+-]", "", platform.release())
        host = re.sub(r"[^a-zA-Z0-9._-]", "", platform.node())
        shell = re.sub(r"[^a-zA-Z0-9._-]", "", Path(os.environ.get("SHELL", "zsh")).name)
        pair("Kernel", kernel, 250, align=10)
        pair("Session", f"{shell} on {host}", 250, align=10)
        runtime = _runtime()
        if runtime:
            pair("Uptime", runtime, 250, align=10)
    if side:
        gap = max(0, (len(left) - len(rows)) // 2)
        if rich and len(left) < len(rows):
            left[:0] = [" " * size] * ((len(rows) - len(left)) // 2)
        return "\n".join(
            ("  " + logo + "   " + right).rstrip()
            for logo, right in zip_longest(left, [""] * gap + rows, fillvalue=" " * size)
        )
    if width >= size and (not rich or height >= len(left) + len(rows) + 4):
        rows = [logo.rstrip() for logo in left] + [""] + rows
    return "\n".join(rows)


def main():
    if not sys.stdout.isatty():
        return
    color = os.environ.get("TERM") != "dumb" and "NO_COLOR" not in os.environ
    vte = os.environ.get("VTE_VERSION", "")
    rich = (bool(re.fullmatch(r"[0-9]{4,6}", vte)) and int(vte) >= 8400
            and os.environ.get("COLORTERM") in {"truecolor", "24bit"}
            and sys.stdout.encoding.lower() in {"utf8", "utf-8"})
    width, height = shutil.get_terminal_size()
    if height >= 22:
        print()
    print(render(_summary(), color=color, width=width, height=height, truecolor=rich))
    if height >= 21:
        print()


if __name__ == "__main__":
    main()
