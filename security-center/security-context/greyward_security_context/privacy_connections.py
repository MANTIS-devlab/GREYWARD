"""Bounded local evidence. No resolver queries, hostnames or raw activity in the reply."""
from datetime import datetime, timezone
from pathlib import Path
import re

# Equality only. GitHub's shared API is never attributed to a specific updater.
HOSTS = {
    "feodotracker.abuse.ch": "feodo",
    "download.db-ip.com": "country",
    "api.beacondb.net": "location",
    "api.github.com": "github",
    "raw.githubusercontent.com": "github",
    "dl.flathub.org": "flathub",
    "database.clamav.net": "clam",
    "current.cvd.clamav.net": "clam",
}


def _stamp(value):
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if when.tzinfo:
            return when.astimezone(timezone.utc)
    except (ValueError, TypeError, AttributeError, OverflowError):
        pass
    return None


def activity(snapshot, now):
    snapshot = snapshot if isinstance(snapshot, dict) else {}
    engine = snapshot.get("opensnitch")
    events = snapshot.get("activity")
    if not isinstance(engine, dict) or not isinstance(events, list):
        return {"state": "unavailable"}
    sampled = _stamp(snapshot.get("generated_at"))
    current = sampled and -5 <= (now - sampled).total_seconds() <= 120
    healthy = engine.get("state") == "OPERATING"
    observed = {}
    for item in events[:4096]:
        if not isinstance(item, dict) or item.get("decision") not in ("ALLOWED", "BLOCKED"):
            continue
        dest = item.get("destination")
        if not isinstance(dest, dict):
            continue
        host = str(dest.get("host") or "").lower().rstrip(".")
        key = HOSTS.get(host)
        if key == "location" and item.get("executable") != "/usr/libexec/geoclue":
            continue
        if key == "flathub" and item.get("executable") != "/usr/bin/flatpak":
            continue
        if dest.get("port") == 853 and item.get("application") == "systemd-resolved":
            key = "resolver"
        if dest.get("port") == 123 and item.get("application") == "chronyd":
            key = "clock"
        stamp = _stamp(item.get("occurred_at"))
        if not key or not stamp or not 0 <= (now - stamp).total_seconds() <= 1800:
            continue
        at = stamp.isoformat()
        if key not in observed or at > observed[key]["at"]:
            observed[key] = {"at": at, "decision": item["decision"]}
    state = "unavailable" if not healthy else "current" if current else "stale"
    return {"state": state, "last": observed}


def temporary_address(link, table=Path("/proc/net/if_inet6")):
    # IFA_F_TEMPORARY=1. Exclude tentative, deprecated and failed DAD.
    if not isinstance(link, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,15}", link):
        return None
    try:
        rows = [line.split() for line in table.read_text().splitlines()]
        flags = [int(row[4], 16) for row in rows
                 if len(row) == 6 and row[5] == link and row[3] == "00"]
        return any(f & 1 and not f & 0x68 for f in flags) if flags else None
    except (OSError, ValueError):
        return None
