"""Small, owner-scoped journal evidence interface for Security Center."""

from datetime import datetime, timedelta, timezone
import json
import re


SCHEMA = "greyward.history-evidence/v1"
BUS = "systems.mantis.greyward.HistoryEvidence1"
OBJECT = "/systems/mantis/greyward/HistoryEvidence1"
REFERENCE = re.compile(r"[a-zA-Z0-9._:-]{1,96}\Z")
LIMIT = 60
SOURCES = {
    "greyward-application-security-workflows.service": (
        "APPLICATION_SECURITY",
        {
            "APP_LAUNCH_STARTED": ("RUN", "STARTED"),
            "APP_LAUNCH_FAILED": ("RUN", "FAILURE"),
            "APP_REVIEW_COMPLETED": ("AUTHORIZE", "COMPLETED"),
            "APP_REVIEW_FAILED": ("AUTHORIZE", "FAILURE"),
        },
    ),
    "greyward-clamav-scan.service": (
        "FILE_SECURITY",
        {
            "FILE_SCAN_COMPLETED": ("SCAN", "COMPLETED"),
            "FILE_SCAN_PARTIAL": ("SCAN", "PARTIAL"),
            "FILE_SCAN_CANCELLED": ("SCAN", "CANCELLED"),
            "FILE_SCAN_FAILED": ("SCAN", "FAILURE"),
            "FILE_QUARANTINED": ("QUARANTINE", "SUCCESS"),
            "FILE_RESTORED": ("RESTORE", "SUCCESS"),
            "FILE_DELETED": ("DELETE", "SUCCESS"),
            "FILE_REVIEW_ALLOWED": ("ALLOW_24H", "SUCCESS"),
            "FILE_REVIEW_REVOKED": ("REVOKE", "SUCCESS"),
        },
    ),
}


def emit_scan(event_id, event_type, owner_uid):
    if (type(owner_uid) is not int or owner_uid < 0
            or not REFERENCE.fullmatch(event_id)
            or event_type not in SOURCES["greyward-clamav-scan.service"][1]):
        return
    try:
        from systemd import journal
        journal.send(
            "GREYWARD file scan outcome",
            GREYWARD_EVIDENCE="1",
            GREYWARD_OWNER_UID=str(owner_uid),
            GREYWARD_EVIDENCE_ID=event_id,
            GREYWARD_EVIDENCE_TYPE=event_type,
        )
    except (ImportError, OSError, ValueError):
        return  # The journal lookup exposes missing evidence as unavailable.


def normalize_record(record, uid):
    """Use trusted journal metadata and expose only fixed, typed facts."""
    unit = record.get("_SYSTEMD_UNIT")
    category, kinds = SOURCES.get(unit, (None, {}))
    if (record.get("_UID") not in (0, "0")
            or record.get("GREYWARD_EVIDENCE") != "1"
            or record.get("GREYWARD_OWNER_UID") != str(uid)
            or not category):
        return None
    kind = record.get("GREYWARD_EVIDENCE_TYPE")
    if kind not in kinds:
        return None
    event_id = record.get("GREYWARD_EVIDENCE_ID")
    at = record.get("__REALTIME_TIMESTAMP")
    boot_id = str(record.get("_BOOT_ID", ""))
    if (not isinstance(event_id, str) or not REFERENCE.fullmatch(event_id)
            or not isinstance(at, datetime) or not at.tzinfo
            or not re.fullmatch(r"[a-f0-9-]{32,36}", boot_id)):
        return None
    action, outcome = kinds[kind]
    return {
        "event_id": event_id,
        "category": category,
        "event_type": kind,
        "action": action,
        "outcome": outcome,
        "source": unit,
        "occurred_at": at.astimezone(timezone.utc).isoformat(),
        "provenance": {"state": "JOURNAL_BACKED", "boot_id": boot_id},
    }


def query(uid, request, *, open_journal=None):
    if type(uid) is not int or uid < 0 or not isinstance(request, dict):
        raise ValueError("Invalid history evidence request")
    ids = request.get("ids", [])
    recent = request.get("recent", False)
    category = request.get("category", "")
    if (not isinstance(ids, list) or len(ids) > LIMIT
            or any(not isinstance(item, str) or not REFERENCE.fullmatch(item) for item in ids)
            or type(recent) is not bool
            or category not in ("", "APPLICATION_SECURITY", "FILE_SECURITY")):
        raise ValueError("Invalid history evidence selection")
    if not ids and not recent:
        return []
    if open_journal is None:
        from systemd import journal
        open_journal = lambda: journal.Reader(flags=journal.LOCAL_ONLY | journal.SYSTEM)
    wanted = set(ids)
    rows = {}
    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    with open_journal() as reader:
        reader.add_match(_UID="0", GREYWARD_EVIDENCE="1", GREYWARD_OWNER_UID=str(uid))
        for unit in SOURCES:
            reader.add_match(_SYSTEMD_UNIT=unit)
        if not recent:
            for event_id in wanted:
                reader.add_match(GREYWARD_EVIDENCE_ID=event_id)
        reader.seek_tail()
        for _ in range(2 * LIMIT):
            record = reader.get_previous()
            if not record:
                break
            row = normalize_record(record, uid)
            if row and (recent or row["event_id"] in wanted):
                if datetime.fromisoformat(row["occurred_at"]) < cutoff:
                    break
                if not category or row["category"] == category:
                    rows.setdefault(row["event_id"], row)
            if len(rows) == LIMIT or (not recent and wanted.issubset(rows)):
                break
    return list(rows.values())


def definition_update_result(*, open_journal=None):
    """Project one fixed fact. No client filters, raw journal text or paths."""
    if open_journal is None:
        from systemd import journal
        open_journal = lambda: journal.Reader(flags=journal.LOCAL_ONLY | journal.SYSTEM)
    with open_journal() as reader:
        reader.this_boot()
        reader.add_match(_SYSTEMD_UNIT="clamav-freshclam.service", _EXE="/usr/bin/freshclam")
        reader.seek_tail()
        for _ in range(64):
            row = reader.get_previous()
            if not row:
                break
            message = row.get("MESSAGE")
            if not isinstance(message, str):
                continue
            line = message[:1024]
            if re.search(r"\b(ERROR|FAILED)\b", line, re.I):
                return "FAILED"
            # Success for main or bytecode alone cannot clear a daily failure.
            if re.search(r"\bdaily(?:\.(?:cvd|cld))?(?: database)?(?: is)? (?:updated|up[ -]to[ -]date)\b", line, re.I):
                return "DAILY_CURRENT"
    return "UNKNOWN"


def serve():
    import dbus
    import dbus.mainloop.glib
    import dbus.service
    from gi.repository import GLib

    class EvidenceService(dbus.service.Object):
        @dbus.service.method(BUS, in_signature="", out_signature="s")
        def GetDefinitionUpdateResult(self):
            try:
                return definition_update_result()
            except (OSError, ValueError, TypeError, ImportError):
                return "UNKNOWN"

        @dbus.service.method(BUS, in_signature="s", out_signature="s", sender_keyword="sender")
        def ReadEvidence(self, payload, sender=None):
            unavailable = {"schema": SCHEMA, "state": "UNAVAILABLE", "events": []}
            if not sender or len(payload) > 8192:
                return json.dumps(unavailable)
            try:
                uid = self.connection.get_unix_user(sender)
                rows = query(int(uid), json.loads(payload))
            except (OSError, ValueError, TypeError, ImportError, dbus.DBusException):
                return json.dumps(unavailable)
            return json.dumps({"schema": SCHEMA, "state": "AVAILABLE", "events": rows})

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()
    name = dbus.service.BusName(BUS, bus=bus, do_not_queue=True)
    service = EvidenceService(name, OBJECT)
    GLib.MainLoop().run()
    return service
