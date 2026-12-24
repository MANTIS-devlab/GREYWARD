"""Shortcuts into existing File Security operations, with fresh readback."""
import datetime as dt
import hashlib
import json
import re

from .notice_copy import local


def intent(row, administrator, *, can_scan=False):
    """No paths, raw digests or unbounded provider strings in the notification."""
    key = row.get("detection_id", "")
    digest = row.get("file_hash", "")
    if (administrator is not True or not re.fullmatch(r"det-[0-9a-f]{32}", str(key))
            or not re.fullmatch(r"[a-f0-9]{64}", str(digest))):
        return {}
    state = row.get("state")
    signature = str(row.get("detection_name") or "")
    allowed = row.get("allowed_until")
    commands = []
    if state == "QUARANTINED" and row.get("quarantine_id") and not allowed:
        commands.append({"id": "restore", "label": local("Restore for review", "Restaurer pour examen")})
        if can_scan:
            commands.append({"id": "scan_system", "label": local("Scan system", "Analyser le système")})
    elif state == "DETECTED" and allowed and not row.get("quarantine_id"):
        commands.append({"id": "revoke", "label": local("Undo exception", "Retirer l’exception")})
    elif not allowed and state in {"DETECTED", "QUARANTINE_FAILED"}:
        if row.get("source_status") != "MISSING":
            commands.append({"id": "quarantine", "label": local("Quarantine", "Isoler")})
        if (state == "DETECTED" and not row.get("quarantine_id") and row.get("source_status") == "PRESENT"
                and row.get("exception_eligible") is True
                and signature and signature != "Known threat" and len(signature) < 160):
            commands.append({"id": "allow_day", "label": local("Allow for 24 h", "Autoriser 24 h")})
    if not commands:
        return {}
    target = [key, state, digest, signature, row.get("file_ref"), allowed, row.get("source_status"), row.get("quarantine_id"), row.get("updated_at")]
    return {"review_ref": hashlib.sha256(json.dumps(target).encode()).hexdigest(),
            "finding": "".join(c for c in signature if c.isprintable())[:90],
            "responses": commands}


def respond(service, payload):
    """D-Bus only supplies an opaque reference and a fixed action. Recheck
    the current alert and provider, which enforce ownership and file identity.
    """
    if not isinstance(payload, str) or len(payload) > 256:
        return "STALE"
    request = json.loads(payload)
    if not isinstance(request, dict) or set(request) != {"ref", "action"}:
        return "STALE"
    ref, command = request["ref"], request["action"]
    if not isinstance(ref, str) or not re.fullmatch("[a-f0-9]{64}", ref):
        return "STALE"
    snapshot = service.shell_runtime.read()
    entry = next((e for e in snapshot.get("notification_items", [])
                  if e.get("review_ref") == ref and not e.get("stale")), None)
    if not entry or not any(a["id"] == command for a in entry.get("responses", [])):
        return "STALE"
    before = json.loads(service.GetFileSecuritySummary())
    if before.get("state") != "AVAILABLE" or before.get("administrator") is not True:
        return "UNAVAILABLE"
    row = next((r for r in before["detections"] if intent(r, True).get("review_ref") == ref), None)
    scan_ready = not before.get("active_scan") and (before.get("clamav") or {}).get("status") == "CURRENT"
    if not row or not any(a["id"] == command for a in intent(row, True, can_scan=scan_ready)["responses"]):
        return "STALE"
    expiry = dt.datetime.fromisoformat(str(snapshot["fresh_until"]).replace("Z", "+00:00"))
    if dt.datetime.now(dt.timezone.utc) >= expiry:
        return "STALE"
    key = row["detection_id"]
    if command == "scan_system":
        result = json.loads(service.StartScan('{"mode":"SYSTEM","paths":[]}'))
        operation = result.get("operation_id")
        if not isinstance(operation, str) or not re.fullmatch("scan-[a-f0-9]{32}", operation):
            return "UNCONFIRMED"
        actual = json.loads(service.GetScanStatus(operation))
        if (actual.get("operation_id") == operation and actual.get("mode") == "SYSTEM"
                and actual.get("state") in {"QUEUED", "RUNNING", "COMPLETED"}):
            return "SCAN_STARTED"
        return "UNCONFIRMED"
    if command == "restore":
        # Never accept a destination from the notification. The provider chooses
        # its collision-safe, non-executable review location and checks ownership.
        result = json.loads(service.RestoreDetection(json.dumps({"detection_id": key})))
        expected = "RESTORED"
    elif command == "quarantine":
        result = json.loads(service.QuarantineDetection(key))
        expected = "QUARANTINED"
    elif command in {"allow_day", "revoke"}:
        decision = "ALLOW_24H" if command == "allow_day" else "REVOKE"
        result = json.loads(service.ReviewDetection(json.dumps(
            {"detection_id": key, "digest": row["file_hash"], "decision": decision})))
        expected = "ALLOWED" if command == "allow_day" else "DETECTED"
    else:
        return "STALE"
    if result.get("state") in {"DENIED", "REFUSED"}:
        return "REFUSED"
    if result.get("state") != expected or result.get("detection_id") != key:
        return "UNCONFIRMED"
    after = json.loads(service.ListFileDetections("{}"))
    if after.get("state") != "AVAILABLE":
        return "UNCONFIRMED"
    actual = next((r for r in after["detections"] if r.get("detection_id") == key), None)
    if not actual or actual.get("file_hash") != row["file_hash"]:
        return "UNCONFIRMED"
    if command == "restore":
        verified = (actual.get("state") == expected and bool(actual.get("restore_staging_path"))
                    and actual["restore_staging_path"] == result.get("restore_staging_path")
                    and actual.get("quarantine_id") == row.get("quarantine_id"))
    elif command == "quarantine":
        verified = actual.get("state") == expected and bool(actual.get("quarantine_id"))
    else:
        verified = (actual.get("state") == "DETECTED" and not actual.get("quarantine_id")
                    and actual.get("allowed_until") == result.get("allowed_until")
                    and bool(actual.get("allowed_until")) == (command == "allow_day"))
    return expected if verified else "UNCONFIRMED"
