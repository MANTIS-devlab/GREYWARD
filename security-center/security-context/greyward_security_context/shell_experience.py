"""One bounded presentation of posture, activity and actionable conditions.

This is a projection, not a second security evaluator or evidence store.
"""
import datetime as dt
import hashlib
from pathlib import Path
from .notice_response import intent
from .scan_notices import count, results as scan_results, subject as scan_subject

RANK = {"CRITICAL": 0, "ACTION": 1, "WARNING": 2, "INFO": 3}


def item(key, kind, severity, title, detail, route, actions=(), **extra):
    return {"id": key, "kind": kind, "severity": severity, "title": title,
            "detail": detail, "route": route, "actions": list(actions),
            "timeout_ms": 0 if severity in {"CRITICAL", "ACTION"} else 30000 if severity == "WARNING" else 20000,
            **extra}


def action(key, label):
    return {"id": key, "label": label}


def build_experience(shell, capsule, devices, usb_error, files, network, operations=None, previous_items=(), access_blocks=(), now_value=None):
    operations = operations or {}
    pending, activity, details = [], [], []
    for block in access_blocks[:64]:
        # Root-confirmed denials are context, not malware or protection coverage.
        reference = str(block.get('resource_ref') or '')
        if not reference.startswith('resource_') or not isinstance(block.get('count'), int): continue
        verb = {'READ': 'read', 'WRITE': 'write', 'OPEN': 'open'}.get(block.get('action'), 'access')
        process = block.get('process_name')
        context = f"Process reported by the kernel: {process}. " if process else ""
        requests = "1 request" if block["count"] == 1 else f"{block['count']} requests"
        pending.append(item('application-block:' + reference, 'application-security', 'INFO',
                            'Sensitive access blocked',
                            f"Protected Data blocked {requests}. Latest operation: {verb}. "
                            + context + "Application identity is unknown.", 'protected-data',
                            [action('open', 'Review'), action('dismiss', 'Dismiss')],
                            resource_ref=reference))
    for signal in capsule.get("signals", []):
        category, state = signal.get("category"), signal.get("state")
        if category == "SCREEN_SHARE" and state == "ACTIVE":
            activity.append({"id": signal["signal_id"], "kind": "screen", "icon": "screen_share",
                             "title": "Screen sharing active", "detail": signal.get("application") or "Unknown application",
                             "route": "privacy"})
        elif category == "ACTIVE_SENSOR" and state == "ACTIVE":
            camera = str(signal.get("signal_id", "")).startswith("camera")
            activity.append({"id": signal["signal_id"], "kind": "camera" if camera else "microphone",
                             "icon": "videocam" if camera else "mic", "title": "Camera in use" if camera else "Microphone in use",
                             "detail": signal.get("application") or "Application could not be identified", "route": "privacy"})
        elif category == "ACTIVE_SENSOR" and state in {"UNAVAILABLE", "STALE"}:
            if not any(x["id"] == "sensor-unavailable" for x in pending):
                pending.append(item("sensor-unavailable", "provider", "WARNING", "Privacy activity unavailable", "Live microphone and camera use cannot be confirmed.", "privacy"))
        elif category == "DEGRADED_PROTECTION" and state == "DEGRADED":
            pending.append(item("secure-dns", "provider", "WARNING", "Secure DNS needs attention", signal.get("detail", "Encrypted DNS is unavailable."), "network",
                                notification_stability_seconds=30))
        elif category == "SENSITIVE_DATA" and state == "ACTIVE":
            pending.append(item(signal.get("event_id", "clipboard"), "clipboard", "ACTION", "Sensitive text on clipboard", "Clear it when you have finished pasting.", "privacy",
                                [action("clear_clipboard", "Clear clipboard")] if "clear_clipboard" in signal.get("actions", []) else []))

    if usb_error:
        if shell.get("evaluated_checks") is None:
            pending.append(item("usb-unavailable", "provider", "WARNING", "Device protection unavailable", "Connected device permissions cannot be confirmed.", "devices",
                                notification_stability_seconds=30))
        for ref, op in operations.items():
            if op.get('state') in {'PENDING', 'VERIFYING', 'INDETERMINATE'}:
                pending.append(item('usb:' + ref, 'usb', 'ACTION', 'Device approval', op.get('detail') or 'Waiting for authorization…', 'devices',
                                    connection_ref=ref, operation=op['state']))
    else:
        for device in devices[:64]:
            if device.get("controller"):
                continue
            ref = device.get("connection_ref", "")
            op = operations.get(ref, {})
            if device.get("state") in {"BLOCK", "REJECT"}:
                features = device.get("features") or []
                capabilities = ", ".join(features)
                warning = "Blocked until you approve this device."
                if len(features) > 1:
                    warning = "Approval allows all interfaces: " + capabilities + "."
                actions = [action("trust_once", "Trust once")]
                if device.get("can_persist"):
                    actions.append(action("trust_always", "Trust always"))
                busy = op.get("state") in {"PENDING", "VERIFYING", "INDETERMINATE"}
                pending.append(item("usb:" + ref, "usb", "ACTION", device.get("name") or "USB device",
                                    op.get("detail") or warning, "devices",
                                    [] if busy else actions, connection_ref=ref, operation=op.get("state", "IDLE"),
                                    notification_title="USB device needs approval", notification_detail=(device.get('name') or 'USB device') + ': Open the GREYWARD taskbar panel to approve this device.'))
            elif device.get("authorized"):
                activity.append({"id": "usb:" + ref, "kind": "usb", "icon": "usb", "title": device.get("name") or "USB device",
                                 "detail": "Device rule matched" if device.get("trusted") else "Allowed by general policy" if device.get("access_scope") == "GENERAL_RULE" else "Allowed now", "route": "devices"})

    # Shared evaluator results include the existing accepted-deviation decision.
    # Raw detail-provider failures remain details, not invented protection checks.
    checks = shell.get("evaluated_checks")
    if isinstance(checks, list):
        by_id = {check.get("check_id"): check for check in checks if isinstance(check, dict)}
        for check_id, reference, title in (
            ("network.active-connection", "firewall-unavailable", "Firewall needs attention"),
            ("devices.usbguard.posture", "usb-unavailable", "Device protection needs attention"),
        ):
            check = by_id.get(check_id, {})
            state = check.get("state", "UNAVAILABLE")
            if state in {"REVIEW_NEEDED", "ACTION_REQUIRED", "UNKNOWN", "UNAVAILABLE"}:
                pending.append(item(reference, "provider", "WARNING", title,
                                    "Review this protection check in System checks.", "evidence", check_id=check_id,
                                    notification_stability_seconds=30))

    opensnitch = network.get("opensnitch", {})
    if shell.get('evaluated_checks') is None and shell.get('firewall', {}).get('state') in {'UNAVAILABLE', 'DISABLED', 'INACTIVE'}:
        pending.append(item('firewall-unavailable', 'provider', 'WARNING', 'Firewall needs attention', 'Firewall protection cannot be confirmed.', 'network',
                            notification_stability_seconds=30))
    if opensnitch.get("state") in {"DEGRADED", "UNAVAILABLE"}:
        pending.append(item("network-protection", "provider", "WARNING", "Network protection needs attention", opensnitch.get("detail") or "Application protection cannot be confirmed.", "network"))
    threat = network.get("threat_intel") or {}
    if threat.get("enabled") and threat.get("state") in {"ERROR", "STALE", "UNAVAILABLE"}:
        pending.append(item("threat-feed", "provider", "WARNING", "Threat blocking needs attention", "The threat feed is unavailable or outdated.", "threats"))
    for event in network.get("activity", []):
        if event.get("decision") != "BLOCKED" or not event.get("threat"):
            continue
        try:
            timestamp = dt.datetime.fromisoformat(str(event.get("occurred_at") or event.get("timestamp")).replace("Z", "+00:00"))
            if not 0 <= ((now_value or dt.datetime.now(dt.timezone.utc)) - timestamp).total_seconds() <= 300: continue
        except (TypeError, ValueError):
            continue
        app = str(event.get("application") or "An application")[:80]
        key = hashlib.sha256((app + str(event["threat"].get("ip"))).encode()).hexdigest()[:24]
        if not any(x["id"] == "network:" + key for x in pending):
            pending.append(item("network:" + key, "network", "WARNING", "Malicious connection blocked", app + " was prevented from reaching a known threat.", "threats", application=app))

    for detection in files.get("detections", [])[:128]:
        review = intent(detection, files.get("state") == "AVAILABLE" and files.get("administrator"),
                        can_scan=not files.get("active_scan") and (files.get("clamav") or {}).get("status") == "CURRENT")
        restored = (detection.get("state") == "RESTORED" and detection.get("restore_staging_path")
                    and files.get("state") == "AVAILABLE" and files.get("administrator") is True)
        if restored or (detection.get("state") == "QUARANTINED" and review):
            try:
                changed = dt.datetime.fromisoformat(detection["updated_at"].replace("Z", "+00:00"))
                age = ((now_value or dt.datetime.now(dt.timezone.utc)) - changed).total_seconds()
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
            if 0 <= age < 120:
                name = scan_subject(detection.get("original_path"))
                if restored:
                    reference = hashlib.sha256(str(detection.get("detection_id")).encode()).hexdigest()
                    pending.append(item("restored:" + reference, "file-review", "INFO",
                                        "Copy restored for review", name + " is still untrusted. Find the copy in File Security.",
                                        "files", timeout_ms=30000, scan_subject=name))
                    continue
                pending.append(item("vault:" + review["review_ref"], "file-review", "INFO",
                                    "File quarantined", name + " is isolated. Restore only if you trust it.",
                                    "files", timeout_ms=45000, scan_subject=name, **review))
            continue
        if detection.get("allowed_until") and review:
            # Show only a newly issued exception. On a later login, File
            # Security retains the revocation control for the entire lease.
            try:
                expiry = dt.datetime.fromisoformat(detection["allowed_until"].replace("Z", "+00:00"))
                remaining = (expiry - (now_value or dt.datetime.now(dt.timezone.utc))).total_seconds()
            except (TypeError, ValueError, AttributeError):
                remaining = 0
            if 86340 < remaining <= 86400:
                name = scan_subject(detection.get("original_path"))
                pending.append(item("exception:" + review["review_ref"], "file-review", "INFO",
                                    "Temporary exception", name + " is allowed for up to 24 hours or until restart.",
                                    "files", timeout_ms=35000, scan_subject=name, **review))
            continue
        if detection.get("state") not in {"DETECTED", "QUARANTINE_FAILED", "QUARANTINE_PENDING"} or detection.get("allowed_until"): continue
        reference = str(detection.get("detection_id") or detection.get("id") or "")
        name = scan_subject(detection.get("original_path") or detection.get("path") or "A file")
        pending.append(item("detection:" + reference, "malware", "CRITICAL", "Threat detected", name + " needs review in File Security.", "files",
                            [action("open", "Review finding")], scan_status="THREAT", scan_subject=name, notification_title=name, **review))
    scan = files.get("active_scan") or {}
    if scan:
        inspected = count(scan.get("files_inspected"))
        scan_detail = f"{inspected:,} files inspected" if inspected is not None else "Scan in progress"
        activity.append({"id": "scan:" + str(scan.get("operation_id", "active")), "kind": "scan", "icon": "search", "title": "Scanning files", "detail": scan_detail, "route": "files"})
    elif files.get("state") == "UNAVAILABLE":
        pending.append(item("scanner-unavailable", "provider", "WARNING", "File protection unavailable", "Scan status cannot be confirmed.", "files"))
    pending.extend(scan_results(files, now_value))
    # File Security owns scanner readiness in both Center and the shell.
    malware = files.get("clamav")
    malware_state = malware.get("status", "UNAVAILABLE") if isinstance(malware, dict) else shell.get("malware", {}).get("state")
    malware_initializing = malware_state == "INITIALIZING"
    if malware_initializing:
        activity.append({"id": "definitions-initializing", "kind": "malware", "icon": "shield",
                         "title": "Preparing malware protection", "route": "files",
                         "detail": "Threat definitions are being initialized. Scanning readiness is not yet confirmed."})
    if malware_state in {"OUTDATED", "UNAVAILABLE", "UPDATING"}:
        pending.append(item("definitions", "provider", "WARNING", "Malware protection needs attention", (malware or {}).get("detail") or "Check the scanning engine and threat definitions.", "files"))
    for event in shell.get("notification_events", []):
        if str(event.get("event_id", "")).startswith("usbguard-"): continue
        observed_change = str(event.get("event_id", "")).startswith("persistence-")
        pending.append(item(str(event["event_id"]), "security", "INFO" if observed_change else "WARNING", event.get("title") or "Security change detected", event.get("detail") or "Review the recorded change.", "overview"))
    update = shell.get("update", {})
    if update.get("active") or update.get("phase") == "READY_TO_RESTART":
        progress = update.get('progress')
        if type(progress) not in (int, float) or not 0 <= progress <= 100:
            progress = None
        detail = str(progress) + '% completed' if progress is not None else 'Review updates in Security Center'
        activity.append({"id": "updates", "kind": "update", "icon": "system_update", "title": "Restart required" if update.get("phase") == "READY_TO_RESTART" else "Updating your system", "detail": detail, "route": "updates", "progress": progress})
    elif update.get("phase") == "FAILED":
        pending.append(item("update-failed", "operation", "WARNING", "Update could not finish", update.get("error") or "Review the update result before retrying.", "updates"))
    for label, value in (("Network protection", opensnitch.get("state")), ("Firewall", shell.get("firewall", {}).get("state")), ("Secure DNS", shell.get("secure_dns", {}).get("state")), ("Privacy profile", shell.get("privacy", {}).get("profile"))):
        copy = {'SECUREPROVIDER': 'Encrypted', 'SECURE_PROVIDER': 'Encrypted', 'SYSTEM': 'System default'}
        details.append({"label": label, "value": copy.get(str(value).upper(), str(value or "UNAVAILABLE").replace("_", " ").capitalize())})
    if isinstance(checks, list):
        for label, check_id in (("Firewall", "network.active-connection"), ("Device protection", "devices.usbguard.posture")):
            check = by_id.get(check_id, {})
            entry = next((row for row in details if row["label"] == label), None)
            value = "Reviewed exception" if check.get("accepted_deviation") else str(check.get("state", "UNAVAILABLE")).replace("_", " ").capitalize()
            if entry: entry["value"] = value
            else: details.append({"label": label, "value": value})
    vpn_state = shell.get("vpn", {}).get("state", "UNAVAILABLE")
    if vpn_state not in {"ACTIVE", "OFF"}:
        vpn_state = "UNAVAILABLE"
    if vpn_state == "ACTIVE":
        activity.append({"id": "vpn-link", "kind": "vpn", "icon": "vpn_lock", "route": "network",
                         "title": "VPN link active", "detail": "Review network protection"})
    details.append({"label": "VPN", "state": vpn_state,
                    "value": {"ACTIVE": "Active", "OFF": "Off"}.get(vpn_state, "Unavailable")})

    # Delivery's last confirmed presentation is evidence of an earlier warning,
    # never evidence of current permission or resolution. Provider loss cannot
    # erase it or leave mutation actions enabled.
    present = {entry['id'] for entry in pending}
    for previous in previous_items:
        unavailable = (previous.get('kind') == 'usb' and usb_error) or (previous.get('kind') == 'malware' and files.get('state') == 'UNAVAILABLE')
        if unavailable and previous.get('id') not in present:
            detail = 'Current state cannot be confirmed. Review when protection is available.'
            pending.append({**previous, 'actions': [], 'responses': [], 'stale': True, 'detail': detail, 'notification_detail': detail})
    pending = sorted({x["id"]: x for x in pending}.values(), key=lambda x: (RANK[x["severity"]], x["id"]))[:64]
    grouped = []
    for entry in activity:
        existing = next((x for x in grouped if x['kind'] == entry['kind']), None)
        if existing and entry['kind'] in {'microphone', 'camera'}:
            existing['members'].append(entry['detail'])
            existing['detail'] = ', '.join(dict.fromkeys(existing['members']))
        else:
            grouped.append({**entry, 'members': [entry['detail']]})
    activity = grouped
    posture = shell.get("posture", {}).get("state", "UNAVAILABLE")
    severity = pending[0]["severity"] if pending else ("WARNING" if posture == "REVIEW NEEDED" else "INFO")
    label = "Threat needs attention" if severity == "CRITICAL" else "Action needed" if severity == "ACTION" else "Review needed" if severity == "WARNING" else "Protected" if posture in {"SECURE", "PROTECTED"} else "Status unavailable"
    reason = ("Review the detected threat" if severity == "CRITICAL" else "A decision is required" if severity == "ACTION" else "Some protection needs attention") if pending and severity != 'INFO' else "Review system checks" if posture == "REVIEW NEEDED" else "Protection is operating" if posture in {"SECURE", "PROTECTED"} else "Security providers cannot confirm current status"
    if malware_initializing and severity == "INFO" and posture in {"SECURE", "PROTECTED"}:
        label = "Preparing protection"
        reason = "Malware scanning readiness is not yet confirmed"

    # A fresh negative observation is useful presentation, not positive evidence.
    # Its display lease must not extend the evidence/action lease: unavailable
    # providers continue to disable controls and can never become Protected.
    display_until = shell.get("fresh_until")
    if posture == "UNAVAILABLE":
        current = now_value or dt.datetime.now(dt.timezone.utc)
        display_until = (current + dt.timedelta(seconds=30)).isoformat().replace("+00:00", "Z")
    elif display_until:
        # The authoritative posture cache is refreshed every 10 seconds by
        # ShellRuntime. Its evidence lease is shorter, so preserve the last
        # confirmed label through that bounded refresh gap while leaving
        # fresh_until untouched as the action/attention authority.
        current = now_value or dt.datetime.now(dt.timezone.utc)
        display_grace = current + dt.timedelta(seconds=12)
        try:
            evidence_expiry = dt.datetime.fromisoformat(display_until.replace("Z", "+00:00"))
            display_until = max(display_grace, evidence_expiry).isoformat().replace("+00:00", "Z")
        except (TypeError, ValueError):
            display_until = display_grace.isoformat().replace("+00:00", "Z")
    return {"schema": "greyward.security.experience/v1", "fresh_until": shell.get("fresh_until"),
            "display_fresh_until": display_until,
            "posture": posture, "label": label, "reason": reason, "severity": severity,
            "items": pending, "activity": activity[:32], "details": details,
            "capabilities": shell.get("capabilities", {}), "privacy": shell.get("privacy", {})}
