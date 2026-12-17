#!/usr/bin/python3 -I
"""Run as an ordinary user in an installed GREYWARD qualification guest."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time

import dbus


def provider(name):
    interface = "systems.mantis.greyward." + name
    obj = dbus.SystemBus().get_object(interface, "/" + interface.replace(".", "/"), introspect=False)
    return dbus.Interface(obj, interface)


def verify_timeline_outage(event_id, root):
    # Exercise the installed session projection using a guaranteed-invalid
    # SQLite parent. Never rename or alter the real user's database.
    os.environ["GREYWARD_TELEMETRY_USER_DB"] = str(root / "document.txt" / "missing")
    sys.path.insert(0, "/usr/lib/greyward-security-context")
    from greyward_security_context import user_bus

    result = user_bus.telemetry_query({"scope": "SECURITY", "limit": 60})
    if (result["source_state"]["state"] != "UNAVAILABLE"
            or result.get("journal_state") != "AVAILABLE"
            or not any(row["event_id"] == event_id for row in result["events"])
            or any(row["provenance"]["state"] != "JOURNAL_BACKED" for row in result["events"])):
        raise RuntimeError("Independent history was lost during a timeline outage")


def verify():
    if os.getuid() < 1000:
        raise RuntimeError("Run as a desktop user")
    scanner = provider("ClamAvScan1")
    history = provider("HistoryEvidence1")
    with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
        source = Path(directory) / "document.txt"
        content = "GREYWARD scan verification\n"
        source.write_text(content)
        request = json.dumps({"mode": "FILE", "paths": [str(source)]})
        status = json.loads(scanner.StartScan(request, timeout=15))
        if not status.get("operation_id"):
            raise RuntimeError(status.get("detail", "Scan not accepted"))
        operation = status["operation_id"]
        deadline = time.monotonic() + 90
        while status["state"] in {"QUEUED", "SCANNING", "FINALIZING"}:
            if time.monotonic() >= deadline:
                raise TimeoutError("Scan did not complete")
            time.sleep(.5)
            status = json.loads(scanner.GetScanStatus(operation, timeout=5))
        if (status["state"] != "COMPLETED" or status.get("files_inspected") != 1
                or status.get("detection_count") != 0 or source.read_text() != content):
            raise RuntimeError((status["state"], status.get("detail")))
        query = json.dumps({"recent": True, "category": "FILE_SECURITY"})
        for _ in range(20):
            result = json.loads(history.ReadEvidence(query, timeout=5))
            for event in result["events"]:
                if (event["event_id"].startswith(operation + "-")
                        and event["event_type"] == "FILE_SCAN_COMPLETED"
                        and event["provenance"]["state"] == "JOURNAL_BACKED"):
                    verify_timeline_outage(event["event_id"], Path(directory))
                    print("Verified", event["event_id"])
                    return
            time.sleep(.25)
        raise RuntimeError("Scan completed without verifiable history")


if __name__ == "__main__":
    verify()
