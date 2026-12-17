"""Exercise notification decisions against the real owner-scoped file store."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from greyward_security_context.file_security import FileSecurityManager, _file_ref
from greyward_security_context.notice_response import respond
from greyward_security_context.shell_experience import build_experience
from greyward_security_context.telemetry import TelemetryStore
from greyward_security_context.user_bus import SecurityContext


class NoticeFixture:
    administrator = True
    lifetime = 60

    def __init__(self, base):
        self.base = Path(base)
        self.store = TelemetryStore(self.base / "state.db")
        self.manager = FileSecurityManager(self.store)
        self.manager._quarantine_root = lambda uid: self.base / "vault"
        self.key = "det-" + "3" * 32
        self.source = self.base / "invoice.pdf"
        self.source.write_bytes(b"harmless scanner fixture")
        self.source.chmod(0o600)
        self.uid = os.getuid()
        self.store.upsert_file_detection(dict(
            detection_id=self.key, operation_id="fresh", state="DETECTED",
            original_path=str(self.source), file_ref=_file_ref(str(self.source)),
            file_size=self.source.stat().st_size,
            file_hash=hashlib.sha256(self.source.read_bytes()).hexdigest(),
            detection_name="Test.Fixture"), owner_uid=self.uid)
        self.shell_runtime = self

    def GetFileSecuritySummary(self):
        return json.dumps(dict(state="AVAILABLE", administrator=self.administrator,
                               detections=self.manager.detections(owner_uid=self.uid)))

    def ListFileDetections(self, payload):
        return self.GetFileSecuritySummary()

    def read(self):
        now = dt.datetime.now(dt.timezone.utc)
        projection = build_experience(
            {"fresh_until": (now + dt.timedelta(seconds=self.lifetime)).isoformat()},
            {}, [], False, json.loads(self.GetFileSecuritySummary()), {}, now_value=now)
        projection["notification_items"] = projection["items"]
        return projection

    def ReviewDetection(self, payload):
        return json.dumps(self.manager.review_detection(json.loads(payload), self.uid))

    def QuarantineDetection(self, key):
        pending = self.manager.prepare_quarantine(key, actor_uid=self.uid)
        SecurityContext._remove_quarantine_source(self, pending)
        return json.dumps(self.manager.complete_quarantine(key, actor_uid=self.uid))

    def request(self, action):
        row = next(e for e in self.read()["items"] if e.get("review_ref"))
        return json.dumps({"ref": row["review_ref"], "action": action})


class TestResponses(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.api = NoticeFixture(self.tmp.name)

    def test_scoped_exception_undo_quarantine_and_persistence(self):
        api = self.api
        allow = api.request("allow_day")
        self.assertEqual(respond(api, allow), "ALLOWED")
        self.assertEqual(respond(api, allow), "STALE")
        undo = api.request("revoke")
        self.assertEqual(respond(api, undo), "DETECTED")
        self.assertEqual(respond(api, undo), "STALE")
        self.assertEqual(respond(api, api.request("quarantine")), "QUARANTINED")
        self.assertFalse(api.source.exists())
        self.assertEqual(next((api.base / "vault").glob("*.object")).read_bytes(), b"harmless scanner fixture")
        fresh = TelemetryStore(api.store.path)
        self.assertEqual(fresh.get_file_detection(api.key)["state"], "QUARANTINED")
        self.assertFalse(any(row.get("responses") for row in api.read()["items"]))

    def test_confirmation_expired_or_provider_permissions_changed(self):
        api = self.api
        request = api.request("allow_day")
        api.lifetime = -1
        self.assertEqual(respond(api, request), "STALE")
        api.lifetime = 30
        api.administrator = False
        self.assertFalse(any(row.get("responses") for row in api.read()["items"]))
        self.assertEqual(respond(api, request), "STALE")
        api.administrator = True
        self.assertEqual(respond(api, api.request("allow_forever")), "STALE")
        self.assertIsNone(api.store.get_file_detection(api.key)["allowed_until"])

    def test_unreviewable_file_never_offers_allow_and_cannot_replay(self):
        api = self.api
        request = api.request("allow_day")
        api.source.chmod(0o700)
        def commands():
            return [a['id'] for row in api.read()['items'] for a in row.get('responses', [])]
        self.assertEqual(commands(), ['quarantine'])
        self.assertEqual(respond(api, request), 'STALE')
        api.source.chmod(0o600)
        os.link(api.source, api.base / 'second')
        self.assertNotIn('allow_day', commands())
        (api.base / 'second').unlink()
        self.assertIn('allow_day', commands())
        self.assertEqual(respond(api, request), 'ALLOWED')
        api.source.chmod(0o700)
        self.assertEqual(commands(), ['revoke'])
        self.assertEqual(respond(api, api.request("revoke")), 'DETECTED')

    def test_unverified_write_cannot_report_success(self):
        api = self.api
        bogus = json.dumps(dict(state="ALLOWED", detection_id=api.key, allowed_until="never"))
        with patch.object(api, "ReviewDetection", return_value=bogus):
            self.assertEqual(respond(api, api.request("allow_day")), "UNCONFIRMED")
        self.assertTrue(api.source.exists())
        self.assertEqual(api.store.count_file_detections_for_review(api.uid), 1)
