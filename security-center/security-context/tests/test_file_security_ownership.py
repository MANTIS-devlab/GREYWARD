"""The system scanner must scope records before projection or side effects."""
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from greyward_security_context.file_security import FileSecurityManager
from greyward_security_context.telemetry import TelemetryStore


class ScanOwnershipTests(unittest.TestCase):
    def test_system_scanner_outage_never_reports_an_empty_clean_list(self):
        import json
        from greyward_security_context import user_bus
        from unittest.mock import Mock
        session = Mock()
        session._merge_file_activity.side_effect = lambda value: value
        with patch.object(user_bus.dbus, "SystemBus", side_effect=user_bus.dbus.DBusException("offline")), \
                patch.object(user_bus, "clamav_status", return_value={"status":"CURRENT"}):
            result = json.loads(user_bus.SecurityContext.GetFileSecuritySummary(session))
            self.assertEqual(result["detections_state"], "UNAVAILABLE")
            self.assertEqual(json.loads(user_bus.SecurityContext.ListFileDetections(session, "{}"))["state"], "UNAVAILABLE")
            for method in (user_bus.SecurityContext.GetScanStatus, user_bus.SecurityContext.CancelScan):
                self.assertEqual(json.loads(method(session, "mine"))["state"], "UNAVAILABLE")
            self.assertFalse(session.file_security.mock_calls)

    def test_unresolved_detections_precede_large_quarantine_history(self):
        self.store.upsert_file_detection(
            {"detection_id": "open", "operation_id": "mine", "state": "DETECTED",
             "updated_at": "2026-11-01T01:00:00Z"})
        with self.store._connect() as db:
            db.execute("UPDATE file_detections SET updated_at = '2026-11-01T01:00:00Z' WHERE detection_id = 'open'")
            db.execute("UPDATE file_detections SET updated_at = '2026-11-02T01:00:00Z' WHERE detection_id = 'det-mine'")
        self.assertEqual(self.store.list_file_detections(owner_uid=1000, limit=1)[0]["detection_id"], "open")
        self.assertEqual(self.store.count_file_detections_for_review(1000), 1)
        self.assertEqual(self.store.count_file_detections_for_review(1001), 0)

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = TelemetryStore(Path(self.directory.name) / 'events.sqlite3')
        self.manager = FileSecurityManager(self.store)
        for owner, name in ((1000, 'mine'), (1001, 'foreign'), (None, 'historical')):
            self.store.create_file_scan({'operation_id': name, 'owner_uid': owner,
                'mode': 'FILE', 'scope': {'path': '/home/private/' + name}, 'state': 'SCANNING'})
            self.store.upsert_file_detection({'detection_id': 'det-' + name,
                'operation_id': name, 'original_path': '/home/private/' + name,
                'state': 'QUARANTINED', 'last_error': 'private path', 'file_hash': name})
            self.store.record_file_action('det-' + name, 'RESTORE', 'FAILED', '/private/staging/' + name)
            self.manager._emit(name, 'FILE_DETECTION', 'DETECTED', '/private/' + name, 'WARNING')

        connection = self.store._connect()
        with connection:
            connection.execute("UPDATE file_scan_operations SET started_at='2099-01-01T00:00:00Z' WHERE owner_uid IS NULL OR owner_uid != 1000")
            connection.execute("UPDATE file_detections SET updated_at='2099-01-01T00:00:00Z' WHERE operation_id != 'mine'")
        connection.close()

    def test_guessed_foreign_and_historical_ids_are_indistinguishable_from_absent(self):
        token = threading.Event()
        self.manager._cancel['foreign'] = token
        with patch.object(self.manager, '_mark_interrupted_if_orphaned') as reconcile:
            for name in ('foreign', 'historical', 'absent'):
                self.assertIsNone(self.manager.status(name, owner_uid=1000))
                self.assertIsNone(self.manager.cancel(name, owner_uid=1000))
            reconcile.assert_not_called()
        self.assertFalse(token.is_set())
        self.assertEqual(self.store.get_file_scan('foreign')['state'], 'SCANNING')

    def test_ownership_persists_and_nested_results_remain_private(self):
        recovered = FileSecurityManager(TelemetryStore(self.store.path))
        mine = recovered.status('mine', owner_uid=1000)
        self.assertEqual(mine['owner_uid'], 1000)
        self.assertEqual([d['detection_id'] for d in mine['detections']], ['det-mine'])
        self.assertEqual([d['detection_id'] for d in recovered.detections(owner_uid=1000)], ['det-mine'])
        encoded = str(recovered.activity(owner_uid=1000))
        self.assertNotIn('foreign', encoded)
        self.assertNotIn('historical', encoded)
        self.assertIn('mine', encoded)

    def test_owner_filter_is_applied_before_limit_and_reconciliation(self):
        self.assertEqual(self.store.list_file_scans(1, owner_uid=1000)[0]['operation_id'], 'mine')
        self.assertEqual(self.store.list_file_detections(limit=1, owner_uid=1000)[0]['detection_id'], 'det-mine')
        with patch.object(self.manager, '_mark_interrupted_if_orphaned') as reconcile:
            self.manager.reconcile_interrupted_scans(1, owner_uid=1000)
            reconcile.assert_called_once_with('mine')

    def test_idempotent_remediation_does_not_return_foreign_record(self):
        for action in ('prepare_quarantine', 'complete_quarantine', 'prepare_restore',
                       'delete_detection'):
            with self.subTest(action=action), self.assertRaises(ValueError):
                getattr(self.manager, action)('det-foreign', actor_uid=1000)
        # The owner retains legitimate idempotent access.
        self.assertEqual(self.manager.prepare_quarantine('det-mine', actor_uid=1000)['state'], 'QUARANTINED')

    def test_unresolved_detection_survives_retention_and_cannot_change_owner(self):
        with self.store._connect() as connection:
            connection.execute("UPDATE file_scan_operations SET state='COMPLETED', ended_at='2020-01-01T00:00:00Z'")
            connection.execute("UPDATE file_detections SET state='DETECTED', updated_at='2020-01-01T00:00:00Z' WHERE detection_id='det-mine'")
        with patch('greyward_security_context.telemetry.MAX_FILE_DETECTIONS', 0), \
             patch.object(self.store, '_size_bytes', side_effect=[10**9, 0]):
            self.store.prune(now='2026-11-07T00:00:00Z')
        self.assertIsNone(self.store.get_file_scan('mine'))
        result = self.store.upsert_file_detection({'detection_id': 'det-mine',
            'operation_id': 'foreign', 'state': 'QUARANTINE_FAILED', 'owner_uid': 1001}, owner_uid=1001)
        self.assertEqual((result['operation_id'], result['owner_uid']), ('mine', 1000))
        self.assertEqual(self.manager._owned_detection('det-mine', 1000)['state'], 'QUARANTINE_FAILED')
        self.assertEqual([d['detection_id'] for d in self.manager.detections(owner_uid=1000)], ['det-mine'])
        with self.assertRaises(ValueError):
            self.manager._owned_detection('det-mine', 1001)

    def test_legacy_migration_backfills_only_existing_authoritative_parent(self):
        connection = self.store._connect()
        with connection:
            connection.execute("DELETE FROM file_scan_operations WHERE operation_id='foreign'")
            connection.execute("DROP INDEX file_detection_owner_time")
            connection.execute("DROP TRIGGER revoke_file_review_lease")  # absent before owner tracking
            connection.execute("ALTER TABLE file_detections DROP COLUMN owner_uid")
        connection.close()
        migrated = TelemetryStore(self.store.path)
        self.assertEqual(migrated.get_file_detection('det-mine')['owner_uid'], 1000)
        self.assertIsNone(migrated.get_file_detection('det-foreign')['owner_uid'])
        self.assertEqual(migrated.list_file_detections(owner_uid=1001), [])
        self.assertEqual(migrated.get_file_detection('det-historical')['state'], 'QUARANTINED')

    @unittest.skipUnless(os.name == "posix", "Linux review fixture")
    def test_review_is_scoped_durable_expiring_and_never_a_clean_receipt(self):
        import hashlib
        from greyward_security_context.file_security import _file_ref
        uid = os.getuid()
        source = Path(self.directory.name) / "fixture"
        source.write_bytes(b"fixture")
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        key = "det-" + "a"*32
        self.store.upsert_file_detection(dict(detection_id=key, operation_id="fresh", state="DETECTED",
            original_path=str(source), file_ref=_file_ref(str(source)), file_hash=digest, detection_name="Test.A"),owner_uid=uid)
        request = dict(detection_id=key, digest=digest, decision="ALLOW_24H")
        for changed in [dict(request, digest="0"*64), dict(request, duration=0), dict(request, decision="ALWAYS")]:
            with self.assertRaises(ValueError):
                self.manager.review_detection(changed, uid)
        with self.assertRaises(ValueError):
            self.manager.review_detection(request, uid+1)
        source.chmod(0o700)
        with self.assertRaises(PermissionError):
            self.manager.review_detection(request, uid)
        source.chmod(0o600)
        active = self.store.count_active_threats(uid)
        before = self.store.count_file_detections_for_review(uid)
        self.assertEqual(self.manager.review_detection(request, uid)["state"], "ALLOWED")
        fresh = TelemetryStore(self.store.path)
        self.assertEqual(fresh.count_active_threats(uid), active-1)
        from unittest.mock import patch
        with patch("greyward_security_context.telemetry.boot_id",return_value="next-boot"):
            self.assertEqual(fresh.count_active_threats(uid),active)
            self.assertIsNone(fresh.get_file_detection(key)["allowed_until"])
        with patch("greyward_security_context.telemetry._review_now",return_value=1e12):
            self.assertEqual(fresh.count_file_detections_for_review(uid),before)
        self.assertEqual(fresh.count_file_detections_for_review(uid), before-1)
        self.assertEqual(fresh.get_file_detection(key)["state"], "DETECTED")
        for op, owner, signature in (("same", uid, "Test.A"), ("different", uid, "Test.B"),
                                     ("other", uid+1, "Test.A")):
            fresh.create_file_scan({"operation_id":op, "owner_uid":owner, "mode":"FILE", "state":"SCANNING"})
            observed = fresh.upsert_file_detection(dict(detection_id=op, operation_id=op, state="DETECTED",
                original_path=str(source), file_hash=digest, detection_name=signature), owner_uid=owner, observation=True)
            self.assertEqual(observed["detection_id"], key if op=="same" else op)
            self.assertEqual(fresh.list_file_detections(operation_id=op, owner_uid=owner+2), [])
        fresh.upsert_file_detection(dict(detection_id="different", state="DELETED"))
        with self.assertRaises(ValueError):
            self.manager.review_detection(request, uid)
        source.write_bytes(b"changed")
        self.manager.review_detection(dict(request,decision="REVOKE"), uid)
        with self.assertRaises(ValueError):
            self.manager.review_detection(request, uid)
        source.write_bytes(b"fixture")
        self.manager.review_detection(request, uid)
        from contextlib import closing
        with closing(fresh._connect()) as db, db:
            db.execute("UPDATE file_review_leases SET expires='2001-01-01T00:00:00Z'")
        self.assertEqual(fresh.count_file_detections_for_review(uid), before)
        self.assertEqual(fresh.count_active_threats(uid), active)
        self.assertIsNone(fresh.get_file_detection(key)["allowed_until"])

    def _review_sample(self, key, uid=1000):
        record = self.store.upsert_file_detection(dict(
            detection_id=key, operation_id="fresh", state="DETECTED",
            original_path="/home/private/" + key, file_hash="a"*64, detection_name="Test.A"
        ), owner_uid=uid)
        self.store.review_file(record, uid, True)
        return record

    @unittest.skipUnless(os.name == "posix", "Linux review fixture")
    def test_restoring_history_cannot_restore_revoked_or_quarantined_exceptions(self):
        import sqlite3
        from contextlib import closing
        revoked = self._review_sample("revoked")
        held = self._review_sample("held")
        self._review_sample("retained")
        self._review_sample("independent", 1001)
        with closing(sqlite3.connect(":memory:")) as saved:
            with closing(self.store._connect()) as db:
                db.backup(saved)
            self.store.review_file(revoked, 1000, False)
            self.store.upsert_file_detection(dict(held, state="QUARANTINED", quarantine_id="q"))
            with closing(self.store._connect()) as db:
                saved.backup(db)
        fresh = TelemetryStore(self.store.path)
        for key in ("revoked", "held"):
            self.assertIsNone(fresh.get_file_detection(key)["allowed_until"])
        for key in ("independent", "retained"):
            self.assertTrue(fresh.get_file_detection(key)["allowed_until"])
        fresh.review_file(revoked, 1000, True)
        self.assertIsNone(fresh.get_file_detection("held")["allowed_until"])

    @unittest.skipUnless(os.name == "posix", "Linux review fixture")
    def test_review_interruption_fails_closed_in_both_directions(self):
        from greyward_security_context.telemetry import TelemetryError, boot_id
        from contextlib import closing
        prior = self._review_sample("prior")
        with closing(self.store._connect()) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM file_review_leases WHERE boot=?",
                                        (boot_id(),)).fetchone()[0], 0)
            db.execute("""CREATE TRIGGER interrupt_review BEFORE INSERT ON file_detection_actions
                BEGIN SELECT RAISE(ABORT, 'interrupt'); END""")
        with self.assertRaises(TelemetryError):
            self.store.review_file(prior, 1000, False)
        with self.assertRaises(TelemetryError):
            self._review_sample("failed")
        for key in ("prior", "failed"):
            self.assertIsNone(self.store.get_file_detection(key)["allowed_until"])
        with closing(self.store._connect()) as db, db:
            db.execute("DROP TRIGGER interrupt_review")
        self.store.review_file(prior, 1000, True)
        with patch("greyward_security_context.telemetry.os.replace", side_effect=OSError):
            with self.assertRaises(TelemetryError):
                self._review_sample("failed")
        self.assertTrue(self.store.get_file_detection("prior")["allowed_until"])
        self.assertIsNone(self.store.get_file_detection("failed")["allowed_until"])

    @unittest.skipUnless(os.name == "posix", "Linux review fixture")
    def test_review_proof_must_be_private_and_independent(self):
        record = self._review_sample("sample")
        proof = self.store._reviews._path(1000)
        self.assertNotIn(b"/home/", proof.read_bytes())
        proof.chmod(0o644)
        self.assertIsNone(self.store.get_file_detection("sample")["allowed_until"])
        proof.chmod(0o600)
        other = proof.with_name("saved")
        proof.rename(other)
        proof.symlink_to(other)
        self.assertIsNone(self.store.get_file_detection("sample")["allowed_until"])
        self.store.review_file(record, 1000, True)
        self.assertFalse(proof.is_symlink())
        proof.unlink()
        self.assertIsNone(self.store.get_file_detection("sample")["allowed_until"])
        self.assertFalse(proof.exists())

    def test_missing_owner_is_not_inferred_from_current_filesystem(self):
        original_stat = Path.stat

        def guarded_stat(path, *args, **kwargs):
            # Python 3.12's mkdir(exist_ok=True) stats the SQLite directory.
            # Only consulting the protected scan target would infer ownership.
            if path == Path('/home/private') or Path('/home/private') in path.parents:
                raise AssertionError('must not infer ownership')
            return original_stat(path, *args, **kwargs)

        with patch.object(Path, 'stat', guarded_stat):
            self.assertIsNone(self.manager.status('historical', owner_uid=1000))
