import os
import threading
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from greyward_security_context.file_security import FileSecurityManager, _file_ref, _hash_file, _parse_found, _safe_detected_file, _unlink_verified_source, file_activity_items
from greyward_security_context.telemetry import TelemetryStore

CURRENT_UID = getattr(os, "getuid", lambda: None)()


def scanner_fixture(factory):
    def launch(command, **_kwargs):
        process = factory()
        aliases = {os.readlink(raw): raw for raw in command if raw.startswith('/proc/self/fd/')}
        lines = []
        for line in process.stdout:
            for path, alias in aliases.items():
                if line.startswith(path + ': '):
                    line = alias + line[len(path):]
                    break
            lines.append(line)
        process.stdout = iter(lines)
        return process
    return launch


class FileSecurityContractTests(unittest.TestCase):
    def setUp(self):
        # These unit fixtures live in TemporaryDirectory, outside the deployed
        # service's private mount namespace. Scope/alias rejection is exercised
        # separately; keep parser fixtures visible to the descriptor opener.
        patcher = patch("greyward_security_context.file_security.PRIVATE_TMP_ROOTS", ())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_source_existence_is_fresh_and_preserves_detection_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'detected.txt'
            source.write_text('fixture')
            store = TelemetryStore(root / 'events.sqlite3')
            manager = FileSecurityManager(store)
            manager.record_legacy_result(str(source), {'state': 'THREAT', 'detection_name': 'Fixture'})
            self.assertEqual(manager.detections()[0]['source_status'], 'PRESENT')
            source.unlink()
            missing = manager.detections()[0]
            self.assertEqual(missing['source_status'], 'MISSING')
            self.assertEqual(missing['state'], 'DETECTED')
            self.assertNotIn('source_status', store.list_file_detections()[0])
            source.write_text('replacement')
            self.assertEqual(manager.detections()[0]['source_status'], 'PRESENT')

    def test_inaccessible_or_aliased_source_does_not_clear_review(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'detected.txt'
            source.write_text('fixture')
            manager = FileSecurityManager(TelemetryStore(root / 'events.sqlite3'))
            manager.record_legacy_result(str(source), {'state': 'THREAT', 'detection_name': 'Fixture'})
            with patch.object(Path, 'lstat', side_effect=PermissionError('denied')):
                self.assertEqual(manager.detections()[0]['source_status'], 'UNKNOWN')
            source.unlink()
            try:
                source.symlink_to(root / 'absent-target')
            except OSError:
                self.skipTest('symlinks unavailable')
            self.assertEqual(manager.detections()[0]['source_status'], 'UNKNOWN')

    def test_legacy_results_share_durable_detection_store_and_deduplicate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'sample.txt'
            source.write_text('test fixture')
            store = TelemetryStore(root / 'events.sqlite3')
            manager = FileSecurityManager(store)
            result = {'state': 'THREAT', 'detection_name': 'Fixture', 'detail': 'Detected'}
            manager.record_legacy_result(str(source), result)
            manager.record_legacy_result(str(source), result)
            self.assertEqual(len(manager.detections()), 1)
            self.assertTrue(store.list_file_scans(1)[0]['ended_at'])
            recovered = FileSecurityManager(store)
            self.assertEqual(recovered.detections()[0]['state'], 'DETECTED')
            scans = store.list_file_scans(2)
            self.assertEqual(len(scans), 2)
            for scan in scans:
                report = recovered.status(scan['operation_id'])
                self.assertEqual(report["detection_count"], 1)
                self.assertEqual([x["detection_id"] for x in report["detections"]],
                                 [recovered.detections()[0]["detection_id"]])
            from contextlib import closing
            with closing(store._connect()) as db, db:
                db.execute("DELETE FROM file_scan_operations")
                self.assertEqual(db.execute("SELECT COUNT(*) FROM file_scan_matches").fetchone()[0], 0)
            self.assertEqual(len(recovered.detections()), 1)


    def test_found_output_is_bounded_and_typed(self):
        self.assertEqual(_parse_found("/tmp/sample: Eicar-Signature FOUND"), ("/tmp/sample", "Eicar-Signature"))
        self.assertIsNone(_parse_found("/tmp/sample: OK"))
        path, name = _parse_found("/tmp/a: " + ("X" * 300) + " FOUND")
        self.assertLessEqual(len(path), 4096)
        self.assertLessEqual(len(name), 160)

    def test_scan_rejects_symlink_and_non_owned_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.txt"
            source.write_text("safe", encoding="utf-8")
            link = root / "link.txt"
            try:
                link.symlink_to(source)
            except OSError:
                self.skipTest("symlink creation is unavailable in this test environment")
            manager = FileSecurityManager(TelemetryStore(root / "events.sqlite3"))
            # The production scanner has PrivateTmp=yes; this unit test is
            # exercising ownership and symlink policy, not that service
            # namespace boundary.
            with patch("greyward_security_context.file_security.PRIVATE_TMP_ROOTS", ()):
                with self.assertRaises(ValueError):
                    manager.start("FILE", [str(link)], owner_uid=CURRENT_UID)
                if CURRENT_UID is not None:
                    with self.assertRaises(PermissionError):
                        manager.start("FILE", [str(source)], owner_uid=CURRENT_UID + 1)

    def test_detection_remediation_rejects_parent_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir()
            source = real / "sample.txt"
            source.write_text("safe", encoding="utf-8")
            alias = root / "alias"
            try:
                alias.symlink_to(real, target_is_directory=True)
            except OSError:
                self.skipTest("symlink creation is unavailable in this test environment")
            with self.assertRaisesRegex(ValueError, "symlink"):
                _safe_detected_file(str(alias / source.name))

    def test_quarantine_copy_does_not_follow_a_raced_source_symlink(self):
        if not hasattr(os, "O_NOFOLLOW"):
            self.skipTest("the host has no no-follow open primitive")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source.txt"
            source.write_text("safe", encoding="utf-8")
            alias = root / "alias.txt"
            try:
                alias.symlink_to(source)
            except OSError:
                self.skipTest("symlink creation is unavailable in this test environment")
            with self.assertRaises(OSError):
                FileSecurityManager._copy_verified(alias, root / "copy.txt")

    def test_verified_source_removal_rejects_a_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source.txt"
            target = root / "target.txt"
            source.write_text("safe", encoding="utf-8")
            target.write_text("outside", encoding="utf-8")
            try:
                source.unlink()
                source.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation is unavailable in this test environment")
            with self.assertRaises((OSError, ValueError)):
                _unlink_verified_source(source)
            self.assertTrue(target.exists())

    def test_operation_and_detection_state_are_durable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.txt"
            source.write_text("fixture", encoding="utf-8")
            store = TelemetryStore(root / "events.sqlite3")
            manager = FileSecurityManager(store)
            with patch("greyward_security_context.file_security.PRIVATE_TMP_ROOTS", ()), patch("greyward_security_context.file_security.clamav_status", return_value={"status": "CURRENT", "engine_version": "1", "database_version": "2"}), patch.object(manager, "_run"):
                operation = manager.start("FILE", [str(source)], owner_uid=CURRENT_UID)
            self.assertEqual(operation["state"], "QUEUED")
            detection = store.upsert_file_detection({
                "detection_id": "det-fixture",
                "operation_id": operation["operation_id"],
                "original_path": str(source),
                "file_ref": "file-fixture",
                "detection_name": "Test.Signature",
                "state": "DETECTED",
            })
            self.assertEqual(store.get_file_detection(detection["detection_id"])["state"], "DETECTED")
            self.assertEqual(manager.status(operation["operation_id"])["detections"][0]["detection_id"], "det-fixture")

    def test_last_scan_scope_and_non_clean_states_remain_durable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = TelemetryStore(root / "events.sqlite3")
            store.create_file_scan({
                "operation_id": "scan-partial",
                "mode": "FOLDER",
                "scope": {"label": "Downloads", "path": "/home/user/Downloads"},
                "state": "SCANNING",
                "phase": "SCANNING",
                "started_at": "2026-08-30T10:00:00Z",
            })
            store.update_file_scan(
                "scan-partial",
                state="PARTIAL",
                phase="PARTIAL",
                ended_at="2026-08-30T10:01:00Z",
                files_inspected=7,
                error_count=1,
            )
            result = store.get_file_scan("scan-partial")
            self.assertEqual(result["state"], "PARTIAL")
            self.assertEqual(result["phase"], "PARTIAL")
            self.assertEqual(result["scope"], {"label": "Downloads", "path": "/home/user/Downloads"})
            self.assertEqual(result["ended_at"], "2026-08-30T10:01:00Z")

    def test_orphaned_active_scan_is_durably_interrupted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = TelemetryStore(root / "events.sqlite3")
            store.create_file_scan({
                "operation_id": "scan-orphaned",
                "mode": "FILE",
                "scope": {"label": "sample.txt", "path": "/home/user/sample.txt"},
                "state": "SCANNING",
                "phase": "SCANNING",
                "started_at": "2026-08-30T10:00:00Z",
                "files_inspected": 4,
            })
            recovered = FileSecurityManager(store)
            result = recovered.status("scan-orphaned")
            self.assertEqual(result["state"], "INTERRUPTED")
            self.assertEqual(result["phase"], "INTERRUPTED")
            self.assertEqual(result["files_inspected"], 4)
            self.assertTrue(result["ended_at"])
            self.assertEqual(store.get_file_scan("scan-orphaned")["state"], "INTERRUPTED")
            self.assertIsNone(recovered._active())

    def test_scan_is_not_queued_when_clamav_cannot_produce_a_current_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.txt"
            source.write_text("fixture", encoding="utf-8")
            store = TelemetryStore(root / "events.sqlite3")
            manager = FileSecurityManager(store)
            with patch("greyward_security_context.file_security.PRIVATE_TMP_ROOTS", ()), patch("greyward_security_context.file_security.clamav_status", return_value={"status": "OUTDATED", "engine_version": "1"}):
                with self.assertRaisesRegex(RuntimeError, "current security database"):
                    manager.start("FILE", [str(source)], owner_uid=CURRENT_UID)
            self.assertEqual(store.list_file_scans(64), [])

    def test_zero_exit_with_missing_output_does_not_certify_the_folder(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "selection"
            root.mkdir()
            (root / "private.txt").write_text("private")
            store = TelemetryStore(Path(directory) / "events.sqlite3")
            store.create_file_scan({"operation_id":"silent", "mode":"FOLDER", "scope":{"path":str(root)},
                                    "state":"QUEUED", "phase":"QUEUED", "started_at":"2026-08-31T10:00:00Z"})
            manager = FileSecurityManager(store)
            class Silent:
                pid = 1
                stdout = iter([])
                def wait(self, timeout=None): return 0
                def poll(self): return 0
            with patch("greyward_security_context.file_security.clamav_status", return_value={"status":"CURRENT","engine_version":"1","database_version":"2"}), patch("greyward_security_context.file_security.subprocess.Popen", side_effect=scanner_fixture(Silent)):
                manager._run("silent", "FOLDER", {"path":str(root)}, threading.Event())
            self.assertEqual(store.get_file_scan("silent")["state"], "PARTIAL")

    def test_detected_files_are_counted_once_and_clean_files_are_inspected_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "selection"
            root.mkdir()
            clean = root / "clean.txt"
            threat = root / "threat.txt"
            clean.write_text("clean", encoding="utf-8")
            threat.write_text("threat", encoding="utf-8")
            store = TelemetryStore(Path(directory) / "events.sqlite3")
            store.create_file_scan({"operation_id": "scan-count", "mode": "FOLDER", "scope": {"path": str(root)}, "state": "QUEUED", "phase": "QUEUED", "started_at": "2026-08-31T10:00:00Z"})
            manager = FileSecurityManager(store)

            class Process:
                pid = 1
                stdout = iter([f"{clean}: OK\n", f"{threat}: Test.Signature FOUND\n", f"{threat}: Test.Signature FOUND\n", f"{clean}: OK\n"])
                def wait(self, timeout=None): return 1
                def poll(self): return 0

            with patch("greyward_security_context.file_security.clamav_status", return_value={"status": "CURRENT", "engine_version": "1", "database_version": "2"}), patch("greyward_security_context.file_security.subprocess.Popen", side_effect=scanner_fixture(Process)):
                manager._run("scan-count", "FOLDER", {"path": str(root)}, threading.Event())
            result = store.get_file_scan("scan-count")
            self.assertEqual(result["state"], "COMPLETED")
            self.assertEqual(result["files_inspected"], 2)
            self.assertEqual(result["detection_count"], 1)
            self.assertEqual(len(store.list_file_detections(operation_id="scan-count")), 1)

    def test_mixed_batch_keeps_successful_file_receipt_without_claiming_batch_clean(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            clean, failed = root/'clean', root/'failed'
            clean.write_text('clean')
            failed.write_text('failed')
            uid = clean.stat().st_uid
            store = TelemetryStore(root/'records.sqlite3')
            store.create_file_scan({'operation_id':'mixed', 'owner_uid':uid, 'mode':'FILE', 'state':'QUEUED'})
            manager = FileSecurityManager(store)
            class Process:
                pid = 1
                stdout = iter([f'{clean}: OK\n', f'{failed}: ERROR\n'])
                def wait(self, timeout=None): return 2
                def poll(self): return 0
            with patch('greyward_security_context.file_security.clamav_status', return_value={'status':'CURRENT','engine_version':'1','database_version':'2'}), patch('greyward_security_context.file_security.subprocess.Popen', side_effect=scanner_fixture(Process)):
                manager._run('mixed', 'FILE', {'paths':[str(clean),str(failed)],'path':str(clean)}, threading.Event())
                self.assertEqual(manager.status('mixed')['state'], 'PARTIAL')
                self.assertEqual(manager.scan_info(str(clean),owner_uid=uid)['validity'], 'VALID')
                self.assertEqual(manager.scan_info(str(failed),owner_uid=uid)['validity'], 'UNKNOWN')

    def test_scanner_detection_exit_without_actionable_path_is_not_clean(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = TelemetryStore(root / "events.sqlite3")
            store.create_file_scan({
                "operation_id": "scan-unparsed-detection",
                "mode": "FILE",
                "scope": {"path": str(root / "sample.txt")},
                "state": "QUEUED",
                "phase": "QUEUED",
                "started_at": "2026-08-31T10:00:00Z",
            })
            (root / "sample.txt").write_text("fixture")
            manager = FileSecurityManager(store)

            class Process:
                pid = 1
                stdout = iter([])

                def wait(self, timeout=None):
                    return 1

                def poll(self):
                    return 0

            with patch("greyward_security_context.file_security.clamav_status", return_value={"status": "CURRENT", "engine_version": "1", "database_version": "2"}), patch("greyward_security_context.file_security.subprocess.Popen", side_effect=scanner_fixture(Process)):
                manager._run("scan-unparsed-detection", "FILE", {"path": str(root / "sample.txt")}, threading.Event())

            result = store.get_file_scan("scan-unparsed-detection")
            self.assertEqual(result["state"], "PARTIAL")
            self.assertIn("no actionable detection", result["detail"])

    def test_private_tmp_namespace_is_rejected_before_queueing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.txt"
            source.write_text("fixture", encoding="utf-8")
            manager = FileSecurityManager(TelemetryStore(root / "events.sqlite3"))
            with patch("greyward_security_context.file_security.PRIVATE_TMP_ROOTS", (root,)), patch("greyward_security_context.file_security.clamav_status", return_value={"status": "CURRENT", "engine_version": "1"}):
                with self.assertRaisesRegex(ValueError, "not visible"):
                    manager.start("FILE", [str(source)], owner_uid=CURRENT_UID)

    def test_file_activity_projection_covers_terminal_and_remediation_events(self):
        event_types = [
            "FILE_SCAN_COMPLETED", "FILE_SCAN_CANCELLED", "FILE_SCAN_PARTIAL",
            "FILE_SCAN_FAILED", "FILE_DETECTION", "FILE_QUARANTINED",
            "FILE_RESTORED", "FILE_DELETED", "SANITIZATION_RESULT",
            "SAFE_OPEN_RESULT",
        ]
        values = [
            {"event_id": f"event-{event_type}", "event_type": event_type,
             "outcome": "SUCCESS", "occurred_at": "2026-08-31T10:00:00Z",
             "details": {"message": "recorded"}}
            for event_type in event_types
        ]
        projected = file_activity_items(values, limit=32)
        self.assertEqual({item["event_id"] for item in projected}, {f"event-{event_type}" for event_type in event_types})
        self.assertEqual({item["category"] for item in projected}, {"FILE_SECURITY"})

    @unittest.skipUnless(os.name == "posix", "Linux quarantine")
    def test_interrupted_quarantine_and_failed_restore_are_retryable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample"
            source.write_bytes(b"fixture")
            store = TelemetryStore(root / "db")
            store.upsert_file_detection({"detection_id":"det-test", "operation_id":"scan",
                "original_path":str(source), "file_ref":_file_ref(str(source)), "file_hash":_hash_file(source)[1], "state":"DETECTED"})
            def restart():
                manager = FileSecurityManager(store)
                manager._quarantine_root = lambda uid: root / "quarantine"
                return manager
            pending = restart().prepare_quarantine("det-test")
            self.assertEqual(restart().prepare_quarantine("det-test")["quarantine_id"], pending["quarantine_id"])
            source.unlink()
            manager = restart()
            obj = next((root / "quarantine").glob("*.object"))
            obj.write_bytes(b"wrong")
            with self.assertRaises(ValueError):
                manager.prepare_quarantine("det-test")
            obj.write_bytes(b"fixture")
            self.assertEqual(manager.prepare_quarantine("det-test")["state"], "QUARANTINED")
            self.assertEqual(manager.fail_quarantine("det-test", "late")["state"], "QUARANTINED")
            target = root / "review"
            with patch("greyward_security_context.file_security.TRANSFER_ROOT", root / "run"):
                pending = manager.prepare_restore("det-test", str(target))
                with self.assertRaises(ValueError):
                    manager.delete_detection("det-test")
                manager.fail_restore("det-test", "disk full")
                self.assertFalse(Path(pending["transfer_path"]).exists())
                abandoned = manager.prepare_restore("det-test", str(target))
                with patch("greyward_security_context.file_security.time.monotonic", return_value=abandoned["expires"]+1):
                    manager.cleanup_transfers()
                self.assertFalse(Path(abandoned["transfer_path"]).exists())
                staged = manager.prepare_restore("det-test", str(target))
                target.write_bytes(Path(staged["transfer_path"]).read_bytes())
                manager.complete_restore("det-test", str(target))
                with self.assertRaises(ValueError):
                    manager.fail_restore("det-test", "late")
                with patch.object(store, "begin_file_delete", side_effect=OSError("disk full")):
                    with self.assertRaises(OSError):
                        manager.delete_detection("det-test")
                self.assertTrue(obj.is_file())
                with patch.object(store, "upsert_file_detection", side_effect=OSError("power failure")):
                    with self.assertRaises(OSError):
                        manager.delete_detection("det-test")
                self.assertFalse(obj.exists())
                self.assertEqual(store.get_file_detection("det-test")["state"], "DELETE_PENDING")
                manager = restart()
                for _ in range(2):
                    self.assertEqual(manager.delete_detection("det-test")["state"], "DELETED")
                self.assertEqual(target.read_bytes(), b"fixture")

    def test_quarantine_restore_and_delete_are_explicit_and_collision_safe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.txt"
            source.write_text("fixture", encoding="utf-8")
            store = TelemetryStore(root / "events.sqlite3")
            manager = FileSecurityManager(store)
            # Keep the fake quarantine root independent of the real owner UID
            # so the unit fixture exercises the workflow without depending on
            # the production /var/lib/greyward/quarantine layout.
            manager._quarantine_root = lambda owner_uid: root / "quarantine"
            detection = store.upsert_file_detection({
                "detection_id": "det-action",
                "operation_id": "scan-action",
                "original_path": str(source),
                "file_ref": _file_ref(str(source)),
                "detection_name": "Test.Signature",
                "file_hash": None,
                "state": "DETECTED",
            })
            with self.assertRaisesRegex(ValueError, "evidence"):
                manager.quarantine_detection(detection["detection_id"])
            store.upsert_file_detection({**detection, "file_hash": _hash_file(source)[1]})
            quarantined = manager.quarantine_detection(detection["detection_id"])
            self.assertEqual(quarantined["state"], "QUARANTINED")
            self.assertFalse(source.exists())
            staging = root / "review" / "restored.txt"
            staging.parent.mkdir()
            staging.write_text("existing", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                manager.prepare_restore(detection["detection_id"], str(staging))
            staging.unlink()
            with patch("greyward_security_context.file_security.TRANSFER_ROOT", root / "run"):
                pending = manager.prepare_restore(detection["detection_id"], str(staging))
                staging.write_bytes(Path(pending["transfer_path"]).read_bytes())
                restored = manager.complete_restore(detection["detection_id"], str(staging))
            self.assertEqual(restored["state"], "RESTORED")
            self.assertEqual(restored["restore_staging_path"], str(staging))
            self.assertEqual(
                store.get_file_detection(detection["detection_id"])["restore_staging_path"],
                str(staging),
            )
            store.upsert_file_detection({**restored, "state": "QUARANTINED"})
            deleted = manager.delete_detection(detection["detection_id"])
            self.assertEqual(deleted["state"], "DELETED")


if __name__ == "__main__":
    unittest.main()
