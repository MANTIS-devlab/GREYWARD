"""Regression cases for checked firmware, rule visibility, and safe copies."""
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from greyward_security_context import firmware_update
from greyward_security_context.control_plane import default_policy
from greyward_security_context.network_rule_transactions import RuleManager
from greyward_security_context.network_rules import PolicyError, PolicyStore
from greyward_security_context.provenance import sanitize_copy
from greyward_security_context.safe_open import SafeOpenError


class PackagedProtocolTests(unittest.TestCase):
    def test_opensnitch_bindings_import_under_default_protobuf_runtime(self):
        env = os.environ.copy()
        env.pop("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", None)
        subprocess.run(
            [sys.executable, "-c",
             "from greyward_security_context.proto.v1_8_0 import ui_pb2; "
             "value = ui_pb2.Connection(protocol='tcp', dst_port=443); "
             "assert ui_pb2.Connection.FromString(value.SerializeToString()) == value"],
            env=env, check=True, timeout=10,
        )


class FirmwareTests(unittest.TestCase):
    def setUp(self):
        names = ("UPDATABLE", "NEEDS_BOOTLOADER", "INSTALL_ALL_RELEASES", "WILDCARD_INSTALL", "AFFECTS_FDE",
                 "NEEDS_REBOOT", "NEEDS_SHUTDOWN", "REQUIRE_AC")
        flags = SimpleNamespace(**{key: key for key in names})
        self.api = SimpleNamespace(
            DeviceFlags=flags,
            ReleaseFlags=SimpleNamespace(TRUSTED_METADATA="trusted", IS_ALTERNATE_BRANCH="alternate",
                                         BLOCKED_APPROVAL="blocked"),
            InstallFlags=SimpleNamespace(NONE=0), ClientDownloadFlags=SimpleNamespace(NONE=0),
        )
        self.device = Mock()
        self.device.has_flag.side_effect = lambda flag: flag in {"UPDATABLE", "REQUIRE_AC"}
        self.device.get_id.return_value = "device-one"
        self.device.get_name.return_value = "Mock device"
        self.device.get_version.return_value = "1"
        self.release = Mock()
        self.release.get_checksums.return_value = ["a" * 64]
        self.release.get_version.return_value = "2"
        self.release.get_remote_id.return_value = "remote"
        self.release.get_branch.return_value = None
        self.release.get_id.return_value = "release"
        self.release.has_flag.side_effect = lambda flag: flag == "trusted"
        self.client = Mock()
        self.client.get_devices.return_value = [self.device]
        self.client.get_upgrades.return_value = [self.release]
        self.provider = self.api, SimpleNamespace(Error=RuntimeError), self.client

    def test_only_the_reviewed_release_is_installed(self):
        entry, *_ = next(firmware_update.offers(*self.provider))
        self.assertEqual((entry["current_version"], entry["target_version"]), ("1", "2"))
        self.assertTrue(entry["ac_power"])
        firmware_update.install(entry["id"], self.provider)
        self.client.install_release.assert_called_once_with(self.device, self.release, 0, 0)

    def test_changed_release_digest_requires_new_review(self):
        entry, *_ = next(firmware_update.offers(*self.provider))
        self.release.get_checksums.return_value = ["b" * 64]
        with self.assertRaisesRegex(RuntimeError, "offer changed"):
            firmware_update.install(entry["id"], self.provider)
        self.client.install_release.assert_not_called()

    def test_expired_review_and_cancelled_authorization_never_apply(self):
        from greyward_security_context import update_center_bus as bus
        subject = object.__new__(bus.UpdateCenter)
        subject.bus = Mock()
        subject.bus.get_unix_user.return_value = bus.os.getuid()
        subject.firmware_reviews = {(bus.os.getuid(), "a" * 64): -1}
        with patch.object(bus, "transaction_copy", return_value={"phase": "IDLE"}), \
             patch.object(bus.threading, "Thread") as thread:
            self.assertIn("Review", json.loads(subject.ApplyFirmwareUpdate("a" * 64, ":1.1"))["error"])
        thread.assert_not_called()
        with patch.object(bus, "run_privileged_action", side_effect=bus.AuthorizationCancelled("Authorization cancelled.")), \
             patch.object(bus, "set_transaction") as state, patch.object(bus, "request_snapshot_refresh"):
            bus.firmware_worker("a" * 64)
        self.assertEqual(state.call_args.kwargs["phase"], "CANCELLED")


class PolicyRecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "policy.json"
        self.path.write_text(json.dumps(default_policy()))
        self.store = PolicyStore(self.path)
        self.rev = self.store.read()["revision"]

    def test_seed_then_read_valid_recovery_copy_after_corruption(self):
        self.store.seed_recovery()
        self.path.write_bytes(b"corrupt")
        cold = PolicyStore(self.path)
        self.assertEqual(cold.read()["revision"], self.rev)
        self.assertIsNotNone(cold.error)

    def test_directory_sync_errors_preserve_the_visible_commit_boundary(self):
        for fault in (1, 2, 3):
            with self.subTest(fault=fault):
                baseline = PolicyStore(self.path).read()
                store = PolicyStore(self.path)
                sync = store._sync_directory
                count = 0

                def fail_at_boundary():
                    nonlocal count
                    count += 1
                    if count == fault:
                        raise OSError("directory sync failed")
                    sync()

                with store.locked() as previous, patch.object(store, "_sync_directory", side_effect=fail_at_boundary):
                    if fault == 1:
                        with self.assertRaises(OSError):
                            store.write(previous, previous["revision"])
                    else:
                        result = store.write(previous, previous["revision"])
                        self.assertEqual(result["revision"], previous["revision"] + 1)
                        self.assertIsNotNone(store.backup_error)
                visible = PolicyStore(self.path).read()["revision"]
                self.assertEqual(visible, baseline["revision"] + int(fault != 1))

    def test_revocation_survives_lost_backup_and_stale_reader(self):
        reader = PolicyStore(self.path)
        self.assertEqual(reader.read()['default_action'], 'allow')
        self.store.seed_recovery()
        write = self.store._replace
        def fail_final(path, data):
            if path != self.path and data:
                raise OSError('injected final replacement failure')
            write(path, data)
        with self.store.locked() as policy, patch.object(self.store, '_replace', side_effect=fail_final):
            policy['default_action'] = 'deny'
            saved = self.store.write(policy, policy['revision'])
        self.assertTrue(self.store.backup_error)
        raw = self.path.read_bytes()
        self.path.write_bytes(b'{}')
        for store in [reader, self.store, PolicyStore(self.path)]:
            with self.assertRaises(ValueError):
                store.read()
        self.path.write_bytes(raw)
        self.assertTrue(self.store.seed_recovery())
        self.assertFalse(self.store.backup_error)
        self.path.write_bytes(b'broken')
        self.assertEqual(reader.read(), saved)
        with self.assertRaises(ValueError):
            reader.write(saved, saved['revision'])

    def test_copy_readback_must_match(self):
        def damage(path, data):
            path.write_bytes(data.replace(b'allow', b'deny'))
        with patch.object(self.store, '_replace', side_effect=damage):
            self.assertFalse(self.store.seed_recovery())
        self.assertTrue(self.store.backup_error)
        self.assertTrue(self.store.seed_recovery())
        self.assertFalse(self.store.backup_error)

    def test_two_writers_can_never_commit_the_same_expected_revision(self):
        statuses = []
        start = threading.Barrier(2, timeout=3)

        def writer():
            store = PolicyStore(self.path)
            start.wait()
            with store.locked() as previous:
                try:
                    store.write(previous, self.rev)
                except PolicyError:
                    statuses.append("stale")
                else:
                    statuses.append("saved")

        workers = [threading.Thread(target=writer) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=5)
        self.assertCountEqual(statuses, ["saved", "stale"])
        self.assertEqual(PolicyStore(self.path).read()["revision"], self.rev + 1)

    def test_details_are_filtered_before_search_and_paging(self):
        rules = [
            {"id": "test-a", "uid": 1001, "provider": "application", "enabled": False, "name": "Alice"},
            {"id": "test-b", "uid": 1002, "provider": "application", "enabled": True, "name": "Bob"},
            {"id": "test-system", "uid": None, "provider": "application", "enabled": True, "name": "Shared"},
        ]
        manager = RuleManager(SimpleNamespace(read=lambda: {"revision": self.rev, "rules": rules},
                                              error=None, backup_error=None), None, None)
        for uid, expected in ((1001, "test-a"), (1002, "test-b")):
            result = manager.listing(uid, {}, can_view_all=False)
            self.assertEqual([rule["id"] for rule in result["rules"]], [expected])
            self.assertEqual(result["total"], 1)
            self.assertFalse(result["capabilities"]["edit"])
        self.assertEqual(manager.listing(0, {}, can_view_all=True)["total"], 3)
        self.assertEqual(manager.listing(1001, {"search": "Bob"}, can_view_all=False)["total"], 0)


class SanitizationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def copy(self, path):
        return Path(sanitize_copy(str(path), [self.root])["output"])

    def test_oversized_and_malformed_inputs_leave_no_output(self):
        big = self.root / "large.png"
        with big.open("wb") as stream:
            stream.truncate(32 * 1024**2 + 1)
        broken = self.root / "broken.pdf"
        broken.write_bytes(b"invalid")
        for path in (big, broken):
            with self.assertRaises(SafeOpenError):
                self.copy(path)
        self.assertCountEqual(self.root.iterdir(), [big, broken])

    def test_publish_does_not_overwrite_existing_copy(self):
        source = self.root / "notes.txt"
        source.write_text("source")
        existing = self.root / "notes (sanitized).txt"
        existing.write_text("previous")
        self.assertEqual(self.copy(source).name, "notes (sanitized 1).txt")
        self.assertEqual(existing.read_text(), "previous")

    def test_pdf_metadata_is_absent_and_original_is_retained(self):
        try:
            import pikepdf
        except ModuleNotFoundError:
            self.skipTest("Requires packaged pikepdf")
        source = self.root / "report.pdf"
        marker = "greyward-file-test-private-author"
        pdf = pikepdf.Pdf.new()
        pdf.add_blank_page()
        with pdf.open_metadata(set_pikepdf_as_editor=False) as metadata:
            metadata["dc:description"] = marker
        pdf.docinfo["/Author"] = marker
        pdf.save(source)
        original = source.read_bytes()
        result = self.copy(source)
        with pikepdf.open(result) as checked:
            self.assertNotIn("/Info", checked.trailer)
            self.assertNotIn("/Metadata", checked.Root)
            self.assertEqual(len(checked.pages), 1)
        self.assertNotIn(marker.encode(), result.read_bytes())
        self.assertEqual(source.read_bytes(), original)

        encrypted = self.root / "encrypted.pdf"
        pdf.save(encrypted, encryption=pikepdf.Encryption(owner="fixture", user=""))
        with self.assertRaises(SafeOpenError):
            self.copy(encrypted)
        signed = self.root / "signed.pdf"
        entry = pdf.make_indirect(pikepdf.Dictionary(Type=pikepdf.Name("/Sig"), ByteRange=[0, 1, 2, 3]))
        pdf.Root.AcroForm = pikepdf.Dictionary(Fields=[pikepdf.Dictionary(FT=pikepdf.Name("/Sig"), V=entry)])
        pdf.save(signed)
        with self.assertRaises(SafeOpenError):
            self.copy(signed)

    def test_image_orientation_transparency_and_metadata_removal(self):
        try:
            from PIL import Image, PngImagePlugin
        except ModuleNotFoundError:
            self.skipTest("Requires packaged Pillow")
        source = self.root / "photo.png"
        image = Image.new("RGBA", (8, 3), (0, 50, 0, 100))
        exif = Image.Exif()
        exif[274] = 6
        metadata = PngImagePlugin.PngInfo()
        metadata.add_text("author", "fixture")
        image.save(source, exif=exif, pnginfo=metadata)
        with Image.open(self.copy(source)) as checked:
            self.assertEqual(checked.size, (3, 8))
            self.assertEqual(checked.getpixel((0, 0))[3], 100)
            self.assertNotIn("author", checked.info)
            self.assertFalse(checked.getexif())
