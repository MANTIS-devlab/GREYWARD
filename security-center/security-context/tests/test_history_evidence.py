from datetime import datetime, timezone
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
import unittest

from greyward_security_context.history_evidence import normalize_record, query


def runtime_check_module():
    path = Path(__file__).resolve().parents[1] / "bin" / "greyward-runtime-boundary-check"
    spec = spec_from_loader("runtime_boundary_check", SourceFileLoader("runtime_boundary_check", str(path)))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def scan_record(**fields):
    return {
        "_UID": 0,
        "_SYSTEMD_UNIT": "greyward-clamav-scan.service",
        "_BOOT_ID": "47bbae52-d84f-4e51-9b28-157c17a15ac6",
        "__REALTIME_TIMESTAMP": datetime.now(timezone.utc),
        "GREYWARD_EVIDENCE": "1",
        "GREYWARD_OWNER_UID": "1000",
        "GREYWARD_EVIDENCE_ID": "scan-123",
        "GREYWARD_EVIDENCE_TYPE": "FILE_SCAN_COMPLETED",
        **fields,
    }


class JournalFixture:
    def __init__(self, rows):
        self.rows = iter(rows)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def add_match(self, **_):
        pass

    def seek_tail(self):
        pass

    def get_previous(self):
        return next(self.rows, None)


class HistoryEvidenceTests(unittest.TestCase):
    def test_running_observer_needs_readonly_sensor_subtree(self):
        import tempfile
        check = runtime_check_module()
        state = dict(type="greyward_intelligence_t", effective=0, bounding=0, no_new_privileges=True)
        self.assertFalse(check.accepted(state, state["type"], 0))
        template = "10 1 0:25 / /var/lib/greyward/intelligence/sensor{} {},nodev - btrfs /dev/test rw\n"
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            ro = template.format("", "ro")
            for text, expected in ((ro, True), ("", False), (template.format("", "rw"), False),
                                   (ro + template.format("/subdir","rw"), False),
                                   (template.format("-copy","ro"), False)):
                (directory / "mountinfo").write_text(text)
                state["read_only_sensor"] = check.sensor_export_read_only(directory)
                self.assertEqual(check.accepted(state, state["type"], 0), expected)

    def test_only_trusted_unit_and_matching_owner_are_promoted(self):
        rows = [
            scan_record(_UID=1000),
            scan_record(_SYSTEMD_UNIT="unrelated.service"),
            scan_record(GREYWARD_OWNER_UID="1001"),
            scan_record(GREYWARD_EVIDENCE_TYPE="arbitrary"),
            scan_record(),
        ]
        for row in rows[:-1]:
            self.assertIsNone(normalize_record(row, 1000))
        result = query(1000, {"ids": ["scan-123"]}, open_journal=lambda: JournalFixture(rows))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["outcome"], "COMPLETED")
        self.assertEqual(result[0]["provenance"]["state"], "JOURNAL_BACKED")

    def test_unmatched_identifier_and_invalid_input_do_not_return_evidence(self):
        self.assertEqual(query(1000, {"ids": ["missing"]}, open_journal=lambda: JournalFixture([scan_record()])), [])
        with self.assertRaises(ValueError):
            query(1000, {"ids": ["scan-123\n_UID=0"]}, open_journal=lambda: JournalFixture([]))

    def test_running_domain_privileges_are_checked(self):
        accepted = runtime_check_module().accepted
        history = {"type":"greyward_history_t", "effective":0, "bounding":0, "no_new_privileges":True}
        self.assertTrue(accepted(history, "greyward_history_t", 0))
        for change in ({"type":"unconfined_service_t"}, {"effective":1}, {"bounding":4}):
            self.assertFalse(accepted({**history, **change}, "greyward_history_t", 0))
        working = {"type": "greyward_scan_t", "effective": 4, "bounding": 4, "no_new_privileges": True}
        self.assertTrue(accepted(working, "greyward_scan_t", 4))
        for update in ({"type": "unconfined_service_t"}, {"effective": 5}, {"bounding": 5}, {"no_new_privileges": False}):
            self.assertFalse(accepted({**working, **update}, "greyward_scan_t", 4))
