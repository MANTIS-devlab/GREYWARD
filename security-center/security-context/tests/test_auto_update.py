import unittest
import os
if os.name == "posix":
    import fcntl
import json
import runpy
import subprocess
import tempfile
from unittest.mock import patch
from pathlib import Path

# Load the test tree before the installed entrypoint prepends its fixed
# production path. Running this file alone must exercise the candidate.
from greyward_security_context import update_center as _candidate_update_center


ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = ROOT / "security-center" / "security-context" / "bin" / "greyward-auto-update"
SERVICE_PATH = ROOT / "security-center" / "security-context" / "systemd" / "greyward-auto-update.service"
TIMER_PATH = ROOT / "security-center" / "security-context" / "systemd" / "greyward-auto-update.timer"


class AutomaticUpdateContractTests(unittest.TestCase):
    def test_script_uses_fixed_check_apply_and_notification_paths(self):
        source = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertIn('[DNF, "--assumeyes", "check-upgrade", "--json", *options]', source)
        self.assertIn('[UPDATE_HELPER, "apply", "--operation-id", operation_id, "--system"]', source)
        self.assertIn("notify(\"System update ready\"", source)
        self.assertNotIn("pkexec", source)
        self.assertNotIn("shell=True", source)
        self.assertNotIn("os.system", source)

    def test_service_is_root_only_and_hardened(self):
        source = SERVICE_PATH.read_text(encoding="utf-8")
        for required in (
            "User=root",
            "Group=root",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "ProtectHome=read-only",
            "RestrictSUIDSGID=yes",
        ):
            self.assertIn(required, source)

    def test_live_timer_upgrade_only_rearms_enabled_elapsed_units(self):
        spec = (ROOT / 'security-center/packaging/greyward-security-context.spec').read_text()
        action = spec.split('%posttrans', 1)[1].split('%files', 1)[0]
        self.assertIn('is-enabled --quiet "$timer"', action)
        self.assertIn('-p SubState --value)" = elapsed', action)
        self.assertIn('try-restart "$timer"', action)
        self.assertNotIn('greyward-auto-update.service', action)

    def test_timer_runs_every_two_days_and_catches_missed_wakeups(self):
        source = TIMER_PATH.read_text(encoding="utf-8")
        self.assertIn("OnCalendar=*-*-01/2 10:00:00", source)
        self.assertIn("Persistent=true", source)
        self.assertIn("RandomizedDelaySec=30min", source)


@unittest.skipUnless(os.name == "posix", "Linux updater lock")
class HandoffTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lock = Path(tmp.name) / "timer.lock"
        self.link = Path(tmp.name) / "system-update"
        self.main = runpy.run_path(str(SCRIPT_PATH))["main"]
        self.identity = [1, 2, 3, 4, 5, 6]
        self.enterContext(patch("os.geteuid", return_value=0))
        self.enterContext(patch.dict(self.main.__globals__, LOCK=self.lock, SYSTEM_UPDATE=self.link,
                                    run=self.run_provider, compatibility_plan=lambda: [object()], dnf_options=lambda: ["--exclude=labwc"], notify=lambda *_: None,
                                    offline_marker_identity=lambda *_: self.identity if self.link.is_symlink() else None))

    def run_provider(self, argv, timeout):
        with self.lock.open("a") as worker:
            if "check-upgrade" in argv:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(worker, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertIn("--exclude=labwc", argv)
                return subprocess.CompletedProcess(argv, 100, '{"upgrades":[{"name":"expat"}]}')
            self.assertEqual(argv[-1], "--system")
            fcntl.flock(worker, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.link.symlink_to("offline")
            event = {"greyward_update_event": "complete", "restart_marker": self.identity}
            return subprocess.CompletedProcess(argv, 0, json.dumps(event), "")

    def test_rejects_malformed_and_empty_candidates(self):
        for payload in ("not json", "{}", '{"upgrades":[]}'):
            with patch.dict(self.main.__globals__, run=lambda *_: subprocess.CompletedProcess([],100,payload)):
                self.assertEqual(self.main(), 1)

    def test_busy_worker_defers_and_bad_policy_stops_before_dnf(self):
        with patch.dict(self.main.__globals__, run=lambda *_: self.fail("unexpected check")):
            with self.lock.open("a") as worker:
                fcntl.flock(worker, fcntl.LOCK_EX)
                self.assertEqual(self.main(), 0)
            def invalid():
                raise ValueError("unverified")
            with patch.dict(self.main.__globals__, dnf_options=invalid):
                self.assertEqual(self.main(), 1)

    def test_transient_failure_retries_once_and_rechecks_ownership(self):
        def offline(*_):
            return subprocess.CompletedProcess([], 1, "", "Curl error (6): offline")
        with patch.dict(self.main.__globals__, run=offline):
            self.assertEqual(self.main(), 75)
            self.assertEqual(self.main(), 1)
            self.assertEqual(self.main(), 75)
            self.link.touch()
            with patch.dict(self.main.__globals__, run=lambda *_: self.fail("unexpected retry")):
                self.assertEqual(self.main(), 1)
        self.link.unlink()
        with patch.dict(self.main.__globals__, run=lambda *_: subprocess.CompletedProcess([], 75, "", "bad signature")):
            self.assertEqual(self.main(), 1)

    def test_check_timeout_defers_once_without_holding_the_update_lock(self):
        def slow(cmd, timeout):
            self.assertEqual(timeout, 120)
            raise subprocess.TimeoutExpired(cmd, timeout)
        with patch.dict(self.main.__globals__, run=slow):
            self.assertEqual(self.main(), 75)
            self.assertEqual(self.main(), 1)
        self.assertFalse(self.link.is_symlink())

    def test_only_held_candidates_do_not_schedule_or_claim_an_update(self):
        with patch.dict(self.main.__globals__, compatibility_plan=lambda: []):
            self.assertEqual(self.main(), 0)
        self.assertFalse(self.link.is_symlink())

    def test_zero_exit_with_json_upgrades_still_schedules(self):
        def json_mode(argv, timeout):
            result = self.run_provider(argv, timeout)
            result.returncode = 0
            return result
        with patch.dict(self.main.__globals__, run=json_mode):
            self.assertEqual(self.main(), 0)
            self.assertTrue(self.link.is_symlink())

    def test_zero_exit_accepts_only_known_empty_forms(self):
        for payload, expected in [('{"upgrades":[]}', 0), ('{}', 0), ('{"unknown":[]}', 1), ('{"upgrades":[{}]}', 1), ('not json', 1)]:
            with patch.dict(self.main.__globals__, run=lambda *_: subprocess.CompletedProcess([],0,payload)):
                self.assertEqual(self.main(), expected)

    def test_worker_can_reacquire_real_lock(self):
        self.assertEqual(self.main(), 0)

    def test_changed_marker_is_not_success(self):
        with patch.dict(self.main.__globals__, offline_marker_identity=lambda *_: [9]*6):
            self.assertEqual(self.main(), 1)

    def test_foreign_marker_blocks_check(self):
        self.link.touch()
        with patch.dict(self.main.__globals__, run=lambda *_: self.fail("unexpected update")):
            self.assertEqual(self.main(), 1)


if __name__ == "__main__":
    unittest.main()
