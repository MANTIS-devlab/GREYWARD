"""Bounded GRUB success and protected DMS discovery regressions."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / 'security-center/packaging/application-security'
SPEC = importlib.util.spec_from_file_location('boot_success', SRC / 'desktop/boot_success.py')
boot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(boot)


class BootSuccess(unittest.TestCase):
    def setUp(self):
        self.seat = dict(schema='greyward.seat-admission/v1', uid=1000, session='4',
                         leader=23, scope='session-4.scope', boot='current',
                         manifest=boot.hashlib.sha256(b'desktop').hexdigest(),
                         workers=[dict(pid=44, start='11'), dict(pid=45, start='12')])
        self.ready = dict(schema='greyward.authentication-readiness/v1', pid=50,
                          polkitRegistered=True, observedAtMs=99000)
        self.login = ('User=1000\nSeat=seat0\nService=greetd\nType=wayland\nClass=user\n'
                      'Active=yes\nRemote=no\nLeader=23\nScope=session-4.scope\n')

    def check(self, workers=True):
        seat = json.dumps(self.seat).encode()
        with (patch.object(boot, 'read_file', side_effect=[
                seat, b'desktop', json.dumps(self.ready).encode(), seat]),
              patch.object(boot.Path, 'read_text', return_value='current'),
              patch.object(boot.subprocess, 'check_output', return_value=self.login),
              patch.object(boot.time, 'time', return_value=100),
              patch.object(boot, 'worker', return_value=workers)):
            return boot.eligible(Path('seat-1000.json'))

    def test_requires_matching_live_session(self):
        self.assertTrue(self.check())
        self.assertFalse(self.check(workers=False))
        self.login = self.login.replace('Remote=no', 'Remote=yes')
        self.assertFalse(self.check())

    def test_old_boot_and_wrong_manifest(self):
        self.seat['boot'] = 'stale'
        self.assertFalse(self.check())
        self.seat.update(boot='current', manifest='unknown')
        self.assertFalse(self.check())

    def test_requires_fresh_authentication(self):
        self.ready.update(observedAtMs=101000)
        self.assertFalse(self.check())
        self.ready.update(observedAtMs=50000)
        self.assertFalse(self.check())
        self.ready.update(observedAtMs=99000, polkitRegistered=False)
        self.assertFalse(self.check())

    def test_no_write_without_eligible_session(self):
        with (patch.object(boot.Path, 'exists', return_value=False),
              patch.object(boot.Path, 'read_text', return_value='1'),
              patch.object(boot.Path, 'glob', return_value=[Path('seat-1000.json')]),
              patch.object(boot, 'eligible', return_value=False),
              patch.object(boot.subprocess, 'run') as command):
            self.assertEqual(boot.condition(), 1)
            command.assert_not_called()

    def test_confirmed_boot_stops_retry_without_retaining_a_process(self):
        unit = (SRC / "greyward-boot-success.service").read_text()
        self.assertIn("RemainAfterExit=yes", unit)
        self.assertIn("ExecCondition=/usr/bin/python3 -I -B", unit)
        self.assertIn(f"ExecStart=/usr/bin/test -f {boot.DONE}", unit)
        with (patch.object(boot.Path, "exists", side_effect=[False, True]),
              patch.object(boot.Path, "read_text", return_value="1"),
              patch.object(boot.Path, "glob", return_value=[Path("seat-1000.json")]),
              patch.object(boot, "eligible", return_value=True),
              patch.object(boot.subprocess, "run") as call,
              patch.object(boot.subprocess, "check_output", return_value="boot_success=1\n"),
              patch.object(boot.Path, "touch") as mark):
            self.assertEqual(boot.condition(), 0)
            self.assertEqual(boot.condition(), 0)
            call.assert_called_once()
            mark.assert_called_once()

    def test_bad_readback_cannot_count_as_success_or_waiting(self):
        with (patch.object(boot.Path, "exists", return_value=False),
              patch.object(boot.Path, "read_text", return_value="1"),
              patch.object(boot.Path, "glob", return_value=[Path("seat-1000.json")]),
              patch.object(boot, "eligible", return_value=True),
              patch.object(boot.subprocess, "run"),
              patch.object(boot.subprocess, "check_output", return_value="boot_success=0\n"),
              patch.object(boot.traceback, "print_exc") as diagnostic,
              patch.object(boot.Path, "touch") as mark):
            self.assertEqual(boot.condition(), 255)
            diagnostic.assert_called_once()
            mark.assert_not_called()

    def test_dms_discovery_scope(self):
        script = (SRC / 'desktop/authentication.py').read_text()
        self.assertIn("backend_env = dict(os.environ, PATH=str(BASE / 'bin'))", script)
        self.assertIn("str(BASE / 'shell')], env=backend_env", script)
        self.assertNotIn("os.environ['PATH'] =", script)

    def test_lock_checks_only_greeter_metadata(self):
        path = SRC.parents[2] / 'packaging/greyward-enrollment/runtime-boundary.cil'
        policy = path.read_text().splitlines()
        self.assertEqual({line for line in policy if line.startswith('(allow greyward_workflows_t xdm')}, {
            '(allow greyward_workflows_t xdm_exec_t (file (getattr)))',
            '(allow greyward_workflows_t xdm_t (process (getattr)))',
        })
        self.assertIn('(neverallow greyward_workflows_t domain (process (ptrace)))', policy)
