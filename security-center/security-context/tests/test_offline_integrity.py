"""Private DNF fixtures. Real signatures and cleanup are checked in the VM."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess

from greyward_security_context import offline_integrity as guard


class ReplayTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        base = Path(folder.name)
        offline, packages = base / 'offline', base / 'packages'
        offline.mkdir()
        packages.mkdir()
        self.marker = base / 'system-update'
        self.marker.symlink_to(offline)
        self.package = packages / 'sample.rpm'
        self.package.write_bytes(b'fixture')
        self.state = offline / 'offline-transaction-state.toml'
        self.state.write_text('[offline-transaction-state]\nstate_version=2\nstatus="download-complete"\n'
                              'cmd_line="dnf5 upgrade --offline --comment=greyward-operation-dnf5-14"\n')
        self.plan = offline / 'transaction.json'
        self.plan.write_text(guard.json.dumps({'version':'1.0', 'rpms':[
            {'action':'Upgrade', 'package_path':str(self.package)}, {'action':'Replaced'}]}))
        self.enterContext(patch.multiple(guard, DIRECTORY=offline, PACKAGES=packages))
        if getattr(os, 'getuid', lambda: 1)() != 0:
            self.enterContext(patch.object(guard, 'trusted', side_effect=lambda path, **kw: path.lstat()))
        self.verify = self.enterContext(patch.object(guard.subprocess, 'run'))

    @unittest.skipUnless(getattr(os, 'getuid', lambda: 1)() == 0, 'isolated ownership check')
    def test_arming_requires_exclusive_durable_ready_plan(self):
        from greyward_security_context import update_center
        alt = self.marker.with_name('etc-system-update')
        self.enterContext(patch.object(update_center, 'ALTERNATE_MARKER', alt))
        guard.prepare('dnf5-14')
        with self.assertRaises(ValueError):
            guard.confirm_schedule('dnf5-14', self.marker)
        with self.assertRaises(ValueError):
            guard.verify_boot(self.marker)
        self.state.write_text(self.state.read_text().replace('download-complete','ready'))
        self.assertTrue(guard.confirm_schedule('dnf5-14', self.marker))
        alt.symlink_to('other-updater')
        with self.assertRaises(ValueError):
            guard.verify_boot(self.marker, alt)
        with self.assertRaises(ValueError):
            guard.confirm_schedule('dnf5-14', self.marker)
        alt.unlink()
        with self.assertRaises(ValueError):
            guard.confirm_schedule('dnf5-15', self.marker)
        with patch.object(guard.os, 'fsync', side_effect=OSError('disk error')):
            with self.assertRaises(OSError):
                guard.confirm_schedule('dnf5-14', self.marker)
        with patch.object(guard.os, 'fsync', side_effect=lambda fd:self.marker.unlink(missing_ok=True)):
            with self.assertRaises(ValueError):
                guard.confirm_schedule('dnf5-14', self.marker)
        self.assertFalse(self.marker.is_symlink())

    def test_only_status_transition_is_expected(self):
        guard.prepare('dnf5-14')
        self.state.write_text(self.state.read_text().replace('download-complete','ready'))
        guard.verify_boot(self.marker)
        self.assertEqual(self.verify.call_count, 2)
        self.package.write_bytes(b'another signed build')
        with self.assertRaises(ValueError):
            guard.verify_boot(self.marker)
        self.package.write_bytes(b'fixture')
        self.plan.write_text(self.plan.read_text()+' ')
        with self.assertRaises(ValueError):
            guard.verify_boot(self.marker)

    def test_missing_proof_wrong_operation_and_untrusted_rpm(self):
        with self.assertRaises(FileNotFoundError):
            guard.verify_boot(self.marker)
        with self.assertRaises(ValueError):
            guard.prepare('dnf5-15')
        self.verify.side_effect = subprocess.CalledProcessError(1, 'rpmkeys')
        with self.assertRaises(subprocess.CalledProcessError):
            guard.prepare('dnf5-14')
        self.assertFalse((guard.DIRECTORY / guard.RECEIPT).exists())

    def test_path_escape_and_stripped_comment(self):
        guard.prepare('dnf5-14')
        self.state.write_text(self.state.read_text().replace('greyward-operation-', ''))
        with self.assertRaises(ValueError):
            guard.verify_boot(self.marker)
        self.plan.write_text(self.plan.read_text().replace('sample.rpm', '../sample.rpm'))
        with self.assertRaises(ValueError):
            guard.measure('dnf5-14', {'state_version':2})

    @unittest.skipUnless(getattr(os, 'getuid', lambda: 1)() == 0, 'isolated ownership check')
    def test_writable_or_symlink_input(self):
        self.package.chmod(0o666)
        with self.assertRaises(ValueError):
            guard.prepare('dnf5-14')
        self.package.unlink()
        self.package.symlink_to(self.plan)
        with self.assertRaises(ValueError):
            guard.prepare('dnf5-14')
