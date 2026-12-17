"""Component cache behavior with isolated builder and RPM query fixtures."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('components', Path(__file__).resolve().parents[1] / 'environment/image/build-components.py')
components = importlib.util.module_from_spec(spec)
spec.loader.exec_module(components)


@unittest.skipIf(sys.platform == 'win32', 'Native cache locking requires Linux')
class ComponentCacheTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.repo = self.root / 'repo'
        self.output = self.root / 'cache'
        self.inputs = self.root / 'inputs'
        directory = self.repo / 'packaging/greyward-session'
        directory.mkdir(parents=True)
        (directory / 'greyward-session.spec').write_text('Name: greyward-session\nVersion: 1\nRelease: 1%{?dist}\n')
        self.payload = directory / 'payload'
        self.payload.write_text('original')
        self.builds = 0

    def tearDown(self):
        self.temporary.cleanup()

    def run_fixture(self, *args, **kwargs):
        if str(args[0]) == 'bash':
            self.builds += 1
            build = Path(args[-1]); build.mkdir(parents=True)
            (build / 'greyward-session.rpm').write_bytes(b'fixed-rpm-fixture')
        return SimpleNamespace(stdout='greyward-session-1-1.noarch\n')

    def invoke(self):
        with patch.object(components, 'REPO', self.repo), patch.object(components, 'run', self.run_fixture), patch.object(sys, 'argv', ['components', '--output', str(self.output), '--dms-inputs', str(self.inputs), '--only', 'session']):
            components.main()

    def test_checkout_under_target_still_tracks_sources(self):
        new = self.root / "target" / "repo"
        new.parent.mkdir()
        relative = self.payload.relative_to(self.repo)
        self.repo.rename(new)
        self.repo = new
        self.invoke()
        (new / relative).write_text("changed")
        with self.assertRaisesRegex(SystemExit, "Increment package revision"):
            self.invoke()

    def test_interrupted_build_is_preserved_but_never_reused(self):
        self.invoke()
        receipt = next(self.output.rglob("receipt.json"))
        receipt.unlink()
        (receipt.parent / "unfinished").write_text("checkpoint")
        self.invoke()
        self.assertEqual(self.builds, 2)
        self.assertTrue(receipt.is_file())
        self.assertFalse((receipt.parent / "unfinished").exists())
        self.assertEqual(next(self.output.rglob("unfinished")).read_text(), "checkpoint")

    def test_unmeasured_package_and_wrong_receipt_are_rejected(self):
        self.invoke()
        receipt = next(self.output.rglob("receipt.json"))
        extra = receipt.parent / "unexpected.rpm"
        extra.write_bytes(b"unexpected")
        with self.assertRaisesRegex(SystemExit, "Corrupt cached component"):
            self.invoke()
        extra.unlink()
        data = json.loads(receipt.read_text())
        data["packages"] = {}
        receipt.write_text(json.dumps(data))
        with self.assertRaisesRegex(SystemExit, "Corrupt cached component"):
            self.invoke()

    def test_interrupted_publication_preserves_selection(self):
        self.invoke()
        path = self.output / "selected-components.json"
        original = path.read_bytes()
        with patch.object(components.os, "replace", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                self.invoke()
        self.assertEqual(path.read_bytes(), original)
        self.invoke()
        self.assertTrue(json.loads(path.read_text())["session"]["reused"])

    def test_changed_input_during_build_does_not_publish(self):
        original = self.run_fixture
        def drift(*args, **kwargs):
            result = original(*args, **kwargs)
            if args[0] == "bash":
                self.payload.write_text("changed during build")
            return result
        self.run_fixture = drift
        with self.assertRaisesRegex(SystemExit, "inputs changed during build"):
            self.invoke()
        self.assertFalse(list(self.output.rglob("receipt.json")))
        self.assertFalse((self.output / "selected-components.json").exists())

    def test_warm_run_reuses_exact_verified_bytes(self):
        self.invoke(); self.invoke()
        self.assertEqual(self.builds, 1)
        receipt = json.loads((self.output / 'selected-components.json').read_text())['session']
        self.assertTrue(receipt['reused'])
        self.assertEqual(list(receipt['packages'].values()), ['greyward-session-1-1.noarch\n'])

    def test_corrupt_cached_rpm_fails_instead_of_reusing(self):
        self.invoke()
        next(self.output.rglob('*.rpm')).write_bytes(b'tampered')
        with self.assertRaisesRegex(SystemExit, 'Corrupt cached component'):
            self.invoke()
        self.assertEqual(self.builds, 1)

    def test_changed_source_requires_new_identity(self):
        self.invoke(); self.payload.write_text('changed')
        with self.assertRaisesRegex(SystemExit, 'Increment package revision'):
            self.invoke()
        self.assertEqual(self.builds, 1)



class ComponentBuildCommandTests(unittest.TestCase):
    def test_root_security_build_drops_to_the_selected_unprivileged_account(self):
        repo = Path('test-repo')
        output = Path('component-cache')
        command = components.security_build_command(
            repo, repo/'security-center', output/'security/rpms',
            'builder', output.parent/'cargo-target', output.parent/'rpmbuild-work',
        )
        self.assertEqual(command[:5], ['runuser', '-u', 'builder', '--', 'env'])
        self.assertIn(f'GREYWARD_SECURITY_CENTER_SOURCE={repo / "security-center"}', command)
        self.assertIn(f'GREYWARD_SECURITY_CENTER_OUTPUT={output / "security" / "rpms"}', command)
        self.assertEqual(command[-2:], ['bash', repo/'environment/development/build-security-center.sh'])
