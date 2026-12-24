from pathlib import Path
import runpy
import tempfile
import unittest

share = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           'environment/image/share-rpm-payloads.py'))['share']


class MediaSharing(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.files = []
        for name in ('offline/rpm/Packages', 'rpms', 'mailcraft-repository'):
            path = self.root / name / 'sample.rpm'
            path.parent.mkdir(parents=True)
            path.write_bytes(b'ABCD')
            path.chmod(0o644)
            self.files.append(path)
        (self.root / 'offline/manifest.json').write_text('{}')

    def test_preview_equal_sizes_and_repeated_runs(self):
        first, second, other = self.files
        other.write_bytes(b'DEFG')
        self.assertEqual(share(self.root), (3, 1, 4))
        self.assertFalse(first.samefile(second))
        self.assertEqual(share(self.root, True), (3, 1, 4))
        self.assertTrue(first.samefile(second))
        self.assertEqual(other.read_bytes(), b'DEFG')
        self.assertEqual(share(self.root, True), (3, 0, 0))

    def test_incompatible_mode_or_link_aborts_before_any_change(self):
        first, second, third = self.files
        third.chmod(0o600)
        with self.assertRaises(ValueError):
            share(self.root, True)
        third.unlink()
        third.symlink_to(first)
        with self.assertRaises(ValueError):
            share(self.root, True)
        self.assertFalse(first.samefile(second))
