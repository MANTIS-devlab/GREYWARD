"""Exercise the installed-account helper in an isolated Linux test root."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

PROVISION = (Path(__file__).resolve().parents[1] / "environment/production/provision.sh").read_text(
    encoding="utf-8"
)
HELPER = PROVISION.split("seed_private_folder() {", 1)[1].split("\n}", 1)[0]


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "isolated Linux root required")
class PrivateFolderTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        os.chown(self.home, 1000, 1000)
        self.parent = self.home / "GREYWARD"
        self.private = self.home / "Protected Folder"

    def seed(self, uid=1000):
        subprocess.run(["bash", "-eu", "-c", HELPER, "seed", str(self.home),
                        str(uid), str(uid)], check=True)

    def test_owner_modes_and_repeated_setup(self):
        self.seed()
        for path in (self.home, self.private):
            meta = path.stat()
            self.assertEqual((meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)),
                             (1000, 1000, 0o700))
        self.assertEqual(list(self.private.iterdir()), [])
        doc = self.private / "document"
        doc.write_bytes(b"untouched")
        self.seed()
        self.assertEqual(doc.read_bytes(), b"untouched")

    def test_legacy_folder_is_not_migrated(self):
        self.parent.mkdir()
        legacy = self.parent / "Private"
        legacy.mkdir()
        doc = legacy / "existing"
        doc.write_bytes(b"untouched")
        self.seed()
        self.assertFalse(self.private.exists())
        self.assertEqual(doc.read_bytes(), b"untouched")

    def test_existing_tree_and_alias_are_untouched(self):
        self.private.symlink_to(self.home, target_is_directory=True)
        self.seed()
        self.assertTrue(self.private.is_symlink())
        self.private.unlink()
        self.private.mkdir(mode=0o755)
        self.private.chmod(0o755)
        self.seed()
        self.assertEqual(stat.S_IMODE(self.private.stat().st_mode), 0o755)

    def test_unrelated_greyward_tree(self):
        self.parent.mkdir()
        self.seed()
        self.assertTrue(self.private.is_dir())
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_unrelated_inaccessible_directory_does_not_block_setup(self):
        self.parent.mkdir(mode=0o700)
        self.seed()
        self.assertTrue(self.private.is_dir())
        self.assertEqual(self.parent.stat().st_uid, 0)

    def test_skeleton(self):
        os.chown(self.home, 0, 0)
        self.seed(0)
        self.assertEqual(stat.S_IMODE(self.private.stat().st_mode), 0o700)
        self.assertIn("seed_private_folder /etc/skel 0 0", PROVISION)
        self.assertIn('seed_private_folder "$production_home"', PROVISION)


if __name__ == "__main__":
    unittest.main()
