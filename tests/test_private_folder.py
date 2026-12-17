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
        self.private = self.parent / "Private"

    def seed(self, uid=1000):
        subprocess.run(["bash", "-eu", "-c", HELPER, "seed", str(self.home),
                        str(uid), str(uid)], check=True)

    def test_owner_modes_and_repeated_setup(self):
        self.seed()
        for path in (self.parent, self.private):
            meta = path.stat()
            self.assertEqual((meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)),
                             (1000, 1000, 0o700))
        self.assertEqual(list(self.private.iterdir()), [])
        doc = self.private / "document"
        doc.write_bytes(b"untouched")
        self.seed()
        self.assertEqual(doc.read_bytes(), b"untouched")
        doc.unlink()
        self.private.rmdir()
        self.seed()
        self.assertFalse(self.private.exists())

    def test_existing_tree_and_alias_are_untouched(self):
        self.parent.mkdir()
        self.seed()
        self.assertFalse(self.private.exists())
        self.parent.rmdir()
        self.parent.symlink_to(self.home, target_is_directory=True)
        self.seed()
        self.assertFalse((self.home / "Private").exists())

    def test_skeleton(self):
        os.chown(self.home, 0, 0)
        self.seed(0)
        self.assertEqual(stat.S_IMODE(self.private.stat().st_mode), 0o700)
        self.assertIn("seed_private_folder /etc/skel 0 0", PROVISION)
        self.assertIn('seed_private_folder "$production_home"', PROVISION)


if __name__ == "__main__":
    unittest.main()
