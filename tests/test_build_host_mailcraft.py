"""Private publisher checks, without a network or signing key."""
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch
import json

SRC = Path(__file__).resolve().parents[1] / 'packaging/greyward-mailcraft'
host = runpy.run_path(str(SRC / 'build-host-refresh.py'))
recipe = runpy.run_path(str(SRC / 'repository.py'))


class HostPublication(unittest.TestCase):
    def test_rejects_replaced_release_and_prerelease(self):
        for prerelease, tag in [(True, 'v1.0.0'), (False, 'v2.0.0')]:
            meta = dict(tag_name=tag, draft=False, prerelease=prerelease,
                        html_url='https://github.com/UCSLabs/mailcraft/releases/tag/v1.0.0')
            def fetch(url, limit, stream):
                stream.write(json.dumps(meta).encode())
            with self.assertRaises(ValueError):
                host['latest'](dict(recipe, fetch=fetch))

    def test_interrupted_switch_preserves_previous_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new = root / 'first', root / 'second'
            old.mkdir()
            new.mkdir()
            host['publish'](root, old)
            with patch('os.replace', side_effect=OSError('interrupted')):
                with self.assertRaises(OSError):
                    host['publish'](root, new)
            self.assertEqual((root / 'signed').resolve(), old)
            host['publish'](root, new)
            self.assertEqual((root / 'signed').resolve(), new)
            self.assertTrue(old.is_dir())
