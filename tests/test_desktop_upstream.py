"""Public tag metadata cannot promote a package or report an unavailable source as current."""
import importlib.util
import io
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('desktop_upstream', Path(__file__).resolve().parents[1] / 'tools/desktop-upstream.py')
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)


class DesktopUpstreamTests(unittest.TestCase):
    def test_numeric_order_without_prereleases_or_unrelated_tags(self):
        names = ('v2.9.9', '2.10.0', 'v3.0.0-rc.2', 'release', 'v4.0.0+build', '2.9.12')
        self.assertEqual(watch.newest([dict(name=n) for n in names]), '2.10.0')
        with self.assertRaises(ValueError):
            watch.newest([dict(name='latest')])
        self.assertEqual(len(watch.pins()), 5)
        for version in watch.pins().values():
            self.assertRegex(version, r'^\d+\.\d+\.\d+$')

    def test_outage_and_update_are_distinct(self):
        with patch.object(watch, 'pins', return_value={'owner/repo': '1.0.0'}), \
                patch.object(watch.urllib.request, 'urlopen') as fetch, \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            fetch.side_effect = [io.BytesIO(b'[{"name":"v1.0.0"}]'), io.BytesIO(b'[{"name":"1.0.1"}]'), TimeoutError()]
            self.assertEqual([watch.audit() for _ in range(3)], [0, 1, 2])
