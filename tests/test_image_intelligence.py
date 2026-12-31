"""Prevent missing behavioral payloads and installer-account blind spots."""
import importlib.util
import json
import os
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('intelligence_inputs', ROOT/'environment/image/verify-intelligence-inputs.py')
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


class ImageIntelligenceTests(unittest.TestCase):
    def test_stale_runtime_helper_is_rejected(self):
        payload = {key: (ROOT/value).read_bytes() for key, value in verifier.INPUTS.items()}
        verifier.verify_payloads(ROOT, payload.__getitem__)
        for key in payload:
            with self.subTest(key=key):
                original = payload[key]
                payload[key] = b'old source'
                with self.assertRaisesRegex(ValueError, 'Stale intelligence'):
                    verifier.verify_payloads(ROOT, payload.__getitem__)
                payload[key] = original

    @unittest.skipIf(os.name == 'nt', 'Native passwd database and private file modes')
    def test_tetragon_static_policy_links_are_required_on_this_boot(self):
        with tempfile.TemporaryDirectory() as tmp:
            sandbox = Path(tmp)
            pins = sandbox / 'pins'
            receipt = sandbox / 'attachment.json'
            paths = {'/sys/fs/bpf/greyward-intelligence': pins,
                     '/var/lib/greyward/intelligence/sensor/attachment.json': receipt,
                     '/proc/sys/kernel/random/boot_id': sandbox / 'boot'}
            paths['/proc/sys/kernel/random/boot_id'].write_text('test-boot')
            for name in ('outbound', 'persistence', 'static:outbound'):
                kind, _, policy = name.rpartition(':')
                target = pins / (('static:' if kind else '') + 'greyward-' + policy) / 'generic_kprobe/multi_kprobe/link'
                target.parent.mkdir(parents=True)
                target.touch()
            script = ROOT / 'packaging/greyward-intelligence/attest-sensor.py'
            def check(expected):
                with patch('pathlib.Path', side_effect=paths.__getitem__), patch('time.sleep'), patch('sys.argv', [str(script), '312']):
                    runpy.run_path(str(script))
                value = json.loads(receipt.read_text())
                self.assertEqual(value, {'pid': 312, 'boot': 'test-boot',
                                        'links': {'outbound': True, 'persistence': expected}})
            # Old names from a previous version must never make this receipt green.
            check(False)
            target = pins / 'static:greyward-persistence/generic_kprobe/multi_kprobe/link'
            target.parent.mkdir(parents=True)
            target.touch()
            check(True)

    def test_account_refresh_preserves_administrator_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)/'policies'
            script = ROOT/'packaging/greyward-intelligence/configure-policies.py'
            def generate(users):
                with patch('sys.argv', [str(script), str(directory)]), patch('pwd.getpwall', return_value=users):
                    runpy.run_path(str(script), run_name='__main__')
            generate([])
            generate([SimpleNamespace(pw_uid=1000, pw_dir='/home/owner')])
            policy = directory/'persistence.yaml'
            probe=json.loads(policy.read_text())['spec']['kprobes'][0]
            paths=probe['selectors'][0]['matchArgs'][0]['values']
            for path in ('/home/owner/.config/autostart/', '/home/owner/.local/share/systemd/user/',
                         '/home/owner/.config/environment.d/', '/etc/systemd/user/', '/etc/xdg/autostart/'):
                self.assertIn(path, paths)
            self.assertNotIn('/home/owner/', paths)
            self.assertNotIn('matchActions', probe['selectors'][0])
            self.assertEqual(policy.stat().st_mode & 0o777, 0o600)
            policy.write_text('administrator edit')
            generate([SimpleNamespace(pw_uid=1001, pw_dir='/home/second')])
            self.assertEqual(policy.read_text(), 'administrator edit')
            self.assertNotIn('persistence', json.loads((directory.parent/'.policies-generated.json').read_text()))
            self.assertEqual({p.name for p in directory.iterdir()}, {'persistence.yaml', 'outbound.yaml'})


if __name__ == '__main__':
    unittest.main()
