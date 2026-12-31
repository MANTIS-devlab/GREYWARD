"""Install-time isolation and protected first-login tests for Cicada and Auberon."""
import copy
import json
import tempfile
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / 'environment/image'
KEYBOARD = runpy.run_path(str(IMAGE / 'installer_keyboard.py'))
EDITION = runpy.run_path(str(IMAGE / 'edition-overlay.py'))
PREPARE = runpy.run_path(str(ROOT / 'security-center/packaging/application-security/desktop/prepare.py'))


class Edition(unittest.TestCase):
    def test_overlay_checks_edition_before_package_assembly(self):
        with tempfile.TemporaryDirectory() as folder:
            media = Path(folder)
            root = media / 'greyward/production'
            (root / 'rpms').mkdir(parents=True)
            (root / 'rpms/greyward-security-context-1.rpm').touch()
            for version, name in [('0.6.6', 'Cicada'), ('0.7.0', 'Auberon'), ('0.7.0', 'Cicada')]:
                release = dict(version=version, codename=name)
                (root / 'manifest.json').write_text(json.dumps(dict(release=release)))
                expected = 'Expected clean Private' if release == dict(version='0.7.0', codename='Cicada') else 'Incomplete management'
                with self.subTest(release=release), self.assertRaisesRegex(ValueError, expected):
                    EDITION['compose'](media, [])
            (root / 'manifest.json').write_text(json.dumps(dict(release=dict(version='0.7.0', codename='Auberon'))))
            (root / 'rpms/greyward-core-endpoint-1.rpm').touch()
            with self.assertRaisesRegex(ValueError, 'Expected clean Private'):
                EDITION['compose'](media, [])
            self.assertFalse((media / 'greyward/managed').exists())

    def test_graphical_gate_before_native_keyboard(self):
        gate = KEYBOARD['welcome_patch'](KEYBOARD['SUMMARY_GATE'])
        self.assertLess(gate.index('greyward_welcome('), gate.index('self._on_spoke_clicked('))
        self.assertEqual(gate.count('self._on_spoke_clicked('), 1)
        self.assertIn('keyboard_confirmed.set()', gate)
        self.assertIn('self._choosing_edition = False', gate)
        self.assertNotIn('subprocess', gate)
        self.assertNotIn('socket.', gate)
        compile('class Dialog:\n' + gate, 'installer', 'exec')

    def test_anchor_drift_is_an_error(self):
        with self.assertRaises(ValueError):
            KEYBOARD['welcome_patch']('unknown installer')
        with self.assertRaises(ValueError):
            EDITION['replace_once']('line\nline', 'line', 'overlay')

    def test_admit_only_the_complete_0204_receipt(self):
        receipt = dict(PREPARE['LABWC_0204_INPUTS'], labwcCommit=PREPARE['LABWC_0204'],
                       labwcSha256='a'*64, schema='greyward.enrollment-inputs/v1')
        parse = PREPARE['parse_compositor_receipt']
        self.assertEqual(parse(receipt), (receipt['labwcCommit'], 'a'*64))
        for field in receipt:
            with self.subTest(field=field):
                bad = copy.copy(receipt)
                bad.pop(field)
                with self.assertRaises(RuntimeError):
                    parse(bad)
                bad[field] = 'invalid'
                with self.assertRaises(RuntimeError):
                    parse(bad)

    def test_client_only(self):
        required = EDITION['REQUIRED']
        self.assertIn('greyward-core-endpoint', required)
        self.assertIn('greyward-security-context', required)
        self.assertTrue(required.isdisjoint({'greyward-core', 'samba-dc', 'greyward-local-intelligence'}))
