"""Verify shared titlebar artwork and preserve personal GTK customizations."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from urllib.parse import unquote
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
PRODUCTION = ROOT / 'environment/production'
STYLE = PRODUCTION / 'blackbox/gtk.css'


class TerminalControls(unittest.TestCase):
    def test_buttons_follow_labwc_at_native_scale(self):
        css = STYLE.read_text()
        gtk3 = STYLE.with_name('gtk3.css').read_text()
        assets = ROOT / 'environment/session/labwc/Greyward'
        self.assertNotIn('-gtk-icon-size: 0', css)
        self.assertNotIn('file://', css)  # Bazaar cannot access the host theme.
        for rule in re.sub(r'/\*.*?\*/', '', css, flags=re.S).split('}'):
            if not rule.strip():
                continue
            if rule.strip().startswith('headerbar:backdrop > windowhandle {'):
                self.assertEqual(rule.split('{')[1].strip(), 'filter: none;')
                continue
            for selector in rule.split('{')[0].split(','):
                self.assertRegex(selector.strip(), r'^(window\.maximized )?windowcontrols( > button\.'
                                 r'(minimize|maximize|close)(:\w+)?( > image)?)?$')
        for action, key in [('minimize', 'iconify'), ('maximize', 'max'), ('close', 'close')]:
            for state, variant in [('', '-active'), (':backdrop', '-inactive'), (':hover', '_hover-active')]:
                name = key + variant + '.svg'
                icon = ET.parse(assets / name).getroot()
                self.assertIn(f'/defaults/labwc/Greyward/{name}', gtk3)
                rule = f'windowcontrols > button.{action}{state} > image'
                body = re.search(re.escape(rule) + r' \{[^}]*?data:image/svg\+xml,([^"]+)', css)
                self.assertIsNotNone(body, rule)
                vector = ET.fromstring(unquote(body[1]))
                self.assertEqual(vector.get('viewBox'), icon.get('viewBox'))
                self.assertEqual([(n.tag, n.attrib) for n in vector],
                                 [(n.tag, n.attrib) for n in icon][1:])
                self.assertIn(f"background-color: {icon[0].get('fill')};", css)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'Linux installer')
    def test_seed_only_missing_styles(self):
        source = (PRODUCTION / 'provision.sh').read_text()
        start = source.index('seed_window_controls()')
        function = source[start:source.index('\n}', start) + 2]
        with tempfile.TemporaryDirectory() as home:
            style = Path(home) / '.config/gtk-4.0/gtk.css'

            profile = Path(home) / '.var/app/io.github.kolunmi.Bazaar/config'
            bazaar = profile / 'gtk-4.0/gtk.css'
            expected = STYLE.read_text()
            legacy = Path(home) / '.config/gtk-3.0/gtk.css'

            def seed():
                subprocess.run(['bash', '-ec', function + '\nstage=$1; seed_window_controls "$2" "$3" "$4"',
                                'test', PRODUCTION, home, str(os.getuid()), str(os.getgid())], check=True)

            seed()
            self.assertEqual(style.read_bytes(), STYLE.read_bytes() + STYLE.with_name('header.css').read_bytes())
            self.assertNotIn('.custom-headerbar', bazaar.read_text())
            self.assertEqual(bazaar.read_text(), expected)
            self.assertEqual(legacy.read_bytes(), STYLE.with_name('gtk3.css').read_bytes())
            legacy.write_text('/* mine */')
            bazaar.unlink()
            style.write_text('/* personal style */')
            seed()
            self.assertEqual(style.read_text(), '/* personal style */')
            self.assertEqual(legacy.read_text(), '/* mine */')
            self.assertEqual(bazaar.read_text(), expected)
            bazaar.write_text('/* personal Bazaar */')
            style.unlink()
            target = Path(home) / 'elsewhere'
            style.symlink_to(target)
            seed()
            self.assertTrue(style.is_symlink())
            self.assertFalse(target.exists())
            self.assertEqual(bazaar.read_text(), '/* personal Bazaar */')
            bazaar.unlink()
            bazaar.parent.rmdir()
            profile.rmdir()
            target.mkdir()
            profile.symlink_to(target, target_is_directory=True)
            seed()
            self.assertEqual(list(target.iterdir()), [])
