"""Keep Black Box and Bazaar button styling local and preserve existing GTK customizations."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRODUCTION = ROOT / 'environment/production'
STYLE = PRODUCTION / 'blackbox/gtk.css'


class TerminalControls(unittest.TestCase):
    def test_only_native_window_button_colors_match_labwc(self):
        css = re.sub(r'/\*.*?\*/', '', STYLE.read_text(), flags=re.S).strip()
        names = {'minimize': 'iconify', 'maximize': 'max', 'close': 'close'}
        assets = ROOT / 'environment/session/labwc/Greyward'
        seen = set()
        for rule in css.rstrip('}').split('}'):
            selector, body = rule.strip().split('{')
            match = re.fullmatch(
                r'#blackbox-main-window \.custom-headerbar windowcontrols > '
                r'button\.(minimize|maximize|close)(:hover|:active)? > image', selector.strip())
            self.assertIsNotNone(match, selector)
            name, state = match.groups()
            seen.add((name, state))
            for declaration in body.strip().rstrip(';').split(';'):
                self.assertRegex(declaration.strip(), r'^(background-color|color): #[0-9a-f]{6,8}$')
            if state != ':active':
                variant = '_hover' if state else ''
                svg = (assets / f'{names[name]}{variant}-active.svg').read_text()
                fill = re.search(r'<circle [^>]+fill="(#[0-9a-f]+)"', svg).group(1)
                self.assertIn(f'background-color: {fill};', body)
        self.assertEqual(seen, {(name, state) for name in names for state in (None, ':hover', ':active')})

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'Linux installer')
    def test_seed_only_missing_styles(self):
        source = (PRODUCTION / 'provision.sh').read_text()
        start = source.index('seed_window_controls()')
        function = source[start:source.index('\n}', start) + 2]
        with tempfile.TemporaryDirectory() as home:
            style = Path(home) / '.config/gtk-4.0/gtk.css'

            profile = Path(home) / '.var/app/io.github.kolunmi.Bazaar/config'
            bazaar = profile / 'gtk-4.0/gtk.css'
            expected = STYLE.read_text().replace('#blackbox-main-window .custom-headerbar ', '').replace(
                'GREYWARD Black Box', 'GREYWARD Bazaar')

            def seed():
                subprocess.run(['bash', '-ec', function + '\nstage=$1; seed_window_controls "$2" "$3" "$4"',
                                'test', PRODUCTION, home, str(os.getuid()), str(os.getgid())], check=True)

            seed()
            self.assertEqual(style.read_bytes(), STYLE.read_bytes())
            self.assertEqual(bazaar.read_text(), expected)
            self.assertEqual(expected.count('windowcontrols > button.'), 9)
            bazaar.unlink()
            style.write_text('/* personal style */')
            seed()
            self.assertEqual(style.read_text(), '/* personal style */')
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
