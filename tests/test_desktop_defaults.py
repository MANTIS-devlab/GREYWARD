"""An update must preserve user preferences and desktop positions."""
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
LOADER = importlib.machinery.SourceFileLoader('files_seed', str(ROOT / 'environment/session/greyward-files-seed'))
MODULE = importlib.util.module_from_spec(importlib.util.spec_from_loader(LOADER.name, LOADER))
LOADER.exec_module(MODULE)


class DesktopDefaultsTests(unittest.TestCase):
    def test_factory_volume_keys_are_the_native_pcmanfm_keys(self):
        import configparser
        config = configparser.ConfigParser()
        config.read(ROOT / 'environment/session/desktop/settings.conf', encoding='utf-8')
        self.assertFalse(config.getboolean('Volume', 'MountOnStartup'))
        self.assertFalse(config.getboolean('Volume', 'MountRemovable'))
        self.assertFalse(config.getboolean('Volume', 'AutoRun'))
        self.assertNotIn('AutoMount', config['Volume'])
        self.assertNotIn('AutoMountOnStartup', config['Volume'])

    def test_existing_user_settings_are_preserved_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'settings.conf'
            customized = b'[Desktop]\nDesktopIconSize=64\n# my layout\n'
            config.write_bytes(customized)
            MODULE.seed(config, b'[Desktop]\nDesktopIconSize=48\n')
            self.assertEqual(config.read_bytes(), customized)

    @unittest.skipUnless(os.name == 'posix', 'Unix desktop launcher')
    def test_strata_first_launch_and_reopen(self):
        assets = ROOT / 'environment/session/desktop'
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(MODULE, "ASSETS", assets), \
                patch.dict(os.environ, XDG_CONFIG_HOME=directory, WAYLAND_DISPLAY="wayland-0"), \
                patch("subprocess.run") as probe, \
                patch.object(MODULE.sys, "argv", ["greyward-files-seed", "strata"]), \
                patch("pwd.getpwuid"), patch("os.getuid", return_value=1000):
            probe.return_value.stdout = b'[]'
            MODULE.main()
            root = Path(directory) / "strata"
            file = root / "settings.toml"
            self.assertEqual(file.read_bytes(), (assets / 'strata-settings.toml').read_bytes())
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            prefs = tomllib.loads(file.read_text())
            self.assertEqual(prefs["browser_mode"], "icons")
            self.assertEqual(prefs["icons_thumbnail_size"], 64)
            self.assertEqual(prefs["list_hidden_columns"], ["mode"])
            self.assertEqual(prefs["text_size"], 15)
            self.assertEqual(prefs["browser_density"], "compact")
            self.assertEqual(prefs["frame_density_custom_px"], 1)
            self.assertEqual(prefs["theme"], "greyward-obsidian")
            self.assertTrue(prefs["element_glow"])
            self.assertTrue(prefs["sidebar_show_system_mounts"])
            self.assertFalse(prefs["show_thumbnails"])
            self.assertEqual(prefs["cross_volume_drop_strategy"], "always-ask")
            self.assertTrue((root / "themes/greyward-obsidian.toml").is_file())
            self.assertTrue((root / "actions/greyward-scan/action.toml").is_file())
            self.assertFalse((root / "tabs.toml").exists())
            custom = b'browser_mode = "columns"\nsidebar_show_system_mounts = false\n'
            file.write_bytes(custom)
            MODULE.main()
            self.assertEqual(file.read_bytes(), custom)
            probe.assert_called_once()

    @patch.dict(os.environ, WAYLAND_DISPLAY="wayland-0", WAYLAND_SOCKET="17")
    @patch("subprocess.run")
    def test_strata_sizing_uses_active_logical_short_edge(self, probe):
        template = (ROOT / 'environment/session/desktop/strata-settings.toml').read_bytes()

        def display(w, h, scale=1, enabled=True):
            return dict(enabled=enabled, scale=scale,
                        modes=[dict(current=False, width=640, height=480),
                               dict(current=True, width=w, height=h)])

        large = display(3840, 2160, 2)
        for outputs, icons, text in (
            ([large], 64, 15), ([display(1080, 1920)], 64, 15),
            ([display(1600, 900)], 56, 14), ([display(2560, 1440, 1.5)], 56, 14),
            ([display(1366, 768)], 48, 13), ([display(1920, 1080, 1.25)], 48, 13),
            ([large, display(1280, 720)], 48, 13),
            ([large, display(1280, 720, enabled=False)], 64, 15),
        ):
            with self.subTest(outputs=outputs):
                probe.return_value.stdout = json.dumps(outputs).encode()
                result = MODULE.strata_defaults(template)
                expected = dict(tomllib.loads(template.decode()), icons_thumbnail_size=icons, text_size=text)
                self.assertEqual(tomllib.loads(result.decode()), expected)
        self.assertNotIn("WAYLAND_SOCKET", probe.call_args.kwargs["env"])
        self.assertEqual(probe.call_args.args[0], ["/usr/bin/wlr-randr", "--json"])

    @patch.dict(os.environ, WAYLAND_DISPLAY="wayland-0")
    @patch("subprocess.run")
    def test_unavailable_outputs_keep_factory_settings(self, probe):
        template = (ROOT / 'environment/session/desktop/strata-settings.toml').read_bytes()
        for invalid in (b"[]", b"not-json", b'[{"enabled":true,"scale":0}]', b"null"):
            probe.return_value.stdout = invalid
            self.assertEqual(MODULE.strata_defaults(template), template)
        for error in (FileNotFoundError(), subprocess.TimeoutExpired("wlr-randr", 0.6)):
            probe.side_effect = error
            self.assertEqual(MODULE.strata_defaults(template), template)

    def test_first_seed_does_not_replace_a_later_user_change(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'strata/settings.toml'
            MODULE.seed(config, b'theme = "greyward-obsidian"\n')
            self.assertEqual(config.read_bytes(), b'theme = "greyward-obsidian"\n')
            config.write_bytes(b'theme = "my-theme"\n')
            MODULE.seed(config, b'theme = "greyward-obsidian"\n')
            self.assertEqual(config.read_bytes(), b'theme = "my-theme"\n')

    def test_graphite_upgrade_only_replaces_known_defaults_once(self):
        with tempfile.TemporaryDirectory() as path:
            dest = Path(path) / 'obsidian.toml'
            for data in (b'old', b'previous', b'personal'):
                dest.write_bytes(data)
                approved = tuple(hashlib.sha256(d).hexdigest() for d in (b'old', b'previous'))
                for _ in range(2):
                    MODULE.seed_managed(dest, b'new', approved, '.pre-graphite')
                self.assertEqual(dest.read_bytes(), data if data == b'personal' else b'new')
            self.assertEqual((Path(path) / 'obsidian.toml.pre-graphite').read_bytes(), b'old')


    def test_only_exact_factory_theme_updates_and_original_backup_survives(self):
        with tempfile.TemporaryDirectory() as directory:
            theme = Path(directory) / 'theme.toml'
            original = b'old factory'
            theme.write_bytes(original)
            digest = hashlib.sha256(original).hexdigest()
            MODULE.seed_managed(theme, b'new factory', digest)
            self.assertEqual(theme.read_bytes(), b'new factory')
            self.assertEqual(theme.with_name('theme.toml.pre-dms20').read_bytes(), original)
            theme.write_bytes(b'my custom theme')
            MODULE.seed_managed(theme, b'newer factory', digest)
            self.assertEqual(theme.read_bytes(), b'my custom theme')
            self.assertEqual(theme.with_name('theme.toml.pre-dms20').read_bytes(), original)

    @unittest.skipUnless(os.name == 'posix', 'Unix user symlink')
    def test_linked_theme_is_never_replaced_or_followed_for_update(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'custom.toml'
            target.write_bytes(b'factory')
            linked = Path(directory) / 'theme.toml'
            linked.symlink_to(target)
            MODULE.seed_managed(linked, b'new', hashlib.sha256(b'factory').hexdigest())
            self.assertTrue(linked.is_symlink())
            self.assertEqual(target.read_bytes(), b'factory')

    def test_unchanged_scan_action_upgrades_and_custom_action_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'action.toml'
            previous = b'factory scan action'
            destination.write_bytes(previous)
            digest = hashlib.sha256(previous).hexdigest()
            MODULE.seed_managed(destination, b'folder-capable action', digest, '.pre-clamav-arrivals')
            self.assertEqual(destination.read_bytes(), b'folder-capable action')
            self.assertEqual(destination.with_name('action.toml.pre-clamav-arrivals').read_bytes(), previous)
            destination.write_bytes(b'user edited')
            MODULE.seed_managed(destination, b'new action', digest, '.pre-clamav-arrivals')
            self.assertEqual(destination.read_bytes(), b'user edited')


if __name__ == '__main__':
    unittest.main()
