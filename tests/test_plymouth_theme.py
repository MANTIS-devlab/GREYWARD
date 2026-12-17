"""Run on Fedora for native-parser regression coverage; byte contract also on Windows."""
import importlib.util
from pathlib import Path
import struct
import tempfile
import zlib
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'packaging/greyward-branding/SOURCES'
spec = importlib.util.spec_from_file_location('boot_theme', SOURCE / 'verify-boot-theme.py')
theme = importlib.util.module_from_spec(spec)
spec.loader.exec_module(theme)
NATIVE = any(Path(p).exists() for p in ('/usr/lib64/plymouth/script.so', '/usr/lib/plymouth/script.so'))


class ThemeTests(unittest.TestCase):
    def test_checkout_is_linux_text(self):
        for name in ('greyward.script', 'greyward.plymouth', 'greyward-plymouth-module.sh', 'verify-boot-theme.py'):
            with self.subTest(name=name):
                self.assertNotIn(b'\r', (SOURCE / name).read_bytes())

    def reject(self, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'theme.script'
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                theme.validate_script(path)

    def test_crlf_regression_rejected(self):
        self.reject((SOURCE / 'greyward.script').read_bytes().replace(b'\n', b'\r\n'))

    def test_nul_rejected(self):
        self.reject(b'Window.GetWidth();\x00')

    def test_empty_rejected(self):
        self.reject(b'')

    @unittest.skipUnless(NATIVE, 'requires installed Fedora Plymouth plugin')
    def test_actual_native_parser(self):
        theme.validate_script(SOURCE / 'greyward.script')

    @unittest.skipUnless(NATIVE, 'requires installed Fedora Plymouth plugin')
    def test_native_syntax_error_rejected(self):
        self.reject(b'fun broken( {\n')

    def test_mask_is_count_only_and_font_independent(self):
        script = (SOURCE / "greyward.script").read_text(encoding="utf-8")
        self.assertIn('Image("greyward-dot.png")', script)
        self.assertIn("Sprite(field.dot)", script)
        self.assertNotIn("SetKeyboardInputFunction", script)
        self.assertNotRegex(script, r"[•●↵]")

    def test_reels_only_use_clock_and_column_and_have_no_idle_work(self):
        script = (SOURCE / "greyward.script").read_text()
        reel = script.split("fun draw_reel() {", 1)[1].split("\n}", 1)[0]
        self.assertIn("state.ticks - state.verify_start", reel)
        self.assertIn("index < 8", reel)
        self.assertIn("reel.front[index].SetOpacity", reel)
        self.assertIn("reel.back[index].SetOpacity", reel)
        self.assertNotRegex(reel, r"field\.|bullet|entry|prompt")
        refresh = script.split("fun refresh_callback()", 1)[1].split("\n}", 1)[0]
        self.assertIn('if (state.name == "verifying") draw_reel();', refresh)
        self.assertNotIn('"password"', refresh)

    def test_sprite_validation_rejects_bad_size_crc_and_truncation(self):
        def chunk(name, data):
            return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))

        def image(width, height):
            return (b"\x89PNG\r\n\x1a\n"
                    + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
                    + chunk(b"IDAT", zlib.compress(bytes((1 + 4 * width) * height)))
                    + chunk(b"IEND", b""))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, dimensions in theme.SPRITES.items():
                (root / name).write_bytes(image(*dimensions))
            theme.validate_sprites(root)
            dot = root / "greyward-dot.png"
            valid = dot.read_bytes()
            for damaged in (valid[:-12], valid[:-1] + b"\0", image(9, 8), b""):
                dot.write_bytes(damaged)
                with self.assertRaises(ValueError):
                    theme.validate_sprites(root)
            dot.unlink()
            with self.assertRaises(FileNotFoundError):
                theme.validate_sprites(root)

    def test_build_and_kernel_refresh_are_guarded(self):
        rpm = (ROOT / 'packaging/greyward-branding/SPECS/greyward-branding.spec').read_text(encoding='utf-8')
        self.assertIn('%check\n', rpm)
        self.assertIn('python3 -I %{SOURCE15} --script %{buildroot}', rpm)
        self.assertIn('%posttrans\n', rpm)
        self.assertIn('verify-boot-theme && dracut --regenerate-all --force', rpm)
        module = (SOURCE / 'greyward-plymouth-module.sh').read_text(encoding='utf-8')
        self.assertIn('exit 1', module)  # dracut ignores install() return values


if __name__ == '__main__':
    unittest.main()
