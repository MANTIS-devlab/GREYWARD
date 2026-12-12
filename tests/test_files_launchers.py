"""Execute the wrapper through the kernel, preserving its actual shebang bytes."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == 'posix', 'Linux kernel interpreter handling')
class FilesLaunchers(unittest.TestCase):
    def check_launcher(self, source, xdg=None, expected_xdg=None):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            probe = (
                b'printf "%s\\n" "${XDG_CONFIG_HOME-unset}" '
                b'"${XDG_DATA_HOME-unset}" "${XDG_CACHE_HOME-unset}"\n'
            )
            seed = base / 'seed'
            seed.write_bytes(b'#!/usr/bin/sh\nset -e\ntest "$1" = strata\n' + probe)
            seed.chmod(0o700)
            native = base / 'native'
            native.write_bytes(b'#!/usr/bin/sh\nprintf "%s\\n" "$STRATA_PREVIEW_SANDBOX" "$@"\n')
            native.write_bytes(native.read_bytes() + probe)
            native.chmod(0o700)
            # Replace only the two fixed callees. Keep the kernel's interpreter
            # line byte-identical; a CRLF wrapper must fail before either stub.
            data = source.read_bytes()
            data = data.replace(b'/usr/local/libexec/greyward-files-seed', os.fsencode(seed))
            data = data.replace(b'/usr/libexec/greyward/files/strata', os.fsencode(native))
            launcher = base / 'strata'
            launcher.write_bytes(data)
            launcher.chmod(0o700)
            literal = '/synthetic/folder;$(must-not-run)'
            env = dict(os.environ)
            for key in ('XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME'):
                env.pop(key, None)
            env.update(xdg or {})
            result = subprocess.run([str(launcher), literal], env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            directories = expected_xdg or ['unset'] * 3
            self.assertEqual(result.stdout.splitlines(), [*directories, 'oneshot', literal, *directories])

    def test_source_launcher_starts_without_shell_fallback(self):
        self.check_launcher(ROOT / 'environment/session/desktop/strata-launcher')

    def test_protected_compositor_directories_do_not_reach_strata(self):
        launcher = ROOT / 'environment/session/desktop/strata-launcher'
        compositor = '/usr/lib/greyward/application-security/desktop/labwc'
        self.check_launcher(launcher, {
            'XDG_CONFIG_HOME': compositor,
            'XDG_DATA_HOME': compositor,
            'XDG_CACHE_HOME': '/run/greyward-application-security/display-cache-1000',
        })
        user_home = {
            'XDG_CONFIG_HOME': '/home/user/custom-config',
            'XDG_DATA_HOME': '/home/user/custom-data',
            'XDG_CACHE_HOME': '/home/user/custom-cache',
        }
        self.check_launcher(launcher, user_home, list(user_home.values()))

    def test_crlf_negative_control_fails_before_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'broken'
            source.write_bytes((ROOT / 'environment/session/desktop/strata-launcher').read_bytes().replace(b'\n', b'\r\n'))
            with self.assertRaises(FileNotFoundError):
                self.check_launcher(source)

    @unittest.skipUnless(os.environ.get('GREYWARD_FILES_PACKAGE_ROOT'), 'explicit extracted RPM')
    def test_actual_packaged_wrapper_starts_without_shell_fallback(self):
        self.check_launcher(Path(os.environ['GREYWARD_FILES_PACKAGE_ROOT']) / 'usr/bin/strata')


if __name__ == '__main__':
    unittest.main()
