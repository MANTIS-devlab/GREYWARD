"""Exercise real Wayland keyboard focus when the focused lock output powers off."""
import os
from pathlib import Path
import shlex
import subprocess
import tarfile
import tempfile
import unittest


SOURCE = Path(__file__).with_suffix('.c')
NATIVE = os.name == 'posix' and os.environ.get('GREYWARD_LOCK_FOCUS_LABWC') and os.environ.get('GREYWARD_LABWC_SOURCE')
LAUNCH = '''set -e
"$1" -C "$3" &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true' EXIT
for i in {1..40}; do
    test ! -S "$XDG_RUNTIME_DIR/wayland-0" || break
    sleep .05
done
test -S "$XDG_RUNTIME_DIR/wayland-0"
"$2"
'''


@unittest.skipUnless(NATIVE, 'Explicit root/headless test build with fixture-only Wayland globals')
class ProtectedLockOutputFocusTests(unittest.TestCase):
    def test_keyboard_leaves_the_powered_off_lock_output(self):
        self.assertEqual(os.geteuid(), 0, 'Child-only network namespace requires root')
        with tempfile.TemporaryDirectory(prefix='greyward-lock-focus-') as temporary:
            base = Path(temporary)
            output_protocol = 'protocols/wlr-output-power-management-unstable-v1.xml'
            with tarfile.open(os.environ['GREYWARD_LABWC_SOURCE']) as source:
                with source.extractfile(output_protocol) as stream:
                    (base / 'power.xml').write_bytes(stream.read())
            lock_protocol = '/usr/share/wayland-protocols/staging/ext-session-lock/ext-session-lock-v1.xml'
            for name, protocol in [('lock', lock_protocol), ('power', str(base / 'power.xml'))]:
                for kind, suffix in [('client-header', 'h'), ('private-code', 'c')]:
                    subprocess.run(['wayland-scanner', kind, protocol, f'{name}.{suffix}'],
                                   cwd=base, check=True, timeout=10)
            flags = shlex.split(subprocess.check_output(
                ['pkg-config', '--cflags', '--libs', 'wayland-client', 'xkbcommon'], text=True))
            probe = base / 'probe'
            subprocess.run(['cc', '-I', str(base), str(SOURCE), 'lock.c', 'power.c',
                            '-o', str(probe), *flags], cwd=base, check=True, timeout=30)
            for name in ('run', 'home', 'config'):
                (base / name).mkdir(mode=0o700)
            (base / 'config/rc.xml').write_text('<labwc_config/>\n', encoding='utf-8')
            env = {**os.environ, 'HOME': str(base / 'home'), 'XDG_RUNTIME_DIR': str(base / 'run'),
                   'XDG_CONFIG_HOME': str(base / 'home/config'), 'WLR_BACKENDS': 'headless',
                   'WLR_HEADLESS_OUTPUTS': '2', 'WLR_RENDERER': 'pixman', 'WAYLAND_DISPLAY': 'wayland-0',
                   'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent',
                   'DBUS_SYSTEM_BUS_ADDRESS': 'unix:path=/nonexistent'}
            def run(binary):
                return subprocess.run(['unshare', '-n', 'bash', '-c', LAUNCH, 'probe',
                                       binary, str(probe), str(base / 'config')],
                                      env=env, text=True, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, timeout=16)
            baseline = os.environ.get('GREYWARD_LOCK_FOCUS_BASELINE')
            if baseline:
                old = run(baseline)
                self.assertEqual(old.returncode, 3, old.stdout)
                self.assertRegex(old.stdout, r'disabling (HEADLESS-\d); mode before 1\nafter mode=0 focus=\1')
            fixed = run(os.environ['GREYWARD_LOCK_FOCUS_LABWC'])
            self.assertEqual(fixed.returncode, 0, fixed.stdout)
            self.assertRegex(fixed.stdout, r'after mode=0 focus=HEADLESS-\d')
            self.assertIn('all off; locked without focus', fixed.stdout)
            self.assertIn('restored both; lock focus=HEADLESS-', fixed.stdout)


if __name__ == '__main__':
    unittest.main()
