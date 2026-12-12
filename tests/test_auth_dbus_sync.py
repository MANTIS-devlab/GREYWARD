"""Private D-Bus ABI refresh contracts. No system or RPM changes."""
import hashlib
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1] / 'packaging/greyward-enrollment/sync-auth-dbus.py'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ProtectedDBus(unittest.TestCase):
    def setUp(self):
        migration = dict(BASE=Path('/desktop'), ADMIN=Path('/admin'), digest=sha,
                         trusted_file=Mock(return_value=b'inputs'), trusted_tree=Mock(),
                         verify_admin_tree=Mock(), ensure_quiescent=Mock(),
                         update_admin_manifest=lambda a, d: dict(a, desktop=sha(d)))
        with patch.object(runpy, 'run_path', return_value=migration):
            self.g = {'__name__': 'test'}
            exec(compile(SOURCE.read_bytes(), str(SOURCE), 'exec'), self.g)
        self.m = migration
        g = self.g
        encode = g['encode']
        d = encode(dict(schema='greyward.protected-desktop/v1', accounts={'1': {'name':'test'}},
                        files={'bin/auth-dbus': sha(b'old'), 'bin/labwc': sha(b'labwc')}))
        a = encode(dict(desktop=sha(d), tools={}, files={}))
        r = encode(dict(schema='greyward.installer-enrollment/v1', phase='PENDING_SESSION',
                        inputs={str(g['desk']): sha(d), str(g['manifest']): sha(a),
                                str(g['inputs']): sha(b'inputs')}))
        self.before = (b'old', d, a, r)

    def test_exact_change(self):
        new = self.g['plan'](self.before, b'new')
        self.assertEqual(self.g['plan'](new, b'new'), new)
        self.assertEqual(json.loads(new[1])['files']['bin/labwc'], sha(b'labwc'))
        self.assertEqual(json.loads(new[2])['desktop'], sha(new[1]))
        self.assertEqual(json.loads(new[3])['inputs'][str(self.g['manifest'])], sha(new[2]))
        self.m['verify_admin_tree'].assert_called()
        self.assertEqual(self.m['trusted_tree'].call_args.args[1]['files'], {'bin/labwc':sha(b'labwc')})

    def test_stale_or_modified_inputs_rejected(self):
        for index in range(4):
            bad = list(self.before)
            bad[index] += b' ' if index != 3 else b'corrupt'
            with self.assertRaises((RuntimeError, ValueError)):
                self.g['plan'](bad, b'new')
        self.g['read'].return_value = b'changed'
        with self.assertRaises(RuntimeError):
            self.g['plan'](self.before, b'new')

    def test_rpm_owner_signer_and_digest(self):
        path = self.g['daemon']
        row = ('dbus-daemon|x86_64|Fedora Project|RSA/SHA256, Key ID 655a4b02f577861e|8|1:1.16.6-1.fc45\n'
               + str(path) + '|' + sha(b'new') + '\n')
        check = self.g['rpm_identity']
        with patch('subprocess.check_output', return_value=row) as rpm:
            self.assertEqual(check('dbus-daemon', path, b'new'), '1:1.16.6-1.fc45')
            for invalid in ('dbus-daemon', 'x86_64', 'Fedora Project', '655a4b02f577861e', 'fc45', sha(b'new')):
                rpm.return_value = row.replace(invalid, 'other')
                with self.assertRaises(RuntimeError):
                    check('dbus-daemon', path, b'new')

    def test_active_session_and_power_loss(self):
        g = self.g
        files = dict(zip(g['targets'], self.before))
        files[g['inputs']] = b'inputs'
        files[g['daemon']] = b'new'
        g.update(read=lambda p, *args: files[p], verified_source=lambda: b'new', sync_dir=Mock())
        after = g['plan'](self.before, b'new')
        def write(p, data, ref):
            files[p] = data
            if p == stop:
                raise InterruptedError()
        g['replace'] = write
        with (patch.object(Path, 'exists', lambda p: p in files),
              patch.object(Path, 'is_symlink', return_value=False),
              patch.object(Path, 'unlink', lambda p: files.pop(p)),
              patch.object(Path, 'stat', lambda p: Mock(st_mode=0o555 if p == g['bus'] else 0o600)),
              patch('os.getxattr', create=True, return_value=b':greyward_as_auth_exec_t:'),
              patch('subprocess.run'), patch('builtins.print')):
            self.m['ensure_quiescent'].side_effect = RuntimeError('busy')
            with self.assertRaisesRegex(RuntimeError, 'busy'):
                g['sync']()
            self.assertNotIn(g['intent'], files)
            self.m['ensure_quiescent'].side_effect = None
            for stop in (g['intent'], *g['targets']):
                files.update(zip(g['targets'], self.before))
                with self.assertRaises(InterruptedError):
                    g['sync']()
                stop = None
                g['sync']()
                g['sync']()
                self.assertNotIn(g['intent'], files)
                self.assertEqual(tuple(files[p] for p in g['targets']), after)
