"""Protected display closure assets; no session or SELinux mutation."""
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / 'security-center/packaging/application-security/desktop/prepare.py'
SPEC = importlib.util.spec_from_file_location('greyward_desktop_assembly', SOURCE)
assembly = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(assembly)
SESSION_SPEC = importlib.util.spec_from_file_location('greyward_desktop_session', SOURCE.with_name('session.py'))
session = importlib.util.module_from_spec(SESSION_SPEC)
SESSION_SPEC.loader.exec_module(session)

MATERIALIZE_SPEC = importlib.util.spec_from_file_location('greyward_desktop_materialize', SOURCE.with_name('materialize.py'))
materialize = importlib.util.module_from_spec(MATERIALIZE_SPEC)
MATERIALIZE_SPEC.loader.exec_module(materialize)


class DesktopLifetime(unittest.TestCase):
    def setUp(self):
        paths = mock.patch.object(session.sys, 'path', list(session.sys.path))
        paths.start()
        self.addCleanup(paths.stop)
        modules = mock.patch.dict(session.sys.modules, {'materialize': materialize})
        modules.start()
        self.addCleanup(modules.stop)

    def test_hybrid_gpu_display_uses_gles2_but_authentication_stays_software(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            dmi = root / 'sys/class/dmi/id'
            drm = root / 'sys/class/drm'
            dri = root / 'dev/dri'
            dmi.mkdir(parents=True)
            (dmi / 'sys_vendor').write_text('ASUSTeK COMPUTER INC.')
            (dmi / 'product_name').write_text('ROG laptop')
            (dmi / 'board_vendor').write_text('ASUSTeK')
            (drm / 'card1/device').mkdir(parents=True)
            (drm / 'card1/device/vendor').write_text('0x10de')
            (drm / 'card2/device').mkdir(parents=True)
            (drm / 'card2/device/vendor').write_text('0x1002')
            dri.mkdir(parents=True)
            (dri / 'renderD128').touch()
            (dri / 'renderD129').touch()

            args = (dmi, drm, dri)
            display = session.renderer_environment('display', *args)
            authentication = session.renderer_environment('authentication', *args)

            self.assertEqual(display['WLR_RENDERER'], 'gles2')
            self.assertNotIn('LIBGL_ALWAYS_SOFTWARE', display)
            self.assertNotIn('WLR_RENDERER_ALLOW_SOFTWARE', display)
            self.assertEqual(display['WLR_NO_HARDWARE_CURSORS'], '1')
            self.assertEqual(display['WLR_DRM_NO_MODIFIERS'], '1')
            self.assertEqual(authentication['WLR_RENDERER'], 'pixman')
            self.assertEqual(authentication['LIBGL_ALWAYS_SOFTWARE'], '1')

    def test_protected_display_keeps_pixman_for_virtual_and_no_render_node_systems(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            dmi = root / 'sys/class/dmi/id'
            drm = root / 'sys/class/drm'
            dri = root / 'dev/dri'
            dmi.mkdir(parents=True)
            (dmi / 'sys_vendor').write_text('Microsoft Corporation')
            (dmi / 'product_name').write_text('Virtual Machine')
            (dmi / 'board_vendor').write_text('Microsoft')
            (drm / 'card0/device').mkdir(parents=True)
            (drm / 'card0/device/vendor').write_text('0x1414')
            dri.mkdir(parents=True)
            (dri / 'renderD128').touch()

            display = session.renderer_environment('display', dmi, drm, dri)

            self.assertEqual(display['WLR_RENDERER'], 'pixman')
            self.assertEqual(display['LIBGL_ALWAYS_SOFTWARE'], '1')

            (dmi / 'product_name').write_text('Physical Workstation')
            (dmi / 'sys_vendor').write_text('Example Hardware')
            (dmi / 'board_vendor').write_text('Example Hardware')
            (drm / 'card0/device/vendor').write_text('0x1002')
            (dri / 'renderD128').unlink()
            self.assertEqual(
                session.renderer_environment('display', dmi, drm, dri)['WLR_RENDERER'],
                'pixman')

    def test_non_utf8_firmware_identity_does_not_abort_sign_in(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'sys_vendor').write_bytes(b'OEM\xff')
            (root / 'product_name').write_bytes(b'Virtual Machine\x80')
            (root / 'renderD128').touch()
            self.assertTrue(session.requires_software_renderer(root, root, root))
            (root / 'product_name').write_bytes(b'Desktop\x80')
            self.assertFalse(session.requires_software_renderer(root, root, root))

    def test_worker_sets_renderer_per_protected_scope(self):
        library = SimpleNamespace(setexeccon=lambda value: 0)

        def capture(kind, release="v1.6.2-26"):
            captured = {}
            def execve(command, args, env):
                captured.update(env)
            with mock.patch.object(session, 'generation', return_value={'source': {'dms': release}, 'accounts': {
                    '1001': {'name': 'user', 'home': '/home/user'}}}), \
                 mock.patch.object(session.os, 'read', return_value=b'G'), \
                 mock.patch.object(session.os, 'close'), \
                 mock.patch.object(session.os, 'setgroups', create=True), \
                 mock.patch.object(session.os, 'setgid', create=True), \
                 mock.patch.object(session.os, 'setuid', create=True), \
                 mock.patch.object(session.ctypes, 'CDLL', return_value=library), \
                 mock.patch.object(session, 'requires_software_renderer', return_value=False), \
                 mock.patch.object(session, 'protected_keyboard_environment', return_value={
                     'XKB_DEFAULT_MODEL': 'pc105', 'XKB_DEFAULT_LAYOUT': 'us'}), \
                 mock.patch.object(session.os, 'execve', side_effect=execve):
                session.worker(kind, 1001, 1001, 'test-session')
            return captured

        display = capture('display')
        authentication = capture('authentication')
        self.assertEqual(display['WLR_RENDERER'], 'gles2')
        self.assertEqual(display['XKB_DEFAULT_LAYOUT'], 'us')
        self.assertNotIn('LIBGL_ALWAYS_SOFTWARE', display)
        self.assertEqual(authentication['WLR_RENDERER'], 'pixman')
        self.assertEqual(authentication['LIBGL_ALWAYS_SOFTWARE'], '1')
        candidate = capture('authentication', 'v2.0.0-7')
        for key in ('XDG_CONFIG_HOME', 'XDG_STATE_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME'):
            self.assertEqual(Path(candidate[key]).name, 'dms20')
        self.assertNotIn('XDG_DATA_HOME', authentication)

    def test_qt_clipboard_protocol_suppression_is_private_and_keeps_native_authentication(self):
        captured = {}
        def capture(command, args, env): captured.update(env)
        library = SimpleNamespace(setexeccon=lambda value: 0)
        for kind in ('authentication','display'):
            captured.clear()
            with mock.patch.object(session,'generation',return_value={'source':{'dms':'v1.6.2-26'},'accounts':{'1001':{'name':'user','home':'/home/user'}}}), \
                 mock.patch.object(session.os,'read',return_value=b'G'), \
                 mock.patch.object(session.os,'close'), \
                 mock.patch.object(session.os,'setgroups',create=True), \
                 mock.patch.object(session.os,'setgid',create=True), \
                 mock.patch.object(session.os,'setuid',create=True), \
                 mock.patch.object(session.ctypes,'CDLL',return_value=library), \
                 mock.patch.object(session,'protected_keyboard_environment',return_value={
                     'XKB_DEFAULT_MODEL':'pc105','XKB_DEFAULT_LAYOUT':'fr'}), \
                 mock.patch.object(session.os,'execve',side_effect=capture):
                session.worker(kind,1001,1001,'test-session')
            if kind=='authentication':
                disabled = captured['QT_WAYLAND_DISABLED_INTERFACES'].split(',')
                self.assertIn('wl_data_device_manager',disabled)
                self.assertIn('zwp_primary_selection_device_manager_v1',disabled)
                self.assertNotIn('wl_seat',disabled)
                self.assertNotIn('ext_session_lock_manager_v1',disabled)
                self.assertTrue(Path(captured['XDG_RUNTIME_DIR']).as_posix().endswith('/auth-1001/runtime'))
            else:
                self.assertNotIn('QT_WAYLAND_DISABLED_INTERFACES',captured)

    @unittest.skipUnless(__import__('os').name == 'posix', 'POSIX descriptor replacement')
    def test_readiness_reopens_an_atomically_replaced_record(self):
        import os
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'ready.json'
            path.write_bytes(b'old')
            replacement = path.with_name('next.json')
            replacement.write_bytes(b'new')
            real_fstat = os.fstat
            replaced = False

            def replace_before_stat(fd):
                nonlocal replaced
                if not replaced:
                    os.replace(replacement, path)
                    replaced = True
                return real_fstat(fd)

            with mock.patch.object(session.os, 'fstat', side_effect=replace_before_stat):
                self.assertEqual(session.private_file(path, owner=os.getuid(), retry_replaced=True), b'new')

    @unittest.skipUnless(__import__('os').name == 'posix', 'POSIX descriptor checks')
    def test_readiness_retry_does_not_accept_hardlinks_or_symlinks(self):
        import os
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'ready.json'
            path.write_bytes(b'heartbeat')
            alias = path.with_name('alias.json')
            os.link(path, alias)
            with self.assertRaisesRegex(RuntimeError, 'Unsafe fixed input'):
                session.private_file(path, owner=os.getuid(), retry_replaced=True)
            alias.unlink()
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                session.private_file(alias, owner=os.getuid(), retry_replaced=True)

    def test_invalid_readiness_fails_closed_without_escaping_the_monitor(self):
        with mock.patch.object(session, 'private_file', side_effect=RuntimeError('Unsafe fixed input')):
            failure = []
            self.assertFalse(session.authentication_ready(1001, failure))
            self.assertEqual(failure, ['readiness-input'])

    def test_malformed_readiness_reports_only_a_fixed_reason(self):
        with mock.patch.object(session, 'private_file', return_value=b'[]'):
            failure = []
            self.assertFalse(session.authentication_ready(1001, failure))
            self.assertEqual(failure, ['readiness-format'])

    def test_guardian_records_readiness_loss_before_retiring_scope(self):
        state = mock.Mock()

        def not_ready(_uid, failure):
            failure.append('heartbeat-age')
            return False

        with mock.patch.object(session, 'process', return_value=42), \
             mock.patch.object(session.select, 'select', return_value=([], [], [])), \
             mock.patch.object(session, 'authentication_ready', side_effect=not_ready), \
             mock.patch.object(session, 'record_guardian_event') as record, \
             mock.patch.object(session.os, 'setxattr', create=True), \
             mock.patch.object(session.os, 'close'), \
             mock.patch.object(session.subprocess, 'run') as run:
            session.monitor(1001, 123, 456, '815', [], state, '/dev/tty1', 'original')
        record.assert_called_once_with('815', 'heartbeat-age')
        self.assertEqual(run.call_args_list[0].args[0],
                         ['/usr/bin/loginctl', 'terminate-session', '815'])
        self.assertEqual(run.call_args_list[1].args[0],
                         ['/usr/bin/systemctl', 'stop', '--no-block', 'session-815.scope'])

    def test_admitted_scope_is_retired_even_when_logind_termination_times_out(self):
        import subprocess
        state = mock.Mock()
        with mock.patch.object(session, 'process', return_value=42), \
             mock.patch.object(session.select, 'select', return_value=([42], [], [])), \
             mock.patch.object(session, 'record_guardian_event') as record, \
             mock.patch.object(session.os, 'setxattr', create=True), \
             mock.patch.object(session.os, 'close'), \
             mock.patch.object(session.subprocess, 'run', side_effect=[subprocess.TimeoutExpired('loginctl', 3), mock.Mock()]) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                session.monitor(1001, 123, 456, '815', [], state, '/dev/tty1', 'original')
        state.unlink.assert_not_called()
        record.assert_called_once_with('815', 'session-owner-exited')
        self.assertEqual(run.call_args_list[1].args[0],
                         ['/usr/bin/systemctl', 'stop', '--no-block', 'session-815.scope'])

    def test_guardian_cleanup_still_retires_scope_if_console_restore_fails(self):
        state = mock.Mock()
        with mock.patch.object(session, 'process', return_value=42), \
             mock.patch.object(session.select, 'select', return_value=([42], [], [])), \
             mock.patch.object(session, 'record_guardian_event'), \
             mock.patch.object(session.os, 'close'), \
             mock.patch.object(session.os, 'setxattr', create=True, side_effect=PermissionError('label')), \
             mock.patch.object(session.subprocess, 'run') as run:
            with self.assertRaises(PermissionError):
                session.monitor(1001, 123, 456, '815', [], state, '/dev/tty1', 'original')
        self.assertEqual(run.call_args_list[-1].args[0],
                         ['/usr/bin/systemctl', 'stop', '--no-block', 'session-815.scope'])
        state.unlink.assert_not_called()

    def test_monitor_uses_inherited_owner_pidfd_across_exec_and_acknowledges_before_poll(self):
        state = mock.Mock()
        with mock.patch.object(session, 'process', side_effect=AssertionError('owner reopened')), \
             mock.patch.object(session.select, 'select', side_effect=[([], [], []), ([42], [], [])]), \
             mock.patch.object(session, 'authentication_ready', return_value=True), \
             mock.patch.object(session, 'record_guardian_event') as record, \
             mock.patch.object(session.os, 'close'), \
             mock.patch.object(session.os, 'write') as write, \
             mock.patch.object(session.os, 'setxattr', create=True), \
             mock.patch.object(session.subprocess, 'run'):
            session.monitor(1001, 123, 456, '815', [], state, '/dev/tty1', 'original',
                            handles=[42], ready_fd=71)
        write.assert_called_once_with(71, b'G')
        self.assertEqual(record.call_args_list[0], mock.call('815', 'monitor-ready', event='ready'))
        self.assertEqual(record.call_args_list[-1], mock.call('815', 'session-owner-exited'))
        state.unlink.assert_not_called()

    def test_failed_admission_retires_descendants_even_on_tty_error(self):
        children = [mock.Mock(), mock.Mock()]
        state = mock.Mock()
        with mock.patch.object(session.subprocess, 'run') as run, \
             mock.patch.object(session.os, 'setxattr', create=True, side_effect=OSError):
            with self.assertRaises(OSError):
                session.abort_start('815', children, state, '/dev/tty1', 'original')
            for child in children:
                child.kill.assert_called_once_with()
            run.assert_called_once_with(['/usr/bin/systemctl', 'stop', '--no-block',
                                        'session-815.scope'], check=True, timeout=3)
            run.reset_mock()
            session.abort_start('815', [], state, None, None)
            run.assert_not_called()

    def test_cold_auth_uses_remaining_budget_and_refuses_unready_workers(self):
        child = mock.Mock()
        child.poll.return_value = None
        with mock.patch.object(session, 'authentication_ready', side_effect=[False, True, False, False]), \
             mock.patch.object(session.time, 'monotonic', side_effect=[10, 14]), \
             mock.patch.object(session.time, 'sleep') as sleep, \
             mock.patch.object(session, 'record_guardian_event') as event:
            session.await_authentication(1001, '815', [child], 14)
            event.assert_not_called()
            with self.assertRaises(RuntimeError):
                session.await_authentication(1001, '815', [child], 14)
            event.assert_called_once_with('815', 'authentication-startup-timeout', event='refused')
            child.poll.return_value = 1
            with self.assertRaises(RuntimeError):
                session.await_authentication(1001, '815', [child], 14)
            event.assert_called_with('815', 'startup-worker-exited', event='refused')
            sleep.assert_called_once_with(.1)

    def test_guardian_initialization_failure_cannot_skip_scope_retirement(self):
        with mock.patch.object(session, 'process', side_effect=ProcessLookupError()), \
             mock.patch.object(session.os, 'setxattr', create=True), \
             mock.patch.object(session.subprocess, 'run') as run:
            with self.assertRaises(ProcessLookupError):
                session.monitor(1001, 123, 456, '815', [], mock.Mock(), '/dev/tty1', 'original')
        self.assertEqual(run.call_args_list[-1].args[0],
                         ['/usr/bin/systemctl', 'stop', '--no-block', 'session-815.scope'])

    def test_admission_waits_for_a_live_scope_attached_guardian(self):
        import os
        children = [SimpleNamespace(pid=201), SimpleNamespace(pid=202)]
        with mock.patch.object(session.os, 'pidfd_open', create=True, side_effect=[61, 62, 99]), \
             mock.patch.object(session.os, 'pipe2', create=True, return_value=(71, 72)), \
             mock.patch.object(session.os, 'fork', create=True, return_value=777), \
             mock.patch.object(session.os, 'read', return_value=b'G'), \
             mock.patch.object(session.os, 'close'), \
             mock.patch.object(session.select, 'select', side_effect=[([71], [], []), ([], [], [])]) as poll, \
             mock.patch.object(session.Path, 'read_text', return_value='0::/user.slice/user-1001.slice/session-815.scope'):
            session.start_guardian(1001, 123, 456, '815', children, mock.Mock(), '/dev/tty1',
                                   'original', '/fixed/controller', 42)
        self.assertEqual(poll.call_args_list[0], mock.call([71, 99], [], [], 3))
        self.assertEqual(poll.call_args_list[-1], mock.call([99], [], [], 0))

    def test_unacknowledged_guardian_fails_admission_and_closes_its_pidfd(self):
        with mock.patch.object(session.os, 'pidfd_open', create=True, return_value=99), \
             mock.patch.object(session.os, 'pipe2', create=True, return_value=(71, 72)), \
             mock.patch.object(session.os, 'fork', create=True, return_value=777), \
             mock.patch.object(session.os, 'close') as close, \
             mock.patch.object(session.select, 'select', return_value=([], [], [])), \
             mock.patch.object(session.signal, 'pidfd_send_signal', create=True) as kill:
            with self.assertRaisesRegex(RuntimeError, 'acknowledge'):
                session.start_guardian(1001, 123, 456, '815', [], mock.Mock(), '/dev/tty1',
                                       'original', '/fixed/controller', 42)
        kill.assert_called_once_with(99, session.signal.SIGKILL)
        self.assertIn(mock.call(99), close.call_args_list)


    @unittest.skipUnless(__import__('os').name == 'posix', 'POSIX console rollback')
    def test_preflight_failure_and_early_materialization_failure_leave_no_console_state(self):
        import os
        for failure in ('preflight','materialize'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as folder:
                state=Path(folder)
                with mock.patch.object(session,'STATE',state), \
                     mock.patch.object(session,'generation',return_value={'source':{'dms':'v2.0.0-8'},'accounts':{'1001':{'gid':1001}}}), \
                     mock.patch.object(session,'process',return_value=42), \
                     mock.patch.object(session,'session',return_value=('183','session-183.scope',111,222)), \
                     mock.patch.object(session.Path,'read_text',return_value='greyward_guard_u:greyward_guard_r:greyward_guard_t:s0'), \
                     mock.patch.object(session.subprocess,'check_output',return_value='tty1'), \
                     mock.patch.object(session.os,'getxattr',return_value=b'original'), \
                     mock.patch.object(session.os,'setxattr') as label, \
                     mock.patch.object(session.os,'close') as close, \
                     mock.patch.object(session.subprocess,'Popen') as child, \
                     mock.patch.object(materialize,'preflight',side_effect=RuntimeError('fixture') if failure=='preflight' else None), \
                     mock.patch.object(materialize,'materialize',side_effect=RuntimeError('fixture')):
                    with self.assertRaisesRegex(RuntimeError,'fixture'):
                        session.start(1001,123,456)
                child.assert_not_called()
                close.assert_called_once_with(42)
                if failure=='preflight':label.assert_not_called()
                else:
                    self.assertEqual(label.call_args_list,[
                        mock.call('/dev/tty1','security.selinux',b'system_u:object_r:greyward_as_seat_tty_t:s0'),
                        mock.call('/dev/tty1','security.selinux',b'original')])
                self.assertFalse((state/'seat-1001.json').exists())


class DesktopTheme(unittest.TestCase):
    def metadata(self, original):
        # Temporary fixtures are not root-owned packaging inputs. Model that
        # ownership only; retain actual types and data for the copy checks.
        def stat(path):
            value = original(path)
            return SimpleNamespace(st_uid=0, st_mode=value.st_mode & ~0o022, st_size=value.st_size)
        return stat

    def test_canonical_theme_and_buttons_are_in_the_actual_xdg_lookup_path(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            source = base / 'canonical'
            source.mkdir()
            (source / 'themerc').write_text('window.active.title.bg.color: #20242a\n')
            (source / 'close-active.svg').write_text('<svg/>')
            original = Path.lstat
            with mock.patch.object(Path, 'lstat', self.metadata(original)):
                assembly.copy_theme(source, base / 'display')
            installed = base / 'display/themes/Greyward/labwc'
            self.assertEqual({p.name: p.read_bytes() for p in installed.iterdir()},
                             {p.name: p.read_bytes() for p in source.iterdir()})

    def test_missing_or_unsupported_theme_inputs_fail(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            source = base / 'canonical'
            source.mkdir()
            original = Path.lstat
            with mock.patch.object(Path, 'lstat', self.metadata(original)):
                with self.assertRaisesRegex(RuntimeError, 'configuration missing'):
                    assembly.copy_theme(source, base / 'missing')
                (source / 'themerc').write_text('theme')
                (source / 'run.sh').write_text('unexpected executable')
                with self.assertRaisesRegex(RuntimeError, 'Unsafe canonical theme asset'):
                    assembly.copy_theme(source, base / 'unsupported')

    def test_user_owned_theme_cannot_become_privileged_display_input(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder)
            value = source.lstat()
            with mock.patch.object(Path, 'lstat', return_value=SimpleNamespace(
                    st_uid=1001, st_mode=value.st_mode, st_size=value.st_size)):
                with self.assertRaisesRegex(RuntimeError, 'Root-owned canonical theme'):
                    assembly.copy_theme(source, source / 'display')


class ExistingCompositorMigration(unittest.TestCase):
    def test_reads_pinned_fedora_45_compositor_receipt(self):
        import json
        with tempfile.TemporaryDirectory() as folder:
            inputs = Path(folder) / 'inputs.json'
            commit = '812de72967c11f7cded9644e43f3ef96d7dea4e1'
            digest = 'a' * 64
            receipt = {'schema': 'greyward.enrollment-inputs/v1',
                       'labwcCommit': commit, 'labwcSha256': digest}
            with mock.patch.object(assembly, 'trusted_root_file') as trusted:
                inputs.write_text(json.dumps(receipt))
                self.assertEqual(assembly.compositor_receipt(inputs), (commit, digest))
                trusted.assert_called_once_with(inputs)
                inputs.write_text(json.dumps(dict(receipt, labwcCommit='f' * 40)))
                with self.assertRaisesRegex(RuntimeError, 'Invalid compositor build receipt'):
                    assembly.compositor_receipt(inputs)

    def test_uses_only_compositor_bytes_recorded_by_existing_protected_manifest(self):
        import hashlib
        import json
        with tempfile.TemporaryDirectory() as folder:
            active = Path(folder) / 'active'
            (active / 'bin').mkdir(parents=True)
            compositor = active / 'bin/labwc'
            compositor.write_bytes(b'installed protected compositor')
            digest = hashlib.sha256(compositor.read_bytes()).hexdigest()
            (active / 'desktop.json').write_text(json.dumps({
                'schema': 'greyward.protected-desktop/v1',
                'source': {'labwc': '12987307a5de32db5acbb3f59d41277373ab969e'},
                'files': {'bin/labwc': digest},
            }))
            with mock.patch.object(assembly, 'trusted_root_file'):
                self.assertEqual(assembly.compositor_receipt(
                    Path(folder) / 'missing-inputs.json', active),
                    (assembly.LEGACY_LABWC_COMMIT, digest))

    def test_rejects_changed_compositor_against_existing_manifest(self):
        import hashlib
        import json
        with tempfile.TemporaryDirectory() as folder:
            active = Path(folder) / 'active'
            (active / 'bin').mkdir(parents=True)
            compositor = active / 'bin/labwc'
            compositor.write_bytes(b'changed compositor')
            (active / 'desktop.json').write_text(json.dumps({
                'schema': 'greyward.protected-desktop/v1',
                'source': {'labwc': '12987307a5de32db5acbb3f59d41277373ab969e'},
                'files': {'bin/labwc': hashlib.sha256(b'previous compositor').hexdigest()},
            }))
            with mock.patch.object(assembly, 'trusted_root_file'):
                with self.assertRaisesRegex(RuntimeError, 'receipt mismatch'):
                    assembly.compositor_receipt(Path(folder) / 'missing-inputs.json', active)


if __name__ == '__main__':
    unittest.main()
