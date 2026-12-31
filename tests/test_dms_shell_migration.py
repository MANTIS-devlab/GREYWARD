"""Contract tests for the explicit protected DMS shell migration."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from types import SimpleNamespace
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'packaging/greyward-enrollment/migrate-dms-shell.py'
try:
    import pwd  # noqa: F401
except ModuleNotFoundError:  # Windows contract tests do not call account lookups.
    sys.modules['pwd'] = types.ModuleType('pwd')
SPEC = importlib.util.spec_from_file_location('greyward_dms_shell_migration', SOURCE)
migration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(migration)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class DmsShellMigrationTests(unittest.TestCase):
    def test_quickshell_loader_rejects_missing_versions_even_with_zero_exit(self):
        for message in (b"version Qt_6.11_PRIVATE_API not found", b"loader error"):
            loaded = subprocess.CompletedProcess([], 0, stdout=b"libQt6Core.so.6", stderr=message)
            with patch.object(subprocess, 'run', return_value=loaded), self.assertRaises(RuntimeError):
                migration.check_qt_loader(Path('/candidate/qs'))
        loaded = subprocess.CompletedProcess([], 0, stdout=b"libQt6Core.so.6 => /usr/lib64/libQt6Core.so.6", stderr=b'')
        with patch.object(subprocess, 'run', return_value=loaded) as run:
            migration.check_qt_loader(Path('/candidate/qs'))
            self.assertNotIn('LD_LIBRARY_PATH', run.call_args.kwargs['env'])

    def test_quickshell_receipt_and_private_copy_must_match_current_rpm(self):
        desktop = Path('/test')
        for actual, recorded, installed in [(b'old', b'old', b'new'), (b'old', b'new', b'new'),
                                             (b'new', b'old', b'new'), (b'new', b'new', b'new')]:
            manifest = json.dumps({'files': {'bin/qs': sha(recorded)}}).encode()
            with self.subTest(actual=actual, recorded=recorded, installed=installed), \
                 patch.object(migration, 'trusted_file', side_effect=[manifest, actual]), \
                 patch.object(migration, 'verified_quickshell', return_value=installed), \
                 patch.object(migration, 'check_qt_loader') as check:
                if actual == recorded == installed:
                    migration.check_private_quickshell(desktop)
                    check.assert_called_once_with(desktop / 'bin/qs')
                else:
                    with self.assertRaises(RuntimeError):
                        migration.check_private_quickshell(desktop)
                    check.assert_not_called()

    def test_dnf_sees_the_qt_constraints_checked_by_the_cards_login(self):
        import runpy
        path = ROOT / 'packaging/greyward-dms/evolution'
        builder = runpy.run_path(str(path / 'build.py'))
        spec = (path / 'review.spec').read_text().splitlines()
        verifier = runpy.run_path(str(path.parent / 'verify.py'))
        self.assertEqual(set(builder['QT']), verifier['QT_RUNTIME'])
        for bad in ('', 'Requires: qt6-qtbase >= 6', 'Requires: qt6-qtbase = %{qt}',
                    'Requires: qt6-qtbase = 6\nRequires: qt6-qtbase = 7'):
            with self.assertRaises(ValueError):
                builder['qt_dependencies'](bad)
        receipt = json.loads((ROOT / 'environment/production/dms-fedora45-release.json').read_text())
        version = receipt['candidatePackages']['dms'].removeprefix('greyward-dms-').removesuffix('.x86_64')
        self.assertIn(f'Requires: greyward-dms = {version}', spec)


    def test_protected_layout_upgrade_never_replaces_local_commands(self):
        factory = (ROOT / 'environment/session/labwc/rc.xml').read_text()
        current = factory.replace('/usr/local/bin/greyward-session-lock', '/usr/bin/greyward-guard lock')
        self.assertIn('<regions dropIndicator="no">', current)
        visible = current.replace('dropIndicator="no"', 'dropIndicator="yes"')
        self.assertEqual(migration.decoration_update(visible.encode(), factory.encode()), current.encode())
        self.assertIsNone(migration.decoration_update(current.encode(), factory.encode()))
        # Reconstruct the previous signed layout without the new drop regions or keys.
        start = current.index('  <regions dropIndicator=')
        end = current.index('  </regions>\n', start) + len('  </regions>\n')
        prior = current[:start] + current[end:]
        start = prior.index('    <keybind key="W-Left">')
        prior = prior[:start] + prior[prior.index('  </keyboard>', start):]
        update = migration.decoration_update
        self.assertEqual(update(prior.encode(), factory.encode()), current.encode())
        self.assertEqual(update(current.encode(), prior.encode()), prior.encode())
        self.assertIsNone(update(prior.encode(), factory.replace('W-C-2', 'W-C-8').encode()))
        release50 = prior.replace('-u XDG_CONFIG_HOME -u XDG_DATA_HOME -u XDG_CACHE_HOME -u XDG_DATA_DIRS ', '')
        self.assertNotEqual(release50, current)
        self.assertEqual(migration.decoration_update(release50.encode(), factory.encode()), current.encode())
        start = release50.index('    <!-- The protected launcher')
        end = release50.index('  </windowRules>', start)
        previous = (release50[:start] + release50[end:]).encode()
        update = migration.decoration_update
        self.assertEqual(update(previous, factory.encode()), current.encode())
        self.assertIsNone(update(current.encode(), factory.encode()))
        self.assertIsNone(update(previous + b' ', factory.encode()))
        self.assertIsNone(update(previous, factory.encode() + b' '))

    def test_quiescent_check_rejects_account_name_before_scanning_processes(self):
        replies = [SimpleNamespace(stdout='[{"session":"49","seat":"seat0"}]'),
                   SimpleNamespace(stdout='Name=fixture-user\nClass=user\nSeat=seat0\nRemote=no\n')]
        with patch.object(migration.subprocess, 'run', side_effect=replies), patch.object(Path, 'iterdir') as scan:
            with self.assertRaisesRegex(RuntimeError, 'Log out'):
                migration.ensure_quiescent({'fixture-user'})
        scan.assert_not_called()

    def test_remote_logout_race_never_requeries_unrelated_session(self):
        for raw in ('[{"session":"138","seat":null}]', '[{"session":"138"}]'):
            with patch.object(migration.subprocess, 'run', return_value=SimpleNamespace(stdout=raw)) as run, patch.object(Path, 'iterdir', return_value=[]):
                if 'seat' in raw:
                    migration.ensure_quiescent({'fixture-user'})
                else:
                    with self.assertRaises(RuntimeError):
                        migration.ensure_quiescent({'fixture-user'})
                self.assertEqual(run.call_count, 1)
                self.assertIn('--json=short', run.call_args.args[0])

    def test_session_only_refresh_keeps_every_other_protected_digest(self):
        desktop={'schema':'greyward.protected-desktop/v1','files':{'verify.py':'a'*64,'session.py':'b'*64,'bin/labwc':'c'*64}}
        updated=migration.update_fixed_manifest(desktop, {'session.py': b'fixed guardian'})
        self.assertEqual(updated['files']['session.py'],sha(b'fixed guardian'))
        self.assertEqual(updated['files']['verify.py'],'a'*64)
        self.assertEqual(updated['files']['bin/labwc'],'c'*64)
        self.assertEqual(desktop['files']['session.py'],'b'*64)

    @unittest.skipUnless(hasattr(os, 'fork') and os.geteuid() == 0, 'isolated root required')
    def test_theme_rpm_hardlinks_are_exact_and_do_not_weaken_executable_checks(self):
        with tempfile.TemporaryDirectory(dir='/root') as path:
            factory = Path(path) / 'Greyward'
            factory.mkdir()
            theme = factory / 'themerc'
            theme.write_bytes(b'graphite')
            os.link(theme, factory.parent / 'themerc')
            with patch.object(migration, 'THEME_FACTORY', factory):
                self.assertEqual(migration.packaged_decoration('themerc'), b'graphite')
                with self.assertRaises(RuntimeError):
                    migration.trusted_file(theme)
                os.link(theme, factory / 'other')
                with self.assertRaises(RuntimeError):
                    migration.packaged_decoration('themerc')
                (factory.parent / 'themerc').unlink()
                with self.assertRaises((OSError, RuntimeError)):
                    migration.packaged_decoration('themerc')

    def test_graphite_accepts_only_complete_pinned_decorations(self):
        theme = ROOT / 'environment/session/labwc/Greyward'
        files = {f.name: f.read_bytes().replace(b'\r\n', b'\n') for f in theme.iterdir()}
        manifest = {'files': {migration.THEME_ROOT + name: sha(data) for name, data in files.items()}}
        with patch.object(migration, 'THEME_FACTORY', theme), \
                patch.object(migration, 'packaged_decoration', side_effect=files.__getitem__):
            self.assertEqual(migration.theme_inputs(manifest), {})
            original = files['themerc']
            files['themerc'] += b'\n# unreviewed'
            with self.assertRaisesRegex(RuntimeError, 'packaged decoration revision'):
                migration.theme_inputs(manifest)
            files['themerc'] = original
            manifest['files'][migration.THEME_ROOT + 'themerc'] = sha(b'personal')
            with self.assertRaisesRegex(RuntimeError, 'Preserve the existing theme'):
                migration.theme_inputs(manifest)

    def test_theme_round_trip_preserves_unrelated_inputs(self):
        def revision(raw):
            return migration.theme_revision({'themerc': sha(raw)})
        with tempfile.TemporaryDirectory() as path:
            factory = Path(path)
            source = factory / 'themerc'
            key = migration.THEME_ROOT + 'themerc'
            manifest = {'files': {'bin/labwc': sha(b'protected'), key: sha(b'A')}}
            with patch.object(migration, 'THEME_FACTORY', factory), \
                    patch.object(migration, 'packaged_decoration', side_effect=lambda name: (factory / name).read_bytes()), \
                    patch.object(migration, 'THEME_REVISIONS', {revision(b'A'), revision(b'B')}):
                for value in (b'B', b'A'):
                    source.write_bytes(value)
                    self.assertEqual(migration.theme_inputs(manifest), {key: value})
                    manifest['files'][key] = sha(value)
                    self.assertEqual(migration.theme_inputs(manifest), {})
                (factory / 'extra').touch()
                with self.assertRaisesRegex(RuntimeError, 'Unexpected packaged'):
                    migration.theme_inputs(manifest)


    def test_only_fully_vanished_closing_session_is_ignored(self):
        values={'State':'closing','Active':'no','Scope':'session-49.scope','User':'1000','Leader':'123'}
        with patch.object(migration.Path,'exists',return_value=False), patch.object(migration.subprocess,'run',return_value=SimpleNamespace(stdout='inactive')):
            self.assertTrue(migration.ended_session_locator(values,'49'))
            self.assertFalse(migration.ended_session_locator({**values,'Active':'yes'},'49'))
            self.assertFalse(migration.ended_session_locator({**values,'Scope':'session-50.scope'},'49'))
        with patch.object(migration.Path,'exists',return_value=True):
            self.assertFalse(migration.ended_session_locator(values,'49'))
        with patch.object(migration.Path,'exists',return_value=False), patch.object(migration.subprocess,'run',return_value=SimpleNamespace(stdout='active')):
            self.assertFalse(migration.ended_session_locator(values,'49'))

    def test_protected_login_input_refresh_is_detected_without_a_dms_version_change(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = Path(directory) / 'shell'
            (shell / 'Services').mkdir(parents=True)
            source = shell / 'Services/Authentication.qml'
            source.write_text('one-second readiness heartbeat')
            authentication = b'{"schema":"greyward.authentication-shell/v1"}\n'
            authentication_worker = b'launch immutable early splash before DMS'
            materialize = b'auth config version 17'
            keyboard_json = b'{"schema":"greyward.keyboard-settings/v1","model":"pc105","layout":"fr","variant":"","options":""}\n'
            keyboard_config = b'validated keyboard configuration module'
            session = b'private relative Wayland socket alias'
            verifier = b'protected helper domain verifier'
            manifest = {
                'source': {'dms': 'v1.6.2-14'},
                'files': {
                    'bin/dms': sha(b'current dms binary'),
                    'shell/Services/Authentication.qml': sha(b'one-second readiness heartbeat'),
                    'authentication-input/authentication.json': sha(authentication),
                    'authentication.py': sha(authentication_worker),
                    'materialize.py': sha(materialize),
                    'keyboard.json': sha(keyboard_json),
                    'keyboard_config.py': sha(keyboard_config),
                    'session.py': sha(session),
                    'verify.py': sha(verifier),
                },
            }
            self.assertTrue(migration.payload_matches_current(
                manifest, 'v1.6.2-14', sha(b'current dms binary'), shell,
                authentication, authentication_worker, materialize, keyboard_json,
                keyboard_config, session,
                verifier))

            source.write_text('100ms startup readiness poll')
            self.assertFalse(migration.payload_matches_current(
                manifest, 'v1.6.2-14', sha(b'current dms binary'), shell,
                authentication, authentication_worker, materialize, keyboard_json,
                keyboard_config, session,
                verifier))

            source.write_text('one-second readiness heartbeat')
            self.assertFalse(migration.payload_matches_current(
                manifest, 'v1.6.2-14', sha(b'new dms binary'), shell,
                authentication, authentication_worker, materialize, keyboard_json,
                keyboard_config, session,
                verifier))
            self.assertFalse(migration.payload_matches_current(
                manifest, 'v1.6.2-14', sha(b'current dms binary'), shell,
                authentication, authentication_worker, b'auth config version 18', keyboard_json,
                keyboard_config, session,
                verifier))
            self.assertFalse(migration.payload_matches_current(
                manifest, 'v1.6.2-14', sha(b'current dms binary'), shell,
                authentication, authentication_worker, materialize, keyboard_json,
                keyboard_config, b'old absolute Wayland socket',
                verifier))
            self.assertFalse(migration.payload_matches_current(
                manifest, 'v1.6.2-14', sha(b'current dms binary'), shell,
                authentication, b'old delayed auth startup', materialize, keyboard_json,
                keyboard_config, session,
                verifier))
            self.assertFalse(migration.payload_matches_current(
                manifest, 'v1.6.2-14', sha(b'current dms binary'), shell,
                authentication, authentication_worker, materialize, keyboard_json,
                keyboard_config, session,
                b'older verifier'))

    def test_manifest_refresh_replaces_only_dms_payload_and_keeps_account_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shell = root / 'shell'
            (shell / 'Services').mkdir(parents=True)
            (shell / 'Services/WlrOutputService.qml').write_text('response readiness')
            authentication = b'{"schema":"greyward.authentication-shell/v1"}\n'
            authentication_worker = b'launch immutable early splash before DMS'
            materialize = b'auth config version 18'
            keyboard_json = b'{"schema":"greyward.keyboard-settings/v1","model":"pc105","layout":"fr","variant":"","options":""}\n'
            keyboard_config = b'validated keyboard configuration module'
            session = b'private relative Wayland socket alias'
            verifier = b'approved USB helper session verifier'
            manifest = {
                'schema': 'greyward.protected-desktop/v1',
                'source': {'labwc': 'pinned-labwc', 'dms': 'v1.6.2-12'},
                'accounts': {'1001': {'name': 'fixture-user', 'gid': 1001}},
                'files': {
                    'bin/labwc': 'a' * 64,
                    'bin/dms': 'b' * 64,
                    'shell/Services/Old.qml': 'c' * 64,
                    'authentication-input/authentication.json': 'd' * 64,
                },
            }

            updated = migration.update_desktop_manifest(
                manifest, 'v1.6.2-13', 'e' * 64, shell, authentication,
                authentication_worker, materialize, keyboard_json,
                keyboard_config, session, verifier)

            self.assertEqual(updated['source']['dms'], 'v1.6.2-13')
            self.assertEqual(updated['accounts'], manifest['accounts'])
            self.assertEqual(updated['files']['bin/labwc'], 'a' * 64)
            self.assertEqual(updated['files']['bin/dms'], 'e' * 64)
            self.assertNotIn('shell/Services/Old.qml', updated['files'])
            self.assertEqual(updated['files']['shell/Services/WlrOutputService.qml'],
                             sha(b'response readiness'))
            self.assertEqual(updated['files']['authentication-input/authentication.json'],
                             sha(authentication))
            self.assertEqual(updated['files']['authentication.py'],
                             sha(authentication_worker))
            self.assertEqual(updated['files']['materialize.py'], sha(materialize))
            self.assertEqual(updated['files']['keyboard.json'], sha(keyboard_json))
            self.assertEqual(updated['files']['keyboard_config.py'], sha(keyboard_config))
            self.assertEqual(updated['files']['session.py'], sha(session))
            self.assertEqual(updated['files']['verify.py'], sha(verifier))
            self.assertEqual(manifest['source']['dms'], 'v1.6.2-12')

    def test_administration_receipt_repairs_stale_desktop_link(self):
        new_desktop = b'{"new":"receipt"}\n'
        admin = {'schema': 'greyward.administration/v1', 'desktop': 'a' * 64,
                 'files': {'worker.py': 'a' * 64}, 'tools': {'/usr/bin/sudo': 'b' * 64}}

        updated = migration.update_admin_manifest(admin, new_desktop)

        self.assertEqual(updated['desktop'], sha(new_desktop))
        self.assertEqual(updated['files'], admin['files'])
        self.assertEqual(updated['tools'], admin['tools'])
        self.assertEqual(admin['desktop'], 'a' * 64)

    def test_verifier_only_receipt_refresh_changes_only_the_verifier_digest(self):
        desktop = {
            'schema': 'greyward.protected-desktop/v1',
            'source': {'labwc': 'pinned', 'dms': 'v1.6.2-21'},
            'accounts': {'1000': {'name': 'fixture-user'}},
            'files': {'verify.py': 'a' * 64, 'bin/labwc': 'b' * 64},
        }

        with self.assertRaises(RuntimeError):
            migration.update_fixed_manifest(desktop, {'new-entry': b'unreviewed'})
        updated = migration.update_fixed_manifest(desktop, {'verify.py': b'new verifier'})

        self.assertEqual(updated['files']['verify.py'], sha(b'new verifier'))
        self.assertEqual(updated['files']['bin/labwc'], 'b' * 64)
        self.assertEqual(desktop['files']['verify.py'], 'a' * 64)

    @unittest.skipUnless(os.name != 'nt' and hasattr(os, 'geteuid')
                         and os.geteuid() == 0
                         and Path('/usr/bin/chcon').is_file(),
                         'requires root Linux migration primitives')
    def test_verifier_only_migration_refreshes_linked_receipts_atomically(self):
        for fixed_input in ('verify.py', 'session.py'):
            with self.subTest(fixed_input=fixed_input):
                self.exercise_fixed_input_migration(fixed_input)

    @unittest.skipUnless(hasattr(os, 'fork') and os.geteuid() == 0, 'requires isolated root')
    def test_interruption_never_splits_guardian_and_admin_receipts(self):
        for point in ('before', 'after', 'receipt', 'settled'):
            with self.subTest(point=point):
                self.exercise_fixed_input_migration('verify.py', point)

    def exercise_fixed_input_migration(self, fixed_input, cut=None):
        with tempfile.TemporaryDirectory(prefix='greyward-verifier-migration-',
                                          dir='/root') as directory:
            root = Path(directory)
            seat = root / 'seat'
            seat.mkdir(mode=0o755)
            base, admin, source = seat / 'desktop', seat / 'administration', root / 'source'
            base.mkdir(mode=0o755)
            admin.mkdir(mode=0o755)
            source.mkdir(mode=0o755)
            old_verifier = b'# old verifier\nVALUE = False\n'
            new_verifier = b'# new verified helper policy\nVALUE = True\n'
            (base / fixed_input).write_bytes(old_verifier)
            (source / fixed_input).write_bytes(new_verifier)
            (base / fixed_input).chmod(0o444)
            (source / fixed_input).chmod(0o444)
            desktop = {
                'schema': 'greyward.protected-desktop/v1',
                'source': {'dms': 'v1.6.2-21'},
                'accounts': {'1000': {'name': 'synthetic-user'}},
                'files': {fixed_input: sha(old_verifier)},
            }
            desktop_bytes = (json.dumps(desktop, indent=2) + '\n').encode()
            (base / 'desktop.json').write_bytes(desktop_bytes)
            (base / 'desktop.json').chmod(0o444)
            admin_manifest = {
                'schema': 'greyward.administration/v1',
                'desktop': sha(desktop_bytes), 'files': {}, 'tools': {},
            }
            admin_bytes = (json.dumps(admin_manifest, indent=2) + '\n').encode()
            (admin / 'manifest.json').write_bytes(admin_bytes)
            (admin / 'manifest.json').chmod(0o444)

            inputs = root / 'inputs.json'
            inputs.write_bytes(b'{}')
            receipt = root / 'transaction.json'
            with patch.multiple(migration, BASE=base, ADMIN=admin, INPUTS=inputs):
                receipt.write_bytes(migration.encode_record({
                    'schema': 'greyward.installer-enrollment/v1', 'phase': 'PENDING_SESSION',
                    'inputs': migration.seat_inputs(base, admin), 'accounts': ['synthetic-user']}))
            receipt.chmod(0o600)
            # Ubuntu CI has chcon but no SELinux labels. Emulate only that
            # syscall boundary there; on a SELinux host retain real chcon.
            # Root ownership, atomic replacement and linked receipts remain
            # exercised on both platforms. Production never bypasses chcon.
            real_run = migration.subprocess.run
            label_copies = []
            def copy_label(command, **kwargs):
                if command[0] == '/usr/bin/chcon':
                    self.assertEqual(command[1], '--reference')
                    self.assertTrue(kwargs['check'])
                    self.assertEqual(Path(command[2]).parent, Path(command[3]).parent)
                    label_copies.append(command)
                    if not Path('/sys/fs/selinux/enforce').exists():
                        return subprocess.CompletedProcess(command, 0)
                return real_run(command, **kwargs)

            with patch.object(migration, 'LOCK', root / 'migration.lock'), \
                    patch.object(migration, 'ensure_quiescent'), \
                    patch.object(migration.subprocess, 'run', side_effect=copy_label):
                with patch.multiple(migration, BASE=base, ADMIN=admin, INPUTS=inputs, RECEIPT=receipt):
                    self.check_publication(base, admin, source, fixed_input, cut, old_verifier,
                                           new_verifier)
                    self.assertEqual(json.loads(receipt.read_bytes())['inputs'], migration.seat_inputs(base, admin))
                    self.assertFalse((root / '.seat-publication.json').exists())
            if cut in ('after', 'receipt', 'settled'):
                return
            label_copies = [x for x in label_copies if Path(x[2]).parent != root]
            refreshed_desktop = json.loads((base / 'desktop.json').read_bytes())
            refreshed_admin = json.loads((admin / 'manifest.json').read_bytes())
            self.assertEqual((base / fixed_input).read_bytes(), new_verifier)
            self.assertEqual(refreshed_desktop['files'][fixed_input], sha(new_verifier))
            self.assertEqual(refreshed_admin['desktop'], sha((base / 'desktop.json').read_bytes()))
            self.assertEqual(len(label_copies), 3)

    def check_publication(self, base, admin, source, fixed_input, cut, old_verifier, new_verifier):
        if cut:
            exchange = migration.exchange_shell
            write = migration.atomic_write
            finish = migration.finish_receipt
            def interrupt(active, candidate):
                if cut == 'before':
                    os._exit(47)
                exchange(active, candidate)
                if cut == 'after':
                    os._exit(47)
            def commit(path, *args):
                write(path, *args)
                if cut == 'receipt' and path == migration.RECEIPT:
                    os._exit(47)
            def settle():
                pending = migration.RECEIPT.with_name('.seat-publication.json').exists()
                finish()
                if pending and cut == 'settled':
                    os._exit(47)
            pid = os.fork()
            if not pid:
                with (patch.object(migration, 'exchange_shell', side_effect=interrupt),
                      patch.object(migration, 'atomic_write', side_effect=commit),
                      patch.object(migration, 'finish_receipt', side_effect=settle)):
                    migration.migrate_verifier_only(base, admin, source)
                os._exit(1)
            self.assertEqual(os.waitpid(pid, 0)[1], 47 << 8)
            live = (base / 'desktop.json').read_bytes()
            self.assertEqual(json.loads((admin / 'manifest.json').read_bytes())['desktop'], sha(live))
            migration.trusted_tree(base, json.loads(live))
            self.assertEqual((base / fixed_input).read_bytes(), old_verifier if cut == 'before' else new_verifier)
            stage = migration.staging_area(base)
            self.assertTrue(stage.is_dir())
            for _ in range(2):
                with migration.migration_lock(base):
                    self.assertFalse(stage.exists())
                    self.assertEqual((base / 'desktop.json').read_bytes(), live)
            if cut in ('after', 'receipt', 'settled'):
                return
        result = migration.migrate_verifier_only(base, admin, source, session_only=(fixed_input == 'session.py'))
        self.assertIn("refreshed", result)

    @unittest.skipUnless(os.name != 'nt' and hasattr(os, 'geteuid') and os.geteuid() == 0,
                         'requires root Linux ownership primitives')
    @unittest.skipUnless(sys.platform == "linux", "Fedora filesystem exchange")
    def test_shell_exchange_and_rollback_preserve_previous_inodes(self):
        with tempfile.TemporaryDirectory() as root:
            active, staged = Path(root)/'shell', Path(root)/'staged'
            active.mkdir()
            staged.mkdir()
            (active/'main.qml').write_text('known')
            (staged/'main.qml').write_text('candidate')
            before = (active/'main.qml').stat().st_ino
            migration.exchange_shell(active, staged)
            self.assertEqual((active/'main.qml').read_text(), 'candidate')
            self.assertEqual((staged/'main.qml').stat().st_ino, before)
            migration.exchange_shell(active, staged)
            migration.sync_path(active.parent)
            self.assertEqual((active/'main.qml').stat().st_ino, before)
            with self.assertRaises(OSError):
                migration.exchange_shell(active, Path(root)/'missing')
            self.assertEqual((active/'main.qml').read_text(), 'known')

    def test_atomic_write_keeps_original_when_label_copy_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'verify.py'
            target.write_bytes(b'previous verifier')
            with (patch.object(os, 'chown', create=True),
                  patch.object(migration.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'chcon'))):
                with self.assertRaises(subprocess.CalledProcessError):
                    migration.atomic_write(target, b'candidate', 0o444, target)
            self.assertEqual(target.read_bytes(), b'previous verifier')
            self.assertEqual(list(Path(directory).iterdir()), [target])

    @unittest.skipUnless(hasattr(os, 'geteuid') and os.geteuid() == 0, 'isolated root')
    def test_retry_does_not_remove_an_existing_pid_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'receipt'
            target.write_bytes(b'old')
            other = target.with_name('.receipt.migration-' + str(os.getpid()))
            other.write_bytes(b'unrelated')
            with patch.object(migration.subprocess, 'run'):
                migration.atomic_write(target, b'new', 0o600, target)
            self.assertEqual(other.read_bytes(), b'unrelated')
            self.assertEqual(target.read_bytes(), b'new')

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'isolated root')
    def test_staging_cleanup_is_bounded_and_repeatable(self):
        with tempfile.TemporaryDirectory(dir='/root') as directory:
            root = Path(directory)
            base = root / 'seat/desktop'
            base.mkdir(parents=True)
            (base / 'desktop.json').write_bytes(b'{}')
            old = root / '.dms-migration-ztvwcunj'
            old.mkdir(mode=0o700)
            (old / 'assembled/shell').mkdir(parents=True)
            (old / 'assembled/authentication.json').touch()
            work = root / '.dms-migration-work'
            work.mkdir(mode=0o700)
            (work / 'dms').touch()
            other = root / '.dms-migration-unrelated'
            other.mkdir(mode=0o700)
            with patch.multiple(migration, BASE=base, LOCK=root / 'lock', RECEIPT=root / 'receipt'):
                for _ in range(2):
                    with migration.migration_lock(base):
                        self.assertFalse(work.exists())
                        self.assertFalse(old.exists())
                        self.assertTrue(other.exists())
                work.mkdir(mode=0o700)
                for name in ('unexpected', 'assembled'):
                    item = work / name
                    if name == 'unexpected':
                        item.touch()
                    else:
                        item.symlink_to(base)
                    with self.assertRaises(RuntimeError), migration.migration_lock(base):
                        self.fail('accepted unexpected staging')
                    item.unlink()
                mount = f'1 2 0:1 / {work}/assembled rw - tmpfs tmpfs rw'
                with patch.object(Path, 'read_text', return_value=mount):
                    with self.assertRaisesRegex(RuntimeError, 'Mount in protected'):
                        migration.discard_stage(work, assembly=True)
                self.assertEqual((base / 'desktop.json').read_bytes(), b'{}')

    def test_verifier_only_migration_is_quiescent_and_updates_linked_receipts(self):
        source = SOURCE.read_text()
        self.assertIn("parser.add_argument('--refresh-verifier-only'", source)
        self.assertIn('def migrate_verifier_only(', source)
        self.assertIn('ensure_quiescent(accounts)', source)
        self.assertIn("verifier_source = desktop_source / 'verify.py'", source)
        self.assertIn("atomic_write(base / 'verify.py', verifier_bytes", source)
        self.assertIn("atomic_write(desktop_path, new_desktop_bytes", source)
        self.assertIn("atomic_write(admin_path, new_admin_bytes", source)
        self.assertIn("exchange_shell(live, candidate)", source)

    def test_admin_payload_is_exact_and_never_approves_new_tool_bytes(self):
        sources = migration.ADMIN_SOURCES
        tools = {name: 'b' * 64 for name in ('/usr/bin/sudo', '/usr/bin/bash', '/usr/bin/unix_chkpwd')}
        files = {name: 'a' * 64 for name in sources}
        files['unix_chkpwd'] = 'b' * 64
        old = dict(schema='greyward.administration/v1', files=files, tools=tools)
        inventory = ''.join(f'{path}\t{sha(name.encode())}\n' for name, path in sources.items())
        data = {path: name.encode() for name, path in sources.items()}
        with (patch.object(migration, 'trusted_file', side_effect=lambda path, _: data[path]),
              patch.object(migration.subprocess, 'check_output', return_value=inventory) as query):
            self.assertEqual(migration.admin_inputs(old)['terminal'], b'terminal')
            self.assertEqual(files['terminal'], 'a' * 64)
            for bad in ('', inventory + inventory, inventory.replace(sha(b'terminal'), '0' * 64)):
                query.return_value = bad
                with self.assertRaisesRegex(RuntimeError, 'package mismatch'):
                    migration.admin_inputs(old)
            query.return_value = inventory
            for field, key in [('tools', '/usr/bin/bash'), ('files', 'worker.py')]:
                bad = dict(old, **{field: {k: v for k, v in old[field].items() if k != key}})
                with self.assertRaisesRegex(RuntimeError, 'Incomplete'):
                    migration.admin_inputs(bad)
            files['unix_chkpwd'] = 'c' * 64
            with self.assertRaisesRegex(RuntimeError, 'Incomplete'):
                migration.admin_inputs(old)

    def test_administration_receipt_rejects_malformed_desktop_link(self):
        admin = {'schema': 'greyward.administration/v1', 'desktop': 'not-a-digest',
                 'files': {}, 'tools': {}}
        with self.assertRaisesRegex(RuntimeError, 'Administration receipt is invalid'):
            migration.update_admin_manifest(admin, b'new')

    def test_migration_is_explicit_and_installed_by_enrollment_package(self):
        source = SOURCE.read_text()
        spec = (ROOT / 'packaging/greyward-enrollment/greyward-enrollment.spec').read_text()
        self.assertIn('ensure_quiescent(accounts)', source)
        self.assertIn('greyward-migrate-protected-dms-shell', spec)
        self.assertIn('Log out of the protected desktop first', source)
        self.assertIn("'greyward_as_auth_runtime_t'", source)
        self.assertIn("'greyward_as_auth_exec_t'", source)
        self.assertIn("session_source = desktop_source / 'session.py'", source)
        self.assertIn("verifier_source = desktop_source / 'verify.py'", source)
        self.assertIn("authentication_source = desktop_source / 'authentication.py'", source)
        self.assertIn("'authentication.py'] = digest(authentication_worker)", source)
        self.assertIn("atomic_write(base / 'authentication.py', authentication_worker_bytes", source)
        self.assertIn("'session.py'] = digest(session)", source)
        self.assertIn("'verify.py'] = digest(verifier)", source)
        self.assertIn("atomic_write(base / 'verify.py', verifier_bytes", source)

    def test_quiescent_migration_applies_usb_policy_and_labels_both_helpers(self):
        source = SOURCE.read_text()
        self.assertIn('def activate_usbguard_approval_policy(accounts):', source)
        self.assertIn("'/usr/sbin/semodule', '-i', str(USBGUARD_POLICY)", source)
        self.assertIn("'/usr/sbin/restorecon', str(helper)", source)
        self.assertIn("'/usr/sbin/matchpathcon', '-V', str(helper)", source)
        self.assertIn("runtime / 'usbguard-approval'", source)
        self.assertIn("instance / 'instance.lock'", source)
        self.assertIn("instance / 'ipc.sock'", source)
        self.assertIn("activate_usbguard_approval_policy(accounts)", source)
        self.assertIn("greyward-usbguard-approval'", source)
        self.assertIn("greyward-usbguard-auth-approval'", source)
        self.assertLess(source.rindex('activate_usbguard_approval_policy(accounts)'),
                        source.index('payload_matches_current(desktop', source.index('def migrate(assembler=')))

    def label_test_runtime(self, runtime):
        # Only the parent normally belongs to root. Keep real mode/type checks
        # on every path in user-owned build environments too.
        check = migration._owned_runtime_directory
        def owned(path, uid):
            if path == runtime.parent:
                self.assertEqual(uid, 0)
                uid = os.getuid()
            return check(path, uid)
        with patch.object(migration, '_owned_runtime_directory', side_effect=owned):
            migration.label_existing_usbguard_runtime(runtime, os.getuid())

    @unittest.skipUnless(hasattr(socket, 'AF_UNIX') and hasattr(os, 'getuid'), 'requires Unix domain sockets')
    def test_migration_relabels_only_owned_existing_usbguard_runtime_endpoints(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory) / 'runtime'
            by_id = runtime / 'quickshell/by-id/instance-a'
            by_id.mkdir(parents=True)
            metadata = runtime / 'usbguard-approval'
            metadata.mkdir(mode=0o700)
            readiness = metadata / 'readiness.json'
            instance_lock = by_id / 'instance.lock'
            readiness.write_text('{}\n')
            instance_lock.write_text('{}\n')
            readiness.chmod(0o600)
            instance_lock.chmod(0o600)
            usb_socket = socket.socket(socket.AF_UNIX)
            try:
                usb_socket.bind(str(by_id / 'ipc.sock'))
                (by_id / 'ipc.sock').chmod(0o600)
                with patch.object(migration.subprocess, 'run') as run:
                    self.label_test_runtime(runtime)
                relabelled = [call.args[0][-1] for call in run.call_args_list
                              if call.args[0][0] == '/usr/sbin/restorecon']
                self.assertEqual(set(relabelled), {
                    str(metadata), str(readiness),
                    str(by_id / 'instance.lock'),
                    str(by_id / 'ipc.sock'),
                })
                self.assertEqual(len(run.call_args_list), 8)
            finally:
                usb_socket.close()

    @unittest.skipUnless(os.name != 'nt', 'Windows symlink privilege is not assumed')
    def test_migration_refuses_symlinked_usbguard_runtime_endpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory) / 'runtime'
            runtime.mkdir()
            target = Path(directory) / 'target'
            target.write_text('{}\n')
            metadata = runtime / 'usbguard-approval'
            metadata.mkdir(mode=0o700)
            (metadata / 'readiness.json').symlink_to(target)
            with self.assertRaisesRegex(RuntimeError, 'Unsafe protected authentication runtime endpoint'):
                self.label_test_runtime(runtime)


    def test_broker_refresh_checks_the_actual_installed_executable(self):
        names = ('greyward-application-security-workflows', 'greyward-application-security')
        for index, name in enumerate(names):
            for correct in (True, False):
                active = type('Result', (), {'returncode': 0})()
                inactive = type('Result', (), {'returncode': 3})()
                calls = [active, None, inactive] if not index else [inactive, active, None]
                expected = '/usr/libexec/' + (name if correct else names[1-index])
                with self.subTest(unit=name, correct=correct), \
                     patch.object(migration.subprocess, 'run', side_effect=calls) as run, \
                     patch.object(migration.subprocess, 'check_output', return_value='123'), \
                     patch.object(migration.os.path, 'samefile', side_effect=lambda proc, binary: (
                         proc == '/proc/123/exe' and binary == expected)):
                    if correct:
                        migration.refresh_installed_broker()
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'installed executable'):
                            migration.refresh_installed_broker()
                    self.assertEqual(run.call_args_list[index+1].args[0],
                                     ['/usr/bin/systemctl', 'restart', name + '.service'])

    def test_migration_does_not_report_success_without_an_active_broker(self):
        with patch.object(migration.subprocess,'run',return_value=type('Result',(),{'returncode':3})()):
            with self.assertRaisesRegex(RuntimeError,'not active'):
                migration.refresh_installed_broker()


class PendingUpgradeTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'isolated root')
    def test_lock_wait_recovers_once_and_expires(self):
        import fcntl
        with tempfile.TemporaryDirectory() as root, patch.object(migration, 'LOCK', Path(root) / 'lock'):
            with migration.seat_lock():
                with (patch('time.monotonic', side_effect=[0, 0.1, 5.1]), patch('time.sleep') as wait,
                      self.assertRaises(BlockingIOError), migration.seat_lock()):
                    self.fail('accepted contested lock')
                wait.assert_called_once()
            with (patch.object(fcntl, 'flock', side_effect=[BlockingIOError(), None]),
                  patch('time.sleep') as wait, migration.seat_lock()):
                wait.assert_called_once()

    def exercise(self, scenario):
        with tempfile.TemporaryDirectory() as root:
            receipt = Path(root) / 'transaction.json'
            marker = receipt.with_name('.seat-upgrade.json')
            old = b'{"inputs":{"seat":"old"}}'
            receipt.write_bytes(old)
            if scenario in ('changed', 'aborted-changed'):
                receipt.write_bytes(b'{"inputs":{}}')
            elif scenario == 'published':
                receipt.write_bytes(b'{"inputs":{"seat":"current"}}')
            elif scenario == 'changed-account':
                receipt.write_bytes(b'{"inputs":{"seat":"current"},"accounts":["different"]}')
            marker.write_text(json.dumps({'schema': 2, 'retained': sha(b'{}'),
                                          'source': ['0', '0.1.0', '122.fc45'],
                                          'target': '0.1.0-123.fc45', 'before': sha(old)}))
            with (patch.object(migration, 'RECEIPT', receipt),
                  patch.object(migration, 'trusted_file', side_effect=lambda p, n: p.read_bytes()),
                  patch.object(migration, 'seat_inputs', return_value={'seat':'current'}),
                  patch.object(migration, 'migration_lock') as lock,
                  patch.object(migration, 'seat_lock'),
                  patch.object(migration, 'sync_path'),
                  patch.object(migration, 'migrate') as migrate,
                  patch.object(migration, 'check_private_quickshell',
                               side_effect=RuntimeError('ABI mismatch') if scenario == 'stale-qs' else None) as verify_qs,
                  patch.object(migration, 'refresh_installed_broker') as refresh,
                  patch.object(subprocess, 'check_output', side_effect=[
                      'old' if scenario == 'rollback' else
                      '0.1.0-122.fc45' if scenario.startswith('aborted') else '0.1.0-123.fc45',
                      b'Permissive' if scenario == 'permissive' else b'Enforcing']),
                  patch.object(subprocess, 'run') as run):
                if scenario in ('verification', 'packages', 'aborted-failed'):
                    failure = subprocess.CalledProcessError(1, 'check')
                    run.side_effect = [failure] if scenario == 'packages' else [None, failure]
                if scenario in ('published', 'upgrade', 'aborted'):
                    migration.apply_pending_upgrade()
                    self.assertFalse(marker.exists())
                    self.assertEqual(migrate.call_count, int(scenario == 'upgrade'))
                    self.assertEqual(lock.call_count, int(scenario == 'published'))
                    self.assertEqual(refresh.call_count, int(scenario != 'aborted'))
                    self.assertEqual(verify_qs.call_count, int(scenario != 'aborted'))
                    self.assertEqual(run.call_args.args[0], ['/usr/libexec/greyward-enrollment', 'check'])
                else:
                    with self.assertRaises((RuntimeError, subprocess.CalledProcessError)):
                        migration.apply_pending_upgrade()
                    self.assertTrue(marker.exists())
                    self.assertEqual(migrate.call_count, int(scenario in ('verification', 'stale-qs')))

    def test_only_verified_forward_upgrade_consumes_intent(self):
        for case in ('upgrade', 'published', 'stale-qs', 'verification', 'packages', 'changed', 'changed-account',
                     'rollback', 'permissive', 'aborted', 'aborted-changed', 'aborted-failed'):
            with self.subTest(case=case):
                self.exercise(case)


if __name__ == '__main__':
    unittest.main()
