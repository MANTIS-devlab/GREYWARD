import subprocess
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]))
from greyward_security_context.clamav import result_for

class ClamAvResultTests(unittest.TestCase):
    def test_fd_delivery_failure_never_becomes_clean(self):
        result=subprocess.CompletedProcess(['clamdscan'], 0, '/proc/self/fd/3: no reply from clamd\n', '')
        self.assertEqual(result_for(result)['state'], 'UNAVAILABLE')
    def test_removed_source_never_becomes_clean(self):
        result=subprocess.CompletedProcess(['clamdscan'], 0, '/gone: OK\\n', '')
        self.assertEqual(result_for(result, source_present=False)['state'], 'SOURCE_REMOVED')
    def test_timeout_is_typed(self):
        import greyward_security_context.clamav as clamav
        from unittest.mock import patch
        with patch('subprocess.run', side_effect=subprocess.TimeoutExpired(['clamdscan'], 1)):
            with patch.object(clamav, 'permitted', return_value=True), patch('greyward_security_context.file_security._safe_path', return_value=Path(__file__)), patch.object(clamav, 'status', return_value={'status':'CURRENT','database_version':'fixture'}), patch('greyward_security_context.file_security._open_readonly_nofollow', side_effect=subprocess.TimeoutExpired(['clamscan'], 1)):
                self.assertEqual(clamav.scan(__file__, timeout=0.001)['state'], 'TIMEOUT')
    def test_explicit_ok_is_clean(self):
        result=subprocess.CompletedProcess(['clamdscan'], 0, '/safe: OK\n', '')
        self.assertEqual(result_for(result)['state'], 'CLEAN')
    def test_explicit_found_is_threat(self):
        result=subprocess.CompletedProcess(['clamdscan'], 1, '/eicar: Eicar-Signature FOUND\n', '')
        self.assertEqual(result_for(result)['state'], 'THREAT')

    def test_missing_definitions_do_not_become_ready_from_updater_activity(self):
        import greyward_security_context.clamav as clamav
        from unittest.mock import patch
        with patch.object(clamav, '_database_files', return_value=[]), patch.object(clamav, '_version', return_value='1'):
            value = clamav.status()
        self.assertEqual(value['status'], 'UNAVAILABLE')
        self.assertEqual(value['definitions_state'], 'MISSING')

    def test_missing_definitions_report_unavailable_without_service_probes(self):
        import greyward_security_context.clamav as clamav
        from unittest.mock import patch
        with patch.object(clamav, '_database_files', return_value=[]), patch.object(clamav, '_version', return_value='1'):
            value = clamav.status()
        self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_status_uses_definition_publication_not_copy_timestamp(self):
        import datetime as dt
        import tempfile
        from unittest.mock import patch
        import greyward_security_context.clamav as clamav
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            daily, main = root / 'daily.cld', root / 'main.cvd'
            now = int(dt.datetime.now().timestamp())
            def header(path, published, version=1):
                path.write_text(f'ClamAV-VDB:fixture:{version}:10:90:X:X:publisher:{published}'.ljust(512))
            header(main, now - 86400 * 365)
            header(daily, now)
            with patch.object(clamav, '_database_files', return_value=[daily, main]), patch.object(clamav, '_version', return_value='1'):
                value = clamav.status()
                self.assertEqual(value['status'], 'CURRENT')
                self.assertEqual(value['realtime_protection'], 'NOT_PROVIDED')
                self.assertIsNone(value['last_successful_update'])
                generation = value['database_version']
                header(daily, now, 2)
                self.assertNotEqual(clamav.status()['database_version'], generation)
                header(daily, now - clamav.MAX_DATABASE_AGE - 60)
                self.assertEqual(clamav.status()['status'], 'OUTDATED')
                header(daily, now + 600)
                self.assertEqual(clamav.status()['status'], 'ERROR')
                daily.write_text('malformed')
                self.assertEqual(clamav.status()['status'], 'UNAVAILABLE')

    def test_cached_status_shares_probes_but_not_replaced_definitions_or_timestamps(self):
        import tempfile
        import greyward_security_context.clamav as clamav
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / 'daily.cvd'
            database.write_text('one')
            with patch.object(clamav, '_status_cache', None), \
                 patch.object(clamav, '_database_files', return_value=[database]), \
                 patch.object(clamav, 'status', side_effect=lambda: {'status': 'CURRENT', 'observed_at': 'original'}) as raw:
                for _ in range(64):
                    value = clamav.cached_status()
                    self.assertEqual(value['observed_at'], 'original')
                    value['status'] = 'mutated by caller'
                self.assertEqual(raw.call_count, 1)
                database.write_text('replacement definitions')
                self.assertEqual(clamav.cached_status()['status'], 'CURRENT')
                self.assertEqual(raw.call_count, 2)
                with patch.object(clamav.time, 'monotonic', return_value=10**12):
                    clamav.cached_status()
                self.assertEqual(raw.call_count, 3)

    def test_update_evidence_is_typed_and_scoped(self):
        from greyward_security_context.history_evidence import definition_update_result
        from unittest.mock import MagicMock
        reader = MagicMock()
        def result(*lines):
            reader.get_previous.side_effect = [{'MESSAGE': line} for line in lines] + [{}]
            return definition_update_result(open_journal=lambda: reader)
        reader.__enter__.return_value = reader
        self.assertEqual(result('freshclam daemon started', 'ERROR: private path'), 'FAILED')
        reader.this_boot.assert_called_once()
        reader.add_match.assert_called_once_with(_SYSTEMD_UNIT='clamav-freshclam.service', _EXE='/usr/bin/freshclam')
        self.assertEqual(result('main.cld updated', 'ERROR: update failed'), 'FAILED')
        self.assertEqual(result('daily.cvd updated', 'ERROR: update failed'), 'DAILY_CURRENT')
        self.assertEqual(result('daily.cld database is up-to-date'), 'DAILY_CURRENT')
        self.assertEqual(result('freshclam daemon started'), 'UNKNOWN')

    def test_updater_errors_cannot_change_scanner_evidence(self):
        from greyward_security_context.clamav import with_update_health
        from unittest.mock import Mock, patch
        dbus = Mock()
        proxy = dbus.Interface.return_value
        proxy.GetUnit.side_effect = PermissionError()
        proxy.GetDefinitionUpdateResult.return_value = 'FAILED'
        with patch.dict(sys.modules, {'dbus': dbus}):
            value = with_update_health({'status':'CURRENT'})
            self.assertEqual(value['update_service_state'], 'UNKNOWN')
            self.assertEqual(value['status'], 'CURRENT')
            self.assertTrue(value['update_failure_state'])
            proxy.GetUnit.side_effect = None
            proxy.Get.return_value = 'active'
            proxy.GetDefinitionUpdateResult.side_effect = TimeoutError()
            value = with_update_health({'status':'ERROR'})
            self.assertEqual(value['update_service_state'], 'ACTIVE')
            self.assertEqual(value['update_result'], 'UNKNOWN')
            self.assertEqual(value['status'], 'ERROR')

    def test_cached_current_does_not_cross_definition_expiry_after_clock_change(self):
        import datetime as dt
        import greyward_security_context.clamav as clamav
        from unittest.mock import patch
        actual_datetime = dt.datetime
        initial = actual_datetime(2026, 10, 30, tzinfo=dt.timezone.utc)
        class Clock(actual_datetime):
            current = initial
            @classmethod
            def now(cls, tz=None):
                return cls.current
        with patch.object(clamav, '_status_cache', None), \
             patch.object(clamav, '_database_files', return_value=[]), \
             patch.object(clamav.dt, 'datetime', Clock), \
             patch.object(clamav, 'status', side_effect=[
                {'status':'CURRENT', 'database_timestamp':initial.isoformat()}, {'status':'OUTDATED'}]) as raw:
            self.assertEqual(clamav.cached_status()['status'], 'CURRENT')
            Clock.current = initial + dt.timedelta(seconds=clamav.MAX_DATABASE_AGE+1)
            self.assertEqual(clamav.cached_status()['status'], 'OUTDATED')
            self.assertEqual(raw.call_count, 2)

    def test_permission_denied_is_not_initialization(self):
        from unittest.mock import patch
        import greyward_security_context.clamav as clamav
        with patch.object(clamav, '_database_files', side_effect=PermissionError()):
            value = clamav.status()
        self.assertEqual(value['status'], 'UNAVAILABLE')
        self.assertEqual(value['definitions_state'], 'UNKNOWN')

    def test_system_status_rejects_stale_conflicting_or_missing_provider(self):
        import datetime as dt
        import json
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        import greyward_security_context.clamav as clamav
        evidence = clamav.unavailable_status()
        evidence.update(status='CURRENT', engine_version='1.4.6', definitions_state='CURRENT', database_age_seconds=5)
        proxy = Mock()
        fake = SimpleNamespace(SystemBus=lambda: SimpleNamespace(get_object=lambda *a: object()), Interface=lambda *a: proxy)
        with patch.dict(sys.modules, {'dbus': fake}):
            proxy.GetClamAvStatus.return_value = json.dumps(evidence)
            self.assertEqual(clamav.system_status()['status'], 'CURRENT')
            for change in [{'engine_version': None}, {'database_age_seconds': None}, {'observed_at': (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=60)).isoformat()}]:
                proxy.GetClamAvStatus.return_value = json.dumps(dict(evidence, **change))
                self.assertEqual(clamav.system_status()['status'], 'UNAVAILABLE')
            proxy.GetClamAvStatus.side_effect = RuntimeError('transport denied')
            self.assertEqual(clamav.system_status()['status'], 'UNAVAILABLE')

    def test_symlink_source_is_not_permitted(self):
        import tempfile
        from pathlib import Path
        import greyward_security_context.clamav as clamav
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            source = root / 'source.txt'
            alias = root / 'alias.txt'
            source.write_text('fixture', encoding='utf-8')
            try:
                alias.symlink_to(source)
            except (OSError, NotImplementedError):
                self.skipTest('symlink creation is unavailable on this host')
            self.assertFalse(clamav.permitted(alias, source.stat().st_uid))

if __name__ == '__main__': unittest.main()


@unittest.skipUnless(sys.platform.startswith('linux'), 'Fedora systemd preflight')
class FreshclamStartupTests(unittest.TestCase):
    def test_dns_gate_and_custom_endpoints(self):
        import shlex
        import tempfile
        dropin = Path(__file__).parents[1] / 'systemd/10-greyward-freshclam-recovery.conf'
        unit = dropin.read_text()
        self.assertIn('Restart=on-failure', unit)
        self.assertIn('RestartSec=120s', unit)
        preflight = dropin.with_name('15-greyward-freshclam-dns.conf').read_text()
        command = shlex.split(preflight.replace(chr(92) + chr(10), ' ').split('ExecStartPre=:', 1)[1].splitlines()[0])
        self.assertEqual(command[:2], ['/usr/bin/sh', '-c'])
        with tempfile.TemporaryDirectory() as root:
            config = Path(root) / 'freshclam.conf'
            stock = 'DatabaseMirror database.clamav.net\n'
            for extra, lookup, expected in (
                ('#PrivateMirror private.test', 'false', 1),
                ('', 'true', 0),
                ('PrivateMirror local.test', 'false', 0),
                ('DatabaseMirror backup.test', 'false', 0),
                (' HTTPProxyServer proxy.test', 'false', 0),
                ('DNSDatabaseInfo other.test', 'false', 0),
            ):
                with self.subTest(extra=extra, lookup=lookup):
                    config.write_text(stock + extra)
                    script = command[2].replace('/etc/freshclam.conf', str(config)).replace(
                        '/usr/bin/getent', '/usr/bin/' + lookup)
                    result = subprocess.run(command[:2] + [script], capture_output=True, timeout=7)
                    self.assertEqual(result.returncode, expected, result.stderr)
