import json
import subprocess
import unittest
from unittest.mock import patch

from greyward_security_context import dms_compatibility as policy


class DesktopCompatibilityTests(unittest.TestCase):
    def test_read_only_and_update_share_fixed_selected_policy(self):
        values = {name: '1.2.3-4.fc44' for name in policy.NAMES}
        result = subprocess.CompletedProcess([], 0, json.dumps(values), '')
        with patch.object(policy, '_present', side_effect=lambda *paths: policy.SELECTOR in paths), \
                patch.object(policy.subprocess, 'run', return_value=result) as run:
            self.assertEqual(policy.constraints(), values)
            self.assertEqual(policy.dnf_options(), ['--exclude=dms-greeter,labwc,quickshell,uwsm'])
            self.assertEqual(run.call_args.args[0], [str(policy.VERIFIER), '--constraints'])

    def test_dux_requires_both_the_protected_and_complete_private_qt_tuple(self):
        values = {name: '1.2.3-4.fc45' for name in policy.DUX_NAMES}
        result = subprocess.CompletedProcess([], 0, json.dumps(values), '')
        with patch.object(policy.Path, 'lstat'), patch.object(policy.subprocess, 'run', return_value=result):
            self.assertEqual(policy.constraints(), values)
            for name in values:
                result.stdout = json.dumps({k:v for k,v in values.items() if k != name})
                with self.assertRaises(ValueError):
                    policy.dnf_options()

    def test_cards_extends_the_protected_tuple_for_system_updates(self):
        all_pins = dict.fromkeys(policy.DUX_NAMES, '1.fc45')
        login = {k: all_pins[k] for k in policy.NAMES}
        def verify(command, **kwargs):
            receipt = {str(policy.VERIFIER): login, str(policy.CARDS): all_pins}[command[0]]
            return subprocess.CompletedProcess(command, 0, json.dumps(receipt), '')
        with patch.object(policy.Path, 'lstat'), patch.object(policy.subprocess, 'run', side_effect=verify):
            self.assertEqual(policy.dnf_options(), ['--exclude=' + ','.join(sorted(all_pins))])
            login['quickshell'] = '2.fc45'
            with self.assertRaises(ValueError):
                policy.dnf_options()

    def test_partial_cards_installation_never_falls_back_to_four_holds(self):
        login = dict.fromkeys(policy.NAMES, '1.fc45')
        for probes in ([object()], [FileNotFoundError(), object()]):
            with patch.object(policy.Path, 'lstat', side_effect=probes), \
                    patch.object(policy, '_read', side_effect=[login, FileNotFoundError()]):
                with self.assertRaises(FileNotFoundError):
                    policy.constraints()
        with patch.object(policy.Path, 'lstat'), patch.object(policy, '_read', return_value=login):
            with self.assertRaises(ValueError):
                policy.constraints()

    def test_unavailable_or_tampered_policy_is_never_silently_ignored(self):
        with patch.object(policy.Path, 'lstat'), patch.object(policy.subprocess, 'run', side_effect=FileNotFoundError):
            with self.assertRaises(OSError): policy.dnf_options()
        result = subprocess.CompletedProcess([], 0, '{"arbitrary-package":"1"}', '')
        with patch.object(policy.Path, 'lstat'), patch.object(policy.subprocess, 'run', return_value=result):
            with self.assertRaises(ValueError): policy.dnf_options()

    def test_missing_selector_never_removes_holds_from_an_installed_desktop(self):
        for probes in ([FileNotFoundError(), object()],
                       [FileNotFoundError(), FileNotFoundError(), object()], [PermissionError()]):
            with patch.object(policy.Path, 'lstat', side_effect=probes), \
                    patch.object(policy.subprocess, 'run', side_effect=FileNotFoundError):
                with self.assertRaises(OSError):
                    policy.dnf_options()

    def test_non_greyward_host_has_no_desktop_hold(self):
        with patch.object(policy.Path, 'lstat', side_effect=FileNotFoundError):
            self.assertEqual(policy.dnf_options(), [])
