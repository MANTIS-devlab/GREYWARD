"""The public export cannot delete private originals or copy private Git refs."""
import importlib.util
import json
import re
import subprocess
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('public_export', ROOT / 'tools/public-export.py')
EXPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORT)
POLICY = json.loads((ROOT / 'tools/publication-policy.json').read_text())


class PublicationBoundaryTests(unittest.TestCase):
    def test_path_scoped_secret_exceptions_cannot_skip_entire_files(self):
        config = tomllib.loads((ROOT / '.gitleaks.toml').read_text())
        for exception in config['allowlists']:
            if exception.get('paths'):
                self.assertEqual(exception.get('condition'), 'AND')
                self.assertTrue(exception.get('targetRules'))
                self.assertLessEqual(set(exception['targetRules']),
                                     {'generic-api-key', 'discord-api-token'})
                self.assertTrue(exception.get('regexes'))

    def test_validation_host_and_account_are_not_published_in_runtime_notes(self):
        text = 'Readback on `.150` at 192.168.1.150 for cicada.'
        cleaned = EXPORT.sanitized_text(text, 'docs/STATUS.md', set())
        self.assertNotIn('192.168.1.150', cleaned)
        self.assertNotIn('`.150`', cleaned)
        self.assertNotIn('cicada', cleaned)
        self.assertIn('<validation-host>', cleaned)

    def test_plain_host_shorthand_is_sanitized_without_changing_versions(self):
        text = 'On .150 and .149; package 1.150.2 is retained.'
        cleaned = EXPORT.sanitized_text(text, 'docs/STATUS.md', set())
        self.assertEqual(cleaned, 'On <validation-host> and <development-host>; package 1.150.2 is retained.')

    def test_extensionless_installed_scripts_keep_linux_line_endings(self):
        attributes = (ROOT / '.gitattributes').read_text()
        self.assertIn('environment/production/greyward-* text eol=lf', attributes)
        self.assertIn('security-center/security-context/bin/* text eol=lf', attributes)

    def test_private_factory_accounts_logs_and_host_controls_are_excluded(self):
        for path in ('environment/greyward.pkr.hcl', 'environment/development/provision-overlay.sh',
                     'tools/greyward-dev/common.ps1', 'tools/greyward-dev/destroy.ps1',
                     'versions.json', 'tools/experiments/dms-v1.5.3/settings.json',
                     'docs/history/security-center/internal-report.md', '.secrets/id_ed25519',
                     'tests/security/exploit_priv_esc.sh',
                     'tests/security/results.md', 'output/receipt.json',
                     '.scratch-session/notes.md', 'scratch-session.txt',
                     '.local/releases/current.json', '.local/private/signing-backup.gpg',
                     'public/.git/config', 'public-office-updates/.git/config',
                     'docs/development/LOCAL_WORKSPACE.md',
                     '.codex-attachments/request.png', 'desktop-current.png',
                     'id_rsa', 'server.key', 'spikes/dms-v1.5.3/settings.json'):
            with self.subTest(path=path):
                self.assertTrue(EXPORT.excluded(path, POLICY))

    def test_generic_build_runtime_tests_and_assets_remain_public(self):
        for path in POLICY['requiredPaths'] + ['branding/source/greyward-symbol.svg',
                     'environment/production/selinux/greyward-administration.te',
                     'tools/greyward-dev/administration-kernel-check.py',
                     'security-center/crates/greyward-application-security/src/grants.rs']:
            with self.subTest(path=path):
                self.assertFalse(EXPORT.excluded(path, POLICY))

    def test_export_rejects_a_tracked_path_replaced_by_a_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root/'notes.md').write_text('private')
            try:
                (root/'guide.md').symlink_to('notes.md')
            except OSError as exc:
                self.skipTest(str(exc))
            with self.assertRaisesRegex(ValueError, 'linked file'):
                EXPORT.checked_input(root, 'guide.md')

    def test_only_tracked_files_can_enter_or_satisfy_an_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp)/'repo', Path(tmp)/'snapshot'
            subprocess.run(['git', 'init', '-q', str(source)], check=True)
            policy = source/'tools/publication-policy.json'
            policy.parent.mkdir()
            policy.write_text(json.dumps(dict(POLICY, requiredPaths=['guide.md'], publicTemplates={})))
            (source/'guide.md').write_text('reviewed')
            (source/'notes.md').write_text('untracked')
            (source/'versions.json').write_text('VM inputs')

            def stage(*names):
                subprocess.run(['git', '-C', str(source), 'add', '--force', '--', *names], check=True)

            stage('tools/publication-policy.json')
            with self.assertRaisesRegex(ValueError, 'guide.md'):
                EXPORT.audit_public(source)
            stage('guide.md')
            self.assertEqual(EXPORT.audit_public(source)['trackedFiles'], 2)
            stage('versions.json')
            with self.assertRaisesRegex(ValueError, 'versions.json'):
                EXPORT.audit_public(source)
            with patch.object(EXPORT, 'verify_secret_scan'):
                EXPORT.snapshot(source, target)
            self.assertEqual((target/'guide.md').read_text(), 'reviewed')
            self.assertFalse((target/'notes.md').exists())
            policy.write_text(json.dumps(dict(POLICY, requiredPaths=['guide.md'],
                                              publicTemplates={'guide.md': 'notes.md'})))
            with self.assertRaisesRegex(ValueError, 'Untracked export templates'):
                EXPORT.snapshot(source, Path(tmp)/'unsafe')
            self.assertFalse((target/'versions.json').exists())

    def test_public_snapshot_does_not_modify_original_or_copy_git_history(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, target = Path(temporary)/'private', Path(temporary)/'public'
            fixture_policy = dict(POLICY, publicTemplates={})
            files = {'tools/publication-policy.json': json.dumps(fixture_policy),
                     'docs/history/security-center/internal-report.md': 'private evidence',
                     'tools/greyward-dev/common.ps1': 'private host controls',
                     'versions.json': 'private VM pins',
                     '.git/config': 'private Git configuration'}
            files.update({p: 'generic source\n' for p in POLICY['requiredPaths']})
            for p, content in files.items():
                path = source/p
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            inventory = '\0'.join(p for p in files if not p.startswith('.git/')) + '\0'
            with patch.object(EXPORT.subprocess, 'check_output', return_value=inventory.encode()), \
                    patch.object(EXPORT, 'verify_secret_scan') as scan:
                report = EXPORT.snapshot(source, target)
            scan.assert_called_once_with(target.resolve())
            self.assertFalse((target/'.git').exists())
            self.assertFalse((target/'tools/greyward-dev/common.ps1').exists())
            self.assertEqual((source/'tools/greyward-dev/common.ps1').read_text(), 'private host controls')
            self.assertFalse((target/'versions.json').exists())
            self.assertEqual((source/'versions.json').read_text(), 'private VM pins')
            self.assertFalse(report['sourceHistoryCopied'])
            self.assertTrue(all((target/p).is_file() for p in POLICY['requiredPaths']))

    def test_document_links_to_private_evidence_are_not_broken_public_links(self):
        text = '[report](history/security-center/internal-report.md)'
        result = EXPORT.sanitized_text(text, 'docs/STATUS.md', {'docs/history/security-center/internal-report.md'})
        self.assertEqual(result, 'report (private development evidence)')

    def test_internal_windows_iso_location_is_not_publication_input(self):
        text = 'Windows copy: `D:\\GREYWARD-ISO-candidates\\candidate\\installer.iso`.'
        result = EXPORT.sanitized_text(text, 'docs/STATUS.md', set())
        self.assertEqual(result, 'Windows copy: `<local workspace>`.')

    def test_forward_slash_windows_iso_location_is_also_private(self):
        text = 'ISO: `D:/GREYWARD-ISO-candidates/private/installer.iso`.'
        result = EXPORT.sanitized_text(text, 'docs/STATUS.md', set())
        self.assertEqual(result, 'ISO: `<local workspace>`.')

    def test_public_readme_retains_approved_cicada_gallery(self):
        text = (ROOT / 'README.md').read_text(encoding='utf-8')
        result = EXPORT.sanitized_text(text, 'README.md', set())
        for name in ('greyward-desktop-browser.png', 'greyward-desktop-threat-notification.png',
                     'greyward-desktop-security-center.png', 'greyward-desktop-workflow.png',
                     'security-center-network-activity.png', 'security-center-updates.png'):
            self.assertNotIn(name, result)
            self.assertTrue(EXPORT.excluded('docs/assets/screenshots/' + name, POLICY))
        captures = re.findall(r'<img[^>]+src="(docs/assets/[^"]+)"', result)
        captures += re.findall(r'!\[[^]]*\]\((docs/assets/[^)]+)\)', result)
        expected = [
            'docs/assets/gen2/terminal-files.png',
            'docs/assets/gen2/network-activity.png',
            'docs/assets/screenshots/0.5.8/greyward-desktop-overview.gif',
            'docs/assets/gen2/greyward.svg',
            'docs/assets/gen2/network.webp',
            'docs/assets/gen2/connection.svg',
            'docs/assets/gen2/folder.svg',
            'docs/assets/gen2/updates-panel-full-2048x1152.webp',
            'docs/assets/screenshots/0.5.8/luks-unlock.gif',
        ]
        self.assertCountEqual(captures, expected)
        for path in captures:
            self.assertTrue((ROOT / path).is_file(), path)
            self.assertFalse(EXPORT.excluded(path, POLICY), path)
            self.assertIn(path, POLICY['requiredPaths'])

    def test_destination_cannot_overwrite_private_source_or_existing_work(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)/'private'
            source.mkdir()
            for destination in (source, source/'export'):
                with self.assertRaises(ValueError):
                    EXPORT.snapshot(source, destination)
            target = Path(temporary)/'public'
            target.mkdir()
            (target/'existing-work').write_text('preserve')
            with self.assertRaises(ValueError):
                EXPORT.snapshot(source, target)
            self.assertEqual((target/'existing-work').read_text(), 'preserve')

    def test_ignored_nested_export_is_allowed_without_copying_other_exports(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)/'private'
            source.mkdir()
            policy = dict(POLICY, requiredPaths=['tools/publication-policy.json'], publicTemplates={})
            path = source/'tools/publication-policy.json'
            path.parent.mkdir()
            path.write_text(json.dumps(policy))
            target = source/'.local/public-exports/new-snapshot'
            inventory = 'tools/publication-policy.json\0.local/public-exports/old/private.txt\0'
            with patch.object(EXPORT.subprocess, 'check_output', return_value=inventory.encode()), patch.object(EXPORT, 'verify_secret_scan'):
                EXPORT.snapshot(source, target)
            self.assertTrue((target/'tools/publication-policy.json').is_file())
            self.assertFalse((target/'.local').exists())
            for unsafe in (source/'public', source/'packaging/export', source/'.local/public-exports'):
                with self.assertRaises(ValueError):
                    EXPORT.snapshot(source, unsafe)

    def test_secret_scanner_failure_refuses_publication(self):
        with patch.dict(EXPORT.os.environ, {'GREYWARD_GITLEAKS_BINARY': 'gitleaks'}), \
                patch.object(EXPORT.subprocess, 'run') as run:
            run.return_value.returncode = 1
            with self.assertRaisesRegex(ValueError, 'Secret scan rejected'):
                EXPORT.verify_secret_scan(Path('/candidate'))
            command = run.call_args.args[0]
            self.assertIn('--redact', command)
            self.assertIn('--config', command)


if __name__ == '__main__':
    unittest.main()
