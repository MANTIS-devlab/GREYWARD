#!/usr/bin/env python3
"""Create a sanitized source snapshot; never copy Git history or delete sources."""
import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
from pathlib import Path


def excluded(path, policy):
    if path == '.env.example' or fnmatch.fnmatchcase(path, '.env.*.example'):
        return False
    return path != policy['retainedHistoryIndex'] and any(
        fnmatch.fnmatchcase(path, pattern) for pattern in policy['excludedPaths'])


def sanitized_text(text, relative, excluded_files):
    if relative == 'README.md':
        safe_image = 'docs/assets/screenshots/2026-10-25/desktop-overview.png'
        text = re.sub(r'<p align="center">\s*<img src="docs/assets/screenshots/greyward-desktop-threat-notification.png"[^>]*>\s*</p>', '', text)
        text = re.sub(r'\| Desktop overview \| Everyday application use \|\s*\| :---: \| :---: \|\s*\| <img[^\n]+greyward-desktop-browser.png[^\n]+\|',
                      '![GREYWARD Security Center](' + safe_image + ')', text)
    if relative == 'docs/history/README.md':
        return '# Development history\n\n[The historical index](../patch-notes/README.md#historical-records) links to the archived build reports, engineering logs and audits. See [release status](../STATUS.md) for current evidence and the [documentation index](../INDEX.md) for maintained guides.\n'
    if relative.endswith('.md'):
        parent = Path(relative).parent
        def link(match):
            target = match.group(2).split('#')[0]
            if re.match(r'^[a-zA-Z]+:', target) or target.startswith('#'):
                return match.group(0)
            import posixpath
            resolved = posixpath.normpath((parent / target).as_posix())
            if resolved in excluded_files:
                return match.group(1) + ' (private development evidence)'
            return match.group(0)
        text = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', link, text)
        text = re.sub(r'`(?:F:|C:|D:)[/\\][^`]+`', '`<local workspace>`', text)
        text = re.sub(r'F:/GREYWARD[^\s)`]*', '<local workspace>', text)
        text = text.replace('192.168.1.149', '<development-host>')
        text = text.replace('`.149`', '`<development-host>`')
        text = text.replace('192.168.1.150', '<validation-host>')
        text = text.replace('`.150`', '`<validation-host>`')
        text = re.sub(r'(?<![\w.])\.149(?![\w.])', '<development-host>', text)
        text = re.sub(r'(?<![\w.])\.150(?![\w.])', '<validation-host>', text)
        text = text.replace('GREYWARD-ALPHA-GEN2-20260828', '<development VM>')
        text = text.replace('GREYWARD ALPHA GEN2', '<development VM>')
        text = text.replace('antoi', '<local-user>')
        text = text.replace('stendev', 'example-user')
        text = re.sub(r'(?<!0\.6\.0-)\bcicada\b', 'example-user', text)
    if relative.endswith(('.md', '.json')):
        text = text.replace('/home/stendev', '/home/example-user')
    return text


def verify_secret_scan(destination):
    scanner = os.environ.get('GREYWARD_GITLEAKS_BINARY') or shutil.which('gitleaks')
    if not scanner:
        raise ValueError('A verified gitleaks installation is required before creating a public export')
    result = subprocess.run([scanner, 'dir', str(destination), '--redact',
                             '--config', str(destination/'.gitleaks.toml')],
                            capture_output=True, text=True, check=False)
    if result.returncode:
        raise ValueError('Secret scan rejected the candidate; it must not be committed or published')


def tracked_files(source):
    # A local scratch file must never become public just because Git can see it.
    raw = subprocess.check_output(['git', '-C', str(source), 'ls-files', '--cached', '-z'])
    return sorted({p.decode('utf-8') for p in raw.split(b'\0') if p})


def checked_input(source, relative):
    path = source / relative
    if path.resolve() != path:
        raise ValueError('Refusing to export linked file: ' + relative)
    return path


def snapshot(source, destination):
    source, destination = source.resolve(), destination.resolve()
    # Project-owned exports must stay in the ignored local workspace. Never
    # target sources or the separate, possibly dirty public Git checkout.
    nested = destination.is_relative_to(source)
    safe_local = destination.is_relative_to(source / '.local/public-exports') and destination != source / '.local/public-exports'
    if destination == source or (nested and not safe_local):
        raise ValueError('Destination must be outside sources or inside .local/public-exports/<new-export>')
    if destination.exists() and any(destination.iterdir()):
        raise ValueError('Destination must be absent or empty')
    policy = json.loads((source / 'tools/publication-policy.json').read_text())
    paths = tracked_files(source)
    templates = policy.get('publicTemplates', {})
    untracked = set(templates.values()).difference(paths)
    if untracked:
        raise ValueError('Untracked export templates: ' + ', '.join(sorted(untracked)))
    omitted = {p for p in paths if excluded(p, policy)}
    destination.mkdir(parents=True, exist_ok=True)
    copied = []
    for relative in paths:
        if relative in omitted:
            continue
        src = checked_input(source, relative)
        if not src.is_file():
            continue
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        template = templates.get(relative)
        if template:
            shutil.copy2(checked_input(source, template), target)
            copied.append(relative)
            continue
        data = src.read_bytes()
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError:
            shutil.copy2(src, target)
        else:
            # Preserve non-document code, patch and manifest bytes exactly.
            cleaned = sanitized_text(text, relative, omitted)
            target.write_bytes(data if cleaned == text else cleaned.encode('utf-8'))
        copied.append(relative)
    missing = [p for p in policy['requiredPaths'] if not (destination / p).is_file()]
    if missing:
        raise ValueError('Incomplete public source snapshot: ' + ', '.join(missing))
    verify_secret_scan(destination)
    return {'schema': 'greyward.public-export/v1', 'files': len(copied),
            'excluded': sorted(omitted), 'sourceHistoryCopied': False}


def audit_public(source):
    source = source.resolve()
    policy = json.loads((source / 'tools/publication-policy.json').read_text())
    paths = tracked_files(source)
    forbidden = [p for p in paths if excluded(p, policy)]
    tracked = set(paths)
    missing = [p for p in policy['requiredPaths'] if p not in tracked or not checked_input(source, p).is_file()]
    if forbidden or missing:
        raise ValueError(json.dumps({'privateFiles': forbidden, 'missingPublicInputs': missing}))
    return {'schema': 'greyward.public-audit/v1', 'ok': True, 'trackedFiles': len(paths)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--destination', type=Path)
    parser.add_argument('--check-public', action='store_true')
    args = parser.parse_args()
    if not args.check_public and args.destination is None:
        parser.error('--destination is required for a snapshot')
    print(json.dumps(audit_public(args.source) if args.check_public else snapshot(args.source, args.destination), indent=2))
