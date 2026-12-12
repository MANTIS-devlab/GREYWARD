#!/usr/bin/python3 -I
"""Refresh the private build host's signed feed. Never export its signing key."""
import fcntl
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path('/var/lib/greyward/mailcraft')
TRUST = Path('/etc/pki/rpm-gpg/greyward-mailcraft.gpg')
RECIPE = '/usr/local/libexec/greyward-mailcraft-repository.py'


def latest(recipe):
    from io import BytesIO
    out = BytesIO()
    recipe['fetch']('https://api.github.com/repos/UCSLabs/mailcraft/releases/latest', 524288, out)
    meta = json.loads(out.getvalue())
    tag = meta['tag_name']
    if (meta.get('draft') is not False or meta.get('prerelease') is not False
            or not isinstance(tag, str) or not tag.startswith('v')
            or meta.get('html_url') != 'https://github.com/UCSLabs/mailcraft/releases/tag/' + tag):
        raise ValueError('Invalid MailCraft release metadata')
    recipe['version'](tag[1:])
    return tag[1:]


def publish(root, repository):
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        link = Path(scratch) / 'next'
        link.symlink_to(repository.name)
        os.replace(link, root / 'signed')
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def refresh():
    recipe = runpy.run_path(RECIPE)
    key_hash = recipe['file_digest'](TRUST)
    release = latest(recipe)
    dest = ROOT / ('signed-' + release)
    current = ROOT / 'signed'
    installed = recipe['rpm_fields'](['-q', 'mailcraft'])[2]
    version = recipe['version']
    if version(release) < version(installed):
        raise ValueError('Refusing to publish an older build')
    if current.is_symlink():
        previous = recipe['verify'](current.resolve(strict=True), key_hash)
        if version(release) <= version(recipe['rpm_fields'](['-qp', str(previous)])[2]):
            print('Signed MailCraft feed already current')
            return
    if not dest.exists():
        signer = (ROOT / 'signing/fingerprint').read_text().strip()
        if recipe['build'](dest, release, ROOT / 'signing', signer) != key_hash:
            raise ValueError('Unexpected MailCraft publisher')
    package = recipe['verify'](dest, key_hash)
    if recipe['rpm_fields'](['-qp', str(package)]) != ['mailcraft','0',release,'x86_64']:
        raise ValueError('Signed package does not match the requested release')
    for item in [dest, *dest.rglob('*')]:
        if item.is_symlink():
            raise ValueError('Unexpected repository link')
        item.chmod(0o755 if item.is_dir() else 0o644)
    publish(ROOT, dest)
    print('Published signed MailCraft', release)


if __name__ == '__main__':
    with (ROOT / '.refresh.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            refresh()
        finally:
            subprocess.run(['gpgconf', '--homedir', str(ROOT / 'signing'),
                            '--kill', 'gpg-agent'], check=False, timeout=10)
