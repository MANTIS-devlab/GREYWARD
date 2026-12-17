"""Tie GREYWARD's verified DNF5 download to the subsequent system-update boot."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import tomllib

DIRECTORY = Path('/usr/lib/sysimage/libdnf5/offline')
PACKAGES = Path('/var/lib/dnf/offline/packages')
RECEIPT = 'greyward-prepared.sha256'


def trusted(path, directory=False):
    st = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(st.st_mode) or st.st_uid or st.st_mode & 0o022:
        raise ValueError('Unsafe offline update file or directory')
    return st


def metadata(path, limit):
    if trusted(path).st_size > limit:
        raise ValueError('Oversized offline update metadata')
    return path.read_bytes()


def operation():
    state = tomllib.loads(metadata(DIRECTORY / 'offline-transaction-state.toml', 65536).decode())
    data = state['offline-transaction-state']
    match = re.search(r'(?:^|\s)--comment=greyward-operation-(dnf5-[0-9]{1,39})(?:\s|$)', data['cmd_line'])
    if 'greyward-operation-' in data['cmd_line'] and not match:
        raise ValueError('Unknown GREYWARD offline operation')
    return match.group(1) if match else None, data


def measure(identifier, state):
    """Cover the complete transaction, RPM DB generation and each incoming archive."""
    raw = metadata(DIRECTORY / 'transaction.json', 32 << 20)
    tx = json.loads(raw)
    if tx.get('version') != '1.0' or state.get('state_version') != 2:
        raise ValueError('Offline update format needs review')
    immutable = {k: v for k, v in state.items() if k not in ('status', 'poweroff_after')}
    total = hashlib.sha256(json.dumps([identifier, immutable], sort_keys=True).encode())
    total.update(hashlib.sha256(raw).digest())
    paths = []
    trusted(PACKAGES, directory=True)
    for row in tx['rpms']:
        if row.get('action') in ('Remove', 'Replaced', 'Reason Change') and not row.get('package_path'):
            continue
        path = Path(row['package_path'])
        if path.parent != PACKAGES or path.suffix != '.rpm' or not path.name:
            raise ValueError('Unexpected offline package location')
        before = trusted(path)
        with path.open('rb') as stream:
            total.update(hashlib.file_digest(stream, 'sha256').digest())
        after = trusted(path)
        if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
            raise ValueError('Package changed during verification')
        paths.append(path)
    if not paths:
        raise ValueError('No incoming packages to verify')
    for offset in range(0, len(paths), 64):
        subprocess.run(['/usr/bin/rpmkeys', '--define', '_pkgverify_level all', '--checksig',
                        *paths[offset:offset + 64]], check=True, timeout=300, stdout=subprocess.DEVNULL)
    return total.hexdigest().encode()


def prepare(expected):
    trusted(DIRECTORY, directory=True)
    identifier, state = operation()
    if not identifier or identifier != expected or state['status'] != 'download-complete':
        raise ValueError('DNF5 did not store the requested update')
    digest = measure(identifier, state)
    with tempfile.NamedTemporaryFile(dir=DIRECTORY, delete=False) as receipt:
        try:
            receipt.write(digest)
            receipt.flush()
            os.fsync(receipt.fileno())
            os.replace(receipt.name, DIRECTORY / RECEIPT)
            fd = os.open(DIRECTORY, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            Path(receipt.name).unlink(missing_ok=True)


def confirm_schedule(expected, marker=Path('/system-update')):
    """Commit only after the native state and the boot claim agree durably."""
    from .update_center import offline_marker_identity
    before = offline_marker_identity(marker, DIRECTORY)
    if not before:
        raise ValueError('No exclusive DNF5 boot marker')
    identifier, state = operation()
    if identifier != expected or state['status'] != 'ready':
        raise ValueError('DNF5 did not arm this operation')
    digest = metadata(DIRECTORY / RECEIPT, 64)
    if not re.fullmatch(rb'[a-f0-9]{64}', digest):
        raise ValueError('Missing GREYWARD offline receipt')
    # DNF5 owns the symlink. Never recreate it if a cancellation races us.
    for path in (DIRECTORY / 'offline-transaction-state.toml',
                 DIRECTORY / 'transaction.json', DIRECTORY, DIRECTORY.parent, marker.parent):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    if (before != offline_marker_identity(marker, DIRECTORY)
            or operation() != (identifier, state) or metadata(DIRECTORY / RECEIPT, 64) != digest):
        raise ValueError('Offline update changed while scheduling')
    return before


def verify_boot(marker=Path('/system-update'), alternate=Path('/etc/system-update')):
    candidates = (marker, alternate)
    claims = [path for path in candidates if path.is_symlink() or path.exists()]
    if not any(path.is_symlink() and path.resolve() == DIRECTORY for path in claims):
        return
    if claims != [marker]:
        raise ValueError("Ambiguous offline update owner")
    trusted(DIRECTORY, directory=True)
    identifier, state = operation()
    if not identifier:
        # Manual DNF transactions have their own policy. A stripped comment
        # on a prepared GREYWARD transaction must not bypass verification.
        if (DIRECTORY / RECEIPT).exists():
            raise ValueError('Update identity changed. Clean and prepare again.')
        return
    receipt = metadata(DIRECTORY / RECEIPT, 64)
    if state.get('status') != 'ready':
        raise ValueError('GREYWARD transaction is not armed')
    if receipt != measure(identifier, state):
        raise ValueError('GREYWARD offline update changed. Prepare it again.')
    print('GREYWARD verified stored transaction and package signatures for', identifier)


if __name__ == '__main__':
    verify_boot()
