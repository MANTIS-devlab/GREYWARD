#!/usr/bin/python3 -I
"""Synchronize the protected D-Bus copy before greetd, never at login."""
import base64
import fcntl
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess

migration = runpy.run_path('/usr/libexec/greyward-migrate-protected-dms-shell')
read = migration['trusted_file']
digest = migration['digest']
desktop = migration['BASE']
admin = migration['ADMIN']
bus = desktop / 'bin/auth-dbus'
desk = desktop / 'desktop.json'
manifest = admin / 'manifest.json'
receipt = Path('/var/lib/greyward/application-security/installation/transaction.json')
inputs = Path('/usr/share/greyward-application-security/enrollment/inputs.json')
intent = receipt.with_name('.auth-dbus-sync.json')
targets = (bus, desk, manifest, receipt)
daemon = Path('/usr/bin/dbus-daemon')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def encode(obj):
    return (json.dumps(obj, indent=2) + '\n').encode()


def rpm_identity(package, path, data):
    fmt = ('%{NAME}|%{ARCH}|%{VENDOR}|%{RSAHEADER:pgpsig}|%{FILEDIGESTALGO}|%{EVR}\n'
           '[%{FILENAMES}|%{FILEDIGESTS}\n]')
    rows = subprocess.check_output(['/usr/bin/rpm', '-q', '--qf', fmt, package + '.x86_64'],
                                   text=True, timeout=15).splitlines()
    name, arch, vendor, signature, algo, evr = rows[0].split('|')
    require(name == package and arch == 'x86_64' and vendor == 'Fedora Project'
            and signature.lower().endswith('key id 655a4b02f577861e')
            and algo == '8' and evr.endswith('.fc45')
            and rows[1:].count(f'{path}|{digest(data)}') == 1
            and all(row.startswith('/') for row in rows[1:]),
            'Unexpected Fedora 45 D-Bus RPM identity or content')
    return evr


def verified_source():
    library = Path('/usr/lib64/libdbus-1.so.3').resolve(strict=True)
    require(library.parent == Path('/usr/lib64'), 'Unexpected library location')
    data = read(daemon)
    require(rpm_identity('dbus-daemon', daemon, data)
            == rpm_identity('dbus-libs', library, read(library)), 'D-Bus package mismatch')
    subprocess.run(['/usr/bin/rpm', '-V', '--noscripts', 'dbus-daemon.x86_64',
                    'dbus-libs.x86_64', 'greyward-application-enrollment'], check=True, timeout=35)
    subprocess.run([daemon, '--version'], check=True, timeout=5, stdout=subprocess.DEVNULL)
    return data


def plan(before, data):
    old_bus, old_desk, old_admin, old_receipt = before
    d, a, r = map(json.loads, before[1:])
    require(d['schema'] == 'greyward.protected-desktop/v1'
            and d['files']['bin/auth-dbus'] == digest(old_bus)
            and a['desktop'] == digest(old_desk)
            and r['schema'] == 'greyward.installer-enrollment/v1'
            and r['phase'] == 'PENDING_SESSION'
            and r['inputs'] == {str(desk): digest(old_desk), str(manifest): digest(old_admin),
                                str(inputs): digest(read(inputs))}, 'Inconsistent enrollment')
    # A previous interrupted run may have replaced only the executable.
    # Check every other protected file against the original receipt.
    files = dict(d['files'])
    del files['bin/auth-dbus']
    migration['trusted_tree'](desktop, {'files': files})
    migration['verify_admin_tree'](a, admin)
    d['files']['bin/auth-dbus'] = digest(data)
    updated = encode(d)
    linked = encode(migration['update_admin_manifest'](a, updated))
    r['inputs'][str(desk)] = digest(updated)
    r['inputs'][str(manifest)] = digest(linked)
    return (data, updated, linked, encode(r))


def sync_dir(path):
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace(path, data, reference):
    mode = stat.S_IMODE(reference.stat().st_mode)
    label = os.getxattr(reference, 'security.selinux')
    migration['atomic_write'](path, data, mode, reference)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_dir(path)
    require(read(path) == data and os.getxattr(path, 'security.selinux') == label
            and stat.S_IMODE(path.stat().st_mode) == mode, 'Protected write verification failed')


def sync():
    pending = intent.exists() or intent.is_symlink()
    current = tuple(read(path) for path in targets)
    if not pending and current[0] == read(daemon):
        return
    require(stat.S_IMODE(bus.stat().st_mode) == 0o555
            and b':greyward_as_auth_exec_t:' in os.getxattr(bus, 'security.selinux')
            and stat.S_IMODE(receipt.stat().st_mode) == 0o600, 'Unexpected protected metadata')
    source = verified_source()
    before = current
    if pending:
        log = json.loads(read(intent, 4 * 1024 * 1024))
        require(log['target'] == digest(source) and stat.S_IMODE(intent.stat().st_mode) == 0o600,
                'D-Bus changed during recovery')
        before = tuple(base64.b64decode(item, validate=True) for item in log['previous'])
    after = plan(before, source)
    require(any(current == after[:i] + before[i:] for i in range(len(targets) + 1)),
            'Unrecognized partial migration')
    accounts = {entry['name'] for entry in json.loads(before[1])['accounts'].values()}
    require(accounts, 'No protected accounts')
    migration['ensure_quiescent'](accounts)
    if not pending:
        replace(intent, encode({'target': digest(source), 'previous': [
            base64.b64encode(item).decode('ascii') for item in before]}), receipt)
    for path, prior, data in zip(targets, current, after, strict=True):
        require(read(path) == prior, 'Concurrent protected modification')
        if prior != data:
            replace(path, data, path)
    migration['trusted_tree'](desktop, json.loads(read(desk)))
    migration['verify_admin_tree'](json.loads(read(manifest)), admin)
    require(tuple(read(path) for path in targets) == after and read(daemon) == source,
            'Protected readback failed')
    subprocess.run([bus, '--version'], check=True, timeout=5, stdout=subprocess.DEVNULL)
    intent.unlink()
    sync_dir(intent)
    print('Protected D-Bus synchronized and verified')


def main():
    require(os.geteuid() == 0 and Path('/sys/fs/selinux/enforce').read_text().strip() == '1',
            'SELinux enforcing and root required')
    lock = os.open(migration['LOCK'], os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(lock)
        require(stat.S_ISREG(st.st_mode) and not st.st_uid and not st.st_mode & 0o077
                and st.st_nlink == 1, 'Unsafe migration lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sync()
    finally:
        os.close(lock)


if __name__ == '__main__':
    main()
