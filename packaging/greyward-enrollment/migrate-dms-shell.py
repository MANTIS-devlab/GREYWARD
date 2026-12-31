#!/usr/bin/python3 -I
"""Refresh an enrolled protected desktop from its verified selected DMS RPM.

This is an explicit root migration. It refuses to touch a running protected
desktop, validates the current immutable receipts and the selected DMS release,
then updates the copied DMS executable, authentication shell, protected login
inputs, seat verifier and dependent receipts as one rollback-capable operation.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import re
import shutil
import stat
import subprocess
import tempfile

BASE = Path('/usr/lib/greyward/application-security/desktop')
ADMIN = Path('/usr/lib/greyward/application-security/administration')
ASSEMBLER = Path('/usr/share/greyward-application-security/authentication/assemble.py')
DESKTOP_SOURCE = Path('/usr/share/greyward-application-security/desktop')
SELECTOR = Path('/etc/greyward/dms-release')
VERIFY = Path('/usr/libexec/greyward-dms-verify')
LOCK = Path('/run/lock/greyward-protected-dms-migration.lock')
USBGUARD_POLICY = Path('/usr/share/greyward-application-security/enrollment/policy/greyward_application_usbguard_approval.pp')
USBGUARD_HELPERS = (
    Path('/usr/libexec/greyward-usbguard-approval'),
    Path('/usr/libexec/greyward-usbguard-auth-approval'),
)
AUTH_RUNTIME_ROOT = Path('/run/greyward-application-security')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def trusted_metadata(path):
    path = Path(path)
    for parent in (path, *path.parents):
        metadata = parent.lstat()
        if parent.is_symlink() or metadata.st_uid != 0 or metadata.st_mode & 0o022:
            raise RuntimeError(f'Untrusted root-owned path: {parent}')
    return path.lstat()


def trusted_file(path, maximum=128 * 1024 * 1024):
    path = Path(path)
    metadata = trusted_metadata(path)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size > maximum:
        raise RuntimeError(f'Unsafe regular file required: {path}')
    return path.read_bytes()


def check_qt_loader(executable):
    """Check all ELF version requirements, including Qt private symbols.

    The dynamic loader can return zero even when a symbol version is absent.
    Do not execute QML, consult user settings or inherit library overrides.
    """
    result = subprocess.run(['/usr/lib64/ld-linux-x86-64.so.2', '--list', str(executable)],
                            capture_output=True, timeout=10, check=True,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    if result.stderr.strip() or b'not found' in result.stdout or b'libQt6Core.so.6' not in result.stdout:
        raise RuntimeError(f'Incompatible protected Qt runtime: {executable}')


def verified_quickshell():
    """Only import the installed RPM payload of the selected authentication release."""
    source = Path('/usr/bin/quickshell')
    if Path('/usr/bin/qs').resolve(strict=True) != source:
        raise RuntimeError('Unexpected Quickshell launcher')
    data = trusted_file(source)
    subprocess.run(['/usr/bin/rpm', '-V', '--noscripts', 'quickshell.x86_64'],
                   check=True, timeout=30)
    files = subprocess.check_output(['/usr/bin/rpm', '-q', '--qf',
                                     '[%{FILENAMES}|%{FILEDIGESTS}\n]', 'quickshell.x86_64'],
                                    text=True, timeout=10).splitlines()
    if [row for row in files if row.startswith(str(source) + '|')] != [f'{source}|{digest(data)}']:
        raise RuntimeError('Quickshell RPM digest mismatch')
    check_qt_loader(source)
    return data


def check_private_quickshell(desktop):
    """A valid file receipt is insufficient when shared libraries have changed."""
    private = desktop / 'bin/qs'
    expected = json.loads(trusted_file(desktop / 'desktop.json', 1024 * 1024))['files']['bin/qs']
    if digest(trusted_file(private)) != expected or digest(verified_quickshell()) != expected:
        raise RuntimeError('Protected Quickshell requires a coordinated desktop upgrade')
    check_qt_loader(private)


def trusted_tree(root, manifest):
    root = Path(root)
    metadata = root.lstat()
    if root.is_symlink() or metadata.st_uid != 0 or metadata.st_mode & 0o022:
        raise RuntimeError('Protected desktop directory is not immutable')
    files = manifest.get('files')
    if not isinstance(files, dict) or not files:
        raise RuntimeError('Protected desktop file receipt is missing')
    for name, expected in files.items():
        relative = PurePosixPath(name)
        if relative.is_absolute() or '..' in relative.parts or not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise RuntimeError('Invalid protected desktop file receipt')
        actual = digest(trusted_file(root.joinpath(*relative.parts)))
        if actual != expected:
            raise RuntimeError(f'Protected desktop receipt mismatch: {name}')
    return files


def update_desktop_manifest(manifest, release_id, binary_digest, shell_root,
                            authentication, authentication_worker, materialize,
                            keyboard_json, keyboard_config, session, verifier):
    updated = json.loads(json.dumps(manifest))
    updated.setdefault('source', {})['dms'] = release_id
    files = updated['files']
    for name in list(files):
        if name.startswith('shell/'):
            del files[name]
    for path in sorted(Path(shell_root).rglob('*')):
        if path.is_symlink():
            raise RuntimeError('DMS authentication shell contains an alias')
        if path.is_file():
            relative = path.relative_to(shell_root).as_posix()
            files['shell/' + relative] = digest(path.read_bytes())
    files['bin/dms'] = binary_digest
    files['authentication-input/authentication.json'] = digest(authentication)
    files['authentication.py'] = digest(authentication_worker)
    files['materialize.py'] = digest(materialize)
    files['keyboard.json'] = digest(keyboard_json)
    files['keyboard_config.py'] = digest(keyboard_config)
    files['session.py'] = digest(session)
    files['verify.py'] = digest(verifier)
    return updated


def decoration_update(previous, factory):
    """Only import reviewed factory window and terminal defaults.

    Never refresh local key bindings or consume arbitrary new session commands
    while migrating a trusted desktop. Both files are checked by trusted_file.
    """
    if digest(previous) not in {
        '949994bbe98d07a4342ec93dec63fb778c71003924b13aadb694e86503d7916a',
        '3fbd9abfcf94d9c9102c9185d4e79b89eee57cf19d6f83c4ebd8c9fba2903d26',
        'f5f974f342c34d094d67c8b0fde6a954e7e17d06f7dfbcc5058ce90c748ad224',
        '0dd475a12666f8ea256e3c701b315e9c7f45bd24578121e5f595e872d59c9fa7',
        '215440ede93e6019d0fb1efc04fb5ad32d1f310a924c3641c7c7b4c3618a71b0',
    }:
        return None
    candidate = factory.replace(b'\r\n', b'\n').replace(
        b'/usr/local/bin/greyward-session-lock', b'/usr/bin/greyward-guard lock')
    if candidate != previous and digest(candidate) in {
        '949994bbe98d07a4342ec93dec63fb778c71003924b13aadb694e86503d7916a',
        '3fbd9abfcf94d9c9102c9185d4e79b89eee57cf19d6f83c4ebd8c9fba2903d26',
        'f5f974f342c34d094d67c8b0fde6a954e7e17d06f7dfbcc5058ce90c748ad224',
    }:
        return candidate
    return None


def update_admin_manifest(manifest, new_desktop):
    updated = json.loads(json.dumps(manifest))
    # The caller verifies the existing desktop file tree and Administration
    # files/tools independently before reaching this function. A stale but
    # well-formed cross-reference can therefore be repaired during migration
    # without accepting unverified content or rebuilding the admin boundary.
    if (updated.get('schema') != 'greyward.administration/v1'
            or not isinstance(updated.get('desktop'), str)
            or not re.fullmatch(r'[0-9a-f]{64}', updated['desktop'])):
        raise RuntimeError('Administration receipt is invalid')
    updated['desktop'] = digest(new_desktop)
    return updated


def update_fixed_manifest(manifest, inputs):
    """Rebind existing receipt entries without adding any paths."""
    updated = json.loads(json.dumps(manifest))
    if (updated.get('schema') != 'greyward.protected-desktop/v1'
            or not isinstance(updated.get('files'), dict)):
        raise RuntimeError('Protected desktop receipt is invalid')
    if not inputs or not inputs.keys() <= updated['files'].keys():
        raise RuntimeError('Refresh requires existing receipt entries')
    updated['files'].update({name: digest(raw) for name, raw in inputs.items()})
    return updated


def payload_matches_current(desktop, release_id, binary_digest, shell_root,
                            authentication, authentication_worker, materialize,
                            keyboard_json, keyboard_config, session, verifier):
    """Return true only when DMS and protected login/verifier inputs match."""
    files = desktop.get('files', {})
    current_shell = {name[len('shell/'):]: expected for name, expected in files.items()
                     if name.startswith('shell/')}
    assembled_shell = {path.relative_to(shell_root).as_posix(): digest(path.read_bytes())
                       for path in Path(shell_root).rglob('*') if path.is_file()}
    return (desktop.get('source', {}).get('dms') == release_id
            and files.get('bin/dms') == binary_digest
            and files.get('authentication-input/authentication.json') == digest(authentication)
            and files.get('authentication.py') == digest(authentication_worker)
            and files.get('materialize.py') == digest(materialize)
            and files.get('keyboard.json') == digest(keyboard_json)
            and files.get('keyboard_config.py') == digest(keyboard_config)
            and files.get('session.py') == digest(session)
            and files.get('verify.py') == digest(verifier)
            and current_shell == assembled_shell)


def verify_admin_tree(manifest, root):
    if not isinstance(manifest.get('files'), dict) or not isinstance(manifest.get('tools'), dict):
        raise RuntimeError('Invalid Administration receipt')
    for name, expected in manifest['files'].items():
        if '/' in name or name in ('.', '..') or not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise RuntimeError('Invalid Administration file receipt')
        if digest(trusted_file(Path(root) / name)) != expected:
            raise RuntimeError(f'Administration receipt mismatch: {name}')
    for name, expected in manifest['tools'].items():
        if not Path(name).is_absolute() or not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise RuntimeError('Invalid Administration tool receipt')
        if digest(trusted_file(name)) != expected:
            raise RuntimeError(f'Administration tool receipt mismatch: {name}')


ADMIN_SOURCES = {
    'terminal': Path('/usr/libexec/greyward-admin-terminal'),
    'worker.py': Path('/usr/share/greyward-application-security/administration/worker.py'),
    'fonts.conf': Path('/usr/share/greyward-application-security/administration/fonts.conf'),
}


def admin_inputs(manifest):
    """Refresh packaged Administration files only. Tool approvals never roll forward."""
    files, tools = manifest['files'], manifest['tools']
    if (manifest.get('schema') != 'greyward.administration/v1'
            or set(files) != set(ADMIN_SOURCES) | {'unix_chkpwd'}
            or set(tools) != {'/usr/bin/sudo', '/usr/bin/bash', '/usr/bin/unix_chkpwd'}
            or files['unix_chkpwd'] != tools['/usr/bin/unix_chkpwd']):
        raise RuntimeError('Incomplete Administration generation')
    inventory = subprocess.check_output(
        ['/usr/bin/rpm', '-q', '--qf', '[%{FILENAMES}\\t%{FILEDIGESTS}\\n]',
         'greyward-application-security-experimental'], text=True, timeout=15)
    payload = {}
    for name, path in ADMIN_SOURCES.items():
        data = trusted_file(path, 8 * 1024 * 1024)
        matches = [line.partition('\t')[2] for line in inventory.splitlines()
                   if line.partition('\t')[0] == str(path)]
        if matches != [digest(data)]:
            raise RuntimeError(f'Administration package mismatch: {name}')
        payload[name] = data
    return payload


def selected_dms():
    # Mixed-version upgrades can still have the v2.0 verifier installed.
    # Never retry a failed verification with weaker flags.
    def verified(*options):
        result = subprocess.run([str(VERIFY), *options], check=True,
                                capture_output=True, text=True, timeout=30)
        return Path(result.stdout.strip())

    root = verified()
    if root.name.startswith('v2.2.1-'):
        root = verified('--authentication')
        if root.name != 'v2.0.0-14':
            raise RuntimeError('Unexpected protected authentication release')
    if (root.parent != Path('/usr/lib/greyward/dms')
            or not re.fullmatch(r'v\d+\.\d+\.\d+-\d+', root.name)):
        raise RuntimeError('Invalid verified DMS selection')
    if root != root.resolve():
        raise RuntimeError('DMS selection contains an alias')
    trusted_file(root / 'release.json')
    trusted_file(root / 'bin/dms')
    return root


def _owned_runtime_directory(path, owner_uid):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return False
    if (path.is_symlink() or not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != owner_uid or metadata.st_mode & 0o022):
        raise RuntimeError(f'Unsafe protected authentication runtime directory: {path}')
    return True


def _label_runtime_endpoint(path, owner_uid, expected_type):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    if (path.is_symlink() or not expected_type(metadata.st_mode)
            or metadata.st_uid != owner_uid or metadata.st_mode & 0o077
            or (stat.S_ISREG(metadata.st_mode) and metadata.st_nlink != 1)):
        raise RuntimeError(f'Unsafe protected authentication runtime endpoint: {path}')
    subprocess.run(['/usr/sbin/restorecon', str(path)], check=True, timeout=10)
    subprocess.run(['/usr/sbin/matchpathcon', '-V', str(path)], check=True, timeout=10)


def label_existing_usbguard_runtime(runtime, owner_uid):
    """Repair stale labels left by sessions that predate the USB IPC policy."""
    if not _owned_runtime_directory(runtime.parent, 0):
        return
    if not _owned_runtime_directory(runtime, owner_uid):
        return
    metadata = runtime / 'usbguard-approval'
    if _owned_runtime_directory(metadata, owner_uid):
        _label_runtime_endpoint(metadata / 'readiness.json', owner_uid, stat.S_ISREG)
        subprocess.run(['/usr/sbin/restorecon', str(metadata)], check=True, timeout=10)
        subprocess.run(['/usr/sbin/matchpathcon', '-V', str(metadata)], check=True, timeout=10)

    quickshell = runtime / 'quickshell'
    if not _owned_runtime_directory(quickshell, owner_uid):
        return
    by_id = quickshell / 'by-id'
    if not _owned_runtime_directory(by_id, owner_uid):
        return
    for instance in sorted(by_id.iterdir()):
        if instance.is_symlink():
            raise RuntimeError(f'Unsafe protected authentication runtime directory: {instance}')
        if not stat.S_ISDIR(instance.lstat().st_mode):
            continue
        if not _owned_runtime_directory(instance, owner_uid):
            continue
        _label_runtime_endpoint(instance / 'instance.lock', owner_uid, stat.S_ISREG)
        _label_runtime_endpoint(instance / 'ipc.sock', owner_uid, stat.S_ISSOCK)


def activate_usbguard_approval_policy(accounts):
    """Load the fixed USB IPC policy and repair executable/runtime labels."""
    trusted_file(USBGUARD_POLICY)
    subprocess.run(['/usr/sbin/semodule', '-i', str(USBGUARD_POLICY)],
                   check=True, timeout=60)
    for helper in USBGUARD_HELPERS:
        trusted_file(helper)
        metadata = helper.stat()
        if (metadata.st_uid != 0 or metadata.st_gid != 0
                or metadata.st_mode & 0o022 or not metadata.st_mode & 0o111):
            raise RuntimeError(f'USB approval helper is not a protected root-owned executable: {helper.name}')
        subprocess.run(['/usr/sbin/restorecon', str(helper)], check=True, timeout=10)
        subprocess.run(['/usr/sbin/matchpathcon', '-V', str(helper)],
                       check=True, timeout=10)
    for account in sorted(accounts):
        try:
            owner_uid = pwd.getpwnam(account).pw_uid
        except KeyError as error:
            raise RuntimeError(f'Protected desktop account is missing: {account}') from error
        if owner_uid < 1000:
            raise RuntimeError(f'Invalid protected desktop account UID: {account}')
        runtime = AUTH_RUNTIME_ROOT / f'auth-{owner_uid}' / 'runtime'
        label_existing_usbguard_runtime(runtime, owner_uid)


def ended_session_locator(values, sid):
    """Ignore a logind tombstone only when both kernel owners are absent."""
    if (values.get('State') != 'closing' or values.get('Active') != 'no'
            or not re.fullmatch(r'[0-9]+', values.get('User', ''))
            or not re.fullmatch(r'[1-9][0-9]*', values.get('Leader', ''))
            or not re.fullmatch(r'[A-Za-z0-9]+', sid)
            or values.get('Scope') != f'session-{sid}.scope'):
        return False
    uid, leader = int(values['User']), int(values['Leader'])
    if uid < 1000:
        return False
    try:
        if (Path(f'/proc/{leader}').exists()
                or Path(f'/sys/fs/cgroup/user.slice/user-{uid}.slice/session-{sid}.scope').exists()):
            return False
        result = subprocess.run(['/usr/bin/systemctl', 'show', values['Scope'],
                                 '-p', 'ActiveState', '--value'],
                                check=True, capture_output=True, text=True, timeout=3)
        return result.stdout.strip() == 'inactive'
    except (OSError, subprocess.SubprocessError):
        return False


def ensure_quiescent(accounts):
    # One logind snapshot. A short-lived remote command can disappear
    # between list and show, and has no bearing on the protected seat.
    sessions = subprocess.run(['/usr/bin/loginctl', 'list-sessions', '--json=short', '--no-pager'],
                              check=True, capture_output=True, text=True, timeout=5)
    rows = json.loads(sessions.stdout)
    if not isinstance(rows, list):
        raise RuntimeError('Invalid logind session snapshot')
    for row in rows:
        if not isinstance(row, dict) or 'seat' not in row:
            raise RuntimeError('Missing logind seat information')
        if row['seat'] != 'seat0':
            continue
        sid = row.get('session')
        if not isinstance(sid, str) or not re.fullmatch(r'[A-Za-z0-9]+', sid):
            raise RuntimeError('Invalid logind seat session')
        result = subprocess.run(['/usr/bin/loginctl', 'show-session', sid,
                                 '-p', 'Name', '-p', 'Class', '-p', 'Seat', '-p', 'Remote',
                                 '-p', 'User', '-p', 'State', '-p', 'Active', '-p', 'Scope', '-p', 'Leader'],
                                check=True, capture_output=True, text=True, timeout=3)
        values = dict(item.split('=', 1) for item in result.stdout.splitlines() if '=' in item)
        if values.get('Seat') != 'seat0' or not values.get('Class') or not values.get('Name'):
            raise RuntimeError('Incomplete logind seat information')
        if (values['Name'] in accounts and values['Class'] in {'user', 'user-early'}
                and not ended_session_locator(values, sid)):
            raise RuntimeError('Log out of the protected desktop first; protected desktop files are unchanged')

    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            executable = (entry / 'exe').resolve()
        except (FileNotFoundError, PermissionError, OSError):
            continue
        try:
            executable.relative_to(BASE / 'bin')
        except ValueError:
            continue
        raise RuntimeError('A protected desktop process is still running; protected desktop files are unchanged')


def sync_path(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def exchange_shell(left, right):
    """Linux RENAME_EXCHANGE keeps the old verified tree intact for rollback."""
    import ctypes
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(left), -100, os.fsencode(right), 2):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def atomic_write(path, data, mode, reference):
    path = Path(path)
    fd, name = tempfile.mkstemp(prefix='.' + path.name + '.migration-', dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, 0, 0)
        os.chmod(temporary, mode)
        subprocess.run(['/usr/bin/chcon', '--reference', str(reference), str(temporary)],
                       check=True, timeout=5)
        sync_path(temporary)  # persist the final owner, mode and SELinux label
        os.replace(temporary, path)
        sync_path(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def copy_metadata(source, target):
    shutil.copyfile(source, target)
    os.chown(target, 0, 0)
    os.chmod(target, 0o444)


RECEIPT = Path('/var/lib/greyward/application-security/installation/transaction.json')
INPUTS = Path('/usr/share/greyward-application-security/enrollment/inputs.json')
COMPOSITOR = Path('/usr/libexec/greyward-protected-labwc')


def encode_record(obj):
    return (json.dumps(obj, indent=2) + '\n').encode()


def seat_inputs(base, admin):
    return {str(BASE / 'desktop.json'): digest(trusted_file(base / 'desktop.json')),
            str(ADMIN / 'manifest.json'): digest(trusted_file(admin / 'manifest.json')),
            str(INPUTS): digest(trusted_file(INPUTS))}


def begin_receipt(candidate):
    """Persist only the proposed hash transition. No accounts or grants."""
    before = trusted_file(RECEIPT, 1024 * 1024)
    current = json.loads(before)
    old = seat_inputs(BASE, ADMIN)
    if (current.get('phase') != 'PENDING_SESSION'
            or current.get('schema') != 'greyward.installer-enrollment/v1'
            or set(current.get('inputs', {})) != set(old)
            or any(current['inputs'][key] != value for key, value in old.items()
                   if key != str(INPUTS))):
        raise RuntimeError('Existing enrollment does not match the live desktop')
    after = seat_inputs(candidate / 'desktop', candidate / 'administration')
    proposed = encode_record({**current, 'inputs': after})
    intent = RECEIPT.with_name('.seat-publication.json')
    if intent.exists() or intent.is_symlink():
        raise RuntimeError('A protected publication is already pending')
    atomic_write(intent, encode_record({'before': digest(before), 'after': digest(proposed),
                                         'initial': old, 'target': after}), 0o600, RECEIPT)


def finish_receipt():
    """Recover only a fully published pair. Never reconstruct protected files."""
    intent = RECEIPT.with_name('.seat-publication.json')
    if not intent.exists() and not intent.is_symlink():
        return
    record = json.loads(trusted_file(intent, 8192))
    live = seat_inputs(BASE, ADMIN)
    raw = trusted_file(RECEIPT, 1024 * 1024)
    if live == record['target']:
        desktop = json.loads(trusted_file(BASE / 'desktop.json'))
        admin = json.loads(trusted_file(ADMIN / 'manifest.json'))
        trusted_tree(BASE, desktop)
        verify_admin_tree(admin, ADMIN)
        if admin['desktop'] != live[str(BASE / 'desktop.json')]:
            raise RuntimeError('Unlinked protected manifests')
        if digest(raw) != record['after']:
            proposed = encode_record({**json.loads(raw), 'inputs': live})
            if digest(raw) != record['before'] or digest(proposed) != record['after']:
                raise RuntimeError('Concurrent enrollment change')
            atomic_write(RECEIPT, proposed, 0o600, RECEIPT)
            if trusted_file(RECEIPT) != proposed:
                raise RuntimeError('Enrollment readback failed')
    elif live != record['initial'] or digest(raw) != record['before']:
        raise RuntimeError('Unexpected protected files after interrupted migration')
    intent.unlink()
    sync_path(intent.parent)


def staging_area(base):
    return base.parent.with_name('.' + base.parent.name + '.greyward-publish')


def discard_stage(path, *, assembly=False):
    """Discard only private staging. Never use an interrupted copy as input."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o077
            or info.st_dev != path.parent.stat().st_dev):
        raise RuntimeError('Untrusted protected staging directory')
    allowed = {'assembled', 'dms'} if assembly else {'candidate'}
    if any(item.name not in allowed or item.is_symlink() for item in path.iterdir()):
        raise RuntimeError('Unexpected protected staging contents')
    # A bind mount can have the same device number as the staging root.
    for line in Path('/proc/self/mountinfo').read_text(errors='surrogateescape').splitlines():
        mount = Path(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), line.split()[4]))
        if mount.is_relative_to(path.absolute()):
            raise RuntimeError('Mount in protected staging directory')
    shutil.rmtree(path)
    sync_path(path.parent)


@contextmanager
def seat_lock():
    # The boot helpers share this lock with an explicit maintenance migration.
    # Retry only lock contention. A signature, policy or readback failure is final.
    import fcntl
    import time
    lock_fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        metadata = os.fstat(lock_fd)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
                or metadata.st_nlink != 1 or metadata.st_mode & 0o077):
            raise RuntimeError('Unsafe migration lock')
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        yield
    finally:
        os.close(lock_fd)


@contextmanager
def migration_lock(base):
    with seat_lock():
        # Always finish the live receipt first, even on the post-commit fast path.
        if base == BASE:
            trusted_file(base / 'desktop.json', 1024 * 1024)
            finish_receipt()
            discard_stage(staging_area(base))
            parent = base.parent.parent
            discard_stage(parent / '.dms-migration-work', assembly=True)
            # Prior packages used a fresh mkdtemp name on every attempt.
            for path in parent.iterdir():
                if re.fullmatch(r'\.dms-migration-[a-z0-9_]{8}', path.name):
                    if path.is_symlink() or not path.is_dir():
                        continue
                    assembled = path / 'assembled'
                    if (not assembled.is_symlink() and assembled.is_dir()
                            and {p.name for p in assembled.iterdir()} == {'authentication.json', 'shell'}):
                        discard_stage(path, assembly=True)
        yield


def publish_seat(base, admin, accounts, desktop_bytes, admin_bytes, populate, admin_payload=None):
    """Publish both manifests and every protected input in one rename.

    Only called under LOCK. Neither an uncommitted candidate nor the old tree
    left after a crash is ever a recovery source. The live name is authoritative.
    """
    live = base.parent
    if (base != live / 'desktop' or admin != live / 'administration'
            or set(live.iterdir()) != {base, admin}):
        raise RuntimeError('Unexpected protected desktop layout')
    stage = staging_area(base)
    stage.mkdir(mode=0o700)
    candidate = stage / 'candidate'
    try:
        ensure_quiescent(accounts)
        # Reflink on Btrfs, preserving executable labels and permissions.
        flags = ['--preserve=context'] if Path('/sys/fs/selinux/enforce').exists() else []
        subprocess.run(['/usr/bin/cp', '-a', '--reflink=auto', *flags, '--',
                        str(live), str(candidate)], check=True, timeout=90)
        desktop, administration = candidate / 'desktop', candidate / 'administration'
        populate(desktop, administration)
        updated = trusted_file(desktop / 'desktop.json', 1024 * 1024)
        linked = json.loads(trusted_file(administration / 'manifest.json', 1024 * 1024))
        if linked.get('desktop') != digest(updated):
            raise RuntimeError('Administration receipt did not refresh')
        trusted_tree(desktop, json.loads(updated))
        verify_admin_tree(linked, administration)
        for directory, dirs, names in os.walk(candidate, topdown=False):
            for name in names + dirs:
                path = Path(directory) / name
                info = path.lstat()
                if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    raise RuntimeError('Unexpected protected input')
                if info.st_uid or info.st_mode & 0o022:
                    raise RuntimeError('Writable protected input')
                sync_path(path)
        sync_path(candidate)
        sync_path(stage)
        sync_path(live.parent)
        trusted_tree(base, json.loads(desktop_bytes))
        verify_admin_tree(json.loads(admin_bytes), admin)
        if (trusted_file(base / 'desktop.json', 1024 * 1024) != desktop_bytes
                or trusted_file(admin / 'manifest.json', 1024 * 1024) != admin_bytes):
            raise RuntimeError('Protected receipts changed during staging')
        ensure_quiescent(accounts)
        if base == BASE:
            if admin_payload is not None and admin_inputs(linked) != admin_payload:
                raise RuntimeError('Administration package changed during migration')
            begin_receipt(candidate)
        exchange_shell(live, candidate)
        sync_path(live.parent)
        sync_path(stage)
        if base == BASE:
            finish_receipt()
    finally:
        # A failed directory sync is a durability error, never a reason to
        # replay the previous admin or desktop policy.
        discard_stage(stage)


THEME_ROOT = 'labwc/themes/Greyward/labwc/'
THEME_FACTORY = Path('/usr/share/greyward/defaults/labwc/Greyward')
# The entire set is pinned in both directions. Never bless a single mixed,
# locally modified or extra file, or introduce a new executable path.
THEME_REVISIONS = frozenset({
    'aff968e07c58eb43e44f9bc385f8721c53db5325f0980d79bf15891ca676cca2',  # diffused title, stable layout
    '3cad47b643e8aa453a58a9389bbf80b5c14a39f6eb27b41e1f2c0537e66c661c',  # diffused title, snap preview
    '804226725a8c7297ba79a09ceb151a98de4bb7aa2f91558f605f501e7723c390',
    '24fc4c00df8d0835f77914670472726baea29618701efa9bcd251a3cfddc9d20',
    '465ef396100dca9d550f6f66037adac1697c176faf638aa601b02d78c41707ad',
    '172f6b6a14faa2a3f0f73dbc4514c5db38fe672d0b65d225393e0c35b3c9986f',  # focus edge, stable layout
    '8eb957a6c29abc95ed59906d7b8b6a6ca2dc1e73cbba83ca715deb7ed10c264f',  # focus edge, snap preview
})


def theme_revision(hashes):
    return digest(json.dumps(hashes, sort_keys=True).encode())


def packaged_decoration(name):
    """Fedora compresses identical files in one RPM into hardlink pairs."""
    path = THEME_FACTORY / name
    info = trusted_metadata(path)
    if info.st_nlink == 1:
        return trusted_file(path, 64 * 1024)
    if name == 'themerc':
        peer = THEME_FACTORY.parent / name
    elif name.endswith('_hover-active.svg'):
        peer = THEME_FACTORY / name.replace('-active.svg', '-inactive.svg')
    elif name.endswith('_hover-inactive.svg'):
        peer = THEME_FACTORY / name.replace('-inactive.svg', '-active.svg')
    else:
        raise RuntimeError('Unexpected packaged decoration link')
    if (not stat.S_ISREG(info.st_mode) or info.st_size > 64 * 1024
            or info.st_nlink != 2 or not os.path.samestat(info, trusted_metadata(peer))):
        raise RuntimeError('Unexpected packaged decoration alias')
    return path.read_bytes()


def theme_inputs(desktop):
    previous = {name.removeprefix(THEME_ROOT): value
                for name, value in desktop['files'].items() if name.startswith(THEME_ROOT)}
    if theme_revision(previous) not in THEME_REVISIONS:
        raise RuntimeError('Unrecognized protected decoration set. Preserve the existing theme.')
    if THEME_FACTORY.is_symlink() or {p.name for p in THEME_FACTORY.iterdir()} != set(previous):
        raise RuntimeError('Unexpected packaged decoration set')
    files = {name: packaged_decoration(name) for name in previous}
    current = {name: digest(raw) for name, raw in files.items()}
    if theme_revision(current) not in THEME_REVISIONS:
        raise RuntimeError('Unrecognized packaged decoration revision')
    return {THEME_ROOT + name: raw for name, raw in files.items() if current[name] != previous[name]}


def migrate_verifier_only(base=BASE, admin=ADMIN,
                          desktop_source=DESKTOP_SOURCE, *, session_only=False):
    return migrate_fixed_input('session.py' if session_only else 'verify.py',
                               base, admin, desktop_source)


def migrate_fixed_input(fixed_input, base=BASE, admin=ADMIN, desktop_source=DESKTOP_SOURCE):
    """Refresh one reviewed input set without replacing authentication or the broker."""
    labels = {'theme': 'decorations', 'session.py': 'session guardian', 'verify.py': 'seat verifier'}
    label = labels[fixed_input]
    base, admin, desktop_source = map(Path, (base, admin, desktop_source))
    with migration_lock(base):
        desktop_path = base / 'desktop.json'
        admin_path = admin / 'manifest.json'
        desktop_bytes = trusted_file(desktop_path, 1024 * 1024)
        desktop = json.loads(desktop_bytes)
        if desktop.get('schema') != 'greyward.protected-desktop/v1':
            raise RuntimeError('Existing protected desktop receipt is unsupported')
        trusted_tree(base, desktop)
        if fixed_input != 'theme' and fixed_input not in desktop['files']:
            raise RuntimeError('Protected verifier is missing from its receipt')
        accounts = {item.get('name') for item in desktop.get('accounts', {}).values()
                    if isinstance(item, dict) and isinstance(item.get('name'), str)}
        if not accounts:
            raise RuntimeError('Protected desktop account receipt is missing')
        ensure_quiescent(accounts)

        admin_bytes = trusted_file(admin_path, 1024 * 1024)
        admin_manifest = json.loads(admin_bytes)
        verify_admin_tree(admin_manifest, admin)
        if fixed_input == 'theme':
            if admin_manifest.get('desktop') != digest(desktop_bytes):
                raise RuntimeError('Refusing to refresh decorations with stale Administration receipts')
            inputs = theme_inputs(desktop)
        else:
            source = desktop_source / fixed_input
            raw = trusted_file(source, 128 * 1024)
            compile(raw, str(source), 'exec')
            inputs = {} if raw == trusted_file(base / fixed_input, 128 * 1024) else {fixed_input: raw}
        if not inputs:
            return f'Protected {label} already matches the verified source.'

        new_desktop = update_fixed_manifest(desktop, inputs)
        new_desktop_bytes = (json.dumps(new_desktop, indent=2) + '\n').encode()
        new_admin = update_admin_manifest(admin_manifest, new_desktop_bytes)
        new_admin_bytes = (json.dumps(new_admin, indent=2) + '\n').encode()
        def populate(base, admin):
            if fixed_input == 'theme' and inputs != theme_inputs(desktop):
                raise RuntimeError('Packaged decorations changed during migration')
            for name, raw in inputs.items():
                atomic_write(base / name, raw, 0o444, base / name)
            atomic_write(base / 'desktop.json', new_desktop_bytes, 0o444, base / 'desktop.json')
            atomic_write(admin / 'manifest.json', new_admin_bytes, 0o444, admin / 'manifest.json')

        publish_seat(base, admin, accounts, desktop_bytes, admin_bytes, populate)
        return f'Protected {label} and dependent receipts refreshed. Log in again to use the update.'


def migrate(assembler=ASSEMBLER, base=BASE, admin=ADMIN,
            desktop_source=DESKTOP_SOURCE):

    if os.getuid() != 0 or os.geteuid() != 0:
        raise RuntimeError('Run this migration as root')
    base, admin, assembler, desktop_source = map(Path, (base, admin, assembler, desktop_source))
    with migration_lock(base):
        desktop_path = base / 'desktop.json'
        desktop_bytes = trusted_file(desktop_path, 1024 * 1024)
        desktop = json.loads(desktop_bytes)
        if desktop.get('schema') != 'greyward.protected-desktop/v1':
            raise RuntimeError('Existing protected desktop receipt is unsupported')
        trusted_tree(base, desktop)
        accounts = {item.get('name') for item in desktop.get('accounts', {}).values()
                    if isinstance(item, dict) and isinstance(item.get('name'), str)}
        if not accounts:
            raise RuntimeError('Protected desktop account receipt is missing')
        ensure_quiescent(accounts)

        admin_path = admin / 'manifest.json'
        admin_bytes = trusted_file(admin_path, 1024 * 1024)
        admin_manifest = json.loads(admin_bytes)
        verify_admin_tree(admin_manifest, admin)
        admin_payload = admin_inputs(admin_manifest)
        admin_hashes = {name: digest(data) for name, data in admin_payload.items()}
        dms = selected_dms()
        qs = verified_quickshell()
        if not assembler.is_file() or assembler.is_symlink():
            raise RuntimeError('Trusted authentication assembler is missing')
        trusted_file(assembler, 1024 * 1024)
        materialize_source = desktop_source / 'materialize.py'
        materialize_bytes = trusted_file(materialize_source, 128 * 1024)
        subprocess.run(['/usr/bin/python3', '-I', str(materialize_source),
                        '--check-release', dms.name], check=True, capture_output=True, timeout=5)
        authentication_source = desktop_source / 'authentication.py'
        authentication_worker_bytes = trusted_file(authentication_source, 128 * 1024)
        session_source = desktop_source / 'session.py'
        session_bytes = trusted_file(session_source, 128 * 1024)
        keyboard_config_source = desktop_source / 'keyboard_config.py'
        keyboard_config_bytes = trusted_file(keyboard_config_source, 128 * 1024)
        keyboard_result = subprocess.run(
            ['/usr/bin/python3', '-I', str(keyboard_config_source), '--print-installed-json'],
            check=True, capture_output=True, timeout=5)
        keyboard_json_bytes = keyboard_result.stdout
        keyboard_data = json.loads(keyboard_json_bytes)
        # Validate against the just-read root-owned systemd-localed source.
        namespace = {'__name__': 'greyward_keyboard_config'}
        exec(compile(keyboard_config_bytes, str(keyboard_config_source), 'exec'), namespace)
        keyboard_data = namespace['validate_settings'](keyboard_data)
        keyboard_json_bytes = namespace['canonical_json'](keyboard_data)
        verifier_source = desktop_source / 'verify.py'
        verifier_bytes = trusted_file(verifier_source, 128 * 1024)

        work = base.parent.parent / '.dms-migration-work'
        work.mkdir(mode=0o700)
        try:
            assembled = work / 'assembled'
            subprocess.run(['/usr/bin/python3', '-I', str(assembler),
                            '--source', str(dms / 'shell'),
                            '--receipt', str(dms / 'release.json'),
                            '--output', str(assembled)], check=True, timeout=60)
            new_shell = assembled / 'shell'
            auth_path = assembled / 'authentication.json'
            if new_shell.is_symlink() or not new_shell.is_dir() or auth_path.is_symlink():
                raise RuntimeError('Authentication shell assembly produced unsafe output')
            for path in sorted(new_shell.rglob('*'), reverse=True):
                if path.is_symlink():
                    raise RuntimeError('Authentication shell assembly produced an alias')
                if path.is_dir():
                    path.chmod(0o555)
                    os.chown(path, 0, 0)
                elif path.is_file():
                    path.chmod(0o444)
                    os.chown(path, 0, 0)
            new_shell.chmod(0o555)
            os.chown(new_shell, 0, 0)

            # Existing installations do not rerun first-boot enrollment after
            # an RPM upgrade. Apply the updated policy and executable labels as
            # part of this explicit, quiescent protected-session migration.
            ensure_quiescent(accounts)
            helper = Path('/usr/libexec/greyward-enrollment')
            trusted_file(helper)
            subprocess.run([str(helper), 'refresh-services'], check=True, timeout=300)
            activate_usbguard_approval_policy(accounts)

            new_binary = work / 'dms'
            copy_metadata(dms / 'bin/dms', new_binary)
            new_binary.chmod(0o555)
            auth_bytes = auth_path.read_bytes()
            new_binary_digest = digest(new_binary.read_bytes())
            layout = base / 'labwc/rc.xml'
            factory = Path('/usr/share/greyward/defaults/labwc/rc.xml')
            layout_update = None
            if 'labwc/rc.xml' in desktop['files'] and factory.exists():
                old_layout = trusted_file(layout, 256 * 1024)
                layout_update = decoration_update(old_layout, trusted_file(factory, 256 * 1024))
            compositor = trusted_file(COMPOSITOR)
            packaged = json.loads(trusted_file(INPUTS))
            if (packaged.get('schema') != 'greyward.enrollment-inputs/v1'
                    or packaged.get('labwcSha256') != digest(compositor)
                    or 'bin/labwc' not in desktop['files']):
                raise RuntimeError('Unexpected protected compositor receipt')
            same_seat = (desktop['files'].get('bin/qs') == digest(qs)
                         and admin_hashes.items() <= admin_manifest['files'].items()
                         and desktop['files']['bin/labwc'] == digest(compositor)
                         and admin_manifest['desktop'] == digest(desktop_bytes)
                         and json.loads(trusted_file(RECEIPT))['inputs'] == seat_inputs(base, admin))
            if same_seat and payload_matches_current(desktop, dms.name, new_binary_digest, new_shell,
                                       auth_bytes, authentication_worker_bytes,
                                       materialize_bytes, keyboard_json_bytes,
                                       keyboard_config_bytes, session_bytes,
                                       verifier_bytes) and layout_update is None:
                return f'Protected desktop already matches {dms.name} and its verified authentication and session inputs.'

            subprocess.run(['/usr/bin/chcon', '-R', '-t', 'greyward_as_auth_runtime_t', str(new_shell)],
                           check=True, timeout=15)
            subprocess.run(['/usr/bin/chcon', '-t', 'greyward_as_auth_exec_t', str(new_binary)],
                           check=True, timeout=5)
            new_desktop = update_desktop_manifest(desktop, dms.name, new_binary_digest,
                                                  new_shell, auth_bytes,
                                                  authentication_worker_bytes,
                                                  materialize_bytes, keyboard_json_bytes,
                                                  keyboard_config_bytes, session_bytes,
                                                  verifier_bytes)
            new_desktop['files']['bin/labwc'] = digest(compositor)
            new_desktop['source']['labwc'] = packaged['labwcCommit']
            new_desktop['files']['bin/qs'] = digest(qs)
            if layout_update is not None:
                new_desktop['files']['labwc/rc.xml'] = digest(layout_update)
            new_desktop_bytes = (json.dumps(new_desktop, indent=2) + '\n').encode()
            new_admin = update_admin_manifest(admin_manifest, new_desktop_bytes)
            new_admin['files'].update(admin_hashes)
            new_admin_bytes = (json.dumps(new_admin, indent=2) + '\n').encode()

            def populate(base, admin):
                if trusted_file(COMPOSITOR) != compositor or json.loads(trusted_file(INPUTS)) != packaged:
                    raise RuntimeError('Package changed during protected migration')
                shutil.rmtree(base / 'shell')
                os.rename(new_shell, base / 'shell')
                os.replace(new_binary, base / 'bin/dms')
                if verified_quickshell() != qs:
                    raise RuntimeError('Quickshell changed during protected migration')
                if trusted_file(base / 'bin/qs') != qs:
                    atomic_write(base / 'bin/qs', qs, 0o555, base / 'bin/qs')
                check_qt_loader(base / 'bin/qs')
                atomic_write(base / 'bin/labwc', compositor, 0o555, base / 'bin/labwc')
                desktop_path, admin_path = base / 'desktop.json', admin / 'manifest.json'
                layout = base / 'labwc/rc.xml'
                atomic_write(base / 'authentication-input/authentication.json', auth_bytes, 0o444,
                             base / 'authentication-input/authentication.json')
                atomic_write(base / 'authentication.py', authentication_worker_bytes, 0o444,
                             base / 'authentication.py')
                atomic_write(base / 'materialize.py', materialize_bytes, 0o444,
                             base / 'materialize.py')
                atomic_write(base / 'keyboard.json', keyboard_json_bytes, 0o444,
                             base / 'session.py')
                atomic_write(base / 'keyboard_config.py', keyboard_config_bytes, 0o444,
                             base / 'session.py')
                atomic_write(base / 'session.py', session_bytes, 0o444,
                             base / 'session.py')
                atomic_write(base / 'verify.py', verifier_bytes, 0o444,
                             base / 'verify.py')
                if layout_update is not None:
                    atomic_write(layout, layout_update, 0o444, layout)
                atomic_write(desktop_path, new_desktop_bytes, 0o444, desktop_path)
                for name, data in admin_payload.items():
                    atomic_write(admin / name, data, 0o555 if name == 'terminal' else 0o444, admin / name)
                atomic_write(admin_path, new_admin_bytes, 0o444, admin_path)


            publish_seat(base, admin, accounts, desktop_bytes, admin_bytes, populate, admin_payload)
            return f'Protected desktop migrated to {dms.name} with refreshed authentication and session inputs. Log in again to load the update.'
        finally:
            discard_stage(work, assembly=True)


def refresh_installed_broker():
    """An upgrade must not leave a deleted predecessor executable serving admission.

    Called only after a successful root/quiescent migration. Fixed service names
    and executable; no caller-controlled unit or command dispatch.
    """
    found=False
    # These are distinct RPM binaries and SELinux entry points. Never
    # infer the trusted executable from the unit being inspected.
    for unit, executable in (
        ('greyward-application-security-workflows.service', '/usr/libexec/greyward-application-security-workflows'),
        ('greyward-application-security.service', '/usr/libexec/greyward-application-security'),
    ):
        active=subprocess.run(['/usr/bin/systemctl','is-active','--quiet',unit],check=False)
        if active.returncode!=0:
            continue
        found=True
        subprocess.run(['/usr/bin/systemctl','restart',unit],check=True,timeout=40)
        pid=subprocess.check_output(['/usr/bin/systemctl','show',unit,'-p','MainPID','--value'],text=True,timeout=5).strip()
        if not pid.isdecimal() or int(pid)<=1 or not os.path.samefile('/proc/'+pid+'/exe', executable):
            raise RuntimeError('Admission broker is not running the installed executable')
    if not found:
        raise RuntimeError('Application Security broker is not active after migration')


def apply_pending_upgrade():
    """Only finish the forward transition witnessed by the RPM transaction."""
    marker = RECEIPT.with_name('.seat-upgrade.json')
    intent = trusted_file(marker, 1024)
    state = json.loads(intent)
    package = 'greyward-application-enrollment'
    version = subprocess.check_output(['/usr/bin/rpm', '-q', '--qf', '%{VERSION}-%{RELEASE}',
                                       package], text=True, timeout=15)
    installed = state.get('target') == version
    uninstalled = state.get('source') == ['0', *version.rsplit('-', 1)]
    if (state.get('schema') != 2 or not (installed or uninstalled)
            or subprocess.check_output(['/usr/sbin/getenforce'], timeout=5).strip() != b'Enforcing'):
        raise RuntimeError('Unexpected protected desktop upgrade target or enforcement')
    subprocess.run(['/usr/bin/rpm', '-V', '--noscripts', package, 'greyward-dms',
                    'greyward-application-security-experimental', 'greyward-session'],
                   timeout=90, check=True)
    check = ['/usr/libexec/greyward-enrollment', 'check']
    before = trusted_file(RECEIPT, 1024 * 1024)
    if not installed:
        # Power was lost after RPM %pre. Do not apply a target whose payload
        # never landed or assume an older, unrelated installation is safe.
        if digest(before) != state['before']:
            raise RuntimeError('The original enrollment is no longer intact')
    elif digest(before) == state['before']:
        print(migrate())
    else:
        with migration_lock(BASE):
            current = json.loads(before)
            if (trusted_file(RECEIPT, 1024 * 1024) != before
                    or current.pop('inputs') != seat_inputs(BASE, ADMIN)
                    or digest(json.dumps(current, sort_keys=True).encode()) != state['retained']):
                raise RuntimeError('Enrollment changed during the protected desktop upgrade')
    # A power failure after publication leaves only the live verification to do.
    if installed:
        check_private_quickshell(BASE)
        refresh_installed_broker()
    with seat_lock():
        subprocess.run(check, check=True, timeout=90)
        if (trusted_file(marker, 1024) != intent
                or (not installed and trusted_file(RECEIPT, 1024 * 1024) != before)):
            raise RuntimeError('Concurrent protected desktop upgrade')
        marker.unlink()
        sync_path(marker.parent)
    if not installed:
        print('Protected upgrade did not install. Verified previous build. Retry updates.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assembler', type=Path, default=ASSEMBLER,
                        help='installed trusted assembler; development migration only')
    parser.add_argument('--refresh-session-only', action='store_true',
                        help='refresh only the protected session guardian and its receipts')
    parser.add_argument('--refresh-verifier-only', action='store_true',
                        help='refresh only the protected-seat verifier and its receipts')
    parser.add_argument('--desktop-source', type=Path, default=DESKTOP_SOURCE,
                        help='trusted root-owned desktop input directory')
    parser.add_argument('--pending-upgrade', action='store_true',
                        help='resume an enrolled RPM upgrade before login')
    parser.add_argument('--refresh-theme-only', action='store_true',
                        help='refresh only pinned factory Labwc decorations and linked receipts')
    options = parser.parse_args()
    if sum((options.refresh_session_only, options.refresh_verifier_only,
            options.refresh_theme_only, options.pending_upgrade)) > 1:
        parser.error('Choose exactly one protected input to refresh')
    try:
        if options.refresh_theme_only:
            print(migrate_fixed_input('theme'))
            return
        if options.pending_upgrade:
            return apply_pending_upgrade()
        if options.refresh_session_only:
            result=migrate_verifier_only(desktop_source=options.desktop_source, session_only=True)
        elif options.refresh_verifier_only:
            result=migrate_verifier_only(desktop_source=options.desktop_source)
        else:
            result=migrate(options.assembler, desktop_source=options.desktop_source)
        refresh_installed_broker()
        print(result)
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        parser.exit(2, f'Protected DMS migration refused: {error}\n')


if __name__ == '__main__':
    main()
