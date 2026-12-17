"""Read-only kernel process-instance identity. Never reads arguments or memory."""
import base64
import datetime as dt
import hashlib
from functools import lru_cache
import os
from pathlib import Path
import re
import stat
import select
import time


def event_time(value):
    try:
        parsed=dt.datetime.fromisoformat(str(value).replace('Z','+00:00'))
        # OpenSnitch statistics use daemon-local wall time without an offset.
        return parsed.timestamp()
    except (OSError,TypeError,ValueError,OverflowError):return None


def instance_key(pid, *, occurred_at=None, exec_id=None, expected_uid=None, observation=None):
    """PID + boot + kernel birth ticks; an exited/reused PID never gets guessed."""
    handle=None
    try:
        if isinstance(pid,bool) or not isinstance(pid,int) or pid<2:return None
        handle=os.pidfd_open(pid)
        proc=Path('/proc')/str(pid)
        start=proc.joinpath('stat').read_text().rsplit(')',1)[1].split()[19]
        if expected_uid is not None:
            uids=proc.joinpath('status').read_text().split('Uid:',1)[1].splitlines()[0].split()
            if int(expected_uid) not in map(int,uids[:2]):return None
        ticks=os.sysconf('SC_CLK_TCK')
        if exec_id:
            fields=base64.b64decode(exec_id,validate=True).decode().rsplit(':',2)
            if len(fields)!=3 or int(fields[2])!=pid or int(fields[1])<int(start)*1000000000//ticks:return None
        elif occurred_at:
            when=event_time(occurred_at)
            born=time.time()-time.clock_gettime(time.CLOCK_BOOTTIME)+int(start)/ticks
            if when is None or born>when or when>time.time()+2:return None
        else:return None
        scope = None
        if observation is not None and type(expected_uid) is int and 1000 <= expected_uid < 65534:
            try:
                with (proc / 'cgroup').open('rb') as stream:
                    scope = flatpak_scope(stream.read(4097), expected_uid)
            except OSError:
                pass
        if proc.joinpath('stat').read_text().rsplit(')',1)[1].split()[19]!=start or select.select([handle],[],[],0)[0]:return None
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if scope:
            observation['flatpak_scope'] = scope
        return hashlib.sha256(f'{boot}|{pid}|{start}'.encode()).hexdigest()[:40]
    except (OSError,ValueError,TypeError,IndexError,KeyError,UnicodeError):return None
    finally:
        if handle is not None:os.close(handle)


def generation(binary):
    """Fingerprint a host path at observation, not a signature of running code."""
    if not isinstance(binary, str) or not re.fullmatch(r'/usr/(?:bin|sbin|lib(?:64|exec)?)/[A-Za-z0-9_+./-]+', binary):
        return None
    return _owned_image(binary)


def _owned_image(binary):
    path = Path(binary)
    if str(path) != binary or '..' in path.parts:
        return None
    try:
        # Walk from the root, never through an untrusted parent or symlink.
        for parent in reversed(path.parents):
            info = parent.lstat()
            if info.st_uid or info.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode):
                return None
        info = path.lstat()
        if info.st_uid or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
            return None
        return hashlib.sha256(f'{info.st_dev}:{info.st_ino}:{info.st_ctime_ns}:{info.st_size}'.encode()).hexdigest()
    except OSError:
        return None


# One definition for picker, privileged review and already persisted grants.
_SHARED = re.compile(
    r'(?:sh|ash|bash|dash|zsh|ksh|fish|busybox|env|flatpak|bwrap|podman|docker|'
    r'pythonw|pypy-c|jython|rscript|awk|gawk|mawk|nawk|guile|groovy|kotlin|scala|'
    r'csh|tcsh|mksh|yash|nu|elvish|xonsh|expect|jruby|erl|escript|elixir|'
    r'wine64|wine-preloader|wine64-preloader|qjs|d8|wasmtime|wasmer|racket|'
    r'node(?:js)?|bun|deno|java|javaw|js|ruby|perl|python|pypy|php|lua|luajit|'
    r'pwsh|tclsh|wish|gjs|mono|dotnet|electron|wine|wineserver|ld-linux[^/]*)'
    r'(?:[-.]?\d+(?:\.\d+)*[a-z]*)?', re.IGNORECASE)


def flatpak_scope(raw, uid):
    """The user's systemd unit is a display hint, never a deployment credential."""
    if len(raw) > 4096 or raw.count(b'\n') != 1:
        return None
    prefix = f'0::/user.slice/user-{uid}.slice/user@{uid}.service/'.encode()
    if not raw.startswith(prefix):
        return None
    match = re.fullmatch(
        rb'(?:[A-Za-z0-9_.-]+\.slice/)*app-flatpak-([A-Za-z0-9_.-]{5,255})-[0-9]+\.scope\n',
        raw[len(prefix):].replace(b'\\x2d', b'-'))
    if match:
        name = match[1].decode('ascii')
        if re.fullmatch(r'(?:[A-Za-z_][A-Za-z_0-9]*\.){2,}[A-Za-z_-][A-Za-z_0-9-]*', name):
            return name
    return None


_DEPLOYMENT = re.compile(
    r'/var/lib/flatpak/app/((?:[A-Za-z_][A-Za-z_0-9]*\.){2,}[A-Za-z_-][A-Za-z_0-9-]*)/'
    r'([A-Za-z0-9_-]+)/([A-Za-z0-9_.-]+)/([a-f0-9]{64})/files/[A-Za-z0-9_+./-]+')


def _deployment(binary, scope):
    match = _DEPLOYMENT.fullmatch(binary)
    if not match or (scope and scope != match[1]):
        return None
    app, arch, branch, revision = match.groups()
    stamp = _owned_image(binary)
    if not stamp:
        return None
    current = Path('/var/lib/flatpak/app') / app
    active = current / arch / branch / 'active'
    try:
        # Validate pointers as data. Never traverse them or a user's mount.
        for link, value in ((current / 'current', arch + '/' + branch), (active, revision)):
            if link.lstat().st_uid or os.readlink(link) != value:
                return None
        if _owned_image(binary) != stamp:
            return None
        return {'kind': 'DEPLOYMENT_PATH', 'scope': app, 'revision': revision, 'shared': False}
    except OSError:
        return None


@lru_cache(maxsize=256)
def _image_format(path, fingerprint):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            magic = os.read(fd, 4)
            if generation(path) == fingerprint:
                if magic.startswith(b'#!'):
                    return 'SCRIPT_PATH'
                if magic == b'\x7fELF':
                    return 'ELF'
        finally:
            os.close(fd)
    except OSError:
        pass
    return None


def runtime_identity(binary, node):
    """Project the launch context without arguments, environment or a script guess."""
    scope = node.get('flatpak_scope')
    runtime = shared_runtime(binary)
    if binary.startswith('/var/lib/flatpak/app/'):
        deployment = _deployment(binary, scope)
        if deployment:
            return deployment
        return {'kind': 'SANDBOX_HINT', 'scope': scope, 'shared': runtime}
    if scope or binary.startswith('/app/') or os.path.basename(binary) in ('flatpak', 'bwrap'):
        return {'kind': 'SANDBOX_HINT', 'scope': scope, 'shared': runtime}
    if runtime:
        return {'kind': 'SHARED_RUNTIME', 'shared': True}
    if binary.startswith(('/usr/bin/', '/usr/libexec/')) and node.get('actual_uid', 0) >= 1000:
        stamp = generation(binary)
        if stamp and _image_format(binary, stamp) == 'SCRIPT_PATH':
            return {'kind': 'SCRIPT_PATH', 'generation': stamp, 'shared': False}
    return None


def observe_execution(binary, node, process, timestamp):
    """Bind the host path only at the first kernel exec observation.

    A path changed after the event, an unlinked file, or a later socket
    observation cannot identify the original executable. Never consult argv.
    """
    when = event_time(process.get('start_time') or timestamp)
    if when is None or when > time.time() + 2:
        return
    properties = process.get('binary_properties') or {}
    if not isinstance(properties, dict) or properties.get('file'):
        return
    deployment = binary.startswith('/var/lib/flatpak/app/')
    if deployment:
        if not _DEPLOYMENT.fullmatch(binary):
            return
        fingerprint = _owned_image(binary)
    else:
        fingerprint = generation(binary)
    if not fingerprint:
        return
    try:
        if Path(binary).lstat().st_ctime_ns > int(when * 1_000_000_000):
            return
        identity = runtime_identity(binary, node)
        if _owned_image(binary) != fingerprint:
            return
    except (OSError, ValueError, OverflowError):
        return
    if identity:
        node['launch_identity'] = identity
    if not deployment:
        node['launch_generation'] = fingerprint


def observed_runtime(binary, node):
    """Prefer launch evidence. Never promote a later path to a launch."""
    if node.get('launch_identity'):
        return node['launch_identity']
    if (node.get('flatpak_scope') or binary.startswith(('/app/', '/var/lib/flatpak/app/'))
            or os.path.basename(binary) in ('bwrap', 'flatpak')):
        return {'kind': 'SANDBOX_HINT', 'scope': node.get('flatpak_scope'),
                'shared': shared_runtime(binary)}
    if shared_runtime(binary):
        return {'kind': 'SHARED_RUNTIME', 'shared': True}
    return None


def shared_runtime(path):
    return bool(_SHARED.fullmatch(os.path.basename(path)))


def grant_generation(path):
    fingerprint = generation(path)
    if fingerprint and not shared_runtime(path) and _image_format(path, fingerprint) == 'ELF':
        return fingerprint
    return None
