#!/usr/bin/python3 -I
"""Mark a local GREYWARD boot after two minutes of protected desktop uptime."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import traceback

STATE = Path('/run/greyward-application-security')
BASE = Path('/usr/lib/greyward/application-security/desktop')
DONE = Path('/run/greyward-boot-success/done')


def read_file(path, uid=0, limit=1048576):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb', buffering=0) as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
            raise ValueError('Unsafe login evidence')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError('Oversized login evidence')
        return data


def worker(pid, uid, scope, binary, domain, start=None):
    if type(pid) is not int or pid <= 1:
        return False
    proc = Path('/proc') / str(pid)
    ticks = (proc / 'stat').read_text().rsplit(')', 1)[1].split()[19]
    age = time.clock_gettime(time.CLOCK_BOOTTIME) - int(ticks) / os.sysconf('SC_CLK_TCK')
    return (age >= 120 and (start is None or ticks == start)
            and proc.stat().st_uid == uid
            and (proc / 'exe').samefile(BASE / 'bin' / binary)
            and (proc / 'attr/current').read_text().strip('\0\n') == domain
            and (proc / 'cgroup').read_text().strip() == f'0::/user.slice/user-{uid}.slice/{scope}')


def eligible(path):
    raw = read_file(path, limit=8192)
    seat = json.loads(raw)
    uid, sid = seat['uid'], seat['session']
    if (seat['schema'] != 'greyward.seat-admission/v1'
            or type(uid) is not int or not 1000 <= uid < 60000
            or path.name != f'seat-{uid}.json' or not re.fullmatch('[0-9]+', sid)
            or seat['scope'] != f'session-{sid}.scope'
            or seat['boot'] != Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            or seat['manifest'] != hashlib.sha256(read_file(BASE / 'desktop.json')).hexdigest()):
        return False
    expected = dict(User=str(uid), Seat='seat0', Service='greetd', Type='wayland',
                    Class='user', Active='yes', Remote='no', Leader=str(seat['leader']), Scope=seat['scope'])
    props = subprocess.check_output(['/usr/bin/loginctl', 'show-session', sid,
                                     *['--property=' + k for k in expected]], text=True, timeout=4)
    if dict(line.split('=', 1) for line in props.splitlines()) != expected:
        return False
    display, auth = seat['workers']
    auth_domain = 'system_u:system_r:greyward_as_auth_t:s0'
    if not (worker(display['pid'], uid, seat['scope'], 'labwc',
                   'greyward_guard_u:greyward_guard_r:greyward_as_display_t:s0', display['start'])
            and worker(auth['pid'], uid, seat['scope'], 'auth-python', auth_domain, auth['start'])):
        return False
    ready = json.loads(read_file(STATE / f'auth-{uid}/runtime/authentication-ready.json', uid, 4096))
    return (ready['schema'] == 'greyward.authentication-readiness/v1'
            and ready['polkitRegistered'] is True
            and 0 <= time.time() * 1000 - ready['observedAtMs'] < 15000
            and worker(ready['pid'], uid, seat['scope'], 'qs', auth_domain)
            and raw == read_file(path, limit=8192))


def main():
    if DONE.exists():
        return 0
    if Path('/sys/fs/selinux/enforce').read_text().strip() != '1':
        return 1
    for path in STATE.glob('seat-*.json'):
        try:
            if not eligible(path):
                continue
        except (FileNotFoundError, ProcessLookupError):
            continue
        except subprocess.CalledProcessError:
            # logind can retire the session during the property query.
            if path.exists():
                raise
            continue
        subprocess.run(['/usr/sbin/grub2-set-bootflag', 'boot_success'], check=True, timeout=10)
        values = subprocess.check_output(['/usr/bin/grub2-editenv', '-', 'list'], text=True, timeout=5)
        if 'boot_success=1' not in values.splitlines():
            raise RuntimeError('GRUB did not record successful boot')
        DONE.touch(mode=0o600)
        print('Protected login observed, GRUB boot success verified.')
        return 0
    return 1


def condition():
    # systemd treats 1..254 as a skipped condition. Never hide a GRUB,
    # evidence or readback failure as a normal wait for login.
    try:
        return main()
    except Exception:
        traceback.print_exc()
        return 255


if __name__ == '__main__':
    raise SystemExit(condition())
