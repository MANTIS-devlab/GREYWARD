#!/usr/bin/env bash
# Exercise the packaged desktop with no access to the user's displays, bus,
# input devices, files or network. Requires the Fedora Wayland desktop tools.
set -euo pipefail
[[ $# == 3 || $# == 4 ]] || { echo "Usage: $0 DMS_RPM ENROLLMENT_RPM WLROOTS_RPM [TEST_HOTPLUG_LABWC]" >&2; exit 2; }
fixture=()
if (( $# == 4 )); then
    fixture=(--ro-bind "$4" /hotplug)
fi
drop=()
if (( EUID == 0 )); then
    drop=(setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs)
fi
timeout -k 3 80 bwrap --die-with-parent --unshare-net --unshare-pid --unshare-ipc --unshare-uts \
    --ro-bind /usr /usr --ro-bind /etc /etc --dev /dev --proc /proc \
    --perms 01777 --tmpfs /dev/shm --perms 01777 --tmpfs /tmp --tmpfs /run --tmpfs /var \
    --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin --symlink usr/sbin /sbin \
    "${fixture[@]}" --ro-bind "$1" /dms.rpm --ro-bind "$2" /seat.rpm --ro-bind "$3" /wlroots.rpm \
    --clearenv --setenv PATH /usr/bin:/bin --setenv HOME /tmp/home --setenv LANG C.UTF-8 \
    --chdir /tmp "${drop[@]}" dbus-run-session -- bash -seu <<'PRIVATE'
set -o pipefail
ulimit -c 0
mkdir -m 700 /tmp/run "$HOME" /tmp/tree
cd /tmp/tree
for rpm in /dms.rpm /seat.rpm /wlroots.rpm; do
    rpm2cpio "$rpm" | cpio -idm --quiet --no-absolute-filenames
done
export XDG_RUNTIME_DIR=/tmp/run WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_HEADLESS_OUTPUTS=2
export QT_QPA_PLATFORM=wayland QT_QUICK_BACKEND=software DMS_DISABLE_POLKIT=1
export XDG_CURRENT_DESKTOP=labwc
root=$PWD/usr/lib/greyward/dms/$(cat etc/greyward/dms-release)
export DMS_SHELL_DIR="$root/shell" PATH="$root/bin:$PATH"
mkdir /tmp/config
touch /tmp/config/autostart
test -f usr/lib64/libwlroots-0.20.so
# Match the protected seat's executable name for DMS compositor detection.
seat=usr/libexec/greyward-protected-labwc
if [[ -f /hotplug ]]; then
    seat=/hotplug
    mkdir -p "$HOME/.config/DankMaterialShell"
    cd "$HOME/.config/DankMaterialShell"
    echo '{"displayProfileAutoSelect":true}' > settings.json
    python3 - <<'PY'
import json
outputs = {
    f'HEADLESS-{i+1}': dict(mode='1920x1080@60.000' if i else '2560x1440@60.000',
                            transform='270' if i else 'Normal',
                            position=dict(x=i*2560, y=0), scale=1, vrr=False, disabled=False)
    for i in range(2)
}
with open('monitors.json', 'w') as f:
    json.dump(dict(version=1, configurations=[dict(id='kvm', name='', outputs=outputs)]), f)
PY
    cd /tmp/tree
fi
install -m 700 "$seat" /tmp/labwc
LD_LIBRARY_PATH=$PWD/usr/lib64 /tmp/labwc -C /tmp/config >/tmp/server 2>&1 &
server=$!
export LABWC_PID=$server
trap 'tail -6 /tmp/server; tail -6 /tmp/shell 2>/dev/null || true' ERR
export WAYLAND_DISPLAY=wayland-0
for i in {1..100}; do test ! -S /tmp/run/wayland-0 || break; sleep .04; done
dms run --session -c "$DMS_SHELL_DIR" >/tmp/shell 2>&1 &
desktop=$!
ready() { timeout 3 dms ipc call settings get customPowerActionLock >/dev/null 2>&1; }
for i in {1..40}; do ready && break; sleep .25; done
ready
python3 - <<'PY'
import json
from pathlib import Path
import re
import signal
import subprocess as sp
import os
import time

def change(*args):
    sp.run(['wlr-randr', *args], check=True, timeout=3)

def layout():
    state = json.loads(sp.check_output(['wlr-randr','--json'], timeout=3))
    return {o['name']: (o['position'],o['transform'],o['scale'],
                        [(m['width'], m['height']) for m in o['modes'] if m.get('current')])
            for o in state if o['enabled']}

def restore(output):
    landscape = output == 'HEADLESS-1'
    change('--output', output, '--on', '--custom-mode', '1280x720',
           '--pos', '0,0' if landscape else '1280,0', '--transform', 'normal' if landscape else '90')

def entered(offset):
    names = {}
    result = []
    for line in trace.read_text(errors='replace')[offset:].splitlines():
        name = re.search(r'wl_output#(\d+)\.name\("([^"]+)"', line)
        if name:
            names[name[1]] = name[2]
        event = re.search(r'wl_surface#(\d+)\.enter\(wl_output#(\d+)\)', line)
        if event and event[2] in names:
            result.append((event[1],names[event[2]]))
    return result

def wait_until(condition):
    end = time.monotonic() + 4
    while time.monotonic() < end:
        assert window.poll() is None, 'window closed'
        if condition():
            return
        time.sleep(.02)
    raise RuntimeError(f'timed out waiting for desktop, last layout {layout()}')

outputs = ['HEADLESS-1','HEADLESS-2']
hotplug = Path('/hotplug').is_file()
if not hotplug:
    for name in outputs:
        restore(name)
else:
    # Let the saved 1440p + portrait 1080p profile encounter 720p-only heads.
    time.sleep(1)
initial = layout()
assert set(initial) == set(outputs), initial
if hotplug:
    assert all(v[3] == [(1280,720)] for v in initial.values()), initial
else:
    assert initial[outputs[1]][1] == '90', initial
trace = Path('/tmp/window')
with trace.open('w') as stream:
    window = sp.Popen(['zenity','--info','--text=KVM continuity'], stderr=stream,
                      env=dict(os.environ, WAYLAND_DEBUG='client'))
try:
    wait_until(lambda: entered(0))
    original = entered(0)[0]
    print('Window surface and output',original, flush=True)
    if hotplug:
        server = int(os.environ['LABWC_PID'])
        def plug(name, present):
            os.kill(server, signal.SIGRTMIN + outputs.index(name) + 2 * present)
            wait_until(lambda: (name in layout()) == present)

        def restored():
            now = layout()
            return (set(now) == set(outputs)
                    and now[outputs[0]][3] == [(2560,1440)] and now[outputs[1]][3] == [(1920,1080)]
                    and now[outputs[0]][:2] == ({'x':0, 'y':0}, 'normal')
                    and now[outputs[1]][:2] == ({'x':2560, 'y':0}, '270'))

        for first, last in (outputs[::-1], outputs):
            plug(last, False)
            plug(first, False)
            time.sleep(.8)
            assert not layout()
            offset = len(trace.read_text(errors='replace'))
            plug(first, True)
            time.sleep(.85 if first == outputs[1] else .18)
            start = time.monotonic()
            plug(last, True)
            wait_until(restored)
            elapsed = time.monotonic() - start
            time.sleep(.65)
            assert restored() and entered(offset)[-1:] == [original], (original, entered(offset))
            print(f'{first} first, automatic profile verified in {elapsed:.3f}s', flush=True)
        profiles = json.loads((Path.home()/'.config/DankMaterialShell/monitors.json').read_text())
        assert next(p for p in profiles['configurations'] if p['id']=='kvm')['outputs']['HEADLESS-2']['mode'] == '1920x1080@60.000'
    for cycle, delay in enumerate([] if hotplug else [.25, .6, 6, .35, 1, .2]):
        order = outputs if cycle % 2 else outputs[::-1]
        for name in order:
            change('--output',name,'--off')
            time.sleep(.12)
        assert not layout()
        time.sleep(delay)
        assert not layout()
        offset = len(trace.read_text(errors='replace'))
        restore(order[1])
        time.sleep(.18)
        start = time.monotonic()
        restore(order[0])
        wait_until(lambda: entered(offset)[-1:] == [original])
        elapsed = time.monotonic() - start
        time.sleep(.65)
        assert layout() == initial and entered(offset)[-1:] == [original]
        print(f'cycle {cycle+1}: same window, rotation and layout checked at {elapsed*1000:.0f} ms + settle', flush=True)
finally:
    window.terminate()
    window.wait(timeout=3)
PY
kill -0 "$desktop" "$server"
ready
if grep -E 'TypeError|ReferenceError|Assertion .*failed|view has no output|segmentation fault' /tmp/server /tmp/shell; then exit 1; fi
echo 'PASS: compositor and shell survived all disconnects, shell IPC ready'
PRIVATE
