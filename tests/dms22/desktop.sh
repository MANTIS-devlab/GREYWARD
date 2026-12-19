#!/usr/bin/env bash
# Fedora 45 qualification guest. Use a private compositor, empty buses and no host home.
set -euo pipefail
if [[ $1 != --inner ]]; then
    test "$EUID" = 0
    candidate=$(realpath -e "$1")
    here=$(cd "$(dirname "$0")" && pwd)
    repo=$(realpath "$here/../..")
    test -f "$candidate/bin/libdux-qt-runtime.so.0"
    test -x "$candidate/bin/dms"
    [[ $2 =~ ^[1-9][0-9]{0,2}$ ]]
    python3 -IB "$here/inventory.py" "$candidate"
    overlay=$(mktemp -d)
    trap 'rm -rf -- "$overlay"' EXIT
    mkdir -p "$overlay/share/dms"
    cp "$candidate/cli-policy.json" "$overlay/share/dms/"
    chmod 755 "$overlay" "$overlay/share" "$overlay/share/dms"
    bwrap --die-with-parent --unshare-net --unshare-pid --unshare-ipc --unshare-uts \
        --overlay-src /usr --overlay-src "$overlay" --ro-overlay /usr --ro-bind /etc /etc \
        --ro-bind "$candidate" /candidate --ro-bind "$here" /exercise \
        --ro-bind "$repo/environment/session" /session \
        --ro-bind "$candidate/plugins" /etc/xdg/quickshell/dms-plugins \
        --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
        --dev /dev --perms 01777 --tmpfs /dev/shm --proc /proc --tmpfs /tmp \
        --tmpfs /run --dir /var --clearenv --setenv HOME /tmp/home \
        --setenv XDG_RUNTIME_DIR /run/ui --setenv LANG C.UTF-8 \
        --setenv PATH /candidate/bin:/usr/bin:/bin --chdir /tmp /usr/bin/bash -ec '
        mkdir -m700 /run/ui /tmp/home /run/dbus
        chown 1000:1000 /run/ui /tmp/home /run/dbus
        chmod 1777 /tmp
        exec setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs \
             dbus-run-session -- bash /exercise/desktop.sh --inner "$1"' -- "$2"
    exit
fi
test "$HOME" = /tmp/home && test "$EUID" = 1000 || exit 2
test "$XDG_RUNTIME_DIR" = /run/ui
umask 077
export WLR_BACKENDS=headless WLR_HEADLESS_OUTPUTS=2 WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1
export XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=labwc GDK_BACKEND=wayland LIBGL_ALWAYS_SOFTWARE=1
export DMS_DISABLE_POLKIT=1 DMS_SHELL_DIR=/candidate/shell
mkdir -p "$HOME/.config/labwc"
touch "$HOME/.config/labwc/"{autostart,environment}
dbus-daemon --session --address=unix:path=/run/dbus/system_bus_socket --fork
labwc -C "$HOME/.config/labwc" >/tmp/lab.log 2>&1 &
for i in {1..70}; do test ! -S "$XDG_RUNTIME_DIR/wayland-0" || break; sleep .1; done
test -S "$XDG_RUNTIME_DIR/wayland-0" || { cat /tmp/lab.log >&2; exit 2; }
export WAYLAND_DISPLAY=wayland-0
python3 -IB /exercise/account.py
trap 'tail -20 /tmp/dms.log >&2' ERR
dms run --session -c "$DMS_SHELL_DIR" >/tmp/dms.log 2>&1 &
# Inspect the actual bar after display loss. A registered activity host
# cannot tell us whether the launcher was drawn.
hosts() {
    local count output i
    for i in {1..50}; do
        count=$(wlr-randr --json | jq '[.[] | select(.enabled)] | length')
        if [[ $count == "$1" ]]; then
            [[ $count == 0 ]] && return 0
            local ready=0
            for output in HEADLESS-1 HEADLESS-2; do
                if timeout 2 grim -o "$output" -t ppm /tmp/desktop.ppm 2>/dev/null && python3 -IB - <<'PYBAR'
from pathlib import Path
header, size, maximum, data = Path('/tmp/desktop.ppm').read_bytes().split(b'\n', 3)
w, h = map(int, size.split())
assert header == b'P6' and maximum == b'255'
# Silver launcher mark on the dark bar, isolated from the wallpaper.
pixels = b''.join(data[y*w*3:y*w*3+180] for y in range(h-55,h-6))
raise SystemExit(sum(c>145 for c in pixels[1::3]) < 40)
PYBAR
                then ready=$((ready+1)); fi
                [[ $ready == "$1" ]] && return 0
            done
        fi
        sleep .12
    done
    echo "Expected $1 rendered desktops" >&2
    return 1
}
hosts 2
sleep 1
# Native DMS serializes migrated session data on the first write.
dms ipc call inhibit enableFor 1
sleep .8
dms ipc call inhibit disable
sleep 1
for ((i=1; i<=$2; i++)); do
    if ((i%5==0)); then
        wlr-randr --output HEADLESS-1 --off --output HEADLESS-2 --off
        hosts 0
    else
        wlr-randr --output HEADLESS-2 --off
        hosts 1
    fi
    start=$(date +%s%3N)
    wlr-randr --output HEADLESS-1 --on --output HEADLESS-2 --on
    hosts 2
    echo "$i $(($(date +%s%3N)-start))"
done
for output in HEADLESS-1 HEADLESS-2; do grim -o "$output" - | sha256sum; done
if grep -E 'TypeError|ReferenceError|Binding loop|Cannot assign' /tmp/dms.log; then exit 1; fi
python3 -IB - <<'PY'
import json
from pathlib import Path
for name in ['.config/dms/settings.json','.local/state/dms/session.json']:
    data = json.loads((Path.home()/name).read_text())
    print(name, data.get('configVersion'), data.get('barPinnedApps'))
    if name.endswith('session.json'):
        assert data['configVersion'] == 8
        assert data.get('barPinnedApps', []) == []
    else:
        assert data['configVersion'] == 52
        assert all(bar.get('id') != 'greyward-notices' for bar in data['barConfigs'])
        center = [w['id'] if isinstance(w,dict) else w for w in data['barConfigs'][0]['centerWidgets']]
        assert 'greywardSecure' in center and 'clock' in center and 'island' not in center
        assert data['customPowerActionLock'] == '/usr/bin/greyward-guard lock'
PY
# Re-run the real pin seeder against DMS's sparse output, without a host selector.
cat >/tmp/selected <<'SH'
#!/bin/bash
if [[ $1 == --print-directory ]]; then echo dms; fi
SH
chmod 700 /tmp/selected
sed 's|/usr/local/libexec/greyward-dms-state-migrate|/tmp/selected|g' /session/greyward-dms-session-migrate >/tmp/seed
bash /tmp/seed
jq -e '(.barPinnedApps // []) == []' "$HOME/.local/state/dms/session.json"
