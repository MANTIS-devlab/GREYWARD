#!/usr/bin/env bash
# Run as an ordinary user against an installed Fedora 45 desktop. No host bus.
set -euo pipefail
test "$EUID" -ne 0
here=$(cd "$(dirname "$0")" && pwd)
if [[ ${1:-} != --session ]]; then
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    mkdir -m700 "$work"/{home,runtime}
    env -i PATH=/usr/bin:/bin LANG=C.UTF-8 HOME="$work/home" XDG_RUNTIME_DIR="$work/runtime" \
        GREYWARD_NOTICE_FIXTURE=private-desktop DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent \
        PYTHONPATH="/usr/lib/greyward-security-context:$here/../../security-center/security-context/tests" \
        dbus-run-session -- bash "$0" --session
    exit
fi
test "$GREYWARD_NOTICE_FIXTURE" = private-desktop
cd "$HOME"
cp -rL "/usr/lib/greyward/dms/$(cat /etc/greyward/dms-release)/shell" shell
mkdir -p shell/PLUGINS/Preview .config/labwc
cp -r /etc/xdg/quickshell/dms-plugins/. shell/PLUGINS/Preview/
cp /usr/share/greyward/dms/greyward-obsidian.json shell/obsidian.json
cp "$here/FileResponse.qml" shell/
export QT_QPA_PLATFORM=wayland QSG_RHI_BACKEND=opengl QT_QUICK_BACKEND=rhi WLR_BACKENDS=headless WLR_HEADLESS_OUTPUTS=1 WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 DMS_DISABLE_POLKIT=1 LIBGL_ALWAYS_SOFTWARE=1 XDG_CURRENT_DESKTOP=GREYWARD:labwc
touch .config/labwc/{autostart,environment}
echo '<labwc_config><core><xwayland>no</xwayland></core></labwc_config>' > .config/labwc/rc.xml
labwc -C "$HOME/.config/labwc" >server.log 2>&1 &
trap 'jobs -pr | xargs -r kill || :' EXIT
export WAYLAND_DISPLAY=wayland-0
for i in {1..50};do [[ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]] && break; sleep .1;done
wlr-randr --output HEADLESS-1 --custom-mode 800x640
qs -p "$HOME/shell/FileResponse.qml" >client.log 2>&1 &
for i in {1..80};do grep -q LIVE client.log && break; sleep .1;done
python3 -B "$here/provider.py" >provider.log &
for i in {1..225};do grep -q 'RESULT' client.log && break; sleep .1;done
cat provider.log
grep -E 'CLICK|MISSING|RESULT' client.log
diff -u <(printf '%s\n' 'READBACK DETECTED True True' 'READBACK DETECTED False True' 'READBACK QUARANTINED False False' 'READBACK RESTORED False False') <(grep '^READBACK' provider.log)
! grep -q 'MISSING' client.log || exit 1
grep -q 'RESULT Copy restored for review' client.log
