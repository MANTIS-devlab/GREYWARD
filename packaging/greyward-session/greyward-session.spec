Name: greyward-session
Version: 0.1.0
Release: 55.5.2%{?dist}
Summary: GREYWARD static desktop session policy and factory defaults
License: GPL-3.0-only
BuildArch: noarch
Source0: greyward-session.tar.gz
BuildRequires: selinux-policy-devel
Requires: greyward-dms
Requires: uwsm
Requires: labwc
Requires: wlr-randr
Requires: wlopm
Requires: python3
Requires: systemd-udev
Requires(post): systemd systemd-udev python3
Requires(post): policycoreutils libselinux-utils
Requires(preun): systemd
Requires(postun): systemd systemd-udev
Requires(postun): policycoreutils libselinux-utils
Requires: python3-gobject
Requires: gvfs
Requires: gtk3
Requires: grim
Requires: swappy(greyward-window-controls) = 1
Requires: slurp
Requires: gtk-layer-shell
Requires: python3-cairo
Requires: pam
Requires: xdg-desktop-portal-gtk
%if 0%{?fedora} != 45
Requires: xdg-desktop-portal-wlr
%endif

%description
Package-owned routing, lock/idle policy, user units and immutable factory
defaults. Existing users' mutable preferences are not part of the RPM payload.

%prep
%setup -q -c -T
tar -xzf %{SOURCE0}

%install
install -Dm0644 environment/session/greyward_oauth_callback.cil %{buildroot}/usr/share/selinux/packages/greyward_oauth_callback.cil
for file in greyward-dms greyward-session-lock greyward-display-power; do
 install -Dm0755 environment/session/$file %{buildroot}/usr/local/bin/$file
done
for file in greyward-dms-session-migrate greyward-dms-state-migrate greyward-dms-runtime-check greyward-screenshot greyward-desktop-defaults greyward-display-reprobe; do
 install -Dm0755 environment/session/$file %{buildroot}/usr/local/libexec/$file
done
install -Dm0644 environment/session/greyward-display-reprobe.service %{buildroot}/usr/lib/systemd/system/greyward-display-reprobe.service
install -Dm0644 environment/session/70-greyward-display-reprobe.rules %{buildroot}/usr/lib/udev/rules.d/70-greyward-display-reprobe.rules
install -Dm0644 environment/session/greyward-desktop-defaults.conf %{buildroot}/usr/lib/systemd/user/greyward-desktop-icons.service.d/10-default-shortcuts.conf
install -Dm0644 environment/session/greyward-screenshot.desktop %{buildroot}/usr/local/share/applications/org.gnome.Screenshot.desktop
install -Dm0755 environment/production/greyward-start-dms-greeter %{buildroot}/usr/local/libexec/greyward-start-dms-greeter
install -Dm0755 environment/production/greyward-start-labwc %{buildroot}/usr/local/libexec/greyward-start-labwc
for unit in greyward-dms.service; do
 install -Dm0644 environment/session/$unit %{buildroot}/usr/lib/systemd/user/$unit
done
install -Dm0644 environment/session/greyward-labwc.desktop %{buildroot}/usr/share/wayland-sessions/greyward-labwc.desktop
install -Dm0644 environment/session/greyward-dms-lock.pam %{buildroot}/etc/pam.d/greyward-dms-lock
mkdir -p %{buildroot}/usr/share/greyward/defaults
cp -a environment/session/dankmaterialshell %{buildroot}/usr/share/greyward/defaults/
cp -a environment/session/dms-2.0-defaults %{buildroot}/usr/share/greyward/defaults/dms-2.0
install -Dm0644 environment/session/dankmaterialshell/greyward-obsidian.json %{buildroot}/usr/share/greyward/dms/greyward-obsidian.json
rm -rf %{buildroot}/usr/share/greyward/defaults/dankmaterialshell/plugins
cp -a environment/session/labwc %{buildroot}/usr/share/greyward/defaults/
install -m0644 environment/production/labwc-environment %{buildroot}/usr/share/greyward/defaults/labwc/environment
install -m0755 environment/production/labwc-autostart %{buildroot}/usr/share/greyward/defaults/labwc/autostart
# Normalize the installed scripts as a group, including the compositor autostart.
sed -i 's/\r$//' %{buildroot}/usr/local/bin/greyward-* %{buildroot}/usr/local/libexec/greyward-* \
  %{buildroot}/usr/share/greyward/defaults/labwc/autostart
install -m0644 environment/session/labwc/themerc %{buildroot}/usr/share/greyward/defaults/labwc/Greyward/themerc
sed -i 's/\r$//' %{buildroot}/usr/share/greyward/defaults/dankmaterialshell/plugin_settings.json \
  %{buildroot}/usr/share/greyward/defaults/labwc/{environment,themerc,Greyward/themerc}
mkdir -p %{buildroot}/usr/lib/systemd/user/hyprpolkitagent.service.d %{buildroot}/usr/lib/systemd/user/xdg-desktop-portal-gnome.service.d
printf '[Unit]\nConditionEnvironment=HYPRLAND_INSTANCE_SIGNATURE\n' > %{buildroot}/usr/lib/systemd/user/hyprpolkitagent.service.d/greyward-session-owner.conf
printf '[Unit]\nConditionEnvironment=XDG_CURRENT_DESKTOP=GNOME\n' > %{buildroot}/usr/lib/systemd/user/xdg-desktop-portal-gnome.service.d/greyward-session-owner.conf
install -Dm0644 environment/flatpak/greyward-portal-backends.conf %{buildroot}/usr/lib/systemd/user/xdg-desktop-portal.service.d/greyward-backends.conf
install -Dm0644 environment/flatpak/labwc-portals.conf %{buildroot}/etc/xdg-desktop-portal/greyward/labwc-portals.conf
ln -s /usr/share/xdg-desktop-portal/portals/gtk.portal %{buildroot}/etc/xdg-desktop-portal/greyward/gtk.portal
%if 0%{?fedora} != 45
sed -i -E 's/(ScreenCast|Screenshot)=none/\1=wlr/' %{buildroot}/etc/xdg-desktop-portal/greyward/labwc-portals.conf
ln -s /usr/share/xdg-desktop-portal/portals/wlr.portal %{buildroot}/etc/xdg-desktop-portal/greyward/wlr.portal
%endif

%post
%if 0%{?fedora} == 45
# Some ISO installs copied the pinned gitstatus v1.5.4 daemon as 0644.
# Do not activate local replacements, aliases or an untrusted cache.
if [ "$1" -gt 1 ] && [ -f /usr/share/greyward/zsh/gitstatus/gitstatusd-linux-x86_64 ]; then
/usr/bin/python3 -I - <<'GITSTATUS_MODE' || echo 'GREYWARD could not restore the bundled Git prompt helper mode' >&2
import hashlib, os, stat
from pathlib import Path
path = Path('/usr/share/greyward/zsh/gitstatus/gitstatusd-linux-x86_64')
for directory in path.parents:
    st = directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
        raise SystemExit(0)
with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as binary:
    fd = binary.fileno()
    st = os.fstat(fd)
    if (stat.S_ISREG(st.st_mode) and not st.st_uid and not st.st_gid and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == 0o644 and st.st_size == 2127032
            and hashlib.file_digest(binary, 'sha256').hexdigest() ==
            '02b7bc11a70a68e484c44e3c7e4da1ed403c7b74a94a2b1e169266ea10460c79'):
        os.fchmod(fd, 0o755)
        os.fsync(fd)
GITSTATUS_MODE
fi
# Migrate only the exact old factory copy and link, leaving local overrides alone.
base=/etc/xdg-desktop-portal
old=$base/labwc-portals.conf
if [ -f "$old" ] && [ ! -L "$old" ] && [ "$(sha256sum "$old" | cut -d' ' -f1)" = d4f0aba8669b912e5acdfffbbd56cdfcfea23ebd3d12d89b8beefed02b349b06 ]; then
    ln -sfnT greyward/labwc-portals.conf "$old"
    if [ "$(readlink "$base/greyward/wlr.portal")" = /usr/share/xdg-desktop-portal/portals/wlr.portal ]; then
        rm -f -- "$base/greyward/wlr.portal"
    fi
fi
%endif
%selinux_modules_install -s targeted /usr/share/selinux/packages/greyward_oauth_callback.cil
%systemd_post greyward-display-reprobe.service
/usr/bin/udevadm control --reload-rules >/dev/null 2>&1 || :

%preun
%systemd_preun greyward-display-reprobe.service

%postun
%selinux_modules_uninstall -s targeted greyward_oauth_callback
%systemd_postun greyward-display-reprobe.service
/usr/bin/udevadm control --reload-rules >/dev/null 2>&1 || :

%files
/usr/share/selinux/packages/greyward_oauth_callback.cil
/usr/lib/systemd/system/greyward-display-reprobe.service
/usr/lib/udev/rules.d/70-greyward-display-reprobe.rules
/usr/local/share/applications/org.gnome.Screenshot.desktop
%config(noreplace) /etc/pam.d/greyward-dms-lock
/usr/local/bin/greyward-*
/usr/local/libexec/greyward-*
/usr/lib/systemd/user/greyward-*.service
/usr/lib/systemd/user/greyward-desktop-icons.service.d/10-default-shortcuts.conf
/usr/lib/systemd/user/hyprpolkitagent.service.d/greyward-session-owner.conf
/usr/lib/systemd/user/xdg-desktop-portal-gnome.service.d/greyward-session-owner.conf
/usr/lib/systemd/user/xdg-desktop-portal.service.d/greyward-backends.conf
/etc/xdg-desktop-portal/greyward
/usr/share/wayland-sessions/greyward-labwc.desktop
/usr/share/greyward/defaults
/usr/share/greyward/dms/greyward-obsidian.json

%changelog
* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-55.1
- Disable development file watching in the packaged greeter process only.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-55
- Begin bounded Nouveau redetection immediately on authorized hub return.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-54
- Restore the executable mode only for the verified gitstatus daemon on older installs.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-53
- Wait for a KMS device before starting Labwc in the greeter.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-52
- Re-enumerate external ports across the bounded Nouveau dock recovery window.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-50
- Keep the protected Security Center main window on its own title bar.

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-49
- Keep the Fedora 45 portal selection aligned with protected Labwc.

* Mon Nov 02 2026 MANTIS SYSTEMS - 0.1.0-45
- Package canonical LF compositor assets with the 180-percent taskbar defaults.

* Sun Nov 01 2026 MANTIS SYSTEMS - 0.1.0-44
- Seed the accepted 180-percent taskbar application icon size for new profiles.

* Sat Oct 31 2026 MANTIS SYSTEMS - 0.1.0-43
- Require the native window-controls editor and select the GREYWARD capture icon.

* Fri Oct 30 2026 MANTIS SYSTEMS - 0.1.0-42
- Permit the dedicated native OAuth callback TCP port without generic server permission.

* Fri Oct 30 2026 MANTIS SYSTEMS - 0.1.0-41
- Wait for ordinary shell readiness before dependent services; bound failed startup retries.

* Fri Oct 30 2026 MANTIS SYSTEMS - 0.1.0-40
- Share verified DMS layout selection across package generations; preserve user state.
* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-39
- Recover missed Nouveau KVM display hotplug on USB hub return without logout, profile writes or idle polling.

* Sun Oct 25 2026 MANTIS SYSTEMS - 0.1.0-38
- Approve only byte-identical factory desktop launchers with native persistent trust.

* Sun Oct 25 2026 MANTIS SYSTEMS - 0.1.0-37
- Seed the six Office/browser/terminal desktop shortcuts and native Home/Trash once.
- Pin Software instead of its taskbar widget for fresh DMS sessions.

* Sat Oct 24 2026 MANTIS SYSTEMS - 0.1.0-36
- Select a region on a frozen ordinary snapshot; close capture authority before mouse interaction and save only the selection.

* Sat Oct 24 2026 MANTIS SYSTEMS - 0.1.0-35
- Receive a physical, temporary screenshot channel and open saved captures in Swappy without Polkit.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-34
- Pin native Settings in fresh DMS 2.0 taskbars, preserving existing user choices.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-32
- Ship the observed reference Overview grid and darker native Obsidian surfaces.
- Own the installed shell theme so RPM verification covers visual drift.

* Thu Oct 22 2026 MANTIS SYSTEMS - 0.1.0-24
- Stage recoverable 2.0 directory migration and additive experience defaults.
- Preserve established layouts, pins, preferences and customized plugin copies.

* Wed Oct 21 2026 MANTIS SYSTEMS - 0.1.0-23
- Rebuild canonical LF defaults for exact installer payload verification.
- Retain native window snapping and the current session integration inputs.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-22
- Normalize the protected session launcher to LF so its shebang works in installed systems.

* Wed Oct 14 2026 MANTIS SYSTEMS - 0.1.0-21
- Keep the packaged migration byte-identical by using Fedora's Bash interpreter path.

* Wed Oct 14 2026 MANTIS SYSTEMS - 0.1.0-20
- Rebuild the Strata taskbar default migration from the verified desktop source.

* Wed Oct 14 2026 MANTIS SYSTEMS - 0.1.0-19
- Pin GREYWARD Files in fresh DMS taskbars and migrate only the unchanged old default.

* Wed Oct 14 2026 MANTIS SYSTEMS - 0.1.0-18
- Route enrolled desktop lock requests to the existing protected native DMS owner; preserve ordinary-session native locking.

* Tue Oct 13 2026 MANTIS SYSTEMS - 0.1.0-17
- Distinguish ordinary shell surface readiness from the full native-lock check.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-16
- Finalize the VM display fallback with byte-identical source packaging.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-15
- Apply the advertised 1920x1080 fallback to the exact VM output before DMS starts.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-14
- Seed first-session virtual display defaults and reuse Labwc's current output mode.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-13
- Rebuild current session sources above the installed .149 baseline.
