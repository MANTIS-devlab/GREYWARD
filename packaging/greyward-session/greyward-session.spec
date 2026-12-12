Name: greyward-session
Version: 0.1.0
Release: 48%{?dist}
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
Requires(post): systemd systemd-udev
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
sed -i 's/\r$//' %{buildroot}/usr/local/libexec/greyward-display-reprobe
install -Dm0644 environment/session/greyward-desktop-defaults.conf %{buildroot}/usr/lib/systemd/user/greyward-desktop-icons.service.d/10-default-shortcuts.conf
sed -i 's/\r$//' %{buildroot}/usr/local/libexec/greyward-screenshot
install -Dm0644 environment/session/greyward-screenshot.desktop %{buildroot}/usr/local/share/applications/org.gnome.Screenshot.desktop
install -Dm0755 environment/production/greyward-start-labwc %{buildroot}/usr/local/libexec/greyward-start-labwc
# A Windows-hosted source tree may carry CRLF into the tarball; Linux needs a byte-exact shebang.
sed -i 's/\r$//' %{buildroot}/usr/local/libexec/greyward-start-labwc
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
install -m0644 environment/session/labwc/themerc %{buildroot}/usr/share/greyward/defaults/labwc/Greyward/themerc
mkdir -p %{buildroot}/usr/lib/systemd/user/hyprpolkitagent.service.d %{buildroot}/usr/lib/systemd/user/xdg-desktop-portal-gnome.service.d
printf '[Unit]\nConditionEnvironment=HYPRLAND_INSTANCE_SIGNATURE\n' > %{buildroot}/usr/lib/systemd/user/hyprpolkitagent.service.d/greyward-session-owner.conf
printf '[Unit]\nConditionEnvironment=XDG_CURRENT_DESKTOP=GNOME\n' > %{buildroot}/usr/lib/systemd/user/xdg-desktop-portal-gnome.service.d/greyward-session-owner.conf
install -Dm0644 environment/flatpak/greyward-portal-backends.conf %{buildroot}/usr/lib/systemd/user/xdg-desktop-portal.service.d/greyward-backends.conf
install -Dm0644 environment/flatpak/labwc-portals.conf %{buildroot}/etc/xdg-desktop-portal/greyward/labwc-portals.conf
ln -s /usr/share/xdg-desktop-portal/portals/gtk.portal %{buildroot}/etc/xdg-desktop-portal/greyward/gtk.portal
%if 0%{?fedora} != 45
ln -s /usr/share/xdg-desktop-portal/portals/wlr.portal %{buildroot}/etc/xdg-desktop-portal/greyward/wlr.portal
%endif

%post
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
