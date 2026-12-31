Name: greyward-dms-cards
Version: 2.2.2
Release: 1.7%{?dist}
Summary: Ordinary GREYWARD desktop with adaptive taskbar
License: GPL-3.0-only AND MIT
Source0: review.tar
Requires: dms-greeter = 1:2.2.2-1.fc45
Requires: greyward-dms = 2.0.0-14.4.fc45
Requires: greyward-security-context >= 0.1.0-212.1.fc45
Requires: greyward-session >= 0.1.0-55.fc45
Requires: greyward-branding >= 0.1.0-32.fc45
Requires: jq
# Keep the exact runtime checked at login visible to the DNF solver.
Requires: qt6-qtbase = 6.12.1-1.fc45
Requires: qt6-qtbase-gui = 6.12.1-1.fc45
Requires: qt6-qtdeclarative = 6.12.1-1.fc45
Requires: qt6-qtshadertools = 6.12.1-1.fc45
Requires: qt6-qtwayland = 6.12.1-1.fc45
%global debug_package %{nil}
%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}
%global __brp_strip_lto %{nil}
%global __provides_exclude_from ^/usr/lib/greyward/dms/.*$
%global __brp_python_bytecompile %{nil}
%description
Parallel ordinary shell and per-account service templates. Requires the
independently enrolled protected desktop. No automatic account activation.
%prep
%setup -q -c -T
%install
mkdir -p %{buildroot}
tar -xf %{SOURCE0} -C %{buildroot}
test ! -e %{buildroot}/usr/lib/greyward/dms/v2.2.2-1/context
test -s %{buildroot}/usr/share/greyward/dms-cards/greyward-security-context-user.conf
find %{buildroot}/usr/lib/greyward/dms/v2.2.2-1/{shell,plugins} -type f -exec chmod 0644 {} +
# dms-greeter 2.2 loads qs in-process. Use its private search path, never
# the global linker path or a library extracted into the greeter cache.
install -d %{buildroot}/usr/lib/dms-greeter
ln -s ../greyward/dms/v2.2.2-1/bin/libdux-qt-runtime.so.0 %{buildroot}/usr/lib/dms-greeter/libdux-qt-runtime.so.0
%files
/usr/lib/dms-greeter
/usr/lib/greyward/dms/v2.2.2-1
/usr/share/greyward/dms-cards
/usr/share/dms/cli-policy.json
/usr/libexec/greyward-dms-cards*
