Name: uwsm
Version: 0.28.0
Release: 1%{?dist}
Summary: Universal Wayland Session Manager
License: MIT
URL: https://github.com/Vladimir-csp/uwsm
%global revision 85357c4e828d471f65c42053f8b919e84bed4edd
Source0: https://codeload.github.com/Vladimir-csp/uwsm/tar.gz/%{revision}#/%{name}-v%{version}-source.tar.gz
BuildArch: noarch
BuildRequires: meson >= 1.3.0
BuildRequires: scdoc
BuildRequires: python3-dbus
BuildRequires: python3-pyxdg
Requires: python3 >= 3.10
Requires: python3-dbus
Requires: python3-pyxdg
Requires: util-linux
%description
UWSM starts and stops Wayland session services. The GREYWARD protected
compositor is started independently by its enrollment broker.
%prep
echo '0ee172329463d1faaa7d05276ab8eb0320f5013ef00c657c24d4328ad5d58ce4  %{SOURCE0}' | sha256sum --strict -c -
%setup -q -n uwsm-%{revision}
%build
%meson -Duuctl=enabled -Dfumon=enabled -Duwsm-app=enabled -Dsimple-slices=disabled -Dttyautolock=disabled
%meson_build
%install
%meson_install
%check
root=%{buildroot}
test -L "$root/usr/bin/uwsm-terminal"
test -f "$root/usr/lib/systemd/user/wayland-session-envelope@.target"
test ! -e "$root/usr/lib/systemd/user/ttyautolock@.service"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$root/usr/share/uwsm/modules" python3 -P -c 'from uwsm.main import main'
%files
%{_bindir}/*
%{_libexecdir}/uwsm
%{_userunitdir}/*
%{_prefix}/lib/systemd/user-preset/80-fumon.preset
%{_datadir}/uwsm
%{_datadir}/applications/uuctl.desktop
%{_docdir}/uwsm
%{_licensedir}/uwsm
%{_mandir}/man*/*
%changelog
* Wed Dec 30 2026 MANTIS SYSTEMS - 0.28.0-1
- Retain the graphical slices on Fedora 45 and the existing helper programs.
