Name: opensnitch
Version: 1.8.0
Release: 1.1.greyward%{?dist}
Summary: OpenSnitch with direct verdicts for serialized GREYWARD decisions
License: GPL-3.0-or-later
URL: https://github.com/evilsocket/opensnitch
Source0: opensnitchd
Source1: vendor.tar
Source2: LICENSE
Source3: serial-verdict.patch
ExclusiveArch: x86_64
Requires: systemd
%global debug_package %{nil}
%global __brp_strip_lto %{nil}
%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}
%global __brp_strip_static_archive %{nil}
%global _build_id_links none

%description
OpenSnitch 1.8.0 with a serialized GREYWARD verdict path. Preserve the
vendor eBPF programs, service, rules, defaults and log rotation unchanged.

%install
umask 022
mkdir -p %{buildroot}
tar -xf %{SOURCE1} -C %{buildroot}
install -Dm755 %{SOURCE0} %{buildroot}/usr/bin/opensnitchd
install -Dm644 %{SOURCE2} %{buildroot}/usr/share/licenses/opensnitch/LICENSE

%post
if [ "$1" -eq 1 ]; then
    systemctl enable opensnitch.service >/dev/null 2>&1 || :
    systemctl start opensnitch.service >/dev/null 2>&1 || :
fi

%preun
if [ "$1" -eq 0 ]; then
    systemctl disable --now opensnitch.service >/dev/null 2>&1 || :
fi

%files
%license /usr/share/licenses/opensnitch/LICENSE
/usr/bin/opensnitchd
/usr/lib/opensnitchd/ebpf/*.o
/usr/lib/systemd/system/opensnitch.service
/etc/logrotate.d/opensnitch
%config(noreplace) /etc/opensnitchd/*.json
%dir /etc/opensnitchd/rules
%config(noreplace) /etc/opensnitchd/rules/*.json
%dir /etc/opensnitchd/tasks
%config(noreplace) /etc/opensnitchd/tasks/*.json
