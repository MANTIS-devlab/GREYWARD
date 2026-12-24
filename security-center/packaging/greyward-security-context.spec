Name:           greyward-security-context
Version:        0.1.0
Release:        212.1%{?dist}
Summary:        GREYWARD OpenSnitch control plane and Security Context session bus
License:        GPL-3.0-only
Source0:        %{name}-%{version}.tar.gz

BuildArch:      noarch
BuildRequires:  python3
BuildRequires:  systemd-rpm-macros
Requires:       opensnitch
Requires:       /usr/bin/flock
Requires:       iproute
Requires:       conntrack-tools
Recommends:     libmaxminddb-utils
Requires:       python3-dbus
Requires:       python3-rpm
Requires:       python3-gobject-base
Requires:       gtk4
Requires:       python3-gobject
Requires:       python3-systemd
Requires:       python3-maxminddb
Requires:       python3-grpcio
Requires:       python3-protobuf >= 6.33.5
Requires:       python3-pikepdf
Requires:       python3-pillow
Requires:       fwupd
Requires:       clamd
Requires:       clamav
Requires:       clamav-update
Requires:       acl
Requires:       pipewire-utils
Requires:       wl-clipboard
Requires:       greyward-security-center >= 0.1.0-168
# Enrolled hosts must receive matching service domains in the transaction.
Conflicts:      greyward-application-enrollment < 0.1.0-110
Requires:       NetworkManager
Requires:       wireguard-tools
Requires:       systemd >= 256
Requires:       systemd-resolved
Requires:       /usr/bin/rpmkeys
Requires:       dnf5daemon-server
Requires:       dnf5daemon-server-polkit
Requires:       btrfs-progs
Requires:       tar
Requires:       /usr/bin/prlimit
Requires:       restic
Requires:       polkit
Requires:       firewalld
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

Requires:       gtk3
Requires:       rpm

%description
A narrow GREYWARD-owned OpenSnitch v1.8.0 gRPC/protobuf control plane and
Security Context session bus. Removable-media scans use a constrained system
D-Bus operation that accepts only caller-owned permitted paths and returns a
redacted typed result; it exposes no shell or raw clamd control.

%prep
%autosetup
python3 - <<'PY'
from pathlib import Path
for path in Path('security-context').rglob('*'):
    if path.is_file():
        data = path.read_bytes()
        if data.startswith(b'#!') and not data.startswith(b'#!['):
            path.write_bytes(data.replace(b'\r\n', b'\n'))
PY

%build
# Validate Python before publishing the session D-Bus service and helpers.
python3 - <<'PY'
from pathlib import Path

for path in Path('security-context').rglob('*'):
    if not path.is_file():
        continue
    source = path.read_bytes()
    if path.suffix == '.py' or (source.startswith(b'#!') and b'python' in source.splitlines()[0]):
        compile(source, str(path), 'exec')
PY

%install
install -Dm0755 security-context/bin/greyward-privacy-options %{buildroot}%{_bindir}/greyward-privacy-options
install -Dm0644 security-context/config/62-greyward-ipv6-privacy.conf %{buildroot}%{_prefix}/lib/NetworkManager/conf.d/62-greyward-ipv6-privacy.conf
install -Dm0644 data/greyward-security-status.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/greyward-security-status.svg
install -d %{buildroot}%{_prefix}/lib/greyward-security-context
cp -a security-context/greyward_security_context %{buildroot}%{_prefix}/lib/greyward-security-context/
find %{buildroot}%{_prefix}/lib/greyward-security-context/greyward_security_context -name '*.pyc' -type f -delete
find %{buildroot}%{_prefix}/lib/greyward-security-context/greyward_security_context -name __pycache__ -type d -empty -delete
install -Dm0644 security-context/systemd/10-greyward-offline-integrity.conf %{buildroot}%{_unitdir}/dnf5-offline-transaction.service.d/10-greyward-offline-integrity.conf
install -Dm0755 security-context/greyward_opensnitch_daemon_configure.py %{buildroot}%{_prefix}/lib/greyward-security-context/greyward_opensnitch_daemon_configure.py
install -Dm0755 security-context/bin/greyward-opensnitch-control-plane %{buildroot}%{_libexecdir}/greyward-opensnitch-control-plane
install -Dm0755 security-context/bin/greyward-opensnitch-policy %{buildroot}%{_libexecdir}/greyward-opensnitch-policy
install -Dm0755 security-context/bin/greyward-port-review %{buildroot}%{_libexecdir}/greyward-port-review
install -Dm0755 security-context/bin/greyward-opensnitch-daemon-configure %{buildroot}%{_libexecdir}/greyward-opensnitch-daemon-configure
install -Dm0755 security-context/bin/greyward-security-context-user %{buildroot}%{_libexecdir}/greyward-security-context-user
install -Dm0755 security-context/bin/greyward-security-context-session10 %{buildroot}%{_libexecdir}/greyward-security-context-session10
install -Dm0755 security-context/bin/greyward-clamav-scan %{buildroot}%{_libexecdir}/greyward-clamav-scan
install -Dm0755 security-context/bin/greyward-scan-parser %{buildroot}%{_libexecdir}/greyward-scan-parser
install -Dm0755 security-context/bin/greyward-intelligence-provider %{buildroot}%{_libexecdir}/greyward-intelligence-provider
install -Dm0755 security-context/bin/greyward-history-evidence %{buildroot}%{_libexecdir}/greyward-history-evidence
install -Dm0644 security-context/systemd/greyward-history-evidence.service %{buildroot}%{_unitdir}/greyward-history-evidence.service
install -Dm0644 security-context/dbus/systems.mantis.greyward.HistoryEvidence1.conf %{buildroot}%{_datadir}/dbus-1/system.d/systems.mantis.greyward.HistoryEvidence1.conf
install -Dm0644 security-context/dbus/systems.mantis.greyward.HistoryEvidence1.service %{buildroot}%{_datadir}/dbus-1/system-services/systems.mantis.greyward.HistoryEvidence1.service
install -Dm0755 security-context/bin/greyward-runtime-boundary-check %{buildroot}%{_libexecdir}/greyward-runtime-boundary-check
install -Dm0755 security-context/bin/greyward-update-center %{buildroot}%{_libexecdir}/greyward-update-center
install -Dm0755 security-context/bin/greyward-vpn-recovery %{buildroot}%{_libexecdir}/greyward-vpn-recovery
install -Dm0755 security-context/bin/90-greyward-vpn %{buildroot}%{_prefix}/lib/NetworkManager/dispatcher.d/90-greyward-vpn
install -Dm0644 security-context/systemd/greyward-vpn-recovery.service %{buildroot}%{_unitdir}/greyward-vpn-recovery.service
install -Dm0755 security-context/bin/greyward-update-action %{buildroot}%{_libexecdir}/greyward-update-action
install -Dm0755 security-context/bin/greyward-firmware-action %{buildroot}%{_libexecdir}/greyward-firmware-action
install -Dm0755 security-context/bin/greyward-auto-update %{buildroot}%{_libexecdir}/greyward-auto-update
install -Dm0755 security-context/bin/greyward-recovery-point %{buildroot}%{_libexecdir}/greyward-recovery-point
install -Dm0755 security-context/bin/greyward-backup %{buildroot}%{_libexecdir}/greyward-backup
install -Dm0755 security-context/bin/greyward-secure-dns %{buildroot}%{_libexecdir}/greyward-secure-dns
install -Dm0755 security-context/bin/greyward-feodo-update %{buildroot}%{_libexecdir}/greyward-feodo-update
install -Dm0755 security-context/bin/greyward-geoip-update %{buildroot}%{_libexecdir}/greyward-geoip-update
install -Dm0644 security-context/systemd/greyward-geoip-update.service %{buildroot}%{_unitdir}/greyward-geoip-update.service
install -Dm0755 security-context/bin/greyward-network-flows %{buildroot}%{_prefix}/lib/greyward-security-context/greyward-network-flows
install -Dm0644 security-context/systemd/greyward-network-flows.service %{buildroot}%{_unitdir}/greyward-network-flows.service
install -Dm0755 security-context/bin/greyward-inbound-network %{buildroot}%{_prefix}/lib/greyward-security-context/greyward-inbound-network
install -Dm0644 security-context/systemd/greyward-inbound-network.service %{buildroot}%{_unitdir}/greyward-inbound-network.service
install -Dm0644 security-context/systemd/greyward-inbound-network.timer %{buildroot}%{_unitdir}/greyward-inbound-network.timer
install -Dm0644 security-context/systemd/greyward-geoip-update.timer %{buildroot}%{_unitdir}/greyward-geoip-update.timer
install -Dm0644 security-context/config/greyward-geoip.sysusers %{buildroot}%{_sysusersdir}/greyward-geoip.conf
install -Dm0600 security-context/config/opensnitch-policy.json %{buildroot}%{_sysconfdir}/greyward/opensnitch-policy.json
install -Dm0644 security-context/systemd/greyward-opensnitch-control-plane.service %{buildroot}%{_unitdir}/greyward-opensnitch-control-plane.service
install -Dm0644 security-context/systemd/greyward-secure-dns.service %{buildroot}%{_unitdir}/greyward-secure-dns.service
install -Dm0644 security-context/systemd/greyward-security-context-user.service %{buildroot}%{_userunitdir}/greyward-security-context-user.service
install -Dm0644 security-context/systemd/greyward-clamav-scan.service %{buildroot}%{_unitdir}/greyward-clamav-scan.service
install -Dm0644 security-context/systemd/10-greyward-freshclam-recovery.conf %{buildroot}%{_unitdir}/clamav-freshclam.service.d/10-greyward-freshclam-recovery.conf
install -Dm0644 security-context/systemd/15-greyward-freshclam-dns.conf %{buildroot}%{_unitdir}/clamav-freshclam.service.d/15-greyward-freshclam-dns.conf
install -Dm0644 security-context/systemd/greyward-opensnitch-policy.service %{buildroot}%{_unitdir}/greyward-opensnitch-policy.service
install -Dm0644 security-context/systemd/greyward-feodo-update.service %{buildroot}%{_unitdir}/greyward-feodo-update.service
install -Dm0644 security-context/systemd/greyward-feodo-update.timer %{buildroot}%{_unitdir}/greyward-feodo-update.timer
install -Dm0644 security-context/systemd/greyward-auto-update.service %{buildroot}%{_unitdir}/greyward-auto-update.service
install -Dm0644 security-context/systemd/greyward-auto-update.timer %{buildroot}%{_unitdir}/greyward-auto-update.timer
install -Dm0644 security-context/systemd/greyward-update-center.service %{buildroot}%{_userunitdir}/greyward-update-center.service
install -Dm0644 security-context/systemd/60-greyward-offline.conf %{buildroot}%{_unitdir}/packagekit.service.d/60-greyward-offline.conf
install -Dm0644 security-context/systemd/greyward-update-worker.socket %{buildroot}%{_unitdir}/greyward-update-worker.socket
install -Dm0644 security-context/systemd/greyward-update-worker@.service %{buildroot}%{_unitdir}/greyward-update-worker@.service
install -Dm0644 security-context/dbus/systems.mantis.greyward.ClamAvScan1.conf %{buildroot}%{_sysconfdir}/dbus-1/system.d/systems.mantis.greyward.ClamAvScan1.conf
install -Dm0644 security-context/dbus/systems.mantis.greyward.SecurityContext1.service %{buildroot}%{_datadir}/dbus-1/services/systems.mantis.greyward.SecurityContext1.service
install -Dm0644 security-context/dbus/org.greyward.Update1.service %{buildroot}%{_datadir}/dbus-1/services/org.greyward.Update1.service
install -Dm0644 security-context/polkit/org.greyward.Update1.policy %{buildroot}%{_datadir}/polkit-1/actions/org.greyward.Update1.policy
install -Dm0644 security-context/polkit/org.greyward.RecoveryPoint.policy %{buildroot}%{_datadir}/polkit-1/actions/org.greyward.RecoveryPoint.policy
install -Dm0644 security-context/polkit/org.greyward.NetworkRules1.policy %{buildroot}%{_datadir}/polkit-1/actions/org.greyward.NetworkRules1.policy
install -Dm0644 security-context/polkit/49-greyward-recovery.rules %{buildroot}%{_sysconfdir}/polkit-1/rules.d/49-greyward-recovery.rules
install -Dm0644 security-context/polkit/49-greyward-usbguard-read.rules %{buildroot}%{_sysconfdir}/polkit-1/rules.d/49-greyward-usbguard-read.rules
install -Dm0644 security-context/dbus/systems.mantis.greyward.ClamAvScan1.service %{buildroot}%{_datadir}/dbus-1/system-services/systems.mantis.greyward.ClamAvScan1.service
install -Dm0644 security-context/dbus/systems.mantis.greyward.OpenSnitchPolicy1.service %{buildroot}%{_datadir}/dbus-1/system-services/systems.mantis.greyward.OpenSnitchPolicy1.service
install -Dm0644 security-context/dbus/systems.mantis.greyward.OpenSnitchPolicy1.conf %{buildroot}%{_sysconfdir}/dbus-1/system.d/systems.mantis.greyward.OpenSnitchPolicy1.conf
install -Dm0644 security-context/dbus/systems.mantis.greyward.SecureDns1.service %{buildroot}%{_datadir}/dbus-1/system-services/systems.mantis.greyward.SecureDns1.service
install -Dm0644 security-context/dbus/systems.mantis.greyward.SecureDns1.conf %{buildroot}%{_sysconfdir}/dbus-1/system.d/systems.mantis.greyward.SecureDns1.conf
install -Dm0644 security-context/systemd/10-greyward-control-plane.conf %{buildroot}%{_unitdir}/opensnitch.service.d/10-greyward-control-plane.conf
install -Dm0644 security-context/tmpfiles.d/greyward-opensnitch.conf %{buildroot}%{_tmpfilesdir}/greyward-opensnitch.conf
install -Dm0644 security-context/tmpfiles.d/greyward-file-security.conf %{buildroot}%{_tmpfilesdir}/greyward-file-security.conf
install -Dm0644 security-context/tmpfiles.d/greyward-secure-dns.conf %{buildroot}%{_tmpfilesdir}/greyward-secure-dns.conf

%post
%sysusers_create %{_sysusersdir}/greyward-geoip.conf
%tmpfiles_create %{_tmpfilesdir}/greyward-file-security.conf %{_tmpfilesdir}/greyward-secure-dns.conf %{_tmpfilesdir}/greyward-opensnitch.conf
%systemd_post greyward-opensnitch-control-plane.service
%systemd_post greyward-opensnitch-policy.service
%systemd_post greyward-feodo-update.timer
%systemd_post greyward-network-flows.service
%systemd_post greyward-inbound-network.timer
%systemd_post greyward-geoip-update.timer
%systemd_post greyward-auto-update.timer
%systemd_post greyward-clamav-scan.service
%systemd_post greyward-secure-dns.service
%systemd_post greyward-update-worker.socket
%systemd_user_post greyward-security-context-user.service
%systemd_user_post greyward-update-center.service
# Move only the former package-owned default-target enablement. Preserve
# disabled units and administrator links pointing elsewhere.
for unit in greyward-security-context-user.service greyward-update-center.service; do
 link=/etc/systemd/user/default.target.wants/$unit
 if [ -L "$link" ] && [ "$(readlink "$link")" = "/usr/lib/systemd/user/$unit" ]; then
  rm -- "$link"
  mkdir -p /etc/systemd/user/graphical-session.target.wants
  ln -s /usr/lib/systemd/user/$unit /etc/systemd/user/graphical-session.target.wants/$unit 2>/dev/null || :
 fi
done

%preun
%systemd_preun greyward-opensnitch-control-plane.service
%systemd_preun greyward-opensnitch-policy.service
%systemd_preun greyward-feodo-update.timer
%systemd_preun greyward-network-flows.service
%systemd_preun greyward-inbound-network.timer
%systemd_preun greyward-geoip-update.timer
%systemd_preun greyward-auto-update.timer
%systemd_preun greyward-clamav-scan.service
%systemd_preun greyward-secure-dns.service
%systemd_preun greyward-update-worker.socket

%postun
# Activate the engine and its queue owner together during maintenance.
%systemd_postun greyward-opensnitch-control-plane.service
%systemd_postun greyward-opensnitch-policy.service
%systemd_postun greyward-feodo-update.timer
%systemd_postun_with_restart greyward-network-flows.service
%systemd_postun greyward-inbound-network.timer
%systemd_postun greyward-geoip-update.timer
%systemd_postun greyward-auto-update.timer
%systemd_postun_with_restart greyward-clamav-scan.service
# An unrelated UI/scanner update must not recycle DNS or an active update
# handoff. Changed network code activates in coordinated maintenance/offline boot.
%systemd_postun greyward-secure-dns.service
%systemd_postun greyward-update-worker.socket
%systemd_user_postun_with_restart greyward-security-context-user.service
%systemd_user_postun_with_restart greyward-update-center.service

%posttrans
# The unit belongs to greyward-intelligence, but its Python implementation
# ships here. Refresh the observer after a live transaction. Never start a
# stopped observer, recycle the kernel sensor or interrupt network policy.
observer=greyward-intelligence-provider.service
if [ -d /run/systemd/system ] && /usr/bin/systemctl is-active --quiet "$observer"; then
    /usr/bin/systemctl try-restart "$observer" ||
        echo "GREYWARD incident observer could not be refreshed" >&2
fi
# A running monotonic timer can remain "elapsed" across a live change
# to OnCalendar. A daemon reload alone leaves no next check. Rearm only
# an enabled, exhausted timer. Keep administrative stops and masks intact.
timer=greyward-auto-update.timer
if [ -d /run/systemd/system ] && /usr/bin/systemctl is-enabled --quiet "$timer" &&
   [ "$(/usr/bin/systemctl show "$timer" -p SubState --value)" = elapsed ]; then
    /usr/bin/systemctl daemon-reload && /usr/bin/systemctl try-restart "$timer" ||
        echo "GREYWARD automatic update timer could not be rearmed" >&2
fi

%files
%{_bindir}/greyward-privacy-options
%{_prefix}/lib/NetworkManager/conf.d/62-greyward-ipv6-privacy.conf
%license LICENSE
%{_datadir}/icons/hicolor/scalable/apps/greyward-security-status.svg

%dir %{_prefix}/lib/greyward-security-context
%{_prefix}/lib/greyward-security-context/greyward_security_context
%{_prefix}/lib/greyward-security-context/greyward_opensnitch_daemon_configure.py
%{_libexecdir}/greyward-opensnitch-control-plane
%{_libexecdir}/greyward-opensnitch-policy
%{_libexecdir}/greyward-port-review
%{_libexecdir}/greyward-opensnitch-daemon-configure
%{_libexecdir}/greyward-security-context-user
%{_libexecdir}/greyward-security-context-session10
%{_libexecdir}/greyward-clamav-scan
%{_libexecdir}/greyward-runtime-boundary-check
%{_libexecdir}/greyward-intelligence-provider
%{_libexecdir}/greyward-history-evidence
%{_unitdir}/greyward-history-evidence.service
%{_datadir}/dbus-1/system.d/systems.mantis.greyward.HistoryEvidence1.conf
%{_datadir}/dbus-1/system-services/systems.mantis.greyward.HistoryEvidence1.service
%{_libexecdir}/greyward-scan-parser
%{_libexecdir}/greyward-update-center
%{_libexecdir}/greyward-vpn-recovery
%{_prefix}/lib/NetworkManager/dispatcher.d/90-greyward-vpn
%{_unitdir}/greyward-vpn-recovery.service
%{_libexecdir}/greyward-update-action
%{_libexecdir}/greyward-firmware-action
%{_unitdir}/greyward-update-worker.socket
%{_unitdir}/packagekit.service.d/60-greyward-offline.conf
%{_unitdir}/greyward-update-worker@.service
%{_libexecdir}/greyward-auto-update
%{_libexecdir}/greyward-recovery-point
%{_libexecdir}/greyward-backup
%{_libexecdir}/greyward-secure-dns
%{_libexecdir}/greyward-feodo-update
%{_libexecdir}/greyward-geoip-update
%{_sysusersdir}/greyward-geoip.conf
%{_unitdir}/greyward-geoip-update.service
%{_prefix}/lib/greyward-security-context/greyward-network-flows
%{_unitdir}/greyward-network-flows.service
%{_prefix}/lib/greyward-security-context/greyward-inbound-network
%{_unitdir}/greyward-inbound-network.service
%{_unitdir}/greyward-inbound-network.timer
%{_unitdir}/greyward-geoip-update.timer
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/greyward/opensnitch-policy.json
%{_unitdir}/greyward-opensnitch-control-plane.service
%{_unitdir}/greyward-opensnitch-policy.service
%{_unitdir}/greyward-feodo-update.service
%{_unitdir}/greyward-feodo-update.timer
%{_unitdir}/greyward-auto-update.service
%{_unitdir}/greyward-auto-update.timer
%{_userunitdir}/greyward-security-context-user.service
%{_userunitdir}/greyward-update-center.service
%{_unitdir}/greyward-clamav-scan.service
%{_unitdir}/clamav-freshclam.service.d/10-greyward-freshclam-recovery.conf
%{_unitdir}/clamav-freshclam.service.d/15-greyward-freshclam-dns.conf
%{_unitdir}/greyward-secure-dns.service
%config(noreplace) %{_sysconfdir}/dbus-1/system.d/systems.mantis.greyward.ClamAvScan1.conf
%config(noreplace) %{_sysconfdir}/dbus-1/system.d/systems.mantis.greyward.OpenSnitchPolicy1.conf
%{_datadir}/dbus-1/services/systems.mantis.greyward.SecurityContext1.service
%{_datadir}/dbus-1/services/org.greyward.Update1.service
%{_datadir}/polkit-1/actions/org.greyward.Update1.policy
%{_datadir}/polkit-1/actions/org.greyward.RecoveryPoint.policy
%{_datadir}/polkit-1/actions/org.greyward.NetworkRules1.policy
%config(noreplace) %{_sysconfdir}/polkit-1/rules.d/49-greyward-recovery.rules
%config(noreplace) %{_sysconfdir}/polkit-1/rules.d/49-greyward-usbguard-read.rules
%{_datadir}/dbus-1/system-services/systems.mantis.greyward.ClamAvScan1.service
%{_datadir}/dbus-1/system-services/systems.mantis.greyward.OpenSnitchPolicy1.service
%{_datadir}/dbus-1/system-services/systems.mantis.greyward.SecureDns1.service
%config(noreplace) %{_sysconfdir}/dbus-1/system.d/systems.mantis.greyward.SecureDns1.conf
%dir %{_unitdir}/dnf5-offline-transaction.service.d
%{_unitdir}/dnf5-offline-transaction.service.d/10-greyward-offline-integrity.conf
%dir %{_unitdir}/opensnitch.service.d
%{_unitdir}/opensnitch.service.d/10-greyward-control-plane.conf
%{_tmpfilesdir}/greyward-file-security.conf
%{_tmpfilesdir}/greyward-opensnitch.conf
%{_tmpfilesdir}/greyward-secure-dns.conf


%changelog
* Wed Dec 23 2026 MANTIS SYSTEMS - 0.1.0-212.1
- Require fresh, consistent network status in the desktop and policy views.

* Tue Dec 22 2026 MANTIS SYSTEMS - 0.1.0-212
- Retain history under WAL pressure and index expiry across all event classes.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-211
- Project local privacy evidence, authorize country download changes and prefer temporary IPv6 on access links.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-210
- Scope network evidence reads to exact processes and avoid empty history pages.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-209
- Cross-check protected and ordinary DMS requirements before offering updates.
- Reuse validated history and shell samples, recover update reminders and localize port reviews.

* Sat Dec 19 2026 MANTIS SYSTEMS - 0.1.0-208
- Present account-scoped port denials and offer reviewed, limited responses.

* Sat Dec 19 2026 MANTIS SYSTEMS - 0.1.0-207
- Batch activity projections outside packet decisions and query live VPN DNS over D-Bus.

* Fri Dec 18 2026 MANTIS SYSTEMS - 0.1.0-206
- Hold decisions open, verify quarantine follow-up scans and restore to review only.

* Thu Dec 17 2026 MANTIS SYSTEMS - 0.1.0-205
- Bound receipt eviction without temporary filesystem access in the confined scanner.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-204
- Share DNF maintenance timing and retain superseded security advisories across desktop holds.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-203
- Validate consecutive sensor observations and deliver actionable alerts reliably.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-202
- Notify on microphone and camera starts by default while preserving explicit opt-outs.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-201
- Defer the stock FreshClam daemon until its mirror resolves at boot.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-200
- Keep valid Feodo data during bounded refresh retries and report failures.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-199
- Recover verified offline restarts across unattended preparation and desktop reconnects.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-198
- Distinguish confirmed idle DNS from expired, missing and inconsistent observations.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-197
- Bind driver installs to detected devices and separate diagnostics from worker events.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-196
- Preserve desktop holds and verified offline restart evidence across provider failures.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-195
- Correlate native notifications and verify scoped responses against File Security.

* Wed Dec 16 2026 GREYWARD <build@greyward.local> - 0.1.0-194
- Serialize OpenSnitch 1.8 policy requests so concurrent DNS lookups reach the control plane.
- Bound repository refresh before checkpointing and report real offline update phases.
- Recover silent Proton WireGuard startups without changing routes or stored profiles.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-193
- Observe live idle OpenSnitch streams and distinguish DNF solver holds from failures.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-192
- Query installed Flatpak origins, include runtimes and verify the reviewed build after updates.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-182
- Schedule validated JSON upgrades even when DNF5 returns zero.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-181
- Retry a transient repository connection failure once, before preparation only.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-180
- Require complete update inventories and independently witness live policy changes.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-179
- Read upgrade transitions from native DNF history after reboot.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-178
- Distinguish cancellation from authorization failure and sync transaction evidence.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-177
- Track policy epochs and verify live scheduling and execution-path evidence.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-175
- Include USB input peripherals in device review and reject ambiguous outbound containment.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-174
- Dispatch approved desktop recovery operations through the existing root-only worker.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-173
- Retain coverage gaps across observer restarts and age them out of the live window.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-172
- Bind runtime blocks to endpoints and extend policy continuity checks.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-171
- Preserve the exact decision timestamp and verified process for short-lived connections.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-170
- Bind offline updates to the staged transaction and recheck signatures at boot.
- Keep unparsed detection outcomes explicit and exclude build-host bytecode.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-169
- Scan private user descriptors without granting capabilities to the parser.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-168
- Separate scanner evidence from FreshClam service and journal observation.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-167
- Keep application decisions closed through a disconnected provider.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-166
- Bind DNS changes to a fresh desktop review and display independent policy continuity.
- Preserve the queue owner and deny undecided traffic during decision service restarts.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-165
- Verify network continuity, scope permissions and correlate incident scan records.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-164
- Bind incident response to live executable identity and verify policy continuity
- Require the dedicated SELinux domain before serving journal evidence

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-163
- Retain verified country data while offline and reject database regressions.

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-162
- Preserve independent journal evidence during local history outages.

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-161
- Share native posture and preserve evidence timing across protection surfaces.

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-160
- Scope temporary false-positive decisions and retain quarantine evidence.
- Recover pending deletions, retry arrival watches and verify retained recovery points.
- Share durable state publication and refuse to replace unreadable DNS policy.

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-159
- Verify offline handoff and file action results, recover interrupted quarantine and restore.

* Sat Dec 12 2026 MANTIS SYSTEMS - 0.1.0-158
- Verify the running AppSec and scan service domains and effective capability ceilings.

* Tue Dec 08 2026 MANTIS SYSTEMS - 0.1.0-156
- Stage GREYWARD Fedora 45 ISO service confinement and journal evidence.

* Tue Dec 08 2026 MANTIS SYSTEMS - 0.1.0-155
- Preserve the deployed OpenSnitch bindings generated with protobuf 6.33.5.

* Tue Dec 08 2026 MANTIS SYSTEMS - 0.1.0-154
- Bind firmware authorization to the exact reviewed release.
- Scope firewall rule access and persist validated recovery copies.
- Bound and verify the image and PDF metadata rewrite worker.

* Fri Nov 20 2026 MANTIS SYSTEMS - 0.1.0-152
- Build the reviewed network and recovery sources for Sophon 0.5.7.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-151
- Match IPv6 OpenSnitch protocol spelling against the same kernel flow.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-150
- Keep native OpenSnitch records when verified flow observations overlap.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-149
- Distinguish kernel-confirmed filtering from peer response and tracking state.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-148
- Collect native IPv4 and IPv6 host flow evidence for Network Activity.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-147
- Continue authenticated SSH backfill from the last completed batch.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-146
- Recover SSH server ports from the matching listener journal records.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-145
- Import selected trusted ingress records through the bounded history pipeline.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-144
- Reconcile interrupted updates and verify provider readbacks.
- Preserve live and historical cursors, prioritize detection review, and batch spool rotation.
* Wed Nov 18 2026 MANTIS SYSTEMS - 0.1.0-143
- Tighten backup, recovery, DNS and offline-update state handling.

* Sat Nov 07 2026 MANTIS SYSTEMS - 0.1.0-139
- Persist detection ownership and guard DNS, backup and offline update boundaries.

* Sat Nov 07 2026 MANTIS SYSTEMS - 0.1.0-138
- Separate optional TPM guidance from posture; harden personal backup and recovery.

* Fri Nov 06 2026 MANTIS SYSTEMS - 0.1.0-137
- Keep application/UID pattern evidence across partial process attribution.

* Fri Nov 06 2026 MANTIS SYSTEMS - 0.1.0-136
- Keep the reviewed component source tuple matched with Security Center 136; no policy changes.

* Fri Nov 06 2026 MANTIS SYSTEMS - 0.1.0-135
- Evaluate bounded network patterns, fresh IP/port reputation and independent evidence.
- Recover export probes and retry verified process identities without unsafe PID joins.

* Fri Nov 06 2026 MANTIS SYSTEMS - 0.1.0-134
- Read local IPv4/IPv6 MMDB data efficiently and refresh monthly DB-IP editions.
- Attach a six-level evidence-based network priority without changing decisions.

* Fri Oct 30 2026 MANTIS SYSTEMS - 0.1.0-132
- Share bounded scan status probes, defer D-Bus work and batch UID-scoped receipts.
- Retain partial-limit results, fair behavioral history and graphical-only collectors.

* Fri Oct 30 2026 MANTIS SYSTEMS - 0.1.0-131
- Recognize verified Fedora boot-status helpers without descendant privilege trust.
* Thu Oct 29 2026 GREYWARD Engineering <engineering@mantis.systems> - 0.1.0-130
- Refine the native file scan composition and coordinated result presentation.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-129
- Consolidate scan notifications with readable status artwork, native styling and replay protection.

* Thu Oct 29 2026 GREYWARD <engineering@mantis.systems> - 0.1.0-128
- Keep firewall decisions authoritative, explain scoped scores and recover current sensor health.

* Thu Oct 29 2026 MANTIS SYSTEMS <maintainers@mantis.systems> - 0.1.0-127
- Partition observed system/network events and show larger native notification score images with log deep links.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-126
- Enforce byte-aware evidence retention before the hard database page quota.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-125
- Recover exact retained export cursors across restarts without inventing lost intervals.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-124
- Ship bounded behavioral correlation, isolated D-Bus reads and verified sensor-start receipts.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-120
- Add read-only UID-scoped behavioral evidence and native correlation notices.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-119
- Preserve live events alongside periodic reconciliation.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-118
- Watch arrival roots immediately while resuming persisted scans.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-117
- Prioritize live USB arrivals ahead of bulk volume reconciliation.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-116
- Bind receipts to engine/policy generation and enforce pinned caller access checks.
- Recover the observer and preserve quiet per-file completion of mixed batches.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-115
- Prioritize home arrivals over USB backlog and retain saturated enumeration cursors.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-114
- Scope scan history by caller; add durable quiet arrival scans, valid receipts and updater recovery.

* Tue Oct 27 2026 MANTIS SYSTEMS - 0.1.0-113
- Accept configured metadata keys during fixed read-only DNF queries without a TTY.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-112
- Add verified update reminders and optional per-application sensor starts.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-111
- Expose a fixed read-only firewall-state projection through the existing system network boundary.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-110
- Compare refreshed VPN observations at collection completion without extending posture freshness.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-109
- Project explicit fresh VPN presence separately from network protection and DNS ownership.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-108
- Keep firewall rules live across early boot races and firewalld restarts.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-107
- Treat an established GREYWARD OpenSnitch socket as healthy while the event stream is idle.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-106
- Keep confirmed taskbar posture visible during the bounded collector refresh gap.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-105
- Project installed applications safely and clarify IP rule scope/order in review.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-104
- Invoke and regression-test the fixed protected USB approval CLI entrypoint.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-103
- Explain why sessionless USB approvals must be completed from the taskbar.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-102
- Make the fixed USB approval script import correctly under isolated Python.

* Sat Oct 17 2026 MANTIS SYSTEMS - 0.1.0-101
- Run USBGuard approval from the active protected DMS session and verify USBGuard readback.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-100
- Project installed desktop application names, icons and safe executable candidates without launching them.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-99
- Project bounded installed firewalld service definitions for the shared rule editor.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-98
- Keep legacy Allow rules separate from explicit managed-DNS exceptions.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-97
- Require fresh network-rule authentication for eligible session-service callers.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-96
- Keep synchronous private network calls outside the service GLib loop.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-95
- Verify the live engine generation independently of activity freshness.
- Defer coupled OpenSnitch engine activation instead of restarting it implicitly.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-94
- Normalize executable text entry points before packaging; retain reviewed policy.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-93
- Add revisioned network policy, fresh Polkit review and scoped firewalld recovery.

* Mon Oct 12 2026 MANTIS SYSTEMS - 0.1.0-92
- Rebuild the source-bound manifest after protected display setup changed.

* Mon Oct 12 2026 MANTIS SYSTEMS - 0.1.0-91
- Rebuild matched source manifest for the DMS 1.6.2-15 authentication receipt fix.

* Mon Oct 12 2026 MANTIS SYSTEMS - 0.1.0-90
- Rebuild the matched Security Context RPM from the current source tree.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-89
- Rebuild the matched Security Context package set for current source inputs.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-88
- Defer transient DNS, firewall and device posture alerts until continuously present.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-87
- Refresh the source manifest after aligning application-security package inputs.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-86
- Rebuild the RPM set from the exact current Security Center source tree.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-85
- Delay transient DNS and firewall warning toasts until degraded state is stable.

* Sat Oct 10 2026 MANTIS SYSTEMS - 0.1.0-84
- Rebuild the matched source manifest with the protected compositor output-management fix.

* Sat Oct 10 2026 MANTIS SYSTEMS - 0.1.0-83
- Read bounded scanner metadata through the existing trusted system service.
- Fail closed on unavailable metadata; do not infer updates from service state.
- Report VPN routing observations without asserting encryption or leak protection.

* Fri Oct 09 2026 MANTIS SYSTEMS - 0.1.0-81
- Forward fixed Administration operations and trusted USBGuard device reads for enrolled sessions.

* Fri Oct 09 2026 MANTIS SYSTEMS - 0.1.0-80
- Route sensitive access Review to the exact protected resource without granting permission.

* Fri Oct 09 2026 GREYWARD <development@mantis.systems> - 0.1.0-79
- Activate the fixed update worker through a root-only socket with peer credential validation; no ordinary-domain system-service control grant.

* Fri Oct 09 2026 GREYWARD <development@mantis.systems> - 0.1.0-78
- Execute the fixed authenticated update plan through PID 1 instead of inheriting the ordinary application SELinux domain; preserve recovery verification errors.

* Fri Oct 09 2026 GREYWARD <development@mantis.systems> - 0.1.0-77
- Match DNF daemon and CLI transaction resolution to the selected desktop compatibility holds used by Apply.

* Thu Oct 08 2026 GREYWARD <development@mantis.systems> - 0.1.0-76
- Share Center evaluated checks, accepted deviations and File Security readiness with shell warnings.

* Thu Oct 08 2026 GREYWARD <development@mantis.systems> - 0.1.0-75
- Keep display lease renewals independent of content revisions and notifications.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-74
- Initialize D-Bus GLib threading before collectors; separate negative display freshness from action evidence.
- Exclude absent detection sources from active shell alerts without erasing history.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-73
- Use the shared Security Center shield-G emblem for shell notifications.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-72
- Project fresh detection source availability without erasing history or treating read failures as removal.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-71
- Normalize kernel occurrence times through the shared UTC telemetry formatter.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-70
- Retain bounded historical kernel process metadata without asserting application identity.

* Thu Oct 08 2026 MANTIS SYSTEMS - 0.1.0-69
- Filter separate security history before pagination in the existing event store.
- Preserve network history queries and live protection authorities.

* Thu Oct 08 2026 MANTIS SYSTEMS - 0.1.0-68
- Forward actual confined-session coverage and typed protected authentication.
* Wed Oct 07 2026 MANTIS SYSTEMS - 0.1.0-67
- Discard workflow leases on broker owner changes and reauthenticate the next call.
- Never replay a mutation after a backend restart.
* Wed Oct 07 2026 MANTIS SYSTEMS - 0.1.0-66
- Validate typed managed-isolation and policy-change capabilities independently.
- Keep legacy providers conservative without changing security-service owners.
* Wed Oct 07 2026 MANTIS SYSTEMS - 0.1.0-65
- Package typed Application Guard reads, tested grant reviews and shared Activity.
- Preserve unavailable enforcement states and keep production enrollment disabled.

* Mon Oct 05 2026 MANTIS SYSTEMS - 0.1.0-64
- Explicitly clear resolved's retained public routing domain during scope removal.

* Mon Oct 05 2026 MANTIS SYSTEMS - 0.1.0-63
- Honor explicit Network Default only for resolved and its observed active-link DNS servers; keep managed modes fail-closed.

* Mon Oct 05 2026 MANTIS SYSTEMS - 0.1.0-62
- Preserve local DHCP namespaces while validating encrypted public DNS in a reversible resolved runtime scope.
- Require measured authenticated/confidential network probes and scope private DNS exceptions to resolved.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-61
- Report protected private DNS ownership as SplitDnsAmbiguous; retain hardware-neutral routing.
- The Hyper-V-only prototype was rejected and never deployed.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-60
- Reconcile Hyper-V synthetic search suffixes transactionally while preserving private DNS ownership.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-59
- Preserve first-download preparation and unknown definition age without suppressing unavailable protection.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-58
- Use the fixed headless posture projection, coalesce idle invalidations and preserve typed freshness/failure states.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-55
- Use the fixed headless posture helper and coalesce invalidation callbacks.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-54
- Package selected desktop update constraints and optional age-aware country metadata.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-53
- Share selected desktop compatibility constraints with update preparation.

* Sat Sep 19 2026 MANTIS SYSTEMS - 0.1.0-52
- Apply the GPL grant to the packaged GREYWARD status artwork.

* Fri Sep 18 2026 MANTIS SYSTEMS - 0.1.0-51
- Add the hardened two-day unattended system-update timer and desktop notification.

* Sun Sep 06 2026 MANTIS SYSTEMS - 0.1.0-46
- Add bounded Feodo recommended-feed threat blocking through OpenSnitch.

* Sun Sep 06 2026 MANTIS SYSTEMS - 0.1.0-45
- Ship the live privacy capsule D-Bus projection and change notification.

* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-44
- Restore NetworkManager DNS when Automatic secure probing fails without a snapshot.

* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-43
- Enable Automatic Secure DNS by default with an explicit read-only rollback marker.

* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-42
- Add the hardened per-link GREYWARD Secure DNS reconciler and Security Context contract.

* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-41
- Keep liveness probing compatible with the root-only OpenSnitch socket.

* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-40
- Reuse the authoritative liveness probe for idle and degraded snapshots.

* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-39
- Probe degraded snapshots that have no heartbeat timestamp.

* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-38
- Require control-socket liveness before reporting OpenSnitch link health.
