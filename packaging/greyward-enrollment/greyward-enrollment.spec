Name: greyward-application-enrollment
Version: 0.1.0
Release: 140.4.1%{?dist}
Summary: GREYWARD protected-session installation inputs
License: GPL-2.0-only AND GPL-3.0-only AND MIT
Source0: %{name}-%{version}.tar.gz
%if 0%{?fedora} == 45
Source1: labwc-0.20.4-source.tar.gz
%global greyward_labwc_sha256 b55e7c89e3713d5f8b2abbdc89b3f6bf9908cd8c4defbb9695cce5635261c96d
%global greyward_labwc_commit 269df4552fafdf47d6da2e324822002ab0254f34
%global greyward_wlroots_abi 0.20
%else
Source1: labwc-0.9.6-canonical.tar
%global greyward_labwc_sha256 67fe996c4e5afd855fdbfbc3af0b05245667ec97666f463472a1961b46047f48
%global greyward_labwc_commit 12987307a5de32db5acbb3f59d41277373ab969e
%global greyward_wlroots_abi 0.19
%endif
# The receipt identifies the exact private executable. Preserve these bytes
# through RPM processing instead of hashing an ELF that brp later strips.
%global debug_package %{nil}
%global __strip /bin/true
BuildRequires: gcc
BuildRequires: meson
BuildRequires: ninja-build
%if 0%{?fedora} == 45
%global greyward_selinux_version 45.34-1.fc45
%{!?greyward_dms_dependency:%global greyward_dms_dependency 2.0.0-14.4}
%else
%global greyward_selinux_version 44.11-1.fc44
%endif
BuildRequires: selinux-policy-devel = %{greyward_selinux_version}
BuildRequires: python3
%if 0%{?fedora} == 45
Requires(pre): python3-rpm
# The greeter launches its own qs subcommand. Require the private loader path.
Requires: /usr/lib/dms-greeter/libdux-qt-runtime.so.0
%endif
BuildRequires: pkgconfig(wlroots-%{greyward_wlroots_abi})
BuildRequires: pkgconfig(wayland-server)
BuildRequires: pkgconfig(wayland-protocols)
%if 0%{?fedora} == 45
BuildRequires: /usr/share/wayland-protocols/staging/ext-background-effect/ext-background-effect-v1.xml
%endif
BuildRequires: pkgconfig(xkbcommon)
BuildRequires: pkgconfig(xcb-ewmh)
BuildRequires: pkgconfig(xcb-icccm)
BuildRequires: pkgconfig(libxml-2.0)
BuildRequires: pkgconfig(pangocairo)
BuildRequires: pkgconfig(libinput)
BuildRequires: pkgconfig(librsvg-2.0)
BuildRequires: pkgconfig(libsfdo-basedir)
BuildRequires: pkgconfig(libsfdo-desktop)
BuildRequires: pkgconfig(libsfdo-icon)
BuildRequires: gettext
BuildRequires: pkgconfig(cmocka)
Requires: greyward-application-security-experimental = 0.1.0-109.2%{?dist}
%{!?greyward_dms_dependency:%global greyward_dms_dependency 1.6.2-26}
Requires: greyward-dms = %{greyward_dms_dependency}%{?dist}
Requires: greyward-session >= 0.1.0-51
Requires: selinux-policy-targeted = %{greyward_selinux_version}
Requires: flatpak-selinux
Requires: greetd-selinux
Requires: policycoreutils-python-utils
Requires: python3-setools
Requires: greyward-security-context >= 0.1.0-175
Requires: cryptsetup
Requires: sudo

%description
Matched SELinux, protected compositor and authenticated offline-maintenance
inputs for the GREYWARD installer. Installation is inert: only the fixed
first-boot coordinator may enroll the root-attested installer accounts.
This candidate requires clean-install and recovery acceptance before promotion.
Generic Flatpak sensitive-resource grants are not supplied.

%prep
%autosetup
printf '%{greyward_labwc_sha256}  %{SOURCE1}\n' | sha256sum --check --strict
mkdir compositor
%if 0%{?fedora} == 45
tar -xf %{SOURCE1} --strip-components=1 -C compositor
patch --batch --fuzz=0 -d compositor -p1 < packaging/greyward-enrollment/labwc-protected-020.patch
patch --batch --fuzz=0 -d compositor -p1 < packaging/greyward-enrollment/labwc-zero-outputs.patch
patch --batch --fuzz=0 -d compositor -p1 < packaging/greyward-enrollment/labwc-focus-edge.patch
patch --batch --fuzz=0 -d compositor -p1 < packaging/greyward-enrollment/labwc-frost-020.patch
%else
tar -xf %{SOURCE1} -C compositor
patch --batch --fuzz=0 -d compositor -p1 < security-center/packaging/application-security/desktop/labwc-protected-input.patch
patch --batch --fuzz=0 -d compositor -p1 < security-center/packaging/application-security/desktop/labwc-administration-indicator.patch
patch --batch --fuzz=0 -d compositor -p1 < security-center/packaging/application-security/desktop/labwc-screenshot.patch
patch --batch --fuzz=0 -d compositor -p1 < security-center/packaging/application-security/desktop/labwc-session-lock-output-focus.patch
%endif

%build
%if 0%{?fedora} == 45
meson setup compositor/build compositor --buildtype=release --wrap-mode=nofallback -Dman-pages=disabled -Dtest=enabled -Dxwayland=disabled
%else
meson setup compositor/build compositor --buildtype=release --wrap-mode=nofallback -Dman-pages=disabled -Dtest=enabled
%endif
ninja -C compositor/build -j2
mkdir policy
for source in environment/production/selinux/greyward-application-*.te environment/production/selinux/greyward-administration.te environment/production/selinux/greyward-application-*.fc environment/production/selinux/greyward-administration.fc environment/production/selinux/greyward-intelligence.te environment/production/selinux/greyward-intelligence.fc environment/production/selinux/greyward-network.te environment/production/selinux/greyward-network.fc; do
  name=$(basename "$source")
  cp "$source" "policy/${name//-/_}"
done
cd policy
make -f /usr/share/selinux/devel/Makefile -j2
cd ..
python3 - <<'PY'
import hashlib,json,pathlib
binary=pathlib.Path('compositor/build/labwc')
pathlib.Path('inputs.json').write_text(json.dumps({'schema':'greyward.enrollment-inputs/v1',
 'labwcCommit':'%{greyward_labwc_commit}',
 'labwcSourceSha256':'%{greyward_labwc_sha256}',
 'labwcSha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
%if 0%{?fedora} == 45
 'protectedPatchSha256':hashlib.sha256(pathlib.Path('packaging/greyward-enrollment/labwc-protected-020.patch').read_bytes()).hexdigest(),
 'zeroOutputsPatchSha256':hashlib.sha256(pathlib.Path('packaging/greyward-enrollment/labwc-zero-outputs.patch').read_bytes()).hexdigest(),
 'focusEdgePatchSha256':hashlib.sha256(pathlib.Path('packaging/greyward-enrollment/labwc-focus-edge.patch').read_bytes()).hexdigest(),
 'frostPatchSha256':hashlib.sha256(pathlib.Path('packaging/greyward-enrollment/labwc-frost-020.patch').read_bytes()).hexdigest(),
%endif
 'screenshotPatchSha256':hashlib.sha256(pathlib.Path('security-center/packaging/application-security/desktop/labwc-screenshot.patch').read_bytes()).hexdigest(),
 'lockFocusPatchSha256':hashlib.sha256(pathlib.Path('security-center/packaging/application-security/desktop/labwc-session-lock-output-focus.patch').read_bytes()).hexdigest()},indent=2)+'\n')
PY

%check
meson test -C compositor/build --print-errorlogs
python3 -m py_compile packaging/greyward-enrollment/enroll.py packaging/greyward-enrollment/installer-accounts.py security-center/packaging/application-security/maintenance.py
python3 -m py_compile packaging/greyward-enrollment/migrate-dms-shell.py
python3 -m py_compile packaging/greyward-enrollment/migrate-screenshot.py
bash -n packaging/greyward-enrollment/build.sh

%if 0%{?fedora} == 45
python3 -m py_compile packaging/greyward-enrollment/sync-auth-dbus.py
%endif

%install
%if 0%{?fedora} == 45
install -Dm0555 packaging/greyward-enrollment/sync-auth-dbus.py %{buildroot}%{_libexecdir}/greyward-sync-auth-dbus
install -Dm0644 packaging/greyward-enrollment/greyward-sync-auth-dbus.service %{buildroot}%{_unitdir}/greyward-sync-auth-dbus.service
install -Dm0644 packaging/greyward-enrollment/greyward-seat-upgrade.service %{buildroot}%{_unitdir}/greyward-seat-upgrade.service
install -Dm0644 packaging/greyward-enrollment/greyward-login-recovery.service %{buildroot}%{_unitdir}/greyward-login-recovery.service
install -Dm0644 packaging/greyward-enrollment/20-greyward-protected-login.conf %{buildroot}%{_unitdir}/greetd.service.d/20-greyward-protected-login.conf
%endif
base=%{buildroot}%{_datadir}/greyward-application-security/enrollment
install -d "$base/policy"
%if 0%{?fedora} == 45
install -Dm0444 packaging/greyward-enrollment/labwc-protected-020.patch "$base/patches/labwc-protected-020.patch"
install -Dm0444 packaging/greyward-enrollment/labwc-zero-outputs.patch "$base/patches/labwc-zero-outputs.patch"
install -Dm0444 packaging/greyward-enrollment/labwc-focus-edge.patch "$base/patches/labwc-focus-edge.patch"
install -Dm0444 packaging/greyward-enrollment/labwc-frost-020.patch "$base/patches/labwc-frost-020.patch"
%endif
# Retain the exact public compiler inputs for source-aware ISO staging.
install -m0444 policy/*.te policy/*.fc "$base/policy/"
install -Dm0444 security-center/packaging/application-security/desktop/labwc-screenshot.patch "$base/patches/labwc-screenshot.patch"
install -Dm0444 security-center/packaging/application-security/desktop/labwc-session-lock-output-focus.patch "$base/patches/labwc-session-lock-output-focus.patch"
install -Dm0755 packaging/greyward-enrollment/migrate-screenshot.py %{buildroot}/usr/libexec/greyward-migrate-screenshot
install -m0444 policy/*.pp environment/production/selinux/greyward-application-auth.cil environment/production/selinux/greyward-application-metadata.cil environment/production/selinux/greyward-administration.cil packaging/greyward-enrollment/runtime-boundary.cil "$base/policy/"
install -m0444 packaging/greyward-enrollment/dbus-service-contexts.conf "$base/policy/"
install -m0444 inputs.json "$base/"
install -m0444 packaging/greyward-enrollment/installer-accounts.py "$base/"
install -Dm0555 packaging/greyward-enrollment/enroll.py %{buildroot}%{_libexecdir}/greyward-enrollment
install -Dm0555 packaging/greyward-enrollment/migrate-dms-shell.py %{buildroot}%{_libexecdir}/greyward-migrate-protected-dms-shell
install -Dm0555 compositor/build/labwc %{buildroot}%{_libexecdir}/greyward-protected-labwc
install -Dm0555 security-center/packaging/application-security/maintenance.py %{buildroot}%{_libexecdir}/greyward-maintenance
install -Dm0644 security-center/packaging/application-security/greyward-maintenance.target %{buildroot}%{_unitdir}/greyward-maintenance.target
install -Dm0644 security-center/packaging/application-security/greyward-maintenance-console.service %{buildroot}%{_unitdir}/greyward-maintenance-console.service

%if 0%{?fedora} == 45
%pre
if [ "$1" -gt 1 ] && [ -f /etc/greyward-production-complete ]; then
/usr/bin/python3 -I - <<'END_SCRIPT' || exit 1
# Carry the previous verified receipt across the offline RPM transaction.
import hashlib, json, os, rpm, stat
from pathlib import Path
target = ('0', '%{version}', '%{release}')
old, = rpm.TransactionSet().dbMatch('name', '%{name}')
if rpm.labelCompare((str(old['epoch'] or 0), old['version'], old['release']), target) >= 0:
    raise SystemExit(0)
receipt = Path('/var/lib/greyward/application-security/installation/transaction.json')
if not receipt.exists():
    if receipt.is_symlink() or Path('/usr/lib/greyward/application-security/desktop/desktop.json').exists():
        raise RuntimeError('Missing protected enrollment receipt')
    raise SystemExit(0)
for path in (receipt, *receipt.parents):
    st = path.lstat()
    if path.is_symlink() or st.st_uid or st.st_mode & 0o022:
        raise RuntimeError('Unsafe enrollment path')
st = receipt.lstat()
if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 1024 * 1024:
    raise RuntimeError('Unsafe enrollment receipt')
raw = receipt.read_bytes()
source = Path('/usr/share/greyward-application-security/enrollment/inputs.json')
base = Path('/usr/lib/greyward/application-security')
retained = json.loads(raw)
current = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
           for path in (source, base / 'desktop/desktop.json', base / 'administration/manifest.json')}
if (retained.get('schema') != 'greyward.installer-enrollment/v1'
        or retained.get('phase') != 'PENDING_SESSION' or retained.pop('inputs', None) != current
        or any(receipt.with_name(name).exists() for name in ('.seat-publication.json', '.auth-dbus-sync.json'))):
    raise RuntimeError('Reconcile the previous protected desktop before upgrading')
marker = receipt.with_name('.seat-upgrade.json')
intent = {'schema': 2, 'target': '-'.join(target[1:]), 'before': hashlib.sha256(raw).hexdigest(),
          'source': [str(old['epoch'] or 0), old['version'], old['release']],
          'retained': hashlib.sha256(json.dumps(retained, sort_keys=True).encode()).hexdigest()}
previous = None
if marker.exists() or marker.is_symlink():
    st = marker.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o077
            or st.st_nlink != 1 or st.st_size > 1024):
        raise RuntimeError('Unsafe protected upgrade marker')
    previous = json.loads(marker.read_bytes())
    # An aborted pre-install may leave a marker without ever installing the RPM.
    # Supersede only from the identical installed build and unchanged receipt.
    if previous != intent:
        abandoned = previous['target']
        if (previous != {**intent, 'target': abandoned}
                or rpm.labelCompare(('0', *abandoned.rsplit('-', 1)), target) >= 0
                or rpm.labelCompare(tuple(intent['source']), ('0', *abandoned.rsplit('-', 1))) >= 0):
            raise RuntimeError('Previous protected upgrade still pending')
if previous != intent:
    import tempfile
    with tempfile.NamedTemporaryFile(dir=receipt.parent, delete=False) as out:
        out.write(json.dumps(intent).encode())
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, marker)
    os.fsync(os.open(receipt.parent, os.O_DIRECTORY))
END_SCRIPT
fi
%endif

%files
%if 0%{?fedora} == 45
%{_libexecdir}/greyward-sync-auth-dbus
%{_unitdir}/greyward-sync-auth-dbus.service
%{_unitdir}/greyward-seat-upgrade.service
%{_unitdir}/greetd.service.d/20-greyward-protected-login.conf
%{_unitdir}/greyward-login-recovery.service
%endif
/usr/libexec/greyward-migrate-screenshot
%license compositor/LICENSE
%{_datadir}/greyward-application-security/enrollment/
%{_libexecdir}/greyward-enrollment
%{_libexecdir}/greyward-migrate-protected-dms-shell
%{_libexecdir}/greyward-protected-labwc
%{_libexecdir}/greyward-maintenance
%{_unitdir}/greyward-maintenance.target
%{_unitdir}/greyward-maintenance-console.service

%changelog
* Thu Dec 31 2026 MANTIS SYSTEMS - 0.1.0-149
- Use only the public wallpaper for diffusion on Fedora 45. Pin both decoration sets.

* Thu Dec 31 2026 MANTIS SYSTEMS - 0.1.0-148
- Paint a non-interactive focus edge in the Fedora 45 compositor and pin the new theme sets.

* Wed Dec 30 2026 MANTIS SYSTEMS - 0.1.0-147
- Accept the complete signed snap preview theme in decoration migrations.

* Wed Dec 30 2026 MANTIS SYSTEMS - 0.1.0-146
- Pair admission cleanup with the verified drag-strip-free layout.

* Tue Dec 29 2026 MANTIS SYSTEMS - 0.1.0-144
- Refresh only pinned decoration sets and bind both protected receipts together.

* Thu Dec 24 2026 MANTIS SYSTEMS - 0.1.0-143
- Allow the firewall to verify the private resolver scope under SELinux.

* Tue Dec 22 2026 MANTIS SYSTEMS - 0.1.0-142
- Isolate the transient egress handoff from the full intelligence database.

* Tue Dec 22 2026 MANTIS SYSTEMS - 0.1.0-141
- Permit the intelligence reader to watch sensor export files for changes.

* Tue Dec 22 2026 MANTIS SYSTEMS - 0.1.0-140
- Pair the protected folder service with the matching session inputs.

* Tue Dec 22 2026 MANTIS SYSTEMS - 0.1.0-139
- Require the workflow broker with protected Administration readback.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-138
- Pair protected desktop enrollment with the bounded folder service.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-137
- Pair the Fedora 45 policy headers and targeted policy at 45.34.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-136
- Require the private Dux runtime for dms-greeter 2.2.1.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-135
- Publish the RPM-verified Quickshell with the protected desktop and check its Qt loader.

* Fri Dec 18 2026 MANTIS SYSTEMS - 0.1.0-134
- Pair DMS 14 incident actions with protected desktop assembly 106.

* Fri Dec 18 2026 MANTIS SYSTEMS - 0.1.0-133
- Pin DMS 13 and the matching protected desktop assembler.

* Thu Dec 17 2026 MANTIS SYSTEMS - 0.1.0-132
- Pair protected login with Application Security 104.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-131
- Retain placement when the last monitor disconnects.
- Pair protected login with DMS 12 and Application Security 103.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-130
- Gate graphical startup on verified seat and D-Bus preparation with bounded lock waits.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-129
- Require all installed seat inputs and recover a superseded pre-install intent safely.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-128
- Recover interrupted staging before login and bind retries to the original enrollment.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-127
- Pair login with AppSec 102 and validate the selected shell schema at build time.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-126
- Pair the protected desktop with the updated Settings artwork in DMS 11

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-125
- Verify the workflows broker against its own confined executable after migration.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-124
- Pair DMS generation 10 with Application Security 101.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-121
- Permit the protected USB client to traverse the workflow directory.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-113
- Publish both protected receipts and their verified inputs in one exchange.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-112
- Pin the matched workflow reader and require the protected session and recovery updates.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-111
- Migrate the exact previous protected desktop decoration default when signed out.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-110
- Separate inbound journal and conntrack observer domains.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-109
- Restore USBGuard readback in the confined device projection.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-108
- Isolate resolver, network policy, decision engine and kernel sensor.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-107
- Activate and verify the dedicated intelligence domain during enrollment and migration.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-106
- Exchange verified shell trees atomically and verify rollback
- Activate matched service labels and check running domains during migration

* Mon Dec 14 2026 GREYWARD Packaging <packaging@mantis.systems> - 0.1.0-105
- Confine the owner-scoped journal evidence provider in its own domain.

* Sat Dec 12 2026 GREYWARD Packaging <packaging@mantis.systems> - 0.1.0-104
- Reconcile the protected D-Bus copy before greetd on Fedora 45.

* Sat Dec 12 2026 MANTIS SYSTEMS - 0.1.0-103
- Permit greetd identity checks for the protected lock shortcut.

* Sat Dec 12 2026 MANTIS SYSTEMS - 0.1.0-102
- Require the protected-login boot marker and scoped DMS search path.
* Tue Dec 08 2026 MANTIS SYSTEMS - 0.1.0-96
- Stage GREYWARD Fedora 45 ISO service confinement and journal evidence.

* Sat Nov 07 2026 MANTIS SYSTEMS - 0.1.0-92
- Keep protected keyboard focus on an enabled lock output after output power changes.

* Fri Nov 06 2026 MANTIS SYSTEMS - 0.1.0-91
- Require the matching protected authorization handoff runtime.

* Fri Oct 30 2026 MANTIS SYSTEMS - 0.1.0-90
- Validate live login preparation before migration and reload the installed admission broker.
* Fri Oct 30 2026 MANTIS SYSTEMS - 0.1.0-89
- Pin the generation-8 authentication assembler in Application Security 86.
* Thu Oct 29 2026 MANTIS SYSTEMS <maintainers@mantis.systems> - 0.1.0-87
- Match protected-seat guardian lifetime correction in Application Security 85.

* Tue Oct 27 2026 MANTIS SYSTEMS - 0.1.0-86
- Match the shared protected startup visual without changing admission or input policy.

* Sun Oct 25 2026 MANTIS SYSTEMS - 0.1.0-84
- Match the manifest-verified DMS Settings artwork package for future installations.

* Sat Oct 24 2026 MANTIS SYSTEMS - 0.1.0-83
- Restore only an orphaned protected VT label during a verified quiescent screenshot migration.

* Sat Oct 24 2026 MANTIS SYSTEMS - 0.1.0-82
- Give physical Print Screen a restricted temporary channel, revoked before protected session locks.

* Sat Oct 24 2026 MANTIS SYSTEMS - 0.1.0-81
- Preserve AMD metadata-only startup and permit Flatpak's returned revokefs socket and FUSE symlink staging.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-80
- Match Application Security 83 with the offline collector correction and accepted authentication visuals.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-79
- Require Application Security 82 for the verified protected lock wallpaper and native settings loader.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-78
- Require Application Security 81 for synchronous authorization artwork and independent mirror cancellation.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-77
- Require the matching protected Polkit presentation assembler in Application Security 80.

* Wed Oct 21 2026 MANTIS SYSTEMS - 0.1.0-61
- Require the runtime containing the fresh-install ordinary-coverage correction.

* Tue Oct 20 2026 MANTIS SYSTEMS - 0.1.0-60
- Require Application Security 69 for the uniform multi-display Polkit card.

* Tue Oct 20 2026 MANTIS SYSTEMS - 0.1.0-59
- Require the protected Polkit display update in Application Security 68.

* Tue Oct 20 2026 MANTIS SYSTEMS - 0.1.0-58
- Match Application Security 67 for the protected Polkit keyboard-input and layout indicator.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-57
- Match Application Security 66 to refresh the corrected Polkit multi-screen QML.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-56
- Match Application Security 65 so the protected Polkit shell refreshes with the secure-lock correction.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-55
- Package the protected Polkit authorization display with its matching Application Security shell.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-54
- Match the protected-session receipt to DMS 1.6.2-26 and Application Security 63.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-53
- Include the installed keyboard selection in protected-session enrollment and migration receipts.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-52
- Match the protected-session package tuple to Application Security 61.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-51
- Refresh the protected-seat verifier and its integrity receipts through explicit quiescent migration.
- Require Application Security 60 with reviewed USB helper-domain coverage.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-50
- Require the matching Application Security 59 package with the LF-safe sudo handoff.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-49
- Require the matched DMS 1.6.2-25 / Application Security 58 package tuple.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-48
- Require the matched DMS 1.6.2-24 / Application Security 57 package tuple.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-47
- Match application-security renderer policy 56 in the protected-session package set.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-46
- Ship validated USB approval policy inputs and reject stale ISO package closure.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-45
- Rebuild the protected authentication shell with the corrected QML template and relabel stale USB IPC endpoints.
- Label atomic USB readiness metadata separately and match active login account names before migration.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-44
- Relabel stale protected USB authorization readiness and IPC endpoints during migration.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-43
- Separate taskbar USB IPC client from the Polkit-authorized USBGuard helper domain.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-42
- Migrate existing protected sessions onto the active-session USB IPC policy and label both helpers.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-41
- Pin the protected authentication runtime to the corrected DMS 1.6.2-20 tuple.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-37
- Permit the protected DMS authentication domain to launch the USB approval helper through its narrow SELinux domain.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-36
- Include and activate the taskbar USB approval SELinux domain during enrollment.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-35
- Install the dedicated SELinux domain for the taskbar's one-device USB approval helper.

* Sat Oct 17 2026 MANTIS SYSTEMS - 0.1.0-34
- Permit only the protected DMS auth domain to exchange USBGuard D-Bus messages for active-session approvals.

* Sat Oct 17 2026 MANTIS SYSTEMS - 0.1.0-33
- Relabel the pre-existing update-worker socket after loading its SELinux policy; reject stale payloads during ISO staging.

* Tue Oct 13 2026 MANTIS SYSTEMS - 0.1.0-26
- Retain safe PREPARING recovery with the stable DMS 1.6.2-15 and Application Security 45 match.

* Mon Oct 12 2026 MANTIS SYSTEMS - 0.1.0-22
- Match the source-aligned Application Security and Security Center RPM set.

* Mon Oct 12 2026 MANTIS SYSTEMS - 0.1.0-21
- Match the protected compositor's corrected display setup.

* Mon Oct 12 2026 MANTIS SYSTEMS - 0.1.0-20
- Require the corrected exact DMS shell receipt allowlist.

* Mon Oct 12 2026 MANTIS SYSTEMS - 0.1.0-19
- Resume interrupted PREPARING work only after validating unchanged account mappings and empty origin state.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-18
- Match DMS v1.6.2-15 runtime.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-17
- Match the refreshed Application Guard RPM source revision.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-16
- Refresh the authenticated startup worker and splash through explicit migration.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-15
- Reassemble the protected authentication shell with its startup backdrop.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-14
- Refresh the protected session worker and private Wayland socket alias during verified quiescent migration.
* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-13
- Require the matching application-security RPM and refresh its protected login profile during explicit quiescent migration.
* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-12
- Require the updated protected authentication readiness source for first login.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-11
- Match Application Security 0.1.0-37 for the current .149 package floor.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-10
- Declare the cmocka dependency required by the protected compositor's Meson tests.
- Match DMS v1.6.2-14 and Application Security 0.1.0-35.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-9
- Match the DMS v1.6.2-14 candidate built with the current signed Fedora toolchain.

* Sat Oct 10 2026 MANTIS SYSTEMS - 0.1.0-8
- Add an explicit quiescent migration for existing protected DMS shells.

* Sat Oct 10 2026 MANTIS SYSTEMS - 0.1.0-7
- Require the DMS build with capability-based monitor configuration readiness.

* Sat Oct 10 2026 MANTIS SYSTEMS - 0.1.0-5
- Explicitly finalize immutable program directory modes under enrollment umask 077.
- Keep policy, grant and authentication runtime storage private.

* Sat Oct 10 2026 MANTIS SYSTEMS - 0.1.0-4
- Create validated private installer-origin storage before broker preparation.
- Checkpoint prepared inputs and retain the original first-boot failure details.

* Sat Oct 10 2026 MANTIS SYSTEMS - 0.1.0-3
- Package matched protected-session inputs without changing the build host.
- Add installer-only preparation and authenticated offline fresh-install rollback.
