Name:           greyward-security-center
Version:        0.1.0
Release:        197.2.2%{?dist}
Summary:        GREYWARD local security posture and control application
License:        GPL-3.0-only AND Apache-2.0 AND OFL-1.1 AND CC0-1.0 AND MIT
Source0:        %{name}-%{version}.tar.gz
%{!?greyward_cargo_target:%global greyward_cargo_target target}

BuildRequires:  cargo
BuildRequires:  python3
BuildRequires:  rust
BuildRequires:  pkgconfig(webkit2gtk-4.1)
BuildRequires:  openssl-devel
BuildRequires:  libappindicator-gtk3-devel
BuildRequires:  librsvg2-devel
BuildRequires:  libxdo-devel
BuildRequires:  desktop-file-utils
BuildRequires:  gcc
BuildRequires:  pkgconfig(libnautilus-extension-4)
BuildRequires:  pkgconfig(sqlite3)
Requires:       webkit2gtk4.1
Requires:       libnotify
Requires:       nautilus
Requires:       python3-gobject-base
Requires:       gtk4
Requires:       zenity
Conflicts:      greyward-application-security-experimental < 0.1.0-109
Conflicts:      greyward-application-enrollment < 0.1.0-140
# Approval requires the current USB attachment view.
Conflicts:      greyward-security-context < 0.1.0-188

%description
Unprivileged Tauri 2 application for the GREYWARD Security Center, with a
focused GTK4 file-context companion and Nautilus menu integration. The Rust
domain and backend crates provide posture collection and evaluation; desktop
surfaces are limited to explicit typed Tauri or Security Context commands.

%prep
%autosetup
python3 - <<'PY'
from pathlib import Path
for root in ('data', 'file-context'):
    for path in Path(root).rglob('*'):
        if path.is_file():
            data = path.read_bytes()
            if data.startswith(b'#!') and not data.startswith(b'#!['):
                path.write_bytes(data.replace(b'\r\n', b'\n'))
PY

%build
build_started=$SECONDS
export CARGO_TARGET_DIR="%{greyward_cargo_target}"
# Reused target directories retain dependencies, but must never supply stale
# first-party helpers when reproducible sources carry older mtimes.
cargo clean --release -p greyward-security-center -p greyward-security-backends -p greyward-security-domain
cargo build -p greyward-security-center -p greyward-security-backends --bins --release --locked --features greyward-security-center/custom-protocol
printf 'GREYWARD_TIMING stage=rust-tauri-build seconds=%s\n' "$((SECONDS - build_started))"

%check
%if 0%{?greyward_skip_rust_tests}
printf 'GREYWARD_TIMING stage=rust-tests seconds=0 (SKIPPED by explicit builder setting; see external test evidence)\n'
%else
export CARGO_TARGET_DIR="%{greyward_cargo_target}"
test_started=$SECONDS
cargo test --workspace --locked
printf 'GREYWARD_TIMING stage=rust-tests seconds=%s\n' "$((SECONDS - test_started))"
%endif

%install
cp vendor/tao-0.35.3/LICENSE LICENSE.tao
install -Dm0644 data/scan-notifications/greyward-scan-clean.svg %{buildroot}%{_datadir}/greyward-security-center/scan-notifications/greyward-scan-clean.svg
install -m0644 data/scan-notifications/greyward-scan-{review,threat,neutral}.svg %{buildroot}%{_datadir}/greyward-security-center/scan-notifications/
mkdir -p %{buildroot}%{_datadir}/icons/hicolor/scalable/apps
install -m0644 data/intelligence-icons/*.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/
install -Dm0755 "%{greyward_cargo_target}/release/greyward-security-center" \
  %{buildroot}%{_bindir}/greyward-security-center
install -Dm0755 "%{greyward_cargo_target}/release/greyward-security-profile" \
  %{buildroot}%{_libexecdir}/greyward-security-profile
install -Dm0755 "%{greyward_cargo_target}/release/greyward-security-posture" \
  %{buildroot}%{_libexecdir}/greyward-security-posture
install -Dm0755 data/greyward-security-center-launch \
  %{buildroot}%{_bindir}/greyward-security-center-launch
install -Dm0755 data/greyward-security-center-route \
  %{buildroot}%{_bindir}/greyward-security-center-route
install -Dm0755 file-context/greyward-file-context \
  %{buildroot}%{_bindir}/greyward-file-context
install -Dm0755 file-context/greyward-file-context.py \
  %{buildroot}%{_libexecdir}/greyward-file-context
desktop-file-install \
  --dir=%{buildroot}%{_datadir}/applications \
  data/systems.mantis.greyward.securitycenter.desktop
install -Dm0644 data/greyward-security-center.png \
  %{buildroot}%{_datadir}/icons/hicolor/64x64/apps/greyward-security-center.png
install -Dm0644 data/greyward-security-center.svg \
  %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/greyward-security-center.svg
install -Dm0644 data/greyward-symbol.svg \
  %{buildroot}%{_datadir}/greyward-security-center/greyward-symbol.svg
install -Dm0644 data/fonts/InterVariable.ttf \
  %{buildroot}%{_datadir}/fonts/greyward-security-center/InterVariable.ttf
install -Dm0644 data/fonts/MaterialSymbolsRounded.ttf \
  %{buildroot}%{_datadir}/fonts/greyward-security-center/MaterialSymbolsRounded.ttf
cc -shared -fPIC -o greyward-safe-open.so nautilus/greyward-safe-open.c \
  $(pkg-config --cflags --libs libnautilus-extension-4)
install -Dm0755 greyward-safe-open.so \
  %{buildroot}%{_libdir}/nautilus/extensions-4/libgreyward-safe-open.so

%files
%{_datadir}/greyward-security-center/scan-notifications
%{_datadir}/icons/hicolor/scalable/apps/greyward-intelligence-*.svg
%license LICENSE
%license tauri/frontend/assets/country-flags/LICENSE.flag-icons
%license LICENSE.tao
%license data/fonts/Inter-OFL-1.1.txt
%license data/fonts/Material-Symbols-Apache-2.0.txt
%doc THIRD_PARTY_NOTICES.md
%{_bindir}/greyward-security-center
%{_libexecdir}/greyward-security-profile
%{_libexecdir}/greyward-security-posture
%{_bindir}/greyward-security-center-launch
%{_bindir}/greyward-security-center-route
%{_bindir}/greyward-file-context
%{_libexecdir}/greyward-file-context
%{_datadir}/applications/systems.mantis.greyward.securitycenter.desktop
%{_datadir}/icons/hicolor/64x64/apps/greyward-security-center.png
%{_datadir}/icons/hicolor/scalable/apps/greyward-security-center.svg
%{_datadir}/greyward-security-center/greyward-symbol.svg
%{_datadir}/fonts/greyward-security-center/InterVariable.ttf
%{_datadir}/fonts/greyward-security-center/MaterialSymbolsRounded.ttf
%{_libdir}/nautilus/extensions-4/libgreyward-safe-open.so
%post
/usr/bin/fc-cache -f >/dev/null 2>&1 || :
%postun
/usr/bin/fc-cache -f >/dev/null 2>&1 || :
%changelog
* Tue Dec 22 2026 MANTIS SYSTEMS - 0.1.0-197
- Review the new home folder and legacy private shortcut by distinct identifiers.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-196
- Refine desktop workflows, preserve filters and distinguish missing evidence from empty results.
- Report unknown USBGuard state when the service manager cannot be reached.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-195
- Show recent system connection decisions and verified DB-IP controls.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-194
- Watch launcher requests with GIO and claim them after the view subscribes.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-193
- Distinguish locked folders, unavailable access records and new grants.

* Mon Dec 21 2026 MANTIS SYSTEMS - 0.1.0-192
- Distinguish desktop from solver holds and fit localized navigation on short displays.

* Fri Dec 18 2026 MANTIS SYSTEMS - 0.1.0-191
- Bring incident evidence and review actions forward and simplify the scanner status layout.

* Fri Dec 18 2026 MANTIS SYSTEMS - 0.1.0-190
- Extend the graphite navigation surface through the title bar without changing input regions.

* Fri Dec 18 2026 MANTIS SYSTEMS - 0.1.0-189
- Connect section search, file inspection and permission review with accessible navigation.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-188
- Keep verified security counts visible without premature reminders or compatibility alarms.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-187
- Offer the private account folder through the existing verified lock review.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-186
- Offer temporary exceptions only for eligible findings and keep revocation available.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-185
- Clarify how capture notifications and persistent activity indicators interact.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-184
- Distinguish a delayed Feodo refresh from expiry and recheck unavailable reports.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-183
- Keep navigation responsive during reads, delay transient indicators and avoid duplicate live reads

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-182
- Expand desktop window drag areas and keep diagnostic text selectable
- Preserve focus during scan, inventory and update refreshes and defer closed package pages

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-181
- Refine the overview, scanner and update workflows and control feedback

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-180
- Draw score numerals as paths to prevent small Qt icons from filling in

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-179
- Improve small scan symbols and fit all risk scores within the dial

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-178
- Refresh scan outcomes and behavioral gauges.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-177
- Surface compatibility holds and group security fixes, apps and system updates.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-170
- Bind connection changes to the reviewed profile and preserve incident evidence.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-169
- Show superseded policies and distinguish interpreter and deployment evidence.
- Query interface zones over D-Bus and leave tunnel MAC and zone settings alone.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-168
- Show review boundaries for runtimes and provider continuity.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-167
- Handle protected desktop storage and distinguish offline from network DNS.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-166
- Bind DNS changes to a fresh desktop review and display independent policy continuity.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-165
- Review incident files, exception lifetimes and renewal in context.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-164
- Bind incident response to live executable identity and verify policy continuity

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-163
- Recover after crashes and claim navigation requests atomically.

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-162
- Preserve independent journal evidence during local history outages.

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-161
- Share native posture and preserve evidence timing across protection surfaces.

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-160
- Surface temporary false-positive decisions and background scan status.
- Ship the project and Tao license texts under distinct filenames.

* Mon Dec 14 2026 MANTIS SYSTEMS - 0.1.0-159
- Verify offline handoff and file action results, recover interrupted quarantine and restore.

* Sat Dec 12 2026 MANTIS SYSTEMS - 0.1.0-158
- Inspect observed decisions by minute and restore live evidence after interruptions.

* Sat Dec 12 2026 MANTIS SYSTEMS - 0.1.0-157
- Show evidence lifetimes and action priority across the desktop workspaces.

* Tue Dec 08 2026 MANTIS SYSTEMS - 0.1.0-156
- Stage GREYWARD Fedora 45 ISO service confinement and journal evidence.

* Tue Dec 08 2026 MANTIS SYSTEMS - 0.1.0-155
- Pair this build with the OpenSnitch runtime-compatible Security Context.

* Tue Dec 08 2026 MANTIS SYSTEMS - 0.1.0-154
- Separate firmware review and approval from system and application updates.
- Show the authenticated OpenSnitch policy summary in Network Protection.

* Fri Nov 20 2026 MANTIS SYSTEMS - 0.1.0-146
- Build the reviewed network and recovery sources for Sophon 0.5.7.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-145
- Explain locally allowed traffic and transport lifecycle evidence.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-144
- Present all available host flow evidence in the existing network connection rows.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-143
- Show incoming Firewall and SSH records alongside application history.

* Thu Nov 19 2026 MANTIS SYSTEMS - 0.1.0-142
- Add network history investigation and searchable restore browsing.
- Display update verification and detection review independently of page limits.
* Wed Nov 18 2026 MANTIS SYSTEMS - 0.1.0-141
- Surface actionable backup, recovery and posture states in Security Center.

* Sat Nov 07 2026 MANTIS SYSTEMS - 0.1.0-139
- Repair recovery actions and scanning, history, network and TPM navigation states.

* Sat Nov 07 2026 MANTIS SYSTEMS - 0.1.0-138
- Separate optional TPM guidance from posture; harden personal backup and recovery.

* Fri Nov 06 2026 MANTIS SYSTEMS - 0.1.0-137
- Keep application/UID pattern evidence across partial process attribution.

* Fri Nov 06 2026 MANTIS SYSTEMS - 0.1.0-136
- Resume Live polling after route/mode changes; refresh retained scores and preserve row focus.

* Fri Nov 06 2026 MANTIS SYSTEMS - 0.1.0-135
- Clarify network evidence weights, source coverage and historical loss counters.

* Fri Nov 06 2026 MANTIS SYSTEMS - 0.1.0-134
- Show six-level network inspection priority and local DB-IP attribution.

* Fri Oct 30 2026 GREYWARD Engineering <engineering@mantis.systems> - 0.1.0-133
- Clarify log assessments, bundle complete country flags and use white identity tiles.

* Thu Oct 29 2026 GREYWARD Engineering <engineering@mantis.systems> - 0.1.0-132
- Refine the native file scan composition and coordinated result presentation.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-131
- Consolidate scan notifications with readable status artwork, native styling and replay protection.

* Thu Oct 29 2026 GREYWARD <engineering@mantis.systems> - 0.1.0-130
- Keep firewall decisions authoritative, explain scoped scores and recover current sensor health.

* Thu Oct 29 2026 MANTIS SYSTEMS <maintainers@mantis.systems> - 0.1.0-129
- Integrate behavioral scores and case evidence into history and network logs; remove the standalone Intelligence destination.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-128
- Fail unavailable on stale intelligence reads and preserve inspection focus during renewal.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-127
- Ship native intelligence instruments, scoped incident navigation and WebKit-compatible gauges.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-125
- Integrate behavioral intelligence, evidence timelines and severity instruments.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-124
- Keep folder/drive scan receipts visible independently of document-only provenance.

* Thu Oct 29 2026 MANTIS SYSTEMS - 0.1.0-123
- Show definition publication/freshness and updater health; use asynchronous file and folder scans.

* Tue Oct 27 2026 MANTIS SYSTEMS - 0.1.0-122
- Keep signed-repository security-update reads noninteractive without disabling signatures.

* Tue Oct 27 2026 MANTIS SYSTEMS - 0.1.0-121
- Fix incorrectly decoded separators in Network Activity and shared UI copy.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-120
- Add the typed opt-in microphone/camera start notification preference in Privacy.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-119
- Read offline firewall health through the bounded system service without desktop Polkit challenges.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-118
- Rebuild first-party executables explicitly while retaining dependency caches.

* Fri Oct 23 2026 MANTIS SYSTEMS - 0.1.0-117
- Confirm local firewall health independently when NetworkManager reports no active link.

* Thu Oct 22 2026 MANTIS SYSTEMS - 0.1.0-116
- Expose fixed Safe Open and scan actions for Strata without unrestricted fallback.

* Tue Oct 20 2026 MANTIS SYSTEMS - 0.1.0-115
- Treat DNF5's successful empty security result as zero available updates.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-114
- Show which required session-protection checks are missing; reserve the portal limitation for verified baselines.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-113
- Open Update Center from Overview with a fresh resolve-only security update scan.
- Parse DNF5 security updates from its JSON output without hiding provider errors.

* Mon Oct 19 2026 MANTIS SYSTEMS - 0.1.0-112
- Show measured and expected fwupd HSI attribute results in System Checks.

* Sun Oct 18 2026 MANTIS SYSTEMS - 0.1.0-111
- Refine Network Rules application selection and service review for the installed-app catalog.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-110
- Use CPU painting on display-only Hyper-V DRM devices; retain WebKit defaults for other GPUs and explicit overrides.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-109
- Remove expensive live backdrop blur from network dialogs; correct numeric service search, popup placement and Escape handling.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-108
- Preserve the service combobox accessible name while updating its result popup.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-107
- Keep focused search fields and dialogs alive while filtering applications and services.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-106
- Polish application selection, compact selected cards and use canonical menu icons.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-105
- Separate application and IP workspaces; add installed application selection and policy-table editing.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-104
- Unify network rules and add searchable native service and port selection.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-103
- Initialize the network editor after its helpers; exercise bundled bootstrap.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-102
- Normalize executable text launchers from Windows source archives before packaging.

* Fri Oct 16 2026 MANTIS SYSTEMS - 0.1.0-101
- Add reviewed application and incoming network rules through typed Context calls.

* Mon Oct 12 2026 MANTIS SYSTEMS - 0.1.0-100
- Rebuild the source-bound manifest after protected display setup changed.

* Mon Oct 12 2026 MANTIS SYSTEMS - 0.1.0-99
- Rebuild matched source manifest for the DMS 1.6.2-15 authentication receipt fix.

* Mon Oct 12 2026 MANTIS SYSTEMS - 0.1.0-98
- Rebuild the matched Security Center RPM from the current source tree.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-97
- Rebuild the matched Security Center RPM set for updated Guard package inputs.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-96
- Rebuild against the integrated post-R6 security sources and matched manifest.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-95
- Refresh the source manifest after aligning application-security package inputs.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-94
- Rebuild the RPM set from the exact current Security Center source tree.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-93
- Rebuild the reviewed Security Center package set for DMS candidate v1.6.2-14.
- Report an explicit environment-requested Rust test bypass as skipped, not passed.

* Sat Oct 10 2026 MANTIS SYSTEMS - 0.1.0-92
- Rebuild the matched source manifest with the protected compositor output-management fix.

* Sat Oct 10 2026 MANTIS SYSTEMS - 0.1.0-91
- Decode matched ClamAV metadata and retain measured accepted limitations.
- Disclose unverified VPN and portal coverage and narrow supported-grant copy.

* Fri Oct 09 2026 GREYWARD <greyward@mantis.systems> - 0.1.0-89
- Enforce application-owned main-window chrome after GTK window creation.
- Wake the same covered or minimized window for explicit shell navigation.

* Fri Oct 09 2026 MANTIS SYSTEMS - 0.1.0-88
- Add typed protected Administration open/status presentation without privileged webview execution.

* Fri Oct 09 2026 MANTIS SYSTEMS - 0.1.0-87
- Open blocked-resource reviews in Protected Data and disclose supported access profiles.

* Thu Oct 08 2026 GREYWARD <development@mantis.systems> - 0.1.0-86
- Center the shared Security Center emblem above sidebar branding, enlarge navigation text, and remove the local-security footer.

* Thu Oct 08 2026 GREYWARD <development@mantis.systems> - 0.1.0-85
- Expose evaluated check state and accepted deviations to the shared shell projection.

* Thu Oct 08 2026 GREYWARD <build@greyward.local> - 0.1.0-84
- Keep Backup/recovery independent of unneeded device-history reads.

* Thu Oct 08 2026 GREYWARD <build@greyward.local> - 0.1.0-83
- Load optional Overview activity independently and preserve unavailable evidence.

* Thu Oct 08 2026 GREYWARD <build@greyward.local> - 0.1.0-82
- Retain full native activity-row layout after measured off-screen containment regression.

* Thu Oct 08 2026 GREYWARD <build@greyward.local> - 0.1.0-81
- Retain navigation surfaces, reduce redundant lease rendering and reject stale activity/scan responses.

* Thu Oct 08 2026 GREYWARD <build@greyward.local> - 0.1.0-80
- Extend the continuous sidebar material beneath application-owned window chrome.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-79
- Keep the fixed chrome canvas at the actual viewport height for native WebKit capture.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-78
- Integrate native window actions and canonical GREYWARD controls into the application canvas.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-77
- Unify launcher, taskbar plugin and notification shield-G artwork.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-76
- Separate active detections from contained and missing-source history.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-75
- Refine contextual activity disclosures and label collection-time evidence precisely.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-74
- Present contextual security activity with shared actor, resource and decision disclosures.

* Thu Oct 08 2026 MANTIS SYSTEMS <systems@mantis.local> - 0.1.0-73
- Restore graphite grain, silver surface depth and compact activity density
- Give navigation, resource categories and operations intentional distinct glyphs

* Thu Oct 08 2026 MANTIS SYSTEMS <systems@mantis.local> - 0.1.0-72
- Restore cohesive materials, semantic colors and responsive Network Activity.
- Keep initial and cached protection displays bound to fresh backend coverage.
- Honor the desktop locale in the native WebKit language preferences.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-70
- Compare parsed Overview markup to avoid replacing unchanged SVG content.

* Thu Oct 08 2026 GREYWARD maintainers <maintainers@mantis.systems> - 0.1.0-69
- Renew visible protection evidence before expiry and preserve unchanged view state.

* Thu Oct 08 2026 MANTIS SYSTEMS - 0.1.0-68
- Keep identity references in technical history disclosure and name Devices accurately.

* Thu Oct 08 2026 MANTIS SYSTEMS - 0.1.0-67
- Organize Security Center navigation by protection, monitoring and maintenance.
- Restore dedicated Network Activity and add separate local Security History.
- Separate Backup and recovery from device controls; retain live Guard coverage.

* Thu Oct 08 2026 MANTIS SYSTEMS - 0.1.0-66
- Keep background inventory reads off the policy queue during owner review.
- Preserve operation polling and original evidence expiry.

* Thu Oct 08 2026 MANTIS SYSTEMS - 0.1.0-65
- Accept fresh authoritative resource coverage in the live Center read adapter.
- Continue rejecting foreign owners, invalid revisions and expired evidence.
* Wed Oct 07 2026 MANTIS SYSTEMS - 0.1.0-64
- Apply the mandatory coverage constraint to the Applications posture row.
* Wed Oct 07 2026 MANTIS SYSTEMS - 0.1.0-63
- Require fresh Application Guard coverage before Overview claims full protection.
* Wed Oct 07 2026 MANTIS SYSTEMS - 0.1.0-62
- Renew visible Application Security reads without extending cached evidence.
- Show actual service connectivity and explain unavailable Protected Data changes.
- Render Guard independently of slower Flatpak permission collection.
- Build only the Center and its packaged backend companions.
* Wed Oct 07 2026 MANTIS SYSTEMS - 0.1.0-61
- Offer installed managed isolation separately from confined-owner policy changes.
- Read explicit backend capabilities; preserve unavailable grant/enrollment states.
* Wed Oct 07 2026 MANTIS SYSTEMS - 0.1.0-60
- Deploy the unified Application Guard, Protected Data and Activity experience.
- Use typed Context workflows and verified states; production enrollment stays disabled.

* Mon Oct 05 2026 MANTIS SYSTEMS - 0.1.0-59
- Pair the desktop with the tested repeatable Secure DNS scope restoration.

* Mon Oct 05 2026 MANTIS SYSTEMS - 0.1.0-58
- Pair the Security Center with the verified explicit Network Default admission correction.

* Mon Oct 05 2026 MANTIS SYSTEMS - 0.1.0-57
- Pair the Security Center with the portable public/private DNS reconciliation package.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-56
- Rebuild the paired input set for truthful private-DNS diagnostics.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-55
- Rebuild the paired input set for the transactional Hyper-V Secure DNS correction.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-54
- Rebuild the paired Security Center/Context input set for truthful first-download presentation.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-53
- Package the shared headless posture helper and optional age-aware country hints; keep unique validated build identities.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-50
- Share the exact posture projection with a backend-only read-only helper.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-49
- Expose optional local country-data age and source; fix strict validation warning.

* Sun Oct 04 2026 MANTIS SYSTEMS - 0.1.0-48
- Package current pre-release application code for package-only validation.

* Sat Sep 19 2026 MANTIS SYSTEMS - 0.1.0-47
- Record exact font receipts and apply the GPL grant to GREYWARD artwork.

* Sat Sep 19 2026 MANTIS SYSTEMS - 0.1.0-46
- Declare the standalone GTK file-context runtime and correct public metadata.

* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-45
- Restore and focus the Security Center window for shell update deep links.

* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-44
- Use an explicit rail/workspace grid to remove the duplicated navigation offset.
* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-43
- Tighten the top content inset so the main view sits directly below the context bar.
* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-42
- Remove the centered content max-width that left a large rail-to-content gap in the desktop render.
* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-41
- Recompose the Security Center shell, posture brief, protection register, and shared visual system.
- Improve readable contrast, desktop interaction states, and responsive hierarchy.
* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-40
- Tighten shell rail clearance and reclaim the left workspace for main content.
* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-39
- Correct the shell grid gutters and give the main desktop workspace more room.
* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-38
- Keep vendored identity marks readable on the dark GREYWARD theme.
* Tue Aug 25 2026 MANTIS SYSTEMS - 0.1.0-35
- Distinguish degraded OpenSnitch link health from a healthy connection.

* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-34
- Rebalance the Security Center sidebar brand lockup for desktop readability

* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-33
- Add an interactive OpenSnitch link probe and explicit idle health presentation

* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-32
- Use the enlarged GREYWARD mark for the Tauri open-window taskbar icon

* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-31
- Add balanced insets to Overview review content and actions

* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-30
- Keep the compact 1100px sidebar logo centered without overflow

* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-29
- Center the enlarged Security Center brand lockup and improve wordmark readability

* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-28
- Stack the enlarged Security Center brand lockup for sidebar space


* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-27
- Double the GREYWARD branding scale again for Security Center and the launcher

* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-26
- Increase the Security Center and DMS launcher GREYWARD logo scale

* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-25
- Add the shared Security Context privacy-profile helper for DMS shell controls

* Fri Aug 21 2026 MANTIS SYSTEMS - 0.1.0-10
- Add a scoped Tao override so Labwc provides native server-side decorations
* Fri Aug 21 2026 MANTIS SYSTEMS - 0.1.0-9
- Restore native Labwc decorations and controls
- Increase default window, shared text sizing, and GREYWARD SVG branding scale
* Fri Aug 21 2026 MANTIS SYSTEMS - 0.1.0-8
- Refine Tauri typography, quiet semantic states, GREYWARD branding, and integrated window chrome
* Fri Aug 21 2026 MANTIS SYSTEMS - 0.1.0-7
- Recompose the Tauri Security Center presentation with a premium local-first desktop UI
- Add differentiated overview and detail-page information hierarchies
* Fri Aug 21 2026 MANTIS SYSTEMS - 0.1.0-6
- Cut over the canonical Security Center frontend from GTK to Tauri 2
- Keep the existing application identity, launcher, desktop entry, and Rust backends
- Add a durable desktop launcher and graphical-session environment repair
* Fri Aug 21 2026 MANTIS SYSTEMS - 0.1.0-4
- Polish navigation icon treatment, translucent surfaces, and responsive desktop sizing
* Fri Aug 21 2026 MANTIS SYSTEMS - 0.1.0-3
- Rebuild Security Center presentation with canonical SVG branding and split Overview findings
* Fri Aug 21 2026 MANTIS SYSTEMS - 0.1.0-2
- Add GREYWARD Session 9 visual integration and launcher icon
* Thu Aug 20 2026 MANTIS SYSTEMS - 0.1.0-1
- Add read-only evidence adapters, deterministic posture integration, and Fedora validation
