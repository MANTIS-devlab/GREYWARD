# GREYWARD desktop on Fedora 45

[0.7.0 Auberon](../../../docs/patch-notes/0.7.0-auberon.md) uses DMS 2.2.2-1.7 for ordinary sessions. See the [package inventory](../../../docs/patch-notes/0.7.0-auberon-packages.tsv) for the exact builds. The qualification records below cover earlier desktop revisions.

## Protected desktop update on Fedora 45

The initial qualification used eight signed RPMs as one update and one recovery set. The protected
compositor is separate from the distribution compositor used by the greeter.

| Component | New build | Qualification |
| --- | --- | --- |
| Enrollment | 140.2, protected Labwc 0.20.4 | No Xwayland, protected input, two-output capture revocation, lock focus |
| Session | 55.3 stable backport | New factory layout only for recognized predecessors |
| DMS authentication | 14.4 | Exact UWSM and greeter dependency, same private runtime |
| DMS desktop | 2.2.2-1.2 | Paired authentication receipt, ordinary settings unchanged |
| UWSM | 0.28.0-1 | Preserve Fedora 45 slices, test launch and teardown |
| Files | 1.5.1-6 | PCManFM-Qt 2.5.0 desktop, Strata opens folders |
| Intelligence | 1.8.0-2 | Observe only, validate persistence and outbound links |
| Swappy | 1.9.0-1.greyward1 | Opaque redaction, ordinary PNG editing |

### Wallpaper diffusion

The [graphite renderer](../../../docs/architecture/DESKTOP_GRAPHITE.md#smoked-graphite)
adds a display-only Wayland protocol and a pinned compositor input.
Review the rendering patch together with the desktop builder, enrollment
receipt, Labwc theme set and screenshot tests. The DMS shell patch follows
the existing graphite patch. Build the new shader with the rest of the
shell and rerun full ordinary and authentication verification. The
authentication selection and original Dux binary must stay byte-identical.

Use one transaction matching the installed branch. The local review of
the 55.6-based desktop uses enrollment 140.3.1, session 55.8, cards 1.2.4,
Files 1.5.1-10, Center 197.1.2 and Context 212.2. The 0.6.6 r3 line uses cards 1.7 for
this revision of the graphite surface. It has different session
defaults and incident handling. Preserve its policy and its package
constraints when testing that branch. Neither review build is a public
update. Keep the signed originals, paired theme migrator and exact old
profile hashes through the rollback rehearsal. Only apply the two Black
Box defaults to known factory files. User settings take precedence.

The bottom bar relies on the native Wayland alpha channel. Request the
wallpaper effect for joined drawer content without including the rail.
[Check the displayed result](../../../tests/dms22/transmission.py) on the
protected compositor with a real overlapping window. A wallpaper-only
brightness check cannot establish transparency.

### Previous focus and controls update

On a machine already running the set above, the follow-up uses enrollment
140.3, session 55.6 and Files 1.5.1-7. Keep DMS authentication 14.4 and its
original release receipt. Session 55.6 takes 55.3 and changes only the two
theme files. The [focus patch](../../greyward-enrollment/labwc-focus-edge.patch)
ships in the protected compositor. The ordinary desktop and the authentication
runtime keep their own selectors. Terminal defaults are independent production
inputs. Retain the exact previous files and preserve customized user prompts.

After reconciling the protected RPM transaction, run the reviewed 140.3
migrator with `--refresh-theme-only` while the seat remains quiescent.
Verify the enrolled binary and theme against both installed inputs before
login. A rollback to 140.2 needs the retained 140.3 migrator for the restored
inputs and the same theme check in reverse. Never restore old permissions
from a desktop archive.

### Window placement

Drag to one of the three targets for a column. Super+Ctrl+1/2/3 toggles
the corresponding column. Super+arrows combine halves into quarters.
Super+Shift+Left/Right moves a window to an adjacent output without wrapping.
The four Super+number workspace bindings stay in place.

Run `python3 tools/desktop-upstream.py` on the engineering host for a
read-only comparison with the first 100 upstream tags. Exit 1 requests review,
exit 2 indicates unavailable or invalid metadata. A matching tag gives no
assurance about source provenance or runtime compatibility. Keep tag lookup
out of boot, login, package resolution and user machines.

## Ordinary Settings window

The 2.2.2-1.1 RPM keeps the 2.2.2-1 runtime directory and configuration
schema. A new receipt invalidates the ordinary QML cache. The protected
seat, greeter and both executables stay unchanged. Build with umask 022
and compare file modes, ownership and digests before signing.

Keep focus, keyboard selection and search handling in the upstream
DCommon sidebar delegate. GREYWARD supplies its outline artwork and the
active marker. Shared settings tokens control spacing and typography
for Obsidian. When rebasing, run the [two-screen exercise](../../../tests/dms22/desktop.sh).
Its [window check](../../../tests/dms22/settings.py) captures both outputs
while opening Appearance, navigating to Notifications and closing Settings.
A successful IPC reply can precede a failure to load the actual window.

## Fedora 45 pairing

The ordinary shell and greeter move to DMS 2.2.2 together. The shell uses
Dux Qt 0.4.93, CLI API 47 and settings 55. The greeter loads the same shared
object from its private search path. The protected seat stays on DMS 2.0.0-14
and standalone Quickshell. Neither the graphical shell nor its extensions
can authorize a security decision.

Build on Fedora 45 as an unprivileged user in a networkless build environment.
Use the exact 0.6.5 protected RPMs listed in `pair-seat.py`. Verify their
release signatures in the original signing environment or check them against
the retained authenticated media before use. The pairing tool also rejects
unknown input hashes. Provide labwc-0.20.4-source.tar.gz from the
exact upstream commit in the enrollment spec. The builder checks source
and all three patch digests, builds Labwc with Fedora hardening and tests it.
It updates the paired compatibility receipt, compositor, provenance and
approved migration code. The enrollment pre-install script targets 140.3.
Compare paths, modes, owners, digests and dependencies before signing.
Use the known-good stable session with the revised theme for this maintenance
track. Keep experimental payloads separate.

Use the 2.2.2 upstream source archive as `dms-source.tar.gz`, the matching
`dms-cli-2.2.2.tar.gz` vendor release and the two predecessor RPMs in a new
input directory. Use Qt 6.12.1-1.fc45, Go 1.27.5, CMake, Ninja, RPM build
tools and a private D-Bus session. Run from this directory with absolute paths
in `inputs` and `out` and an empty output directory.

```sh
python3 -IB pair-seat.py "$inputs" "$out/seat"
cp "$out/seat/authentication-release.json" "$inputs/"
python3 -B build.py "$inputs" "$out/qualification" --jobs 2
python3 -B review.py "$out/qualification/payload" "$out/review"
mkdir -p "$out/rpm/SOURCES"
tar -C "$out/review" -cf "$out/rpm/SOURCES/review.tar" usr
rpmbuild -bb --define "_topdir $out/rpm" review.spec
```

Pair the reviewed shell with the signed Fedora 45 DankLinux COPR
`dms-greeter-1:2.2.2-1.fc45.x86_64` from build 11611684. Verify the publisher
signature and SHA-256 `9a4e017482dd6e2cd9267655cee225c36c992427b760daa19a57c2d7e10ae9d6`.
The shell source and vendor checksums are pinned in `build.py`. The loader
alias must resolve to the private library owned by this shell.

The same seven reviewed plugins remain in the system tree. The account
migrator takes a separate backup per release. Test a new account and replay a
52 to 55 migration with customized widgets, an empty pin list and disabled
network lookup. Keep the 0.6.5 service drop-in path valid for installed
systems. The vendor unit now starts the Security Context provider without a
second Python package tree. User plugins remain on disk and outside the loader.

### Qualification and rollback

Before changing packages on an installed 0.6.5 system run
`bash preflight-065.sh` as root. The old installer rewrote the system
theme after RPM installation. The preflight accepts a clean session RPM or
restores the modification time for the sole known mismatch after checking
the file, owner, digest and package metadata. Investigate any other mismatch
before beginning. New installations compare the theme without overwriting it.

Use the disposable session and greeter exercises under `tests/dms22` plus an
installed Fedora 45 upgrade. Verify authentication, packaged helper integrity,
the live service bus, the existing notification route, activation, screen
reconnection, settings and the pending update transaction. Retain the eight
signed predecessor RPMs, including Strata, and the per-user configuration
snapshot. Upgrade and downgrade the set in a single transaction with the seat
quiescent. Reconcile protected enrollment before restarting greetd.
During downgrade use the retained, verified 140.2 migrator with the restored
inputs so it can also recognize and undo the new layout. Compare the active
binary and layout with their packaged inputs and re-attest the sensor. When
rolling back after a login, preserve newer settings and review configuration
differences before restoring the 52 backup. Never restore authorization state
from a desktop preferences archive.

This is a local review build. The historical qualification record below
describes earlier builds. Its performance values and release hashes do not
qualify this version. Use the previous repository revision to rebuild 2.2.1.

## Historical 0.6.2 through 0.6.5 desktop work

The graphite preset uses content `#191C20`, sidebar `#202329`, panel `#24282E`,
active surface `#35414C`, main and secondary text `#EEF1F4` and `#ABB6C1`, and
dividers `#3A4047`. User themes and the launcher artwork retain their own colors.
The native taskbar overflow system keeps the launcher, clock, protection and
network identity visible. Throughput and the tray yield space before controls.
Long addresses use a second line. One in-memory provider instance owns the
route, cooldowns and current address. A VPN or network change invalidates both
addresses before a fresh lookup. No endpoint, consent or refresh interval changes.

The 4.1.6 bar uses two native spacers (19 and 16 logical pixels) and a single
native separator after greywardPublicIp. On narrow displays DMS can reduce
these spacers to 3 and 4 pixels before hiding applications. Spacers without
a greywardCompactSize field keep their configured size. GreywardStatusIcon.qml
in the ordinary DBar draws scalable notification, network, VPN, Bluetooth, sound and power
symbols. DMS owns the indicator state, button targets, theme colors and badges.
Other states use DIcon. No icon theme, provider or tray application is replaced.

In 4.1.7 the stock bottom strip magnifies to 112% with a two-pixel lift.
The 112% transform retains the former 140% texture sampling so stationary
artwork renders at its original resolution. Compare a pixel crop of each
Office icon at rest along with its file hash. Press and hover move only the
image inside a stationary hit area. Running
and focused underlines stay anchored while the pointer moves. Respect the
account motion scale and turn off the lift and magnification with reduced
motion on Graphite. The time uses tabular figures. The date retains the
account format. Activity symbols use the same drawing component as the bar,
with the native icon as fallback. Security notices take their text and
actions from the existing provider. A matching ticket and delivery ID are
still required. The timestamp comes from the notification wrapper.

The 4.1.8 ordinary shell keeps the 4.1.7 profile and restore point. Graphite
uses a single set of Control Center rows and aligned slider readouts. Check
the actual device units on external monitors. The launcher exposes its
native result tabs. Settings keeps the same keyboard routes and marks the
selected section with a silver edge. Test Escape followed by immediate
Settings activation as well as a settled close. A field losing focus after
its animation objects retire must still deliver its focus signal.

Under Graphite with the factory icon theme, both Mail launcher names use
the installed envelope. This avoids a stale hicolor alias left by older
installers. Explicit icon themes and per-application overrides win.

The notification center keeps its side shortcuts fixed when empty. An
unavailable Clear All is omitted from view and the accessible tree. The
taskbar security view uses the existing provider routes, freshness lease
and disclosure controls. The French header and activity strings translate
known states by field and event kind. A microphone application's name is
never interpreted as a USB decision. Exercise the French and English
views with long device labels, an unavailable provider and an unmatched
notification. Keep untrusted text plain and visible.

Migration runs once per revision. Only exact factory sections on a bottom GREYWARD bar are
rearranged. Screen assignments, custom sections, pins and plugin preferences
stay with the account. The default Settings window delegates the title bar to
the compositor unless the user already chose a value.

Before activation, save the previous signed RPM, account settings and service
selection. To undo, sign out, restore the matching signed desktop packages and
restore only `barConfigs` and `floatingWindowTitleBars` from the account's
`$XDG_STATE_HOME/dms/greyward-taskbar-v1.json` into
`$XDG_CONFIG_HOME/dms/settings.json`. Remove an absent title-bar preference
instead of forcing a new value. The state and config roots default to
`~/.local/state` and `~/.config`. If no backup exists, the migration did not
record a factory layout. Preserve personal changes and never overwrite unrelated
settings, permissions or authentication state. The `.greyward-bar-v2` marker
prevents an automatic second migration. For a 4.1.6 to 4.1.5 rollback,
restore only the unchanged bar sections from greyward-taskbar-v2.json in the
same state directory. The .greyward-bar-v3 marker records this spacing update.
The two sections are matched independently against the previous preset.

The v4 migration changes only the magnification of an exact stock v3 left
strip. It saves prior bars to greyward-taskbar-v3.json before writing settings
and records .greyward-bar-v4 last. To return to 4.1.6, compare the saved
and current sections, and revert only the unedited magnification change.
Retain subsequent choices. Leave IP consent, launcher geometry, pins, output
selection, notification history and authorization policy alone.

Validate with `tests/test_dms22_taskbar.py`, `tests/test_dms22_evolution.py`
and a real renderer. Include compact displays with long IPv6, opt-out, provider
failure, VPN change, complete display loss, fractional-scale reconnect, all four
Office pins, launcher visibility, unavailable protection and a custom profile.

## Security Center activation

The 4.6 development recipe restores a minimized Center before requesting
activation through the existing toplevel manager. The ordinary launcher,
its startup check and notification routes share one helper. A vanished
window must not prevent a route request. Keep the 2.0 predecessor inputs
and the 4.1.2 installation receipt intact. The navigation hunks of
`client.patch` can be qualified separately from the later display changes.
See [desktop handoffs](../../../docs/security-center/PERFORMANCE.md#desktop-handoffs)
for the isolated Dux and WebKit checks. A successful activation request
alone does not prove that the user saw the event.

## Protected desktop updates

The installed authentication shell has its own copy of Quickshell.
A successful DNF transaction alone cannot check that copy. In the Fedora 45
trial, Qt 6.12.1 broke the previous copy even with a matching public binary.
The ELF loader reported the missing private version on stderr with status 0.

* Coordinate the Quickshell requirement in the Fedora 45 DMS receipt with
  the DMS dependency and targeted policy in the enrollment spec. Keep the
  authentication runtime path stable for package-only revisions. Rebuild the
  enrollment policy against the selected targeted policy headers.
* Declare the five exact Qt dependencies in the Cards spec. The Dux build
  reads that tuple for its receipt and checks the authentication receipt
  digest. Rebuild Dux against the same libraries. Test the assembled RPM
  dependencies as well as both installed verifiers. Do not mask an ABI conflict
  with broad DNF exclusions or a forced removal. Requalify held updates promptly,
  particularly security errata. Unrelated packages should remain installable.
* The retained Cards 4.1.2 payload preserves the classic 4.1 layout and
  plugins. The later 4.5 development recipe has additional display work.
  Keep them separate until the display work has its own acceptance.
* DMS Greeter 2.2.1 invokes its own qs subcommand. Its stock Fedora 45
  package alone could not load the Dux library. Cards owns the relative
  link in the greeter's private library search directory. Enrollment requires
  this path. Keep the system linker configuration unchanged. Test the actual
  subcommand, the GREYWARD override, a rejected attempt and a retry. The
  protected Administration and authentication roles still use Quickshell.
* On an enrolled machine, stop the graphical session before migration. The
  pending RPM transition verifies the source package, private binary and
  linked manifests before reopening login. A retry must match the pending
  transaction. Inspect greyward-seat-upgrade and greyward-sync-auth-dbus
  journal entries on failure. Never discard the pending record to force login.
* Qualify a second boot, both shells, greeter, authorization, enforcement
  domains and an independent DNF upgrade. Test rollback using verified
  matching prior RPMs and the same machine's pre-transition protected desktop,
  Administration manifest and installation receipt. Restore these only in
  the same maintenance window after checking for intervening account or policy
  changes. Never roll back later revocations or user policy. Verify enrollment,
  loaded services, authentication and the solver again before returning to use.

## Physical trial

The `greyward-dms-cards` RPM runs DMS 2.2.1-4 for one opted-in account.
Its selector and helpers are independent of the previous `greyward-dms-notices` and
`greyward-dms-review` trials. All packages ship the same CLI policy. Verify that it matches before
installing alongside the earlier trial. Keep the previous trial for rollback.
Protected login and authentication continue to use enrolled 2.0.0-14.
The review RPM pins that version and supplies a system-wide DMS CLI policy.
Retire the trial before updating the enrolled runtime. Its receipt retains
the release blockers and only authorizes the physical migration test.

Run `python3 -B packaging/greyward-dms/evolution/review.py "$candidate" "$staging"`
with the extracted qualification version directory and a fresh destination.
Archive the contents of the staging root as `review.tar` for `review.spec`.
Check the signed RPM, both verifiers and the systemd user unit merge before
sign-in. With the user signed out, preserve the account's DMS configuration,
state and cache under `~/.local/state/greyward/desktop-review-062/pre-trial`.
Apply only the shell and desktop icon drop-ins from `/usr/share/greyward/dms-cards/`.
Security Context must use its packaged session service. Before retiring a previous
trial, compare its `greyward-security-context-user.service.d/90-desktop-review.conf`
with that trial's original template. Archive an exact match outside the active
drop-ins and reload the user manager. Stop on custom overrides for manual review.
Verify the effective ExecStart is `/usr/libexec/greyward-security-context-session10`
and check the live observation feed after sign-in. Both startup checks must use the same API receipt.
An API 38 icon check against the trial's API 47 backend prevents icon startup.

For review rollback, sign out, wait for the user manager to stop, and
restore the shell and desktop icon overrides from the private `before-cards` backup.
Restore only the saved bar configuration and marker state. Keep current
security settings and permissions. Verify both startup checks after login.

For a full rollback, sign out and confirm the user manager has stopped. Preserve the
trial files separately. Remove only `90-desktop-review.conf` from the account's
`greyward-dms.service.d`, `greyward-desktop-icons.service.d` and `greyward-security-context-user.service.d` under
`~/.config/systemd/user`. Restore the saved DMS directories with original owner,
modes and SELinux labels. Verify the enrolled runtime before removing the
trial RPMs, then test login, lock, unlock and Security Context. Do not restore
old authorization policies or replace the entire home directory.

## Ownership and behavior

| Component | Responsibility |
| --- | --- |
| Ordinary desktop | DMS 2.2.1, API 47 and its private Dux Qt runtime 0.4.88. Keep the original Labwc taskbar with Keep Awake, clock and GREYWARD security plugin. The plugin owns persistent status and review. |
| Security Context | Publish the current, scoped observations and eligible notices. Keep incident history, freshness, suppression, action authorization and enforcement independent of the desktop. |
| Notifications | DMS uses one native delivery. A live provider ticket and notification number must match before the custom GREYWARD card can display its controls. An unmatched delivery keeps the standard appearance. No Island renderer or companion is loaded. |
| Office | Writer, Sheets, Slides and PDF use the GREYWARD desktop SVGs on the bar. Explicit user icon choices take precedence. |
| Protected surface | Keep the separately verified 2.0.0-14 Quickshell source and protected assembly. The ordinary shell never owns protected credentials. The verifier checks the predecessor receipt, files and compatibility independently. |

Routine cards get at least 30 seconds, warnings at least 45 seconds. Critical
and action-required cards have no automatic timeout. Hover and confirmation
pause reading time. An event that resolves can disappear earlier. Quiet
refreshes, privacy redaction and Do Not Disturb remain in effect. The provider
owns decisions, freshness, history and authorization. Closing a popup does
not approve an operation. Security Center remains the place to review an
incident and set rules for future connections.

The upstream CLI policy locks the protected handoff and blocks user plugins
and registries. Existing plugin files remain on disk. An administrator adds a
reviewed plugin by rebuilding the owned system plugin set and receipt together,
then running the same qualification. Manually copying a plugin into a system
directory must fail verification. There is no user override of these checks.

## Rebuilding and verifying

Use an isolated Fedora 45 builder with CMake, Ninja, the Dux Qt development
dependencies, Go 1.27.5, GNU patch and RPM tooling. Use the exact Qt versions
in [review.spec](review.spec). Stage the upstream tag export as dms-source.tar.gz,
the vendored release as dms-cli-2.2.1.tar.gz and the predecessor release.json
as authentication-release.json. The script checks all three digests and
compares both core source trees before importing the vendor directory.

~~~sh
python3 packaging/greyward-dms/evolution/build.py "$inputs" "$work" --jobs 3
mkdir -p "$work/rpm/SOURCES"
tar -cf "$work/rpm/SOURCES/payload.tar" -C "$work/payload" .
rpmbuild -bb --define "_topdir $work/rpm" --define '_binary_payload w3.zstdio' \
    packaging/greyward-dms/evolution/qualification.spec
~~~

Use absolute paths and a new work directory. Extract the resulting RPM to an
empty directory. On an isolated GREYWARD Fedora 45 test system run the
[graphical exercise](../../../tests/dms22/desktop.sh) as root with the extracted
version directory and cycle count 100 as arguments. TMPDIR must support
overlayfs. Only namespace setup requires root. The test checks the receipt,
uses an ordinary UID, no external network, private home, buses and compositor.
The [launcher fixture](../../../tests/dms22/launcher.py) compares both light
and dark cells of the reviewed mark at 1× on each expected output. Recheck
the reference visually after deliberate bar geometry or artwork changes.
Blank bars, solid marks, crosses and square substitutes must fail.
Supply trusted local builds only. The inventory compares bytes with the build
receipt and cannot authenticate an arbitrary RPM. Run the existing DMS and
Security Context suites separately, including the private two-account bus test
with GREYWARD_RESPONSE_BUS_TEST=1 and PYTHONPATH=.:tests in security-context.

## Migration, rollback and upstream maintenance

* Save config, state, data and cache before invoking the native CLI. Publish
  the first backup durably. Refuse ambiguous directories or a changed XDG
  mapping. Apply the layout once. Preserve output targeting, custom preferences,
  pins and intentionally disabled plugins. DMS owns schema changes to 52 and 8.
  Version 8 omits the default empty pin list. Do not seed that account again.
* The account can restore its original bars using the state migrator with
  `--restore-layout` while the ordinary desktop unit is inactive. It saves the
  displaced bars and leaves current security settings and plugin policy intact.
  This is a layout restore only. A complete downgrade still requires a matched
  package transaction, compatible account state and protected re-enrollment.
* Of 13 predecessor patches, carry only output readiness, desktop shortcuts,
  grouped minimize and sparkline rendering with pinned hashes. Three new
  patches cover location, desktop integration and the shared client. Counting
  patch files understates the number of touched upstream components. Review
  each affected path and require zero fuzz on every rebase. Keep ordinary
  plugins out of the protected derivative. Compare both receipt inventories
  and replay distributed client disconnects on every update.
* Before production packaging, remove the legacy loopback HTTP proxy from the
  **new** unit only. This candidate disables plain HTTP location requests at
  source. Verify real proxy inheritance, portal behavior, managed settings,
  tray icons, Flatpak artwork and Labwc focus on the target. Preserve the old
  unit for rollback. Never suppress a Qt compatibility hold to force an update.
* Track Quickshell and the pinned protected source as security dependencies.
  Rebuild promptly for applicable upstream fixes. The reassembled protected
  tree still contains 1,617 files. Reduce it only after tracing imports on
  startup, login, lock, suspend, authorization, error and multi-output paths.
  Compare reachable resources and the generated manifest before removing a
  module. Require identical protected behavior on the reduced build.

## Classic desktop verification

The signed 2.2.1-4 review RPM SHA-256 is
`c39c05cf459daecec233aa187d1182a9c923a87747415ad6fe5096c50051b121`.
A disposable Labwc session showed the four Office icons before and after
launching the installed applications. A harmless file detection displayed
custom controls, required confirmation and allowed dismissal. A separate
unmatched ticket displayed only a standard popup. A simulated camera notice
was visible at 26 seconds and gone at 33. The display harness checks the
rendered launcher after reconnects, including a zero-output cycle.

## Earlier notification-only Island trial

In a disposable two-output Labwc session, replayed the embedded layout upgrade
twice. Checked the saved clock, Keep Awake, security flyout, desktop icons and
five secondary-output reconnects. A simulated camera start appeared on both
outputs, timed out when ignored and opened privacy details on click. The
private display has no enrolled SELinux subject. The startup check rejected
protected routing there as expected. Test the complete icon unit in an enrolled
session before release.

## Prior embedded Island qualification

The local x86_64 RPM SHA-256 is
`96f79dfc24973d2f20127ad3dd1c6d1f54e0b3f6945548aa1899600a66f4b44d`.
The extracted inventory matched all 2,010 shell files, 31 plugin files,
the CLI, the private runtime and the policy. All selector modes refused the
inactive receipt. A memory-only admission fixture checked the two independent
source paths against the installed package versions. The existing protected
tree rebuilt byte-identically.

| Exercise | Result |
| --- | --- |
| Warm idle, headless software renderer, 35 seconds after 12 seconds warmup | DMS 2.0 and Quickshell measured 523.72 MiB PSS and 0.43% of one core. The last 2.2 build measured 356.13 MiB and 0.26%. Voluntary context switches per second were 25.0 and 16.2. These are short samples, not hardware wakeup measurements. |
| Real settings and session writer | Prior account, replay, subsequent package generation, empty pins, schema 52 and 8 and native settings write verified. |
| Earlier embedded Island trial | 80 single-output losses and 20 zero-output cycles. Median / p95 time from virtual output enable to both Island hosts registered was 159.5 / 186 ms and 280.5 / 311 ms respectively. This excludes physical signal negotiation. |
| Interactive development runs | Compared three bar iterations. Inspected launcher, Control Center, critical and routine delivery, fallback after provider loss and mirrored return. A harmless file exercised quarantine, a 24-hour exception and revocation. A synthetic incident reached a saved disposable rule with a simulated authorization callback. Separate two-UID bus tests exercised ownership and provider loss. |

**Release hold.** Complete native authorization and SELinux checks in a
disposable enrolled guest. Test physical USB, actual capture, critical delivery
during fullscreen, lock and suspend, normal and offline upgrades, interruption
at every publication boundary and rollback without restoring revoked policy.
Require three successful upgrade and rollback rounds, 20 protected sign-ins,
50 lock cycles, 100 hardware output changes, an eight-hour soak, real power
and input latency measurements, and independent visual review. Investigate
headless dangling-screen warnings on hardware. Only after these checks may a
separate matched release be considered for a controlled personal trial. Keep
the previous signed packages and verified restore path available. Preserve
personal data, network settings and the phone gateway. No public promotion.

## Location lifecycle

Apply location-demand.patch after the IP fallback removal. The manager test
runs before CLI compilation. For integration testing copy geoclue_bus_test.go
into the patched core/internal/geolocation directory. In core run
`GREYWARD_TEST_PRIVATE_BUS=1 dbus-run-session -- go test -mod=vendor -count=1 ./internal/geolocation`.
Never point this fixture at the system bus. A separate installed session must
check weather on/off, manual city, multiple outputs and manual night light.
