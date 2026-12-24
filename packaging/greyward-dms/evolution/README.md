# GREYWARD 0.6.3 desktop qualification

The [Fedora 45 installer](../../../environment/production/provision.sh) selects
`greyward-dms-cards` 2.2.1-4.1.4 for the desktop and keeps the separate 2.0.0-14.2
authentication runtime. The [package list](../../../environment/production/external-rpms-fedora45.txt)
pins the desktop RPM. The qualification package alone does not activate the desktop.

[Installation results and limits](../../../docs/patch-notes/0.6.3-cicada.md) · [Migration tests](../../../tests/test_dms22_evolution.py)

The Fedora 45 greeter uses the DMS 2.2.1 greeter package and its private Dux Qt runtime. The protected Quickshell assembly has a separate role. Match the exact Qt dependencies in [review.spec](review.spec) and both RPM identities in the [release notes](../../../docs/patch-notes/0.6.3-cicada.md).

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
in [build.py](build.py). Stage the upstream tag export as dms-source.tar.gz,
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
Supply trusted local builds only. The inventory compares bytes with the build
receipt and cannot authenticate an arbitrary RPM. Run the existing DMS and
Security Context suites separately, including the private two-account bus test
with GREYWARD_RESPONSE_BUS_TEST=1 and PYTHONPATH=.:tests in security-context.

## Installer package

After qualification, set `candidate` to the extracted version directory and
`staging` to a new directory. Build the installer package from the reviewed
payload and service templates.

~~~sh
python3 -B packaging/greyward-dms/evolution/review.py "$candidate" "$staging"
tar -cf "$work/rpm/SOURCES/review.tar" -C "$staging" .
rpmbuild -bb --define "_topdir $work/rpm" packaging/greyward-dms/evolution/review.spec
~~~

Verify the package signature and digest against the reviewed input set before
staging. A locally rebuilt RPM has its own identity and needs separate review.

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
* The desktop service template removes the legacy location proxy variables.
  Verify portal behavior, tray icons, Flatpak artwork and Labwc focus on the
  target. Never suppress a Qt compatibility hold to force an update.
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
