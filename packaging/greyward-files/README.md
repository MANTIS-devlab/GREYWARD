# GREYWARD file integration candidate

Files 1.5.1 packages Strata's Rune interface. The RPM compiles GREYWARD
file and folder artwork into Rune's icon catalog and installs the matching
native desktop theme. File Properties reads the scan receipt from Security
Context. Preview parsing uses per-operation bubblewrap sandboxes. GREYWARD
owns updates and desktop integration through its RPMs. The retained upstream
binary supplies verified desktop metadata and notices; the manifest records
its asset digest and build commit separately from the source tag.

### Strata 1.5.1 release 10

The [window control patch](strata-window-controls.patch) aligns minimize, maximize and close symbols with the GREYWARD desktop. The [graphite patch](strata-frost.patch) coordinates the sidebar and window background with the compositor.

### Strata 1.5.1 release 9

Title and tab rows share Rune's native window actions. A 24 px graphite
disc carries the Labwc symbol inside a 30 px hit target. Centres are 32 px
apart. Hover and press tint only the disc. Verify keyboard focus and
press cancellation at the outer edge, then repeat with two tabs open.
Text scaling leaves the window controls at their original logical size.

### Strata 1.5.1 release 6

The desktop and Strata share a graphite folder with a silver lock. The
shackle swings to the left when the folder is open. The theme provides
fixed 16, 24 and 32 px artwork alongside the scalable pair. Strata embeds
these optical sizes in its catalog for use in listings.

### Strata 1.5.1 release 5

The [listing](strata-folder-art.patch) preserves folder access indicators
when a user has assigned a custom icon or color. Saved preferences are
unchanged. See the [visual checks](../../docs/architecture/FILE_MANAGER_DESKTOP.md#acceptance-checks).

### Strata 1.5.1 release 4

[Strata](strata-folder-art.patch) and the [desktop](pcmanfm-folder-art.patch)
share the [folder artwork](../../tools/generate-file-icons.py) and
[display rules](../../docs/architecture/FILE_MANAGER_DESKTOP.md#protected-folder-artwork).
The closed clasp identifies a sealed directory. An open clasp means that
normal access is available. The red minus denotes an unrelated access error.

### Strata 1.5.1 release 2

New profiles list mounted system drives in the Devices sidebar. This
preference does not mount disks or grant access. Existing settings and
individually hidden drives are preserved.

### Strata 1.5.1 release 1

Use the tag and checksums from `source.json`. Resolve the tagged Cargo lock
file in a separate fetch step, including the exact Rune and Darkline revisions.
Vendor without rewriting the lock, run `prepare-vendor.py`, and compare the
vendor archive and source replacement configuration with their pinned hashes.
The RPM builds from source with the network disabled. The upstream binary
archive supplies desktop metadata and license notices only.

This port keeps the Graphite header and fixed window controls, the protected
folder prompts and context actions, the desktop launcher allowlist and the
per-operation preview boundary. Remote results and failed delete entries
do not inherit desktop launch identities. Rune's compiled icon catalog takes
precedence over the residual partial legacy asset directory. The package owns
application updates. Opening an extensions page does not implicitly request
a community index. The manual catalog remains available. No extra runtime
plugin directories are seeded by the RPM.

### Strata 1.3.1 release 20

The [workspace patch](strata-workspace.patch) precedes the folder artwork overlay.
It applies after the native icon, scan, window and folder integrations. Inter
comes from the pinned Rune archive. Keep the matching OFL notice in the RPM.
The title bar starts at 42 logical pixels. The [window controls](strata-window-controls.patch)
reuse Rune's native icon buttons and actions on the title bar and tab strip.
Use the same strokes as the compositor, including the corners of the maximize
symbol. Keep keyboard focus visible and reserve red for close.
Body text and toolbar sizing still follow the user's preferences. In list view,
file sizes and permission bits use the technical typeface. Mode is available
from the column menu. It starts hidden on a fresh layout. Existing column
visibility, reordered columns and saved widths retain their meaning. Changing
only the theme or font does not require migrating any settings files.

The Office packages register named document icons in shared-mime-info.
The four canonical `branding/source/greyward-*-document.svg` files take
precedence over generic MIME artwork. The build archives and compiles these
same bytes into Rune. It does not install a second copy into the system
theme. Keep the four Office *application* icons separate.

The shared file resolver also uses the theme's full-color vectors for
unverified launchers, RPMs, executables, generic binary files and key files.
It preserves type-specific fallbacks for formats outside the Office
registrations. Unverified launchers retain their full suffix. See
[shortcut identity and review](../../docs/architecture/FILE_MANAGER_DESKTOP.md#strata-workspace-and-shortcuts)
for the requirements to show an installed application name and icon.

Release 16 adds [Lock with GREYWARD](../../docs/architecture/FILE_MANAGER_DESKTOP.md#lock-a-folder-in-strata)
to the single-folder menu. The protected-folders patch includes the
menu, descriptor and review tests alongside the native unlock flow.

On a memory-constrained builder set `CARGO_BUILD_JOBS=1` and
`CMAKE_BUILD_PARALLEL_LEVEL=1` before invoking `build.sh`. Both default to
two workers. This leaves release optimization and sandboxing unchanged.

Run the focused Rust tests in the patched source tree with the RPM build
environment. The two test features are only for the test binary.

```sh
cargo test --release --frozen --offline -p strata-fs --lib -- adapters::local_files::launcher launcher_name_order launcher_filter_matches
cargo test --release --frozen --offline -p strata-app \
  --features qa,test-support --lib -- entry_icon::tests open_failed::greyward menus::tests::greyward_lock
```

### Earlier desktop integration

Revision 24 prevents icon-only startup/hotplug from mounting volumes and trapping
the desktop behind a hidden libfm modal error. `pcmanfm-no-automount.patch` is
hash-locked and applied without fuzz; factory volume keys now use the actual
upstream settings names. The native output fixture uses inherited **enabled**
mount preferences, with an old-fails/new-passes enumeration check. Existing
profiles and explicit Strata storage workflows remain authoritative. See the
[input contract](../../docs/architecture/FILE_MANAGER_DESKTOP.md#icon-input-and-automatic-mounts--6-november-2026).

Revision 23 fixes desktop-surface lifetime with the separately hash-locked
`pcmanfm-lifecycle.patch`. Native tests now include independently destroyed
surfaces, repeated teardown and the real about-to-quit/destructor path; the
layout and Strata routing cases remain. See
[desktop lifetime](../../docs/architecture/FILE_MANAGER_DESKTOP.md#desktop-lifetime-and-startup-bounds--30-october-2026)
for the paired Session 41 readiness/retry contract. Installed/physical and
future-image acceptance remain separate from the private native fixture.

Revision 21 preserves icon coordinates independently for each connected-output
set. It saves before hot-unplug destruction, remembers first placement and
imports existing per-output positions without rewriting their files. The native
three-output test now covers repeated 3/1/3 cycles and desktop-process restarts
with exact coordinate readback. Source manifest hashes bind both the patch and
layout helper; image preparation rejects older inputs. Physical monitor
acceptance is tracked separately in the
[owning record](../../docs/architecture/FILE_MANAGER_DESKTOP.md#persistent-screen-configurations--27-october-2026).

Revision 20 corrects the extensionless Strata launcher after the physical trial
found a CRLF shebang. The checkout attribute and RPM installation preserve LF;
`tests/test_files_launchers.py` executes source and packaged wrappers through the
kernel with fixed synthetic callees and a CRLF negative control. This complements
the native ELF/routing fixtures, which did not exercise the public wrapper.
The physical launcher has a backed-up LF correction, and the user confirms
Strata opens. The source-built Files 20 RPM now passes its normal checks, the
three kernel-wrapper tests and exact packaged desktop reconciliation on a
private three-output seat. It is installed with clean RPM verification and the
protected seat still verifies. Reopening the rebuilt native payload and
installed security-action/visual acceptance remain pending.

Revision 19 adds native Strata command actions for Safe Open, scanning and
Security Context through the existing companion. They use literal argv and a
single regular-file selection, without another provider process or Rust UI fork.
Missing defaults are seeded; existing edits and disabled actions are preserved.
The paired Center 116 companion reports verified launch as started, not workload
completion. Files 19 and Center 116 are installed for the migration trial;
installed action parity remains pending. Nautilus removal
waits for installed workflow parity. See the
[2.0 migration](../../docs/architecture/DMS_2_0_MIGRATION.md).

Candidate only; installed workflow and clean-install acceptance remain
pending. The owning evidence and rollout gates are in
[file manager and desktop integration](../../docs/architecture/FILE_MANAGER_DESKTOP.md).

Revision 18 adds unique per-screen desktop icon ownership, native cross-screen
drag and a Move to Screen menu, with disconnect fallback and reconnect restoration.
The pinned PCManFM patch places icons above DMS wallpaper and reconciles surfaces
after output changes. The ordinary user's settings and file contents are retained.
The QtCore layout test runs in RPM `%check`; the explicit private three-output
Wayland test is `tests/run_desktop_outputs.py`. Its synthetic results and physical
acceptance are tracked separately in the owning architecture document. ISO staging
compares the packaged source manifest, including both desktop patch digests.

Revision 17 retains revision 15's source-built executable and strengthens the
shared semantic icon glyphs with balanced colors and darker tinted badges;
plain-text icons remain neutral. Revision 15 builds the pinned Strata source with two bounded integration patches
and an offline Cargo vendor archive. The original attested Strata 1.0.0 archive
remains a verified baseline and supplies launcher/license assets; its Actions
attestation does not apply to the derived executable. The package also builds a
small desktop-only Qt style against Fedora Qt6. No portal, udisks replacement or privileged
file manager is installed. Native and third-party license notices are retained;
the upstream archive includes the separately licensed UnRAR decoder.

Run `build.sh VERIFIED-INPUTS NEW-OUTPUT` on Fedora 45. Inputs are the exact
release/source/desktop/vendor archives recorded in `source.json`. Fetch locked
Rust dependencies in the verified source with `cargo fetch --locked`, then run
`cargo vendor --locked --offline vendor` and
from the GREYWARD checkout,
`python3 packaging/greyward-files/prepare-vendor.py VENDOR NEW-ARCHIVE`.
The resulting digest must match the pinned vendor input; do not bypass a mismatch.
Downloading and upstream attestation verification happen before the offline
packaging step. The RPM verifies the source, Cargo.lock and patch digests and
builds with `--frozen --offline`, including Cargo's dependency file checksums.
Compilation
and RPM construction must run as an unprivileged builder. Do not install or
promote this package into production until the documented prototype gates pass.
Development installation is needed to validate its real packaged workflows.
Release compilation uses ThinLTO and omits debug information while preserving
the remaining Fedora compiler flags. This bounds the optimizer's memory demand
on small builders; it does not disable a runtime isolation mechanism.
RPM checks use a dedicated Cargo integration target importing the production
metadata module directly, without compiling Strata's unrelated internal tests.
Packaging compares the release binary with the installed image before creating
the RPM.

External preview commands are explicit RPM file dependencies: ImageMagick's
`magick`, FFmpeg/FFprobe, `prlimit`, `nice`, Fontconfig's `fc-list` and
`unsquashfs`. ELF dependency detection alone does not discover these programs.
PDF rendering uses the linked Poppler library, not `poppler-utils`; optional
RAW identification tools and `ffmpegthumbnailer` are not required because the
pinned helpers have supported fallbacks. Codec availability remains Fedora's.

Files 1.3.1-12 ships the reviewed preferences in
`environment/session/desktop/strata-settings.toml`. New profiles start in
compact icon view with Obsidian and thumbnails off. On first launch the
helper reads the current Wayland modes with `wlr-randr --json`. Strata stores
one global preference, so the smallest active screen sets the maximum size.
Rotation has no effect. All sizes below are logical pixels after scaling.

| Shorter screen edge | Icon size | Text size |
| --- | ---: | ---: |
| 1080 or more | 64 | 15 |
| 900 to 1079 | 56 | 14 |
| Below 900 | 48 | 13 |

An unavailable display or a probe timeout keeps the template unchanged.
Subsequent launches skip the probe. Moving windows, switching a KVM or
connecting another display never rewrites saved preferences.
Tab restoration and remembered views start with each user's own session.
The package includes no saved tabs, folder history or personal paths.
Image staging compares the template and launcher helper with their sources.

Defaults are seeded only when missing. User MIME choices, Strata settings and
PCManFM layout/preferences are preserved. Only this desktop process selects the
Qt style; all other Qt/GTK applications retain their current theme. The user unit
is ordered after DMS, and its native transparent image leaves wallpaper ownership
with DMS. The existing bounded DMS shell readiness probe avoids mapping icons
before its wallpaper. Automatic startup passes in the development login;
clean-image acceptance remains pending.

The shared file/object family is defined by
`branding/source/greyward-icon-family.json`. `tools/generate-file-icons.py`
builds the native Greyward icon theme and matching Strata SVG resources from
the verified source archive. The desktop-only Qt style selects this native
theme through QIcon, not an unsupported PCManFM `IconThemeName` setting;
PCManFM's supported fallback setting also names Greyward. Existing profiles
and DMS icon selections require a deliberate targeted migration rather than
overwriting user preferences.

Strata's launcher selects only its root-owned icon resource subtree through
GLib's supported G_RESOURCE_OVERLAYS mechanism. Authentication and non-icon
resources are unchanged. All embedded action and
extension SVG names resolve to the same complete semantic file artwork used by
the native MIME theme. The former Catppuccin marks are not embedded inside a
second document frame. The embedded Strata application-icon resource also uses
the canonical GREYWARD Files SVG. Lucide/Feather and upstream notices are
retained. Third-party application logos and real content thumbnails
remain their own identity/content rather than synthetic file icons. This is an
icon-family change, not a global GTK/Qt interface theme. The native-icons patch
uses a separate GIO/GTK theme instance for file MIME icons and launcher logos;
it does not change global GTK settings. Custom per-file artwork remains preferred.
Launcher fields are bounded display metadata, never proof of identity, trust or
authority, and no `Exec` field is evaluated. SVG rendering retains the existing
size limit and disabled external references; PNG dimensions and input size are
bounded. Unsupported icon formats retain the bundled fallback.
Named theme lookup is limited to administrator-owned system/theme and Flatpak
export locations. Absolute file hints bypass GTK lookup and go through the
bounded renderer directly. Direct artwork must be root-owned and not group- or
world-writable; personal image content retains isolated preview handling. Named
icons available only in a private user theme can retain the bundled fallback;
no launcher trust is inferred from an icon.

`STRATA_PREVIEW_SANDBOX=oneshot` selects Strata's existing per-operation
bubblewrap renderer. The reusable worker's nested `/proc` mount is denied by
the ordinary GREYWARD policy. This patch selects the existing isolated path;
it grants no mount permission and never enables unsandboxed parsing. Native
ODT content thumbnails remain unsupported; do not disable desktop thumbnails
to manufacture identical rendering. Installed GUI acceptance is separate from
source compilation; see the owning record for the current development state.

`branding/source/greyward-files.svg` supplies the Files launcher, both Strata aliases
and unmarked folder icons for the desktop and Rune. The generator adds the
category glyph over that same 24-unit silhouette for Home and other special folders. Its launcher uses the root-owned SVG directly, avoiding stale
negative theme-icon cache entries in an already-running desktop.

Revision 7 also builds the pinned PCManFM-Qt 2.4.1 source archive recorded in
`source.json`. The Fedora SRPM's digests were checked; no SRPM signature is
claimed. Its three-line `pcmanfm-desktop-only.patch` prevents desktop mode from
claiming `org.freedesktop.FileManager1`, which otherwise captures requests meant
for Strata. This registration precedes PCManFM's configuration loading and has
no native opt-out. The original Fedora executable and shared translation assets
remain installed. Only the desktop wrapper selects the corrected binary; private
PCManFM desktop control, file actions and default-manager folder opening remain
native. Package build and installed D-Bus validation are separate gates.
