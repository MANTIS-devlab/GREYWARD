# GREYWARD desktop · Graphite

GREYWARD 0.7.0 Auberon pairs Fedora 45 and DMS 2.2.2 with the independent
authentication runtime and the enrolled Labwc 0.20.4 compositor. The desktop and
protected authentication have different privileges and release selectors.
Never update the latter to make a styling change.

## Ownership

| User-visible element | Authoritative input and contract |
| --- | --- |
| Content, navigation, panels | [Palette](../../branding/source/greyward-desktop-palette.json) and [generator](../../tools/generate-desktop-theme.py). Dark canvas #191C20, sidebar #202329, surface #24282E, selection #35414C, border #3A4047, focus #B9D2E5. Text #EEF1F4. Keep semantic colors paired with a symbol or label. |
| Typography and window chrome | Inter, nominal 14 logical pixels, four-pixel spacing increments. 42 px reference height. [Labwc](../../environment/session/labwc/Greyward), [Security Center](../../security-center/tauri/frontend/window-chrome.css) and [GTK](../../environment/production/blackbox/gtk.css) share the 24 px artwork. Black Box keeps its native header height. Strata aligns its [circular buttons](FILE_MANAGER_DESKTOP.md#title-bar-and-tabs) with Security Center. |
| Shell | [DMS evolution](../../packaging/greyward-dms/evolution/README.md). Keep launcher geometry, artwork and click path. Keep greywardPublicIp on the bar with its original provider and consent. Compact the adjacent widgets first. The clock stays at the center. The reviewed Obsidian DMS roles retain the existing launcher background. Leave third-party themes alone. |
| File manager | [Strata](FILE_MANAGER_DESKTOP.md). Use actual folder protection metadata, verified application shortcuts and the normal launch path. The factory Obsidian upgrade accepts exact shipped digests and keeps a backup. Never replace custom themes. |
| Artwork | The source, aliases, rendered pixels and mappings of Writer, Sheets, Slides and PDF are fixed references. Check the panel, launcher, desktop and file browser at actual scale. A document image is not an application mark. |

## Focus and stacking

The Fedora 45 [compositor patch](../../packaging/greyward-enrollment/labwc-focus-edge.patch)
uses `window.active.edge.color` in the [theme](../../environment/session/labwc/Greyward/themerc).
One small texture per theme paints a single logical pixel on the focused
toplevel, fading at both ends. The node stays in its window's scene tree and
declines input. Fullscreen hides it. Test focus transfer, tiling, maximize,
restore, reconfiguration, close and fractional scale on both client and
server decorations. Labwc owns the frame and shadows on server-decorated
windows. Clients retain their own control geometry.

See [Terminal welcome](../../environment/production/README.md#terminal-welcome)
for the independent Black Box and shell settings.

## Smoked graphite

[Labwc on Fedora 45](../../packaging/greyward-enrollment/labwc-frost-020.patch)
diffuses one source per display. Only the mapped, display-sized background
surface named `dms:wallpaper` can donate its own public texture. A namespace
and an app ID select paint. Neither establishes identity. Keep this layer
free of lock images, widgets, previews and private content. Never copy a
framebuffer or take a screenshot to create a backdrop. A surface that requests a diffused backing hides other windows
in that region. The taskbar has its own compositing rule below.

A short timer coalesces wallpaper changes. The renderer downsamples on
the GPU to roughly one sample per 42 logical pixels, then expands twice.
The resulting texture for 2560×1440 has 243×139 texels. Moving a window
updates the visible crop in layout coordinates. The slices ignore input.
Loss of the renderer or an output invalidates the associated buffers.
The static slate backing covers unsupported formats, missing backgrounds
and the Pixman renderer. No timer runs to animate a still background.

- [Ordinary DMS](../../packaging/greyward-dms/evolution/frost.patch) grades
  the bundled 2109 landscape on accelerated displays in Fill mode. A different
  wallpaper retains its own tones. Bar and popover highlights share the same
  light direction. Both renderers use DMS's native bar opacity, set to 55%
  for new layouts. The upper rim stays silver. Over black the graphite below
  the rim stays under 26/255 luma at the default opacity. Compare both
  renderers against the same window and wallpaper. Exclude the ordinary Graphite bottom bar from the
  wallpaper effect. Otherwise changing its opacity only reveals wallpaper
  and completely masks overlapping windows. Native alpha lets the scene
  through between widgets. The shade below the three widget groups reduces
  transmission from about 45% to 22% across their labels at the default
  setting. Its falloff follows the actual section bounds, including the
  centered content and long IP addresses. A joined drawer keeps its own
  backing and at least 85% opacity. No application pixels enter a texture
  cache or the shell process.
  DMS can request a clipped region using the Wayland
  background-effect protocol. Only top and overlay DMS layers get that
  treatment. The compositor bounds region complexity. The protocol provides
  no readback capability.
- Labwc paints a diffused backing for server title bars. Black Box, Strata
  and Security Center draw the translucent parts of their client decorations.
  Strata and Security Center use Labwc's shadow artwork when floating.
  Keep GTK's own shadow for Black Box. Authentication, screen lock and the
  login runtime use their independent paths.
- [Black Box](../../environment/production/blackbox/header.css) has an
  application-scoped header. The [GTK 4 controls](../../environment/production/blackbox/gtk.css)
  carry embedded vectors so Bazaar can use them inside its sandbox. GTK 3 reads
  the native Labwc files directly. The desktop keeps native input handling.
  [Strata](../../packaging/greyward-files/strata-frost.patch) limits the
  treatment to the graphite theme. Menus cover the filenames underneath.
  [Security Center](../../security-center/tauri/frontend/window-chrome.css)
  keeps body text and evidence on a solid base. The restricted file
  inspector and software-rendering profile retain an opaque native window
  to avoid WebKit's empty first paint.

Check the [region setting](../../environment/session/labwc/rc.xml) in both the
packaged and the enrolled Labwc layout. Moving a window across the desktop
must show no numbered targets. The edge preview and the three keyboard
shortcuts remain available. On a previously enrolled seat, use the protected
desktop migration to import a reviewed layout after logout. Recheck both
linked receipts. A theme-only refresh leaves the previous layout in place.

To qualify a renderer update, test a fixed window against the wallpaper,
then move an opaque, high-contrast window behind it without moving the
foreground. A diffused title bar or drawer should remain unchanged. The
open taskbar must show the moving window. In a disposable 2560×1440, 1×
session, move a borderless strip of solid red, green and blue behind an
empty section of the bottom bar. Place the primary bands across x=784,
860 and 960 from left to right, each at least 16 px wide. The clock
drawer must cover the last stripe at y=1340. Save full-size PNGs with
the drawer closed and open. Run the [transmission check](../../tests/dms22/transmission.py)
with `python3 tests/dms22/transmission.py plain.png joined.png` on a
QA host with Pillow. Require a consistent tint in both states and a
neutral drawer. Repeat with the wallpaper removed, switch outputs at different
scales, reload the theme and verify that the wallpaper texture is released.
Measure idle and drag cost separately. Keep the existing reduced-motion
settings. There is no capture-based close or minimize animation.

## Upgrades and recovery

For fresh installations the reviewed defaults are part of the session input.
The [installer](../../environment/production/install-dms.sh) activates only
the selector bytes expected by the installed greyward-dms RPM, with its
packaged modification time. A different timestamp alone can prevent the
next protected seat upgrade. Verify the complete RPM after installation
and after a second activation. For an older installation with a discrepancy,
reconcile against that exact trusted package before upgrading. Keep timestamp
verification enabled.

For an already enrolled seat use a signed matching package set. Check
that there is a tested recovery login, the previous exact RPMs, and no
active user session. Stop the greeter before updating the selected runtime.
After the session RPM changes, the new enrollment helper's
`--refresh-theme-only` mode validates the complete old and new artwork
sets, the existing desktop tree and the dependent Administration receipt.
It can only replace existing decoration entries. Matched RPM hard links are
accepted solely for the approved duplicate files. A symlink, extra entry,
mixed set or stale receipt aborts the change.

The helper uses the existing quiescent seat publication and recovery path.
Run it again to verify idempotence. Recheck enrollment and both independent DMS
selectors before restarting the greeter. For downgrade restore the exact
previous RPMs and use the same reviewed migration helper while the seat is
quiescent. Revert only unchanged managed profile values. Never alter another
package transaction, invalidate a scheduled offline update silently or
remove the manifest check to make a login work.

## Compositor admission

The Umbriel lab is a separate
engineering artifact. Never start it when protected admission fails.
On 31 December 2026, the upstream 1.1.0 build and development revision
[6b79925d](https://github.com/noctalia-dev/umbriel/commit/6b79925dd89b0a2272f98fde6a0fa7f0b8a12824)
both let an ordinary lab client capture the isolated output. The
[development screenshot path](https://github.com/noctalia-dev/umbriel/blob/6b79925dd89b0a2272f98fde6a0fa7f0b8a12824/src/server/screenshot_protocol.cpp#L116-L121)
accepts an unlabelled same-user peer. The restricted lab package denies
ordinary capture and has no path for the enrolled authenticator. Neither
satisfies the table below. Stacking, clipping, live blur and transitions
remain worth evaluating when a protected peer boundary is available.

| Boundary | Enrolled path | Umbriel lab and missing acceptance |
| --- | --- | --- |
| Identity and configuration | Enrollment pins Labwc, its input set, the session guardian and both linked receipts. | Pinned upstream archive and offline profile checks only. Need signed enrollment, enforced domain transitions, trusted config and executable identities and tamper refusal. |
| Shell and plugins | Ordinary DMS uses reviewed plugins. Authentication uses a separately selected and verified runtime. | Ordinary protocol set only. No privileged peer. Prove trusted authentication without giving DMS virtual input, a capture path or new plugin privileges. |
| Input and secure attention | Labwc protected input and Administration indicator with security-label checks. | Denying virtual input alone does not provide trusted attention, input routing or a trusted indicator. Test shortcuts, grabs, focus transfer and denial across seats. |
| Clipboard, IPC and screenshots | Isolated protected clients, a dedicated screenshot descriptor, deadline and revocation on lock. | Same-UID IPC listener removed. Capture and data-control protocols withheld. Still need isolated clipboard policy, the authenticated one-shot capture path and denial after lock or display changes. |
| Lock and outputs | Session lock focus rules and the zero-output patch keep a closed-lid KVM session alive. | Test hot-unplug while locked, zero outputs, return to three outputs, stale frames, suspend and secure unlock. Blank all transitions and caches on protected surfaces. |
| Motion and shell | The recovery session keeps its existing behavior. | Stacking mode, negotiated client controls, short transitions, shell-bar blur and a separate opaque reduced-motion profile. Verify animation interruption on real hardware, no preview leakage and automatic failover to a supported renderer. |
| Distribution | Installed session and recovery path use the matching protected packages. | Require installation, an upgrade, deliberate admission failure, rollback and a cold boot on encrypted hardware before promotion. |

## Regression gates

Run the repository checks in AGENTS.md. Include the DMS 2.2 migration,
desktop palette and defaults, file icons, terminal controls, verified
shortcuts, screenshot boundary and Umbriel tests. The native screenshot
test accepts both pinned source archives. On Fedora 45 it exercises the
protected 0.20.4 source with the zero-output, focus and diffusion patches used by enrollment.
Use a disposable mount namespace for the synthetic lock and capture fixtures.
Never ship the fixture hooks. Check fresh and existing profiles, localized and
long strings, mouse, keyboard, one and three displays, scale and reconnect.
Distinguish protocol results and synthetic display captures from physical
login, lock, suspend, GPU latency and recovery measurements.
