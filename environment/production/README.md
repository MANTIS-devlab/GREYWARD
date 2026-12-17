# GREYWARD production system definition

Application Security enrollment is **PLANNED, not installed behavior**.
The [source audit](../../docs/security-center/APPLICATION_SECURITY_PLAN.md)
distinguishes the isolated development provider from the public read-only
broker. The [enrollment design](../../docs/security-center/APPLICATION_SECURITY_ENROLLMENT.md)
reuses this installed-system/first-boot boundary, Fedora PAM and the existing
UWSM/DMS session. It requires proven recovery and explicit account mappings;
no PAM/login, package/service, installer or enrollment change is part of the
documentation audit. Preserve interactive account/LUKS/branding and native DMS
lock behavior when implementing the later design.

This directory is the production-side definition of the future installed
GREYWARD system. It is intentionally not an ISO builder or a release pipeline.

The intended layering is:

```text
GREYWARD production system + environment/development overlay = GREYWARD-DEV
```

`provision.sh` installs the runtime system and the GREYWARD-owned components
that the current functional VM uses. The image/factory that calls it supplies
the two Security Center RPMs in `rpms/`; the repeatable component-build step is
kept in `environment/development/build-security-center.sh` because its compiler
and packaging tools are factory-only.

DMS 1.6.2 is an unpromoted candidate. The image supplies one local `greyward-dms`
RPM built from the checked manifest by `packaging/greyward-dms/`; no runtime archive
download or patch glob runs during installation. The wrapper validates the root-owned
selector and paired runtime. First-party plugins are package-owned system plugins;
preferences, established pins and modified user copies are preserved after restrictive
config/state/cache backup. The previous 1.5.3 payload remains recoverable.
See the [migration tracker](../../docs/architecture/DMS_1_6_MIGRATION_PLAN.md) for
locks, update authority, exact patch assembly and outstanding acceptance.

`packages.txt` is the runtime package contract and `repositories.txt` lists
the small set of production sources needed by that contract.

Wi-Fi and Bluetooth firmware is explicit in `packages.txt`, independently of
the build machine's hardware. The selected Fedora packages cover Intel
(`iwlwifi-mvm-firmware`, its `iwlwifi-mld-firmware` dependency,
`iwlwifi-dvm-firmware`, `iwlegacy-firmware`, and
`iwlbluetooth-firmware`), Realtek (`realtek-firmware`), MediaTek
(`mt7xxx-firmware`), Qualcomm/Atheros (`atheros-firmware`),
Broadcom/Cypress (`brcmfmac-firmware`), legacy Marvell Libertas
(`libertas-firmware`), NXP (`nxpwireless-firmware`) and Texas Instruments
WiLink (`tiwilink-firmware`) adapters. Their upstream kernel drivers are
included by the production kernel package set, including
`kernel-modules-extra`; these RPMs add firmware files only and start no service.

The offline image solver selects every manifest package and its dependency
closure, verifies Fedora signatures, and confirms the full transaction from an
empty install root. Stage validation rejects any declared firmware RPM missing
from the generated Anaconda package selection. Installed-system acceptance
checks all firmware packages listed in the immutable production manifest before
opening the greeter, without maintaining a second runtime package list. Devices
without matching hardware keep the same behavior; no hardware-specific policy
or service is added.

Firmware does not guarantee support for every revision or vendor-specific
variant: the upstream kernel still needs a driver for the exact adapter. Some
Broadcom devices rely on the proprietary `wl` driver or firmware not shipped by
Fedora, and unsupported/newer chipsets may need a later kernel or vendor driver.
GREYWARD does not install DKMS or proprietary drivers as part of this firmware
baseline.

The production cryptographic baseline is Fedora `DEFAULT` layered with the
GREYWARD-owned `GREYWARD` policy module. Provisioning installs the module and
applies `DEFAULT:GREYWARD` explicitly instead of inheriting the installer or
host default. See
[`docs/security/crypto-policy.md`](../../docs/security/crypto-policy.md) for
the rationale, compatibility cost, validation scope, and rollback command.

The runtime contract includes Fedora's `dnf5daemon-server` and
`dnf5daemon-server-polkit`. The first provides the unprivileged D-Bus
resolution backend used by Security Center; the second retains Fedora's
standard wheel authorization contract. Apply itself crosses GREYWARD's fixed
one-prompt update transaction boundary, which creates the recovery point before
delegating to native providers. This is intentional because the base Fedora
image previously supplied `dnf5` without its daemon subpackages.

The user Security Context and Update Center services are globally enabled by
the provisioner for the finished account. Their D-Bus names remain owned by
their native user services, so this startup guarantee does not add a parallel
update or security backend.

The canonical Labwc session entry starts through `greyward-start-labwc`. The
launcher selects wlroots' Pixman renderer for known VMware/Hyper-V virtual GPUs
and for systems that expose no usable DRM render node, where an accelerated
EGL/dma-buf path cannot be relied on during DMS startup. Bare-metal GPUs with a
usable render node keep hardware acceleration; the production image does not
globally disable graphics acceleration.

The greeter uses the pinned GREYWARD QML shell under
/usr/share/greyward/dms-greeter-ui, selected through DMS Greeter's
--shell-dir option. Its Quickshell surface is instantiated for every
Wayland output, while authentication input and shared account state remain on
one primary surface. A visible, keyboard-accessible action returns to editable
username entry after a mistyped name, even with only one local account. The
greeter compositor launcher clears legacy software-rendering environment
overrides on physical hardware, but keeps the Pixman fallback for known
virtual GPUs and machines without a DRM render node.

The baseline includes Firefox as an alternate browser, Strata as the desktop
file manager, `Terminal`, Swappy for manual screenshot editing, the native GREYWARD Office applications, Loupe,
File Roller, CUPS printer support, and the first-class system Flatpak
applications Aerion mail, Brave and Proton VPN.
Physical Print Screen capture uses a temporary compositor-owned channel;
ordinary capture/sharing remains restricted and protected lock/authentication
frames are excluded. See [manual screenshots](../../docs/software/SCREENSHOTS.md).
OBS, QTerminal and Haruna are not default applications.
`environment/production/packages.txt` and
`environment/flatpak/default-applications.list` are the canonical native and Flatpak
installed-app lists, and `environment/flatpak/mimeapps.list` defines the
reproducible mailto, web, office-document, PDF, image, and local-video defaults.
PDFs open in GREYWARD PDF and common images in Loupe; neither relies on browser
registration order to select a local-file handler.

Files includes the native GVfs backends for Windows/NAS (SMB) shares, MTP
phones, cameras, and archive browsing. These are client integrations; they do
not enable an SMB server or share local files automatically.

`net-tools` is included for compatibility with the traditional `ifconfig`
command; modern scripts should continue to prefer `ip`/NetworkManager. The
`blackbox-terminal` is the Fedora-native GTK/VTE terminal engine. The
canonical override in `desktop-entry-overrides/com.raggesilver.BlackBox.desktop`
keeps Black Box's real application ID for reliable Labwc and DMS taskbar
grouping while presenting the user-facing name `Terminal`, GREYWARD geometric
icon, and `/usr/bin/zsh` login shell. The same command is used by the Labwc and
Hyprland launchers, so keyboard launch and desktop launch have one behavior.
An existing `greyward-terminal.desktop` is migrated to a hidden compatibility
entry derived from this source, preserving old pins without a duplicate launcher
or a dependency on the retired Kitty command.

The production Black Box defaults in `blackbox/schemes/` and
`dconf/50-greyward-blackbox` are the captured live `<development-host>` state: dark theme
`Dark Pastel`, light theme `Gruvbox Light`, `Cascadia Mono NF 14`, 93% opacity,
12px terminal padding, remembered 1237x945 window size, visible header/menu,
floating controls, easy copy/paste, 1000 scrollback lines, and the login-shell
behavior. The additional `dark-pastel.json`, `paraiso-dark.json`, `seti.json`,
and `vibrant-ink.json` schemes are selectable but do not change the active
theme. Fresh installs consume this exact dconf payload.

Older media could install the bundled Git prompt helper without execute
permission. Session 54 restores mode 0755 on upgrade only for the root-owned,
single-link 0644 v1.5.4 Linux x86-64 binary matching the pinned upstream
payload. It never downloads or starts code during migration. The offline
builder verifies the upstream archive and fresh provisioning sets the mode.

Black Box opens directly into the captured GREYWARD Oh My Zsh/Powerlevel10k
state. The canonical shell files are [zsh/zshrc](zsh/zshrc) and
[zsh/p10k.zsh](zsh/p10k.zsh). The
prompt uses Oh My Zsh's `powerlevel10k/powerlevel10k` theme, the `git` plugin,
Nerd Font glyph mode, the current directory on the left, the current user on
the right, no icon padding, and no proactive directory shortening. Existing
Kitty or Tabby directories are user-owned historical data and are not used.

The fresh-install DMS taskbar pin set is exactly Brave (`brave-browser`),
GREYWARD Terminal (`com.raggesilver.BlackBox`), and Nautilus
(`org.gnome.Nautilus`).
The migration seeds this set only when DMS has not yet created
`barPinnedApps`; an established user's pin list remains authoritative.

The terminal's shell contract is Fedora `zsh` with Oh My Zsh and the pinned
Powerlevel10k theme from `https://github.com/romkatv/powerlevel10k`. The image
ships the canonical zsh files in `/etc/skel`; the retryable first-boot
finalizer installs the pinned upstream trees into the Anaconda-created user's
home, makes `/usr/bin/zsh` the login shell, and disables Oh My Zsh's automatic
update prompt. The production P10K file is the exact wizard-generated
`nerdfont-complete` configuration captured from the reference terminal, and
the image installs the matching Fedora Nerd Font package before first login.

### Terminal and Bazaar window controls

The installer uses `blackbox/gtk.css` for the first account and new profiles.
The host stylesheet targets only Black Box's main window. Bazaar gets the
same Labwc colors in its private Flatpak profile at
`.var/app/io.github.kolunmi.Bazaar/config/gtk-4.0/gtk.css`. Both files are
optional defaults. The installer skips existing styles and symlinks independently.
GTK draws the native icons and handles input. After an upgrade, quit both
apps fully, reopen them and check the normal and maximized title bars.
Other GTK apps should keep their own colors.

### Terminal welcome

Each interactive GREYWARD Zsh terminal shows the MANTIS SYSTEM signature
and an ASCII rendering of the split GREYWARD mark before Powerlevel10k
redirects output. A new tab or window gets its own banner. A nested shell on
the same terminal, a command string and redirected output stay silent.
The protected Administration shell has its own startup path.

Provisioning retains the production manifest at
`/usr/share/greyward/production.json`. Its release version and codename
identify the installed GREYWARD image. Fedora's version comes from the
running OS. Earlier installations without the manifest show `unknown`.

The Security Center section is a snapshot at launch. It reads the session's
`greyward-security-shell-summary.json` once for overall posture, network
protection, DNS policy, malware status and USB decisions. Missing, invalid
or expired data shows Unavailable or Stale. This user-owned summary is
informational and never grants access. No provider starts or network requests
are needed. Narrow terminals use compact artwork. Set `NO_COLOR` for plain text.

The production desktop installs only the two supplied GREYWARD wallpapers from
`branding/wallpaper/` into `/usr/share/backgrounds/greyward/`. DMS receives a
compatibility symlink to the Black Art wallpaper. Before the first QML load,
session migration seeds its real installed path only when no session state
exists. Existing wallpapers and explicit empty selections remain user-owned.
There is no timed autostart wallpaper override.

The greetd login screen uses the same canonical desktop background as the
session: `branding/wallpaper/greyward-wallpaper-black-art-4k.jpg`. The
provisioner atomically refreshes `/var/cache/dms-greeter/greeter_wallpaper_override.jpg`
through a root-owned helper before every `greetd` start. It also writes the
wallpaper selection into `/var/cache/dms-greeter/session.json`, which the
separately packaged Greeter 1.6.2 actually consumes. Production acceptance checks
both the copied image and that selection. No separate greeter image is shipped.
The login screen runs its own Labwc compositor, separate from the user's
session. During first-boot provisioning, GREYWARD reads Anaconda's selected
system-keyboard record from `/etc/X11/xorg.conf.d/00-keyboard.conf`, validates
the XKB model, layout, variants and options, and writes root-owned keyboard
settings. Those settings feed the greeter command, the seeded ordinary Labwc
environment, and the protected compositor's immutable enrollment receipt.
Production acceptance compares all three paths with the installed selection;
the greeter no longer assumes French AZERTY on every system.
The embedded greeter wallpaper uses a shader effect. Qt runs its RHI/OpenGL
backend with `LIBGL_ALWAYS_SOFTWARE=1` and `QT_OPENGL=software`, so Mesa supplies
CPU rendering; Labwc still uses Pixman. Qt's non-shader `software` scenegraph
rendered this wallpaper black. These settings apply only to the greeter;
authentication, the embedded frontend and ordinary-session rendering are unchanged.

DMS's production settings refer to the stable system assets in
`/usr/share/greyward/dms/`; they do not contain developer-home paths. The
per-user copies under `/etc/skel/.config/DankMaterialShell/` are still kept for
normal DMS configuration and migration compatibility. Because Anaconda creates
the first account before the retryable first-boot finalizer runs, that
finalizer also seeds the canonical DMS and Labwc files into the actual account
home while greetd remains gated; this makes the production session use the
GREYWARD defaults on the first login.

Third-party application and tray icons remain vendor-provided data. The
production DMS patches resolve the standard `hicolor` theme even when no
custom icon theme is selected, include both Flatpak's normal export tree and
the current deployment export tree, and prefer a valid StatusNotifier
`IconName` over an optional malformed `IconPixmap`. This keeps icon lookup
generic across Flatpak applications, survives app updates, and avoids copying
or hard-coding a vendor-specific icon into GREYWARD.

DMS is the single graphical Polkit-agent owner in the canonical Labwc session.
The production DMS patch keeps its authentication dialog large enough for
reliable keyboard input, while the Security Center Recovery V1 policy
authenticates the active logged-in `wheel` user. The installed Hyprland agent
is retained for that supported fallback only; a systemd condition prevents its
D-Bus activation in Labwc, where a second agent would prevent DMS from
registering.

The installed production target uses greetd, DMS Greeter, Fedora PAM, and
Labwc. GDM and GNOME Initial Setup are not part of the installer-only target;
Anaconda creates the real first user and the standard Kickstart requests the
post-install reboot. The first-boot finalizer masks any remaining Initial Setup
units, completes deferred local package work, removes any GNOME session
entry, and runs the production acceptance contract before releasing greetd.
The installer clears any stale completion marker and puts a file-existence gate
on greetd, Fedora's display-manager/GDM path, GNOME Initial Setup and the
per-user systemd manager. These gates remain closed if first-boot provisioning
fails; `Before=` ordering alone would allow a later login job to run after the
finalizer failed. Console gettys are gated separately by the pending marker.
The first-boot status service writes a clear wait message directly to tty1, so
the user sees setup status rather than a misleading terminal login prompt or a
blank screen.
The immutable staged production payload is copied to
`/usr/lib/greyward/installer/production` on the installed root filesystem;
only retry/status markers live under `/var/lib/greyward/installer`. This keeps
the payload visible after Fedora's automatic Btrfs layout mounts `/var`.
There is no temporary live account and no account-handoff service.

Baseline-aware installer stages import portable desktop/terminal preferences
from the selected runtime capture. First boot uses bundled RPMs, deploys captured
Flatpak app commits, and rejects packages below the captured version floors
before releasing login. It verifies the staged payload checksum and retains the
baseline provenance after setup. Retries are bounded to three starts per three
hours, with a persistent tty1/Plymouth status message and a retained diagnostic
status file. See
[`ISO_CREATION.md`](../../docs/architecture/ISO_CREATION.md) for capture scope,
build prerequisites and retry instructions. The ISO includes the RPM dependency
closure, Flatpak runtimes, DMS runtime RPM and pinned shell source cache. Only construction
needs internet; installed setup runs without networking. The offline Flatpak
transaction temporarily disables the Flathub remote to prevent metadata refresh
attempts, then restores it for future updates. DMS's upstream What's New
changelog is disabled in the staged production patch. A clean install with the
test VM's adapter disconnected is required before accepting any new ISO.

Auditd is enabled in production with a moderate GREYWARD policy. It records
identity/authentication and authorization changes, login records, audit-policy
changes, privileged `sudo`/`su`/`pkexec` execution, kernel module changes, and
DNF package execution. It deliberately does not enable all-user command or
network-connection syscall auditing, which would add substantial desktop noise.
The policy is immutable at runtime (`-e 2`), so a future policy change requires
a reboot, as with Fedora's standard finalized audit profiles.

The installed DMS Greeter receives only the SELinux permission needed to query
user-unit status metadata. Two broad root-directory watch probes remain
denied and are marked `dontaudit`; GREYWARD does not grant the greeter broad
filesystem access. The production provisioner also applies a narrow UWSM
Labwc plugin fix that creates the computed reload-drop-in directory before
writing it, preserving the upstream session flow while removing the startup
error.

`/etc/greyward-production-complete` is an installed-system acceptance marker,
not a provisioning-progress flag. The first-boot finalizer writes it only
after `/usr/local/libexec/greyward-production-acceptance --pre-marker` passes;
the pending stage and display-manager gate remain in place when provisioning
fails, allowing a systemd retry without exposing a partial desktop.

Labwc routes ordinary portals to GTK and screencast/screenshot to WLR. The
GNOME portal backend remains installed for a genuine GNOME fallback session
but is conditioned away from Labwc because Mutter's service channel is not
available there. Rygel Preferences is hidden through a canonical
desktop-entry override, preserving its package dependency without presenting
an upstream utility as a GREYWARD application.

The canonical lock screen is native DMS, selected by the user's 4 October
correction. DMS locks after ten idle minutes, blanks after fifteen, and coordinates
locking before suspend through logind. Keyboard requests use
`greyward-session-lock`, which confirms a secure native Wayland lock. The session
RPM owns the PAM service delegating to Fedora's existing system-auth stack.
Swaylock and the separate swayidle coordinator are no longer session defaults.

`/etc/greyward-production-complete` is an installed-system acceptance marker,
not a provisioning-progress flag. The account hand-off writes it atomically
only after `/usr/local/libexec/greyward-production-acceptance --pre-marker`
passes for the newly created account and the disposable live account has been
removed.

GTK/libadwaita applications receive the dark Adwaita preference. Haruna is
installed with network access disabled by default for local playback; a user
can explicitly enable its network permission later if online media features
are wanted. Brave receives no GREYWARD-specific permission broadening, and
the other applications use their standard Flatpak sandbox and desktop
portals. Default permission seeding uses
`environment/flatpak/seed-system-permissions.py`: existing global or application
overrides are preserved, and the two distributor defaults are seeded only
when no record exists. Reprovisioning does not reset reviewed user policy.

The Fedora Anaconda installer is co-branded by the GREYWARD branding RPM using
an automatically detected `/etc/anaconda/profile.d/greyward.conf` profile
based on Fedora's native profile and its supported GTK custom stylesheet
configuration. Fedora's native identity and installer behavior remain intact;
the canonical GREYWARD symbol is placed in Anaconda's product-logo slot and
the sidebar/navigation chrome uses a dark GREYWARD palette. A global dark GTK
theme or a fork of Anaconda is deliberately not forced.

The image stager requires a Security Center build manifest in addition to the
two RPMs. The manifest binds their filenames, hashes, NEVRAs, and source-tree
fingerprint; the production contract also verifies the package-owned provider,
D-Bus, Polkit, helper, and UI paths. This prevents a stable RPM release number
from allowing an older package payload to enter a new ISO unnoticed.

The production definition must not require the `example-user` account, a developer
password, passwordless sudo, SSH access, Hyper-V services, or developer tools.

The normal installed path uses encrypted Btrfs root. Boot rollback remains a
separate prototype and is not part of this directory.

Office packages and their acceptance/update boundaries are defined in
[GREYWARD Office integration](../../docs/software/OFFICE_INTEGRATION.md). Four
matched source-verified Office RPMs are required for future complete image stages.


Session 40 shares verified DMS upstream-layout selection between state migration
and pin seeding. GREYWARD package generations of v2.0.0 retain the native dms
layout; a new upstream line needs explicit review. The query is read-only,
selected-package verification remains mandatory, and existing user preferences
are retained. See live startup validation (private development evidence).
