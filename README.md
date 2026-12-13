<p align="center">
  <img src="branding/generated/raster/greyward-symbol-256.png" width="116" alt="GREYWARD symbol">
</p>

<h1 align="center">GREYWARD</h1>

<p align="center">
  <strong>A Fedora desktop that shows what your apps can reach and gives you control over what they can do.</strong>
</p>

<p align="center">
  <img alt="Status" src="https://img.shields.io/badge/status-pre--release-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="Base" src="https://img.shields.io/badge/base-Fedora%2045-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="Desktop" src="https://img.shields.io/badge/desktop-GREYWARD-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="License" src="https://img.shields.io/badge/code-GPL--3.0-C9CCD1?style=flat-square&labelColor=24262A">
</p>

<p align="center">
  <sub>Fedora 45 · Labwc · DankMaterialShell · Tauri 2 · Rust · Python · SELinux</sub>
</p>

<p align="center">
  <a href="https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso/download">
    <img alt="Download GREYWARD 0.5.8 Sophon" src="https://img.shields.io/badge/Download-0.5.8%20Sophon-C9CCD1?style=for-the-badge&labelColor=24262A">
  </a>
</p>

<p align="center">
<sub><strong>Sophon · 0.5.8 prerelease</strong> · x86_64 offline installer · <a href="#install-sophon">Installation &amp; checksum</a> · <a href="docs/patch-notes/0.5.8-sophon.md">Release notes &amp; source</a></sub>
</p>

<p align="center">
  <a href="#install-sophon">Install</a>
  · <a href="HARDWARE_TESTING.md">Hardware testing</a>
  · <a href="ARCHITECTURE.md">Architecture</a>
  · <a href="CONTRIBUTING.md">Contribute</a>
</p>

<p align="center">
  <a href="#why-greyward">Why GREYWARD?</a>
  · <a href="#what-makes-it-different">Features</a>
  · <a href="#architecture-at-a-glance">Architecture</a>
  · <a href="#application-guard">Application Guard</a>
  · <a href="#protected-data">Protected Data</a>
  · <a href="#security-center">Security Center</a>
  · <a href="#a-desktop-of-its-own">Desktop</a>
  · <a href="#office-powered-by-artcraft">Office</a>
  · <a href="#current-state-and-limitations">Limits</a>
</p>

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/network-activity-featured.png" width="1200" alt="GREYWARD desktop with Security Center Network Activity and Strata Files">
</p>

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/desktop.png" width="960" alt="GREYWARD Sophon desktop with Strata Files on Fedora 45">
</p>

<p align="center">
  <img src="docs/assets/readme/section-divider.svg" width="860" alt="GREYWARD section divider">
</p>

**GREYWARD** is a Fedora-based Linux distribution for people who want to understand and control their desktop without spending the day piecing together logs and configuration files.

Open **Security Center** to see which app tried to connect, why a check needs attention or when a scan last completed. Mark a folder as sensitive and SELinux can enforce its boundary even after you close the window. When you need a root shell, the desktop gives you a separate place to review the request and do the work.

# Why GREYWARD?

Two programs running under your account can often read the same files. A firewall can be running while applications are free to make outbound connections. An antivirus database can be current even if nobody has scanned the file you just downloaded.

These distinctions matter when you have a decision to make. GREYWARD brings the policy, the evidence and the next action together, while leaving the underlying Linux tools available for inspection.

**Sophon is a prerelease.** It is designed for hands-on testing and has not had an independent security audit. See [what is covered](#current-state-and-limitations) before trusting it with sensitive work.

# What makes it different?

| When you want to… | Where to start |
| --- | --- |
| Check a connection you didn't expect | **Network Activity** shows observed destinations and decisions. Inspect a minute or narrow the list by app. |
| Put a folder behind an extra boundary | **Protected Data** registers selected resources and shows the scope of protection. |
| Inspect an app before running it | **Applications** brings together identity, effective Flatpak permissions and supported managed launches. |
| Share a file with less identifying information | **Files & scans** can create a separate copy with selected metadata removed. |
| Install updates | **Updates** separates everyday software maintenance from device-specific firmware approval. |
| Work as root | **Administration** opens a dedicated terminal after review and authentication. |

# Architecture at a glance

GREYWARD builds on Fedora and separates **presentation, evidence, privileged decisions and kernel enforcement**.

<p align="center">
  <img src="docs/assets/readme/greyward-system-overview.svg" width="520" alt="GREYWARD system overview diagram">
</p>

Security Center runs as the logged-in user. Its Tauri interface and Security Context request specific operations through privileged services. Each service checks the caller and the request. The relevant provider or kernel policy enforces each decision.

The kernel, loaded policy, broker, protected authentication/display components and package inputs remain trusted. A compromised provider can undermine the protection or evidence it owns. See the [architecture](ARCHITECTURE.md) and [privilege model](docs/security/privilege-model.md) for the detailed boundaries.

# Application Guard

Open **Applications** to see how GREYWARD identified a program, what permissions it has and which actions are available. For an unfamiliar program, **Run isolated** offers a temporary home and a separate display for supported launches.

For supported managed launches, a privileged broker checks the live requester against root-owned policy. The native runner combines namespaces, Landlock and seccomp. Selected script, AppImage and file-opening workflows reuse that runner.

**Managed confinement does not automatically cover every normally launched native program.** Flatpaks retain their upstream sandbox, manifest and override permissions. Generic reviewed access for arbitrary applications, interpreters and Flatpaks remains unavailable.

# Protected Data

Protected Data adds a mandatory SELinux boundary around **explicitly registered resources** in an enrolled session.

<p align="center">
  <img src="docs/assets/readme/protected-data-boundary.svg" width="700" alt="GREYWARD Protected Data boundary diagram">
</p>

SELinux denies unauthorized access independently of Security Center. Only the resources you register are in scope.

A supported exception must identify the executable generation, resource, operation and workload. Historical denials, application-supplied names or forwarded portal identifiers cannot establish authorization by themselves.

A narrow, read-only, non-exporting key-inspection workflow has been tested. It does **not** provide general SSH authentication, GPG signing, IDE key access or protected-document editing. Arbitrary denied file operations cannot be paused and resumed through a permission dialog.

Disk encryption protects data at rest. Protected Data controls access after login. Revocation cannot recover data already read or copied.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/protected-data.png" width="960" alt="Protected Data on a clean installation, with session protection active and no folders registered yet">
</p>

# Protected authentication and Administration

In an enrolled session, a request to use `sudo` from an ordinary terminal is handed to **Administration**. Review the request and authenticate in the protected workspace. Inside, you can use familiar shell commands and open a root shell.

A startup check now verifies the D-Bus helper used for protected sign-in against the installed Fedora packages. It can finish an interrupted helper update before the greeter starts.

The authentication cache lasts two minutes and belongs to that terminal. **An existing root shell stays privileged until you exit it.** Elevated commands can read protected data and change system policy, so close the shell when you finish.

# Security Center

<details>
<summary>Watch an Overview and Administration session</summary>

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/greyward-desktop-overview.gif" width="1200" alt="GREYWARD Security Center Overview alongside the protected Administration terminal">
</p>

</details>

Start with **Overview**. The segments around the GREYWARD emblem correspond to the checks alongside it. Hover a segment or focus a row to connect the two. The first item that needs action takes priority. Press **Ctrl+K** to jump to a page in English or French.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/overview.png" width="960" alt="Security Center reporting active session protection and incomplete system evidence in the offline test VM">
  <br><sub>On an offline first boot, the session can be protected while the overall assessment is still incomplete. Security Center shows both.</sub>
</p>

### Follow a connection

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/network-activity-featured.png" width="1200" alt="GREYWARD desktop with Security Center Network Activity and Strata Files">
</p>


The 30-minute view groups observations by minute. Use the arrow keys to inspect an interval, pause the display to keep a connection in view or switch to history. Allowed, blocked and unrecorded decisions stay distinct. A gap means the evidence is missing.

**Network security** separates OpenSnitch’s application rules from firewalld’s zones. It shows the configured default, how many custom rules exist and whether the engine has loaded the current policy. An active engine with a default of Allow can still permit a new outbound connection.

### Before sharing a file

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/file-scan-jobs.png" width="1200" alt="GREYWARD Files showing completed scan jobs for screenshots">
</p>


Scan a download with ClamAV, inspect its provenance or use Safe Open where supported. For a PDF, the metadata tool rewrites a separate copy and checks that document Info and XMP are absent. It refuses signed and encrypted PDFs. Supported single-frame images are rewritten with orientation and transparency preserved.

**Metadata removal is not redaction.** Check visible content, annotations and attachments yourself before sharing.

### Keeping the system current

Review DNF and Flatpak updates in one place. Firmware has a separate review showing the device, versions and any power or restart requirements. **Update All and the automatic timer leave firmware alone.** A firmware review expires after five minutes. A different device or release needs a fresh review.

Security Center also covers USBGuard decisions, observed camera and microphone activity, Btrfs recovery points and Restic personal backups.

### Evidence before reassurance

Status reflects the scope and freshness of available evidence. Unknown, unavailable and degraded states remain distinct from an active protection. Acknowledging a finding does not activate a missing control.

<p align="center">
  <img src="docs/assets/readme/evidence-not-reassurance.svg" width="860" alt="GREYWARD evidence before reassurance">
</p>

Security History distinguishes local timeline entries from evidence collected through the privileged journal service. The timeline is useful for tracing events. It is not a tamper-proof audit log.

# Security gets interesting when systems interact

A VPN can change which DNS resolvers a desktop needs. GREYWARD tracks those changes through NetworkManager and reconciles the observed resolver state with DNS policy. A connected tunnel alone cannot prove that traffic stays inside it during a failure.

A scan result belongs to a specific observation. Updating ClamAV signatures does not retroactively scan yesterday’s downloads.

# A desktop of its own

Labwc provides the Wayland compositor, UWSM manages the session and an adapted DankMaterialShell provides the panel, settings and wallpaper. PCManFM-Qt handles desktop icons.

**GREYWARD Files** is built on Strata 1.3.1 with the Rune interface. The GREYWARD icon set and window controls carry through to file browsing. Properties shows scan information from Security Context, and supported previews run in isolation.

**VLC** is the default video player. Double-click a video in Files to open the familiar VLC window. GREYWARD gives VLC its own Xwayland display for compatibility with the Qt interface. Codec support depends on the installed packages. The offline image includes a placeholder for OpenH264. See [video playback](docs/patch-notes/0.5.8-sophon.md#video-playback) for H.264 support.

**Mail** opens [MailCraft](https://github.com/UCSLabs/mailcraft). The offline installer includes a signed package and signed repository metadata. The local repository stays at the bundled version until a newer signed generation is supplied. [How Mail updates work](docs/experiments/mailcraft.md).

<details>
<summary>See VLC playing a WebM video opened from Files</summary>

![VLC playing the local test sequence with Strata’s video preview behind it](docs/assets/screenshots/0.5.8/playback.png)

</details>

# Office, powered by ArtCraft

The four launchers open independent desktop applications built on **ArtCraft’s open-source work**.

| In GREYWARD | Upstream project | Everyday work |
| --- | --- | --- |
| **Writer** | [WordCraft](https://github.com/storytold/wordcraft) | Documents, text formatting and tables. |
| **Sheets** | [GridCraft](https://github.com/storytold/gridcraft) | Spreadsheets, formulas and CSV data. |
| **PDF** | [PdfCraft](https://github.com/storytold/pdfcraft) | Reading, annotations, forms and page editing. |
| **Slides** | [DeckCraft](https://github.com/storytold/deckcraft) | Presentations and slide shows. |

ArtCraft and its contributors build the applications and document engines. GREYWARD packages them for Fedora and integrates the names, icons, dark palette, MIME types and file associations. These downstream builds retain the upstream licenses and notices. Thank you to the people behind all four projects.

<p align="center">
  <img src="docs/assets/screenshots/2026-10-25/writer.png" width="960" alt="GREYWARD Writer, based on WordCraft, displaying a two-page document with headings and a table">
</p>

Sophon includes the four applications from signed Office generation 41. Format support varies. Try a copy of a document you know well before relying on a round trip with another suite.

# Install Sophon

1. Download the [x86_64 ISO](https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso/download) and its [SHA-256 file](https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso.sha256/download) to the same folder.
2. Run the following in that folder on Linux. Check for `OK` before writing the USB stick.
   ```sh
   sha256sum -c GREYWARD-0.5.8-Sophon-x86_64.iso.sha256
   ```

   On Windows, use `Get-FileHash .\GREYWARD-0.5.8-Sophon-x86_64.iso -Algorithm SHA256` in PowerShell and compare the result with the [release notes](docs/patch-notes/0.5.8-sophon.md).
3. Write the image to a USB stick with Fedora Media Writer’s custom image option, or attach the ISO to a VM. Boot the installer and run the media check.
4. **Use an empty target disk. Automatic partitioning erases the selected disk.** Confirm the keyboard layout and try the keys you need before choosing a LUKS passphrase. Create your account in Anaconda.

5. Remove the installation media when prompted, reboot and unlock the disk. Leave the machine on while first boot provisions the desktop. Sign in at the GREYWARD greeter.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/luks-unlock.gif" width="560" alt="GREYWARD boot screen prompting for the LUKS disk passphrase">
</p>

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/sign-in.png" width="720" alt="GREYWARD Labwc sign-in on the installed system">
</p>

The installer includes the offline package set. For the tested configuration, checksums and corresponding sources see [0.5.8 release notes](docs/patch-notes/0.5.8-sophon.md).

# Security and usability are a trade-off

If an application cannot open a protected file, first check whether its workflow is supported. Launching the entire app as root gives it substantially more authority than opening one file. Report unexpected denials with a reproducible example and remove sensitive paths from your report.

# Current state and limitations

| Area | Scope |
| --- | --- |
| Application access | Ordinary native apps can still share your Unix identity. General-purpose “allow once” access to arbitrary protected documents is unavailable. |
| Network and devices | Outbound policy depends on the configured default and rules. Test VPN failover, DNS behavior and physical peripherals on your own hardware. |
| Screen sharing | The protected desktop restricts portal capture. Do not rely on ordinary screen sharing in this session. |
| Recovery | Snapshots share the system disk. Keep separate backups and test a restore. |
| Hardware | Secure Boot, TPM behavior, suspend and external displays depend on the machine. See [hardware testing](HARDWARE_TESTING.md). |

The [threat model](THREAT_MODEL.md) explains the trust assumptions. [Testing](TESTING.md) covers reproducible checks and the [release notes](docs/patch-notes/0.5.8-sophon.md) distinguish image testing from reference-machine results.

# Open development

GREYWARD is an independent, one-person project developed in the open. Simpler upstream mechanisms and contributions that remove unnecessary complexity are welcome.

# Contribute

Useful contributions include reproducible compatibility reports, hardware tests, architecture and security review, accessibility improvements and focused fixes. Fedora, SELinux, Wayland, Rust, Python and packaging experience are especially valuable.

See [CONTRIBUTING.md](CONTRIBUTING.md) to get involved. Follow [SECURITY.md](SECURITY.md) for vulnerability reports.

# AI disclosure

Most of GREYWARD's code has been written with **AI coding agents**. The maintainer is not a professional software developer or security researcher. Implementation and testing do not replace experienced human review or an independent security audit.

Contributions that improve correctness, simplicity, compatibility and security are especially welcome.

# Repository and technical references

Start with the [documentation index](docs/INDEX.md) and [repository map](docs/REPOSITORY_MAP.md). Installed-system definitions live in `environment/production/`, Security Center and Context in `security-center/`, RPM definitions in `packaging/`, and visual sources in `branding/`.

See [TESTING.md](TESTING.md) and the [Security Center guide](security-center/README.md) for validation commands. [Hardware testing](HARDWARE_TESTING.md), the [architecture](ARCHITECTURE.md) and [privilege model](docs/security/privilege-model.md) describe the corresponding scope and evidence.

# Licensing

GREYWARD-authored **source code and documentation** are licensed under [`GPL-3.0-only`](LICENSE), except where explicitly stated otherwise.

Third-party software and assets retain their respective licenses. See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

The **GREYWARD and MANTIS SYSTEMS names, logos, visual identity and designated branding assets are not licensed for general reuse under GPL solely because they are stored in this repository**.

See [`LICENSING.md`](LICENSING.md) for branding and naming terms.

---

<p align="center">
  <sub>Stronger defaults · Enforceable boundaries · Visible evidence · Distinct desktop · Open to challenge</sub>
</p>
