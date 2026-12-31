<p align="center">
  <img src="branding/generated/raster/greyward-symbol-256.png" width="116" alt="GREYWARD symbol">
</p>

<h1 align="center">GREYWARD</h1>

<p align="center"><strong>A security-focused Linux desktop for everyday work.</strong></p>

<p align="center">
  <img alt="Status" src="https://img.shields.io/badge/status-pre--release-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="Base" src="https://img.shields.io/badge/base-Fedora%2045-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="Desktop" src="https://img.shields.io/badge/desktop-GREYWARD-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="License" src="https://img.shields.io/badge/code-GPL--3.0-C9CCD1?style=flat-square&labelColor=24262A">
</p>

GREYWARD is an independent Linux distribution built on Fedora 45. It brings application isolation, per-application network controls and protected administration to a Wayland desktop designed for daily use.

**GREYWARD Security Center** brings an application’s permissions and observed behavior together. You can trace network connections back to the processes that made them, review related file detections and restrict access from the same interface.

**[GREYWARD 0.7.0 Auberon](docs/patch-notes/0.7.0-auberon.md)** brings a darker taskbar, a redesigned terminal and a shared graphite theme across the Office suite. If an update is already waiting for a restart, you can now check for newer packages before rebooting.

<p align="center">
  <a href="https://drive.proton.me/urls/VTQMS62K7G#uAR0SyiJuZwe"><img alt="Download GREYWARD 0.7.0 Auberon" src="https://img.shields.io/badge/Download-0.7.0%20Auberon-C9CCD1?style=for-the-badge&labelColor=24262A"></a>
</p>

<p align="center"><sub>Proton Drive folder · 0.7.0 Auberon · x86_64 offline installer · 4.75 GiB</sub><br>
  <sub><a href="#verify-the-iso">SHA-256</a> · <a href="#project-status">Installation tests</a> · <a href="#legacy-downloads">Legacy versions on SourceForge</a></sub></p>

<p align="center">
  <a href="#try-it-in-a-vm">Try it in a VM</a> ·
  <a href="#generation-2">Generation 2</a> ·
  <a href="docs/INDEX.md">Documentation</a> ·
  <a href="docs/architecture/ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/REPOSITORY_MAP.md">Source guide</a>
</p>

![GREYWARD Writer editing a handbook beside the desktop appearance settings](docs/assets/gen2/writer-settings.png)

## The GREYWARD desktop

The desktop pairs **Labwc** with **DankMaterialShell**. The bottom bar keeps the clock, workspaces and security controls where you expect them. Camera and microphone notifications are on by default.

A security card that needs a decision stays open until you dismiss it or the event clears. You can review a suspicious process or confirm a file action from the card. Dismissing an alert leaves the event in Security History and grants no permission.

In **Strata Files**, right-click a personal folder and choose **Lock with GREYWARD**. Double-click a locked folder to authenticate and reopen it. Each new account starts with a private `~/Protected Folder`. You decide when to lock it.

Strata also shows scan results in file properties and can save a copy of a supported image or PDF with metadata removed.

**GREYWARD Office** includes Writer, Sheets, Slides and PDF. All four work offline and receive updates through a [signed package channel](https://github.com/MANTIS-devlab/GREYWARD-office-updates). The desktop also ships with Brave, MailCraft and VLC, with additional Flatpak applications available through Bazaar.

![Terminal showing protection status beside Strata Files with a file preview](docs/assets/gen2/terminal-files.png)

<sub>The terminal shows 0.5.7 Sophon on the development workstation. The installer below is 0.7.0 Auberon.</sub>

### Protected Administration

At sign-in, GREYWARD verifies that the protected session is ready before opening the desktop.

The terminal routes `sudo` requests to **Administration**, a separate workspace for reviewing commands and authenticating. Privileged input and output stay there. Clipboard sharing with the regular desktop is disabled.

<details>
<summary>Watch the desktop and Administration walkthrough · Sophon 0.5.8</summary>

![Security Center and Administration in action](docs/assets/screenshots/0.5.8/greyward-desktop-overview.gif)

</details>

<details>
<summary>Office and mail credits</summary>

Office is powered by [WordCraft](https://github.com/storytold/wordcraft), [GridCraft](https://github.com/storytold/gridcraft), [PdfCraft](https://github.com/storytold/pdfcraft) and [DeckCraft](https://github.com/storytold/deckcraft). Mail is powered by [MailCraft](https://github.com/UCSLabs/mailcraft). GREYWARD integrates these upstream projects and retains their licenses and notices.

</details>

## Generation 2

The panel, terminal and Security Center draw on the same evidence. If a service stops reporting or its data expires, GREYWARD shows the gap in coverage.

Each protection service enforces its own policy. Closing Security Center leaves the firewall active and protected folders locked.

![How the desktop, shared assessments and independent security services fit together](docs/assets/gen2/greyward.svg)

### Network activity and behavioral detection

**Network Activity** shows live and recent connections by application, destination, protocol and firewall decision. GREYWARD links a connection to a process incident only when it can verify the match.

Local behavioral analysis looks for suspicious patterns in how programs start, which startup files they try to modify and where they connect. It can flag activity without a known malware signature or a match on an IP blocklist.

![Network Activity showing live connections by application, destination, decision and review priority](docs/assets/gen2/network-activity.png)

**Incident review** explains why GREYWARD flagged a process. **Mark as reviewed** clears that alert from the taskbar for the current session. A new incident can still trigger an alert. For eligible incidents, you can scan the executable or approve a **15-minute block** on new outbound connections. You can lift the block at any time.

When a connection is blocked, the notification identifies the application and destination. You can keep the block or review an eligible exception for that destination and port. The exception requires administrator approval and expires after 15 minutes. [How blocked ports are handled](docs/security-context/OPENSNITCH.md#reviewing-blocked-ports)

Ordinary outbound traffic is allowed by default. Security Center provides per-application rules, incoming firewall controls and DNS settings. Optional **Feodo Tracker** integration blocks connections to known malware command-and-control servers by matching both IP address and port.

<details>
<summary>Incident review and temporary blocking</summary>

![A verified process links a connection to a file check or a reversible 15-minute block on new outbound connections](docs/assets/gen2/connection.svg)

A behavioral score sets review priority. It cannot terminate a process or change a firewall rule. The network service rechecks the evidence before applying a block. Depending on the evidence, the rule can cover one destination and port or all new outbound connections from the executable path for your account. Existing connections may stay open.

[Behavioral intelligence](docs/security-center/BEHAVIORAL_INTELLIGENCE.md) · [Outbound policy](docs/security-context/OPENSNITCH.md)

</details>

### Application isolation and protected data

**Application Guard** can run supported native applications, scripts and Type-2 AppImages in a temporary environment with a private home directory, display and clipboard. The environment has no network access and expires after an hour. GREYWARD refuses the launch if it cannot establish isolation.

**Protected Data** keeps selected folders locked even after you unlock the encrypted disk and sign in. GREYWARD verifies the lock through SELinux and requires fresh authorization to unlock it.

![Choose a folder, review the scope and verify that SELinux enforces the lock. Unlocking requires fresh approval.](docs/assets/gen2/folder.svg)

A folder lock restricts future access. It cannot revoke existing copies or memory mappings. Once unlocked, files are subject to the usual account permissions.

### Files and devices

**ClamAV** runs background scans on eligible new files in Downloads, on the desktop and on approved USB drives. Security Center supports quarantine, restoration and temporary exceptions for false positives. Each exception is tied to a specific file and detection signature.

**USB authorization** shows the functions each device advertises before approval. Access can be limited to a single connection or saved as a rule for an eligible device.

**Privacy & data** shows which system features make external requests and why. You can choose a city for weather without sharing your location. [Privacy controls](docs/security-center/PRIVACY.md#system-connections)

[File security](docs/security-center/FILE_SECURITY.md) · [Device approval](docs/security-center/USB_APPROVAL.md) · [Privacy indicators](docs/security-context/LIVE_PRIVACY_CAPSULE.md)

### Updates and recovery

Security Center manages system and Flatpak updates together. Packages held for compatibility are listed separately so other eligible updates can proceed. Firmware has its own review and approval step.

GREYWARD checks package signatures and the local recovery point before scheduling an offline update. After restart, it checks the transaction history to confirm what changed. For personal files, Security Center supports encrypted backups to separate storage with Restic.

If you postpone a restart, choose **Check for newer updates** to revisit the prepared update. After you confirm and the repository check succeeds, review the refreshed list and choose **Update all** to prepare the next restart.

### Architecture

Security Center runs without root privileges. Its Rust backend evaluates local observations, while individual system services authorize and enforce changes. A cached assessment cannot grant permission to act.

[System architecture](docs/architecture/ARCHITECTURE.md) · [Generation 2 design](docs/security-center/PROTECTION_ARCHITECTURE.md) · [Threat model](docs/security/THREAT_MODEL.md) · [Privilege model](docs/security/privilege-model.md)

## Try it in a VM

[Open Proton Drive](https://drive.proton.me/urls/VTQMS62K7G#uAR0SyiJuZwe) and look for `GREYWARD-0.7.0-Auberon-x86_64.iso`. Use the [matching checksum](docs/patch-notes/GREYWARD-0.7.0-Auberon-x86_64.iso.sha256) to verify your download.

**[VM display differences](docs/patch-notes/0.7.0-auberon.md#appearance-in-virtual-machines)** · On Hyper-V, some translucent surfaces appear solid.

**Tested VM configuration** · QEMU/KVM · UEFI · 2 vCPUs · 3,520 MiB RAM · 24 GiB blank disk

### Verify the ISO

Before booting, check that your download matches the SHA-256 of the tested **0.7.0 Auberon** image.

```text
9654777f6289ac2b07c929b7528c1f50f70dc8a09b69f1cdf238b077ab9736b9
```

<details>
<summary>Show verification commands for Linux and Windows</summary>

**Linux**

```sh
sha256sum GREYWARD-0.7.0-Auberon-x86_64.iso
```

**Windows PowerShell**

```powershell
Get-FileHash .\GREYWARD-0.7.0-Auberon-x86_64.iso -Algorithm SHA256
```

</details>

### Install GREYWARD

1. Attach the ISO to a UEFI virtual machine with a blank disk and run the media check.
2. Leave **Private** selected for personal use. Choose **Managed** if your organization uses GREYWARD CORE. Pairing opens at first sign-in and can be deferred.
3. Confirm the keyboard layout before setting the LUKS passphrase. **Automatic partitioning erases the selected disk.**
4. Remove the ISO after installation, restart and unlock the disk. Let first boot finish before signing in.
5. Connect to the internet to refresh antivirus definitions and threat feeds.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/luks-unlock.gif" width="560" alt="GREYWARD encrypted disk unlock">
</p>

## Legacy downloads

[Earlier Cicada installers](https://drive.proton.me/urls/VTQMS62K7G#uAR0SyiJuZwe) · [0.6.3 notes](docs/patch-notes/0.6.3-cicada.md) · [0.6.2 notes](docs/patch-notes/0.6.2-cicada.md) · [0.6.0 notes](docs/patch-notes/0.6.0-cicada.md)

<details>
<summary>Previous GREYWARD releases on SourceForge</summary>

| Series | SourceForge release folders |
| --- | --- |
| Sophon | [0.5.8](https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/) · [0.5.7](https://sourceforge.net/projects/greyward/files/v0.5.7-sophon/) · [0.5.6](https://sourceforge.net/projects/greyward/files/v0.5.6-sophon/) · [0.5.5](https://sourceforge.net/projects/greyward/files/v0.5.5-sophon/) · [0.5.4](https://sourceforge.net/projects/greyward/files/v0.5.4-sophon/) · [0.5.3](https://sourceforge.net/projects/greyward/files/v0.5.3-sophon/) · [0.5.2](https://sourceforge.net/projects/greyward/files/v0.5.2-sophon/) |
| DMS 2 | [0.5.0 RC3](https://sourceforge.net/projects/greyward/files/v0.5.0-dms2-rc3/) |
| Earlier builds | [0.4.5](https://sourceforge.net/projects/greyward/files/v0.4.5/) · [0.3.8](https://sourceforge.net/projects/greyward/files/v0.3.8/) · [0.3.5](https://sourceforge.net/projects/greyward/files/v0.3.5/) · [0.2.0](https://sourceforge.net/projects/greyward/files/v0.2.0/) · [0.1.0-alpha.1](https://sourceforge.net/projects/greyward/files/v0.1.0-alpha.1/) |

[Browse the full archive](https://sourceforge.net/projects/greyward/files/) · [Release notes](docs/patch-notes/README.md)

</details>

## Project status

**GREYWARD 0.7.0 Auberon is a prerelease.** We verified an encrypted offline installation, cold boot and sign-in in a Private UEFI virtual machine. Both installer choices and their offline package sets were checked. Full Managed installation, live CORE enrollment, online updates, Secure Boot and physical hardware still need end-to-end testing on this build.

Application isolation is opt-in. Screen sharing is restricted in the protected session, and managed DNS cannot cover every encrypted resolver. GREYWARD has not undergone an independent security audit.

[0.7.0 release notes](docs/patch-notes/0.7.0-auberon.md) · [Production manifest](environment/production/manifest.json) · [Hardware testing guide](docs/contributing/HARDWARE_TESTING.md) · [Threat model](docs/security/THREAT_MODEL.md)

## Contributing

GREYWARD is a single-maintainer project developed in the open. AI coding agents wrote most of the code. The [repository map](docs/REPOSITORY_MAP.md) links each component to its implementation and tests. The [validation records](docs/security-center/PROTECTION_VALIDATION.md) document what has been tested and where coverage is incomplete.

Independent security reviews, hardware compatibility reports and reproducible bug reports are especially welcome.

[Contribute](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md) · [Documentation](docs/INDEX.md) · [Testing](docs/contributing/TESTING.md) · [Security Center guide](docs/security-center/README.md)

## Licensing

GREYWARD-authored source code and documentation are licensed under [GPL-3.0-only](LICENSE), except where explicitly stated otherwise. Third-party software and assets retain their respective licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The GREYWARD and MANTIS SYSTEMS names, logos, visual identity and designated branding assets are not licensed for general reuse under GPL solely because they are stored in this repository. See [LICENSING.md](LICENSING.md).
