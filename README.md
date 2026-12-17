<p align="center">
  <img src="branding/generated/raster/greyward-symbol-256.png" width="116" alt="GREYWARD symbol">
</p>

<h1 align="center">GREYWARD</h1>

<p align="center"><strong>See what your applications do. Decide what they can reach.</strong></p>

<p align="center">
  <img alt="Status" src="https://img.shields.io/badge/status-pre--release-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="Base" src="https://img.shields.io/badge/base-Fedora%2045-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="Desktop" src="https://img.shields.io/badge/desktop-GREYWARD-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="License" src="https://img.shields.io/badge/code-GPL--3.0-C9CCD1?style=flat-square&labelColor=24262A">
</p>

GREYWARD is an independent Linux distribution built on Fedora 45 for people who want to know what runs on their machine, what it can access and where it connects.

**Security Center** brings those questions together. Follow an outbound connection back to the application that made it, check what the process did and decide whether to block new connections while you investigate.

<p align="center">
  <a href="https://drive.proton.me/urls/VTQMS62K7G#uAR0SyiJuZwe"><img alt="Download GREYWARD 0.6.0 Cicada" src="https://img.shields.io/badge/Download-0.6.0%20Cicada-C9CCD1?style=for-the-badge&labelColor=24262A"></a>
</p>

<p align="center"><sub>Generation 2 · x86_64 offline installer · 5.53 GiB · Proton Drive</sub><br>
  <sub><a href="docs/patch-notes/0.6.0-cicada.md">SHA-256 and release notes</a> · <a href="#legacy-downloads">Legacy versions on SourceForge</a></sub></p>

<p align="center">
  <a href="#try-it-in-a-vm">Try it in a VM</a> ·
  <a href="#generation-2">Generation 2</a> ·
  <a href="docs/INDEX.md">Documentation</a> ·
  <a href="docs/architecture/ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/REPOSITORY_MAP.md">Source guide</a>
</p>

![Full GREYWARD 0.5.7 Sophon desktop with Terminal and Files open](docs/assets/gen2/terminal-files-full-2048x1152.webp)

## Why GREYWARD?

| When you… | GREYWARD lets you… |
| --- | --- |
| Try a tool you just downloaded | Run supported apps with a private home, a separate clipboard and networking disabled. |
| Notice an unfamiliar connection | Check the application, destination and firewall decision, then review the events leading up to it. |
| Plug in a USB drive | See whether it also advertises a keyboard or other functions before you allow it. |
| Join a call | Get notified when GREYWARD observes the camera or microphone start, and check ongoing activity in the panel. |
| Install updates | Apply compatible updates while held packages wait, then verify what changed after restart. |

### The everyday desktop

Browse files in **Strata**, scan a download from the file manager, or switch workspaces from the panel. **GREYWARD Office** includes Writer, Sheets, Slides and PDF. All four work offline and receive updates through a signed package channel. **MailCraft** handles email, **VLC** plays media and **Bazaar** lets you browse Flatpak apps.

### Protected sign-in and Administration

After authentication, GREYWARD checks that the protected session is ready before opening the desktop. If those checks time out, you return to the greeter and can retry.

Use `sudo` in the desktop terminal and GREYWARD hands the request to **Administration**. Review the command and authenticate there. The password prompt, privileged input and output stay in that workspace, with clipboard sharing turned off.

<details>
<summary>Watch the desktop and Administration walkthrough · Sophon 0.5.8</summary>

![Security Center and Administration in action](docs/assets/screenshots/0.5.8/greyward-desktop-overview.gif)

</details>

<details>
<summary>Office and mail projects</summary>

Office is powered by [WordCraft](https://github.com/storytold/wordcraft), [GridCraft](https://github.com/storytold/gridcraft), [PdfCraft](https://github.com/storytold/pdfcraft) and [DeckCraft](https://github.com/storytold/deckcraft). Mail is powered by [MailCraft](https://github.com/UCSLabs/mailcraft). GREYWARD integrates these upstream projects and retains their licenses and notices.

</details>

## Generation 2

In **[0.6.0 Cicada](docs/patch-notes/0.6.0-cicada.md)**, the panel, terminal and Security Center use the same checks to report protection status. If a sensor stops reporting, you can see which evidence is missing. Closing Security Center leaves the firewall, folder locks and other independent protections in place.

![How the desktop, shared assessments and independent security services fit together](docs/assets/gen2/greyward.svg)

### What if a document starts a shell?

Imagine a document viewer unexpectedly launches a command interpreter. The interpreter tries to write to a startup file and then reaches out to a server. GREYWARD can flag this sequence **even without a matching malware signature or a known bad IP address**.

Open **Security Center → Overview → Process incidents** to see which actions raised concern. When GREYWARD can link a connection to the same process, **Network Activity** shows the destination and the firewall’s decision.

![Network Activity showing live connections by application, destination, decision and review priority](docs/assets/gen2/network.webp)

**You decide how to respond.** A behavior score sets review priority. It cannot change firewall rules or terminate a process. For eligible incidents, you can scan the executable or approve a **15-minute block on new outbound connections**. You can undo the block early.

**Set your own rules.** Ordinary outbound connections are allowed by default. You can restrict an application, review incoming firewall access and manage DNS settings. With Feodo threat blocking enabled, OpenSnitch can deny connections to known malware command-and-control destinations using the exact IP address and port.

<details>
<summary>What a temporary block covers</summary>

![A verified process links a connection to a file check or a reversible 15-minute block on new outbound connections](docs/assets/gen2/connection.svg)

The network service rechecks the incident and executable before applying the rule. If the evidence is stale or the executable changed, the review stops. Check the scope before approving. A block can cover a single IP address and port or all new outbound connections from that executable path for your account. Other instances may be affected. Existing connections may stay open.

[Behavioral intelligence](docs/security-center/BEHAVIORAL_INTELLIGENCE.md) · [Outbound policy](docs/security-context/OPENSNITCH.md)

</details>

### Choose what an application can access

**Application Guard** lets you launch a supported native application, script or Type-2 AppImage with a private home directory, display and clipboard. Networking is off, and the environment expires after an hour. If GREYWARD cannot establish isolation, it refuses the launch. For Flatpak apps, you can inspect their permissions in **Applications**.

**Protected Data** keeps selected folders locked after you sign in. Use it for documents you only need occasionally, such as a client archive. GREYWARD checks that SELinux is enforcing the lock. Unlocking requires fresh approval.

![Choose a folder, review the scope and verify that SELinux enforces the lock. Unlocking requires fresh approval.](docs/assets/gen2/folder.svg)

A lock restricts future access. Existing copies and memory mappings remain outside its reach. Once you unlock a folder, ordinary apps running as your user may be able to read it.

### Files, devices and privacy

- **New files.** ClamAV scans eligible new files in Downloads, on the desktop and on approved, mounted USB drives in the background. Files may be available before scanning finishes. Check the result before opening anything unfamiliar.
- **Detections.** Quarantine a file or restore a quarantined copy. For eligible false positives, an administrator can approve an exception for that specific file and detection signature. It expires on reboot or after 24 hours, whichever comes first.
- **USB devices.** Review the functions a device advertises. Choose **Allow once** for the current attachment or **Always allow** to save a rule for an eligible device.
- **Privacy.** Camera and microphone start notifications are on by default. Before sharing a supported image or PDF, you can remove image or document metadata from a copy and keep the original.

[File security](docs/security-center/FILE_SECURITY.md) · [Device approval](docs/security-center/USB_APPROVAL.md) · [Privacy indicators](docs/security-context/LIVE_PRIVACY_CAPSULE.md)

### Updates and recovery

Security Center separates ready updates from compatibility holds. Before scheduling an offline system update, it checks package signatures and the recovery point. After restart, it checks the transaction history so you can see what actually changed. Firmware has its own review and approval step.

Use local recovery points for system changes and encrypted Restic backups for personal files. Keep a backup on separate storage so you can recover your files if the disk fails.

![Full GREYWARD desktop with the Updates page and the Security Center panel showing recent USB activity](docs/assets/gen2/updates-panel-full-2048x1152.webp)

### Under the hood

Security Center runs without root privileges. GREYWARD evaluates process behavior and network evidence locally. Each privileged service checks authorization again before changing its policy. A saved observation can explain a decision, but it cannot approve one.

| Component | Role |
| --- | --- |
| Labwc, DankMaterialShell and UWSM | Wayland session, panel controls and desktop integration |
| Tauri, Rust and D-Bus | Security Center, shared assessments and communication with local services |
| OpenSnitch, firewalld and systemd-resolved | Application connections, firewall zones and DNS policy |
| SELinux, Landlock and seccomp | Access controls and restrictions on supported isolated launches |
| ClamAV and USBGuard | File scanning and USB device authorization |
| DNF5, Flatpak, Btrfs and Restic | Package updates, system recovery points and encrypted backups |

[Threat model](docs/security/THREAT_MODEL.md) · [Privilege model](docs/security/privilege-model.md) · [Security Center guide](docs/security-center/README.md)

## Try it in a VM

[Download the 0.6.0 Cicada ISO and checksum from Proton Drive](https://drive.proton.me/urls/VTQMS62K7G#uAR0SyiJuZwe). You can install offline. Connect afterward to refresh antivirus definitions and threat feeds.

**Tested configuration** · QEMU/KVM · x86_64 UEFI · 6 virtual CPUs · 4.5 GiB RAM · 40 GiB blank disk. Minimum requirements are unconfirmed.

1. Verify the ISO before booting. Run the command for your platform and compare the result with the SHA-256 below.

   **Linux**
   ```sh
   sha256sum GREYWARD-0.6.0-cicada-x86_64.iso
   ```

   **Windows PowerShell**
   ```powershell
   Get-FileHash .\GREYWARD-0.6.0-cicada-x86_64.iso -Algorithm SHA256
   ```

   **Expected SHA-256**
   ```text
   c0e3b341bf828ba6da120e3e9bba4eb591d8efe586a0b7c7fd2a92a7b2ccefd7
   ```

2. Attach the ISO to a VM with an empty virtual disk or write it to USB using Fedora Media Writer's custom image option. Boot and run the media check.
3. Install on an empty target disk. **Automatic partitioning erases the selected disk.** Confirm your keyboard layout before choosing a LUKS passphrase.
4. Remove the installation media, reboot, unlock the disk and let first-boot provisioning finish before signing in.

**First things to try** · Open Security Center and inspect a connection under **Network Activity**. Scan a file from Strata and check the result in its properties. Review **Updates** to see which sources are ready.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/luks-unlock.gif" width="560" alt="GREYWARD encrypted disk unlock">
</p>

## Legacy downloads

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

**Cicada is a prerelease.** An encrypted offline installation in QEMU/KVM reached the protected desktop with SELinux enforcing. All eight runtime security domain checks passed. In a separate test, a stalled sign-in returned to the greeter and a second attempt succeeded without rebooting.

GREYWARD has not undergone an independent security audit. Screen sharing is restricted in the protected session. Application isolation is opt-in for supported launches, and managed DNS cannot cover every encrypted resolver. Secure Boot through sign-in, physical hardware and in-place upgrades need further testing on this image.

[Release validation](docs/patch-notes/0.6.0-cicada.md#validation-and-limits) · [Hardware testing guide](docs/contributing/HARDWARE_TESTING.md) · [Threat model](docs/security/THREAT_MODEL.md)

## Open development

GREYWARD is an independent, single-maintainer project. AI coding agents wrote most of the code. The source, [design decisions](docs/security-center/PROTECTION_ARCHITECTURE.md) and [validation records](docs/security-center/PROTECTION_VALIDATION.md) are public for review.

Independent security reviews, hardware reports and reproducible bug reports are especially welcome. For hardware feedback, include the GREYWARD version, device model and steps that led to the result.

[Contribute](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md) · [Documentation](docs/INDEX.md) · [Testing](docs/contributing/TESTING.md) · [Repository map](docs/REPOSITORY_MAP.md) · [Security Center guide](docs/security-center/README.md)

## Licensing

GREYWARD-authored source code and documentation are licensed under [GPL-3.0-only](LICENSE), except where explicitly stated otherwise. Third-party software and assets retain their respective licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The GREYWARD and MANTIS SYSTEMS names, logos, visual identity and designated branding assets are not licensed for general reuse under GPL solely because they are stored in this repository. See [LICENSING.md](LICENSING.md).
