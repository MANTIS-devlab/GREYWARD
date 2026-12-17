<p align="center">
  <img src="branding/generated/raster/greyward-symbol-256.png" width="116" alt="GREYWARD symbol">
</p>

<h1 align="center">GREYWARD</h1>

<p align="center"><strong>A Fedora-based Linux distribution with security built into the desktop.</strong></p>

<p align="center">
  <img alt="Status" src="https://img.shields.io/badge/status-pre--release-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="Base" src="https://img.shields.io/badge/base-Fedora%2045-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="Desktop" src="https://img.shields.io/badge/desktop-GREYWARD-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="License" src="https://img.shields.io/badge/code-GPL--3.0-C9CCD1?style=flat-square&labelColor=24262A">
</p>

GREYWARD is an independent operating system for Linux enthusiasts and professionals who want a daily driver with more control over their applications, data and devices. It combines Fedora 45, a custom Wayland desktop and a suite of everyday applications in one installable system.

The project brings security decisions into the places you already work. The file manager handles scans, the desktop panel shows device activity, and **Security Center** brings permissions, network controls, updates and recovery into one view.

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

## What you get with GREYWARD

| Area | Included features |
| --- | --- |
| **Desktop and apps** | A Wayland workspace with a panel, virtual desktops, a Strata-based file manager, mail, media playback and offline office tools. |
| **Application control** | Inspect Flatpak permissions, launch supported apps in isolation and handle administrator tasks in a dedicated workspace. |
| **Privacy and devices** | Manage DNS settings, review USB access and see observed camera and microphone activity. |
| **Network protection** | See which applications connect to the internet, inspect firewall decisions and manage outbound rules. |
| **File protection** | Combine disk encryption with malware scanning, quarantine and access controls for sensitive folders. |
| **Maintenance and recovery** | Review system and Flatpak updates together, manage recovery points and back up personal files. |

<details>
<summary>Watch the desktop and Administration walkthrough · Sophon 0.5.8</summary>

![Security Center and Administration in action](docs/assets/screenshots/0.5.8/greyward-desktop-overview.gif)

</details>

<details>
<summary>Included applications and upstream projects</summary>

Writer, Sheets, PDF and Slides work offline. The desktop also includes Mail and VLC.

Office is powered by [WordCraft](https://github.com/storytold/wordcraft), [GridCraft](https://github.com/storytold/gridcraft), [PdfCraft](https://github.com/storytold/pdfcraft) and [DeckCraft](https://github.com/storytold/deckcraft). Mail is powered by [MailCraft](https://github.com/UCSLabs/mailcraft). GREYWARD integrates these upstream projects and retains their licenses and notices.

</details>

## Generation 2

**[0.6.0 Cicada](docs/patch-notes/0.6.0-cicada.md)** is the first GREYWARD installer with Generation 2 protection.

Generation 2 connects the desktop’s security tools so they can share what they observe. The panel, terminal and Security Center draw on the same checks. When information is stale or a service stops reporting, the desktop shows where coverage is incomplete.

![How the desktop, shared assessments and independent security services fit together](docs/assets/gen2/greyward.svg)

### Security Center

Network Activity and Security History bring application behavior, outbound connections and file detections together. When GREYWARD can verify that events belong to the same process, it shows the evidence behind the link and the actions available to you.

![Network Activity showing live connections by application, destination, decision and review priority](docs/assets/gen2/network.webp)

A review priority helps you decide what deserves attention. The firewall determines what gets through. Ordinary outbound connections are allowed by default.

<details>
<summary>How incident review and temporary blocking work</summary>

![A verified process links a connection to a file check or a reversible 15-minute block on new outbound connections](docs/assets/gen2/connection.svg)

For eligible incidents, you can scan the executable or approve a temporary block on new connections. The network service rechecks the evidence before applying the rule. You can undo it early.

[Behavioral intelligence](docs/security-center/BEHAVIORAL_INTELLIGENCE.md) · [Outbound policy](docs/security-context/OPENSNITCH.md)

</details>

### Applications and personal data

**Application Guard** gives supported native applications, AppImages and scripts a temporary home and a separate display when you choose an isolated launch. **Protected Data** lets you keep selected folders locked even while you’re signed in.

![Choose a folder, review the scope and verify that SELinux enforces the lock. Unlocking requires fresh approval.](docs/assets/gen2/folder.svg)

The folder lock restricts future access. Existing copies and open memory mappings remain outside its reach. File scanning has separate controls for quarantine, restoration and temporary exceptions for eligible false positives.

### Updates and recovery

GREYWARD separates updates that are ready from those held for compatibility. Before scheduling an offline system update, it checks the recovery point and package signatures. After restart, it checks transaction history to confirm what changed. Firmware requires separate approval.

![Full GREYWARD desktop with the Updates page and the Security Center panel showing recent USB activity](docs/assets/gen2/updates-panel-full-2048x1152.webp)

### Under the hood

Security Center runs without root privileges. Shared Rust code evaluates the source, age and coverage of observations. Each privileged service checks the caller, the target and the applicable policy before acting. Closing Security Center leaves independent protections in place.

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

Open [GREYWARD 0.6.0 Cicada on Proton Drive](https://drive.proton.me/urls/VTQMS62K7G#uAR0SyiJuZwe) and download the `.iso` file. The folder also includes its `.sha256` checksum. The installer works offline. Connect after installation to refresh antivirus definitions and threat feeds.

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

**0.6.0 Cicada is a prerelease.** An encrypted offline installation in QEMU/KVM reached the protected desktop with SELinux enforcing. See [release status](docs/STATUS.md) for the scope of testing. GREYWARD has not undergone an independent security audit.

Hardware compatibility, Secure Boot, TPM, suspend and external displays require further testing. Screen sharing is restricted in the protected session. Protected Data workflows are limited, ordinary native applications retain normal user access outside isolated launches, and managed DNS restrictions do not cover all encrypted DNS traffic. Local snapshots are not substitutes for separate backups. Document and multimedia format compatibility varies.

See the [release validation](docs/patch-notes/0.6.0-cicada.md#validation-and-limits), [hardware testing guide](docs/contributing/HARDWARE_TESTING.md) and [threat model](docs/security/THREAT_MODEL.md) for details.

## Open development

GREYWARD is an independent, one-person project developed in the open. Most of its code has been written with AI coding agents. The maintainer is not a professional software developer or security researcher; implementation and testing do not replace experienced human review.

Try it, report what works and what doesn't, or contribute a fix. Hardware reports, security reviews and reproducible compatibility findings are particularly valuable.

[Contribute](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md) · [Documentation](docs/INDEX.md) · [Testing](docs/contributing/TESTING.md) · [Repository map](docs/REPOSITORY_MAP.md) · [Security Center guide](docs/security-center/README.md)

## Licensing

GREYWARD-authored source code and documentation are licensed under [GPL-3.0-only](LICENSE), except where explicitly stated otherwise. Third-party software and assets retain their respective licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The GREYWARD and MANTIS SYSTEMS names, logos, visual identity and designated branding assets are not licensed for general reuse under GPL solely because they are stored in this repository. See [LICENSING.md](LICENSING.md).
