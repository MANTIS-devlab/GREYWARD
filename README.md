<p align="center">
  <img src="branding/generated/raster/greyward-symbol-256.png" width="116" alt="GREYWARD symbol">
</p>

<h1 align="center">GREYWARD</h1>

<p align="center"><strong>Security is not an afterthought.</strong></p>

<p align="center">A security-first Linux desktop built for everyday life. More control, less blind trust.</p>

<p align="center">
  <img alt="Status" src="https://img.shields.io/badge/status-pre--release-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="Base" src="https://img.shields.io/badge/base-Fedora%2045-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="Desktop" src="https://img.shields.io/badge/desktop-GREYWARD-C9CCD1?style=flat-square&labelColor=24262A">
  <img alt="License" src="https://img.shields.io/badge/code-GPL--3.0-C9CCD1?style=flat-square&labelColor=24262A">
</p>

<p align="center">
  <a href="https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso/download"><img alt="Download GREYWARD 0.5.8 Sophon" src="https://img.shields.io/badge/Download-0.5.8%20Sophon-C9CCD1?style=for-the-badge&labelColor=24262A"></a>
</p>

<p align="center"><sub>Sophon · 0.5.8 prerelease · x86_64 offline installer</sub></p>

<p align="center">
  <a href="#the-greyward-desktop">Explore</a> ·
  <a href="#install-sophon">Install</a> ·
  <a href="ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/patch-notes/0.5.8-sophon.md">Release notes</a>
</p>

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/network-activity-featured.png" width="1200" alt="GREYWARD desktop with Security Center Network Activity and GREYWARD Files">
</p>

GREYWARD brings a modern desktop and integrated security together on Fedora. Built for enthusiasts and professionals who want more control over their digital environment, it makes application isolation, network visibility and data protection part of the everyday experience.

**Your system. Your data. Your decisions.**

## The GREYWARD desktop

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/desktop.png" width="1200" alt="GREYWARD Sophon desktop">
</p>

A distinctive Wayland desktop with a familiar layout, coordinated visual identity and the applications you need to get started. Designed for daily use, not just security experiments.

- **GREYWARD Files:** integrated malware scanning, scan history, isolated previews and metadata removal.
- **Office:** Writer, Sheets, PDF and Slides, integrated into the desktop and available offline.
- **Mail and multimedia:** dedicated mail client and VLC video playback.
- **System maintenance:** unified DNF and Flatpak updates, separately reviewed firmware updates, Btrfs recovery points and Restic backups.

Built with Labwc, DankMaterialShell and UWSM. GREYWARD Files is based on Strata and its Rune interface.

<p align="center">
  <img src="docs/assets/screenshots/2026-10-25/writer.png" width="960" alt="GREYWARD Writer">
</p>

Office is powered by [WordCraft](https://github.com/storytold/wordcraft), [GridCraft](https://github.com/storytold/gridcraft), [PdfCraft](https://github.com/storytold/pdfcraft) and [DeckCraft](https://github.com/storytold/deckcraft). Mail is powered by [MailCraft](https://github.com/UCSLabs/mailcraft). GREYWARD integrates these upstream projects and retains their licenses and notices.

## Security Center

**Understand what your machine is doing, in real time.**

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/greyward-desktop-overview.gif" width="1200" alt="GREYWARD Security Center and Administration in action">
</p>

One interface for security posture, application permissions, network activity, behavioral intelligence, file scanning, device controls and recovery.

| Capability | What you get |
| --- | --- |
| **Network Activity** | Live connection monitoring, per-application filtering and explainable risk scores. |
| **Behavioral Intelligence** | Correlation of verified process behavior with network activity, including suspicious shell launches and persistence attempts. |
| **Threat Protection** | Blocking of matching known malware infrastructure using a local threat feed. |
| **Application firewall** | Temporary or persistent outbound controls, powered by OpenSnitch. |
| **Privacy and devices** | Managed DNS policy, USBGuard decisions and observed camera and microphone activity. |
| **Security History** | A local event timeline with visibility into supporting privileged journal records. |

Risk assessments are distinct from firewall decisions. GREYWARD reports incomplete evidence instead of inventing certainty. Ordinary outbound traffic is allowed by default.

[Behavioral intelligence](docs/security-center/BEHAVIORAL_INTELLIGENCE.md) · [Network policy](docs/security-context/OPENSNITCH.md)

## Security built into the system

### Application Guard

Run supported native applications, AppImages and selected scripts with a temporary home and separate graphical display. Inspect effective Flatpak permissions before trusting an application with your data.

Isolation combines namespaces, Landlock and seccomp. It applies to supported isolated launches, not every native application automatically.

### Protected Data

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/protected-data.png" width="960" alt="GREYWARD Protected Data">
</p>

Encryption protects your disk while it is locked. Protected Data uses SELinux to restrict unauthorized access to registered sensitive folders after sign-in, even from applications running under your own user identity.

Task-specific exceptions are bound to the executable build, resource and operation. Supported workflows remain limited in Sophon.

### Protected Administration

Administrator authentication and privileged commands take place in a dedicated workspace, separating routine desktop activity from elevated operations. Authentication caching is scoped to that terminal; root shells remain privileged until closed.

### Integrated file security

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/file-scan-jobs.png" width="1200" alt="GREYWARD integrated file scanning">
</p>

Scan downloads with ClamAV directly from the file manager, inspect scan freshness, open supported files in isolation and create metadata-cleaned copies of supported PDFs and images before sharing. Metadata removal is not redaction.

## Under the hood

<p align="center">
  <img src="docs/assets/readme/greyward-system-overview.svg" width="580" alt="GREYWARD system architecture">
</p>

GREYWARD builds on Fedora, SELinux, LUKS, Wayland, OpenSnitch, firewalld and USBGuard. Security Center runs without root privileges, delegating privileged operations to dedicated services that validate callers and policy. Enforcement continues even when the interface is closed.

[Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [Privilege model](docs/security/privilege-model.md)

## Install Sophon

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/luks-unlock.gif" width="560" alt="GREYWARD encrypted disk unlock">
</p>

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/sign-in.png" width="720" alt="GREYWARD sign-in screen">
</p>

**Try GREYWARD 0.5.8 Sophon in a VM.** Explore the desktop, inspect live network activity and take control of an application's connections in your first few minutes.

[Download the x86_64 ISO](https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso/download) · [SHA-256 checksum](https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso.sha256/download) · [Release notes](docs/patch-notes/0.5.8-sophon.md)

1. Download the ISO and checksum into the same folder and verify the image on Linux:

   ```sh
   sha256sum -c GREYWARD-0.5.8-Sophon-x86_64.iso.sha256
   ```

   On Windows, use `Get-FileHash .\GREYWARD-0.5.8-Sophon-x86_64.iso -Algorithm SHA256` and compare with the release notes.

2. Attach the ISO to a VM or write it to USB using Fedora Media Writer's custom image option. Boot and run the media check.
3. Install on an empty target disk. **Automatic partitioning erases the selected disk.** Confirm your keyboard layout before choosing a LUKS passphrase.
4. Remove the installation media, reboot, unlock the disk and let first-boot provisioning finish before signing in.

The installer works offline. Threat feed updates and live network exploration require connectivity.

## Project status

Sophon is a **prerelease**, validated in an encrypted offline VM with SELinux enforcing. GREYWARD has not undergone an independent security audit.

Hardware compatibility, Secure Boot, TPM, suspend and external displays require further testing. Screen sharing is restricted in the protected session. Protected Data workflows are limited, ordinary native applications retain normal user access outside isolated launches, and managed DNS restrictions do not cover all encrypted DNS traffic. Local snapshots are not substitutes for separate backups. Document and multimedia format compatibility varies.

See the [release validation](docs/patch-notes/0.5.8-sophon.md#validation-and-limits), [hardware testing guide](HARDWARE_TESTING.md) and [threat model](THREAT_MODEL.md) for details.

## Open development

GREYWARD is an independent, one-person project developed in the open. Most of its code has been written with AI coding agents. The maintainer is not a professional software developer or security researcher; implementation and testing do not replace experienced human review.

Try it, report what works and what doesn't, or contribute a fix. Hardware reports, security reviews and reproducible compatibility findings are particularly valuable.

[Contribute](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md) · [Documentation](docs/INDEX.md) · [Testing](TESTING.md) · [Repository map](docs/REPOSITORY_MAP.md) · [Security Center guide](security-center/README.md)

## Licensing

GREYWARD-authored source code and documentation are licensed under [GPL-3.0-only](LICENSE), except where explicitly stated otherwise. Third-party software and assets retain their respective licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The GREYWARD and MANTIS SYSTEMS names, logos, visual identity and designated branding assets are not licensed for general reuse under GPL solely because they are stored in this repository. See [LICENSING.md](LICENSING.md).

---

<p align="center"><sub>Stronger defaults · Enforceable boundaries · Visible evidence · Distinct desktop · Open to challenge</sub></p>
