<p align="center">
  <img src="branding/generated/raster/greyward-symbol-256.png" width="116" alt="GREYWARD symbol">
</p>

<h1 align="center">GREYWARD</h1>

<p align="center"><strong>A Linux desktop built around security, privacy and everyday use.</strong></p>

<p align="center">GREYWARD pairs a custom Wayland desktop with Fedora 45. Its Security Center brings application permissions, network activity, data protection and system recovery together.</p>

<p align="center">
  <a href="https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso/download"><img alt="Download GREYWARD 0.5.8 Sophon" src="https://img.shields.io/badge/Download-0.5.8%20Sophon-C9CCD1?style=for-the-badge&labelColor=24262A"></a>
</p>

<p align="center"><sub>Current ISO · 0.5.8 Sophon · x86_64 offline installer</sub><br>
  <sub>Coming next · <a href="#generation-2">Generation 2 (0.6.0-cicada)</a> · ISO not yet available</sub></p>

<p align="center">
  <a href="#try-it-in-a-vm">Try it in a VM</a> ·
  <a href="#generation-2">Generation 2</a> ·
  <a href="docs/patch-notes/0.5.8-sophon.md">Release notes</a> ·
  <a href="docs/INDEX.md">Documentation</a>
</p>

![GREYWARD Sophon desktop](docs/assets/screenshots/0.5.8/desktop.png)

## The everyday desktop

Open a terminal for a quick protection summary, scan a file from the Strata-based file manager or use the dedicated Administration workspace for privileged commands. Press **Ctrl+K** in Security Center to find a control in English or French.

![Terminal protection summary beside the file manager on an earlier Sophon 0.5.7 desktop](docs/assets/gen2/desktop.webp)

<details>
<summary>Watch the desktop and Administration walkthrough · Sophon 0.5.8</summary>

![Security Center and Administration in action](docs/assets/screenshots/0.5.8/greyward-desktop-overview.gif)

</details>

<details>
<summary>Included applications and upstream projects</summary>

GREYWARD includes offline tools for documents, spreadsheets, PDFs and slides, plus mail and VLC.

Office is powered by [WordCraft](https://github.com/storytold/wordcraft), [GridCraft](https://github.com/storytold/gridcraft), [PdfCraft](https://github.com/storytold/pdfcraft) and [DeckCraft](https://github.com/storytold/deckcraft). Mail is powered by [MailCraft](https://github.com/UCSLabs/mailcraft). GREYWARD integrates these upstream projects and retains their licenses and notices.

</details>

## Generation 2

**Generation 2 will debut in GREYWARD 0.6.0 Cicada (`0.6.0-cicada`).** The ISO is still in development. The tour below previews Cicada. The current download installs **0.5.8 Sophon**, so some features and screens will differ.

### Follow a connection back to the file

![Network Activity showing live connections by application, destination, decision and review priority](docs/assets/gen2/network.webp)

**Try this first.** Open **Security Center → Network activity**, visit a website, then filter by your browser. Expand a connection to see where it went, whether it was allowed and why GREYWARD gave it that review priority.

The priority helps you decide what to inspect. The firewall makes a separate decision. Ordinary outbound connections are allowed by default.

When GREYWARD can match a network event to a specific process, you can inspect the evidence behind that match. For eligible incidents, check the executable on disk or preview a temporary outbound block.

![A verified process links a connection to a file check or a reversible 15-minute block on new outbound connections](docs/assets/gen2/connection.svg)

Before applying the rule, the network service checks the evidence again. You can undo the block early. If the process identity is uncertain, you can still inspect the network event without attributing it to the wrong app.

[How GREYWARD connects events](docs/security-center/BEHAVIORAL_INTELLIGENCE.md) · [Outbound policy](docs/security-context/OPENSNITCH.md)

### Keep private files out of reach after login

LUKS protects the disk while it’s locked. Once you sign in, **Protected Data** lets you restrict access to selected folders you own. The restriction stays in effect when you close Security Center. Existing copies and open mappings remain outside its reach.

![Choose a folder, review the scope and verify that SELinux enforces the lock. Unlocking requires fresh approval.](docs/assets/gen2/folder.svg)

- **Opening an unfamiliar app?** Launch supported native apps, AppImages or scripts with a temporary home and a separate display through Application Guard. Ordinary launches retain normal user access.
- **Checking a download?** Start a ClamAV scan from Files. Quarantine a finding or review an eligible false positive. A temporary exception covers one finding for up to 24 hours or until reboot, whichever comes first.
- **Sharing a document?** Create a copy of a supported PDF or image with metadata removed. Check the visible contents separately for anything sensitive.

### Know what will change at the next restart

Security Center shows which updates are ready and which are held for compatibility. In the example below, Brave can be updated while 18 other items are on hold. The desktop panel also shows recent USB device decisions.

<p align="center">
  <img src="docs/assets/gen2/updates.webp" width="780" alt="Updates with one available Flatpak, compatibility holds, an incomplete source check and the desktop USB activity panel">
</p>

For offline system updates, GREYWARD checks the recovery point and package signatures before scheduling installation. After restart, it checks transaction history to confirm the result. Firmware always gets a separate device and release review.

### How the desktop and security services work together

![Security Center and the desktop panel use shared Rust assessment logic. Independent services enforce policy.](docs/assets/gen2/greyward.svg)

Security Center runs without root privileges. Shared Rust code evaluates the age, source and coverage of the evidence. Security Context makes those observations available to the desktop. Each privileged service verifies who is asking, what the action targets and whether policy permits it.

| Component | Role |
| --- | --- |
| Labwc, DankMaterialShell and UWSM | Wayland session, panel controls and desktop integration |
| Tauri, Rust and D-Bus | Security Center, shared assessments and communication with local services |
| OpenSnitch, firewalld and systemd-resolved | Application connections, firewall zones and DNS policy |
| SELinux, Landlock and seccomp | Access controls and restrictions on supported isolated launches |
| ClamAV and USBGuard | File scanning and USB device authorization |
| DNF5, Flatpak, Btrfs and Restic | Package updates, system recovery points and encrypted backups |

[Threat model](THREAT_MODEL.md) · [Privilege model](docs/security/privilege-model.md) · [Security Center guide](security-center/README.md)

## Try it in a VM

Start with a virtual machine and an empty virtual disk. The **0.5.8 Sophon ISO** (5.45 GiB, x86_64) installs offline. Connect the VM to the network to try live connection monitoring and refresh threat feeds.

[Download the x86_64 ISO](https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso/download) · [SHA-256 checksum](https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso.sha256/download) · [Release notes](docs/patch-notes/0.5.8-sophon.md)

1. Download the ISO and checksum into the same folder and verify the image on Linux:

   ```sh
   sha256sum -c GREYWARD-0.5.8-Sophon-x86_64.iso.sha256
   ```

   On Windows, use `Get-FileHash .\GREYWARD-0.5.8-Sophon-x86_64.iso -Algorithm SHA256` and compare with the release notes.

2. Attach the ISO to a VM or write it to USB using Fedora Media Writer's custom image option. Boot and run the media check.
3. Install on an empty target disk. **Automatic partitioning erases the selected disk.** Confirm your keyboard layout before choosing a LUKS passphrase.
4. Remove the installation media, reboot, unlock the disk and let first-boot provisioning finish before signing in.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/luks-unlock.gif" width="560" alt="GREYWARD encrypted disk unlock">
</p>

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
