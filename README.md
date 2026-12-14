<p align="center">
  <img src="branding/generated/raster/greyward-symbol-256.png" width="116" alt="GREYWARD symbol">
</p>

<h1 align="center">GREYWARD</h1>

<p align="center"><strong>Security is not an afterthought.</strong></p>

<p align="center">A security-first Linux operating system for everyday computing, digital sovereignty and greater control over your machine.</p>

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
  <a href="#what-makes-greyward-different">Explore</a> ·
  <a href="#install-sophon">Install</a> ·
  <a href="#the-road-ahead">Vision</a> ·
  <a href="ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/patch-notes/0.5.8-sophon.md">Release notes</a>
</p>

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/network-activity-featured.png" width="1200" alt="GREYWARD desktop with Security Center Network Activity and GREYWARD Files">
</p>

GREYWARD combines a Fedora foundation, integrated security controls and a distinctive desktop into one cohesive operating system. Built for technology enthusiasts and professionals, its goal is to make advanced protection a natural part of daily computing, rather than a separate collection of tools you have to assemble and maintain.

Control what applications can access. Investigate suspicious activity. Protect sensitive files even after signing in. Work, communicate and create in a desktop designed around those capabilities.

**Your system. Your data. Your decisions.**

<p align="center"><img src="docs/assets/readme/section-divider.svg" width="860" alt=""></p>

## What makes GREYWARD different?

Most desktops give applications broad access to the user's environment. GREYWARD takes a different approach: reduce unnecessary authority, enforce meaningful boundaries and make security decisions visible.

| Capability | What it means for you |
| --- | --- |
| **Application Guard** | Inspect effective Flatpak permissions and launch supported untrusted applications with an isolated home and display. |
| **Protected Data** | Use SELinux to restrict access to registered sensitive folders even when your disk is unlocked. |
| **Security Center** | Investigate process behavior, network connections, firewall decisions and system protection from one interface. |
| **Threat Protection** | Block matching known malware infrastructure and control outbound access per application. |
| **Protected Administration** | Keep administrator authentication and privileged commands in a dedicated workspace. |
| **Integrated file security** | Scan files, use isolated previews and Safe Open, and create metadata-cleaned copies before sharing. |
| **Recovery and maintenance** | Review software and firmware updates, create recovery points and manage separate backups. |

These capabilities are integrated into the desktop and backed by local enforcement mechanisms. GREYWARD is a general-purpose OS, not a penetration-testing distribution.

## Security Center

**See what your system is doing, understand why it matters, and decide what to do about it.**

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/greyward-desktop-overview.gif" width="1200" alt="Security Center and protected Administration in action">
</p>

Security Center brings together application controls, network security, behavioral observations, file scanning, device activity, updates and recovery. It distinguishes active protection from missing or stale evidence, rather than presenting an unconditional green checkmark.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/overview.png" width="960" alt="GREYWARD Security Center Overview">
</p>

### Network visibility and behavioral intelligence

Imagine opening a document and its viewer launching a shell. That process then attempts an outbound connection. Which application started it? Was it allowed? What evidence makes it suspicious?

When the kernel sensor can verify process identity, GREYWARD can connect network activity to observations such as unexpected shell launches, persistence attempts and privilege changes.

- Explore connection history, destinations, protocols and per-application activity.
- Investigate local risk assessments on a scale of 1–6, with explanations of the underlying signals.
- Block an application temporarily, until reboot or permanently through OpenSnitch.
- Block exact IP-and-port matches from a current local Feodo Tracker threat feed under the shipped Threat Protection policy.
- Review managed DNS policy and resolver behavior as network and VPN connections change.

Firewall decisions and risk assessments are separate. Unknown evidence remains unknown; a low score is not proof of safety, and the score does not automatically kill processes or change rules. Ordinary outbound traffic is allowed by default. Managed DNS port restrictions do not cover DNS over HTTPS on port 443.

[Behavioral intelligence](docs/security-center/BEHAVIORAL_INTELLIGENCE.md) · [Firewall policy](docs/security-context/OPENSNITCH.md)

### File security, devices and maintenance

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/file-scan-jobs.png" width="1200" alt="GREYWARD Files with completed file scan jobs">
</p>

Scan files with ClamAV directly from GREYWARD Files, follow jobs and inspect scan freshness. Use Safe Open for supported files or create separate copies of supported PDFs and images with metadata removed.

Review USBGuard decisions, observed camera and microphone activity, DNF and Flatpak updates, and firmware changes. Firmware requires separate approval and is excluded from automatic updates and Update All.

Security History distinguishes local timeline events from records supported by the privileged system journal. Metadata removal is not redaction; review visible content and attachments before sharing.

## Protection beyond the login screen

### Application Guard

Run supported native applications, AppImages and selected scripts in a restricted environment with a temporary home and separate graphical display. Inspect effective Flatpak permissions, including local overrides.

The isolated launch runner combines Linux namespaces, Landlock and seccomp, with a privileged service checking requests against root-owned policy. Isolation applies to the selected launch; ordinary native launches do not automatically acquire these restrictions.

### Protected Data

Full-disk encryption protects data while the disk is locked. GREYWARD adds a second boundary for registered sensitive folders in an enrolled session, after sign-in.

<p align="center">
  <img src="docs/assets/readme/protected-data-boundary.svg" width="700" alt="Protected Data enforcement boundary">
</p>

An application running under your username might ordinarily be able to read a private key. SELinux can deny that access for registered resources. Supported exceptions are bound to an executable build, resource, operation and task rather than a claimed application name.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/protected-data.png" width="960" alt="Protected Data management on a clean installation">
</p>

Sophon supports a tested read-only key inspection workflow. General SSH authentication, GPG signing, IDE key access and arbitrary protected document editing are not yet supported through this workflow.

### Protected authentication and Administration

In an enrolled session, administrator requests from ordinary terminals open a dedicated Administration workspace. Review the request, authenticate and run privileged commands, pipelines or root shells there.

Authentication caching is scoped to that terminal and lasts two minutes. Existing root shells retain their privileges until closed; elevated commands can still access protected files and change system policy.

## Security architecture

GREYWARD builds on established Linux security mechanisms instead of replacing them with a new trust model.

<p align="center">
  <img src="docs/assets/readme/greyward-system-overview.svg" width="580" alt="GREYWARD system architecture overview">
</p>

Security Center runs as your user. Security Context gathers local service status and events, while privileged operations are delegated to dedicated services that validate callers and policy. The application workflow broker and file scanner run in dedicated SELinux domains.

Enforcement does not depend on leaving the Security Center window open. The architecture combines SELinux, LUKS, a protected Wayland session, application isolation, OpenSnitch, firewalld and USBGuard.

<p align="center"><img src="docs/assets/readme/evidence-not-reassurance.svg" width="860" alt="Evidence before reassurance"></p>

[Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [Privilege model](docs/security/privilege-model.md) · [Testing](TESTING.md)

## A desktop built for everyday work

Security should not mean giving up a usable, attractive desktop. GREYWARD is designed to become a daily driver with a coherent visual identity and familiar workflows.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/desktop.png" width="1200" alt="GREYWARD Sophon desktop with file manager">
</p>

The desktop combines Labwc, DankMaterialShell, PCManFM-Qt and UWSM with GREYWARD branding, a traditional panel, launcher, desktop icons and window controls.

**GREYWARD Files**, based on Strata 1.3.1 and its Rune interface, integrates scan information, supported isolated previews and security actions into everyday file management.

Mail is powered by [MailCraft](https://github.com/UCSLabs/mailcraft), and VLC handles multimedia through a dedicated Xwayland display for compatibility. Codec support varies with installed packages; the offline image has an OpenH264 placeholder.

### Office, powered by ArtCraft

Write reports, work with spreadsheets, annotate PDFs and prepare presentations. All four applications ship on the offline image with integrated file associations and a coordinated visual identity.

<p align="center">
  <img src="docs/assets/screenshots/2026-10-25/writer.png" width="960" alt="GREYWARD Writer displaying a two-page document">
</p>

| Application | Upstream project |
| --- | --- |
| Writer | [WordCraft](https://github.com/storytold/wordcraft) |
| Sheets | [GridCraft](https://github.com/storytold/gridcraft) |
| PDF | [PdfCraft](https://github.com/storytold/pdfcraft) |
| Slides | [DeckCraft](https://github.com/storytold/deckcraft) |

The ArtCraft contributors build the applications and document engines; GREYWARD packages and integrates them while retaining upstream licenses and notices. Sophon includes signed Office generation 41. Format compatibility varies, so test important document round trips before relying on them.

### Recovery and resilience

Create local Btrfs recovery points before system changes and configure Restic backups on separate storage. Security Center distinguishes connected drives from configured backup repositories and reports previous integrity checks.

Snapshots are not substitutes for separate backups.

## The road ahead

GREYWARD's ambition is to become a sovereign, security-first operating system that is practical for individuals and professionals, with a path toward enterprise deployment.

The long-term direction is built around three goals:

- **A first-class daily driver:** refine performance, reliability, hardware compatibility, accessibility and the desktop experience.
- **Local-first intelligence:** explore private, on-device AI for system assistance, security analysis and intelligent workflows, without requiring a cloud service.
- **Professional and enterprise environments:** explore a future GREYWARD Domain Controller for centralized identity, policy and fleet management.

Local AI and domain management are future ambitions, not features delivered by Sophon. The immediate priority remains a reliable desktop with understandable, testable security boundaries.

## Install Sophon

**GREYWARD 0.5.8 Sophon is a prerelease.** Start in a VM before considering installation on a primary machine.

[Download the x86_64 ISO](https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso/download) · [SHA-256 checksum](https://sourceforge.net/projects/greyward/files/v0.5.8-sophon/GREYWARD-0.5.8-Sophon-x86_64.iso.sha256/download) · [Release notes](docs/patch-notes/0.5.8-sophon.md)

1. Download the ISO and checksum into the same directory. On Linux, verify the image:

   ```sh
   sha256sum -c GREYWARD-0.5.8-Sophon-x86_64.iso.sha256
   ```

   On Windows, run `Get-FileHash .\GREYWARD-0.5.8-Sophon-x86_64.iso -Algorithm SHA256` in PowerShell and compare with the release notes.

2. Write the ISO using Fedora Media Writer's custom image option, or attach it to a VM. Boot and run the media check.
3. **Use an empty target disk. Automatic partitioning erases the selected disk.** Confirm your keyboard layout before setting your LUKS passphrase and create your account in Anaconda.
4. Remove the installation media when prompted, reboot, unlock the disk and allow first-boot provisioning to finish before signing in.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/luks-unlock.gif" width="560" alt="GREYWARD encrypted disk unlock">
</p>

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/sign-in.png" width="720" alt="GREYWARD sign-in screen">
</p>

### Your first five minutes

1. Open Security Center → Overview and review active protections, threat feed and antivirus freshness.
2. Browse a web page, then inspect your browser's connections and risk explanations in Network Activity.
3. Temporarily block a supported application's outbound access for 15 minutes, trigger a connection and observe the firewall decision. Remove the rule afterwards or allow it to expire.

Installation works offline; feed updates and the network walkthrough require connectivity.

## Current state and limitations

Sophon has been tested in an offline VM with an encrypted installation, SELinux enforcing, successful first boot and restart, protected sign-in, service confinement and local WebM playback. This is not equivalent to broad hardware validation or an independent security audit.

| Area | Current scope |
| --- | --- |
| Application isolation | Ordinary native apps can still share your Unix identity. Isolation is opt-in for supported launches. |
| Protected Data | Limited supported workflows; no general-purpose allow-once prompt. Revocation cannot recover previously copied data. |
| Network | Protection depends on available evidence, policy and current feeds. Validate VPN failover and DNS behavior yourself. |
| Screen sharing | The protected session restricts portal capture; ordinary screen sharing may not work. |
| Hardware | Secure Boot, TPM, suspend, external displays and peripherals require machine-specific testing. |
| Recovery | Local snapshots share the system disk. Maintain and test separate backups. |

Consult the [threat model](THREAT_MODEL.md), [hardware testing guide](HARDWARE_TESTING.md) and [release validation](docs/patch-notes/0.5.8-sophon.md#validation-and-limits) before relying on GREYWARD for sensitive work.

## Open development

GREYWARD is an independent, one-person open-source project. Most of its code has been written with AI coding agents. The maintainer is not a professional software developer or security researcher. Implementation and testing do not replace experienced human review or an independent security audit.

Contributions are welcome, particularly reproducible hardware and compatibility reports, architecture and security review, accessibility improvements, simplification and focused fixes.

[Contributing](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md) · [Hardware testing](HARDWARE_TESTING.md)

## Technical resources

| Resource | Description |
| --- | --- |
| [Documentation index](docs/INDEX.md) | Start here for detailed documentation. |
| [Architecture](ARCHITECTURE.md) | Components, responsibilities and security boundaries. |
| [Threat model](THREAT_MODEL.md) | Trust assumptions and security scope. |
| [Privilege model](docs/security/privilege-model.md) | Privileged operations and authority. |
| [Security Center guide](security-center/README.md) | Security Center implementation and validation. |
| [Testing](TESTING.md) | Reproducible checks. |
| [Repository map](docs/REPOSITORY_MAP.md) | Source tree and component locations. |
| [Sophon release notes](docs/patch-notes/0.5.8-sophon.md) | Release-specific details, checksums and sources. |
| [Mail integration](docs/experiments/mailcraft.md) | Packaging and signed update mechanism. |

Installed-system definitions live in `environment/production/`, Security Center and Context in `security-center/`, RPM definitions in `packaging/` and visual sources in `branding/`.

## Licensing

GREYWARD-authored source code and documentation are licensed under [GPL-3.0-only](LICENSE), except where explicitly stated otherwise. Third-party software and assets retain their respective licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The GREYWARD and MANTIS SYSTEMS names, logos, visual identity and designated branding assets are not licensed for general reuse under GPL solely because they are stored in this repository. See [LICENSING.md](LICENSING.md).

---

<p align="center"><sub>Stronger defaults · Enforceable boundaries · Visible evidence · Distinct desktop · Open to challenge</sub></p>
