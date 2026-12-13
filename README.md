<p align="center">
  <img src="branding/generated/raster/greyward-symbol-256.png" width="116" alt="GREYWARD symbol">
</p>

<h1 align="center">GREYWARD</h1>

<p align="center">
  <strong>A hardened Linux desktop built on Fedora. Give each app less access. See what it does with the access it has.</strong>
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

**GREYWARD puts the security decisions that matter right where you work.** Scan a download in the file manager. Give an unfamiliar app a temporary home. Keep private folders protected after you unlock your disk. Decide which programs can reach the internet.

Built on Fedora 45, GREYWARD brings SELinux, a protected Wayland session and an application firewall together in a desktop you can install offline. It ships with Mail, Office, VLC and **Security Center**, where you can follow a connection from the app that opened it to the firewall’s decision.

# Why GREYWARD?

Imagine opening a document and seeing its viewer launch a shell. A moment later, a child process tries to contact a remote server. **Which program started it? Did the connection get through? What made it suspicious?**

GREYWARD can connect those events on your machine. When the kernel sensor can identify the exact process, Security Center can show how a program started, what it tried to do and where it connected. The firewall can block known malware infrastructure even on a desktop that normally allows outbound traffic.

The same idea shapes the rest of the system. A file viewer can have its own temporary workspace. A private folder can have stricter access rules than the rest of your home directory. A root shell gets a terminal of its own. You decide where to draw those boundaries.

[Try Sophon in a VM](#install-sophon) · [See how connection assessment works](#follow-a-connection) · [Explore the security model](THREAT_MODEL.md)

# What makes it different?

| Everyday risk | What you can do in GREYWARD |
| --- | --- |
| An unfamiliar program can see your home directory | Use **Run isolated** for a supported launch with a temporary home and a separate display. Check effective Flatpak permissions in **Applications**. |
| A program running as you tries to read a private key | Register sensitive folders in **Protected Data** so SELinux can deny unauthorized reads while you work. |
| An app contacts a known malware server | **Threat Protection** can block a matching IP address and port. Inspect the application, destination and malware family in **Network Activity**. |
| A shared PDF reveals its author | Create a separate copy in **Files & scans**. GREYWARD reopens the rewritten PDF to verify that document Info and XMP metadata are gone. |
| A command needs administrator privileges | Review the request and authenticate in **Administration**. Keep privileged commands and their output inside that terminal. |
| A routine update includes device firmware | Review the device, release and power requirements separately. **Update All** leaves firmware alone. |

# Architecture at a glance

**Security Center runs as your user.** The desktop can show you a firewall rule, request a change and report the result without running the entire interface as root.

<p align="center">
  <img src="docs/assets/readme/greyward-system-overview.svg" width="520" alt="GREYWARD system overview diagram">
</p>

Security Context gathers events and status from local services. When an action needs additional privileges, a dedicated service checks who made the request and what the policy permits. The application workflow broker and the file scanner each run in a dedicated SELinux domain.

You can close the window and SELinux will continue to enforce the rules on registered files. For the components GREYWARD relies on and the authority each one holds, see the [architecture](ARCHITECTURE.md), [privilege model](docs/security/privilege-model.md) and [threat model](THREAT_MODEL.md).

# Application Guard

**What will this program see when it starts?** Open **Applications** to inspect how GREYWARD identified it. For a Flatpak, you can see the permissions that actually apply after local overrides. For a supported native program, choose **Run isolated** to start it with a temporary home and a separate graphical display.

For these launches, a privileged service checks the caller against policy owned by root. The runner uses Linux namespaces to separate the process environment, Landlock to limit filesystem access and seccomp to restrict system calls. Selected scripts, AppImages and Safe Open actions use the same runner.

Isolation applies to the launch you choose. Starting a native app normally can still give it access to files your account can read. Flatpaks keep their own sandbox and permissions.

# Protected Data

**LUKS protects your files while the disk is locked. Protected Data gives you a second layer after sign-in.** In an enrolled session, register the folders you want SELinux to protect and review their coverage in Security Center.

<p align="center">
  <img src="docs/assets/readme/protected-data-boundary.svg" width="700" alt="GREYWARD Protected Data boundary diagram">
</p>

For example, a program running under your username might ordinarily be able to read a private key. With the resource registered, SELinux can deny that read even though the program runs as you.

An exception is tied to a specific build of the executable, the resource, the operation and the task. An app cannot earn access just by claiming a trusted name.

Sophon has been tested with a read-only key inspection task that keeps the key inside the protected workflow. General SSH authentication, GPG signing, IDE access to keys and editing protected documents are outside that workflow.

Choose folders whose contents can stay restricted. You cannot approve an arbitrary blocked operation with an “allow once” prompt, and revoking access cannot take back a copy already made.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/protected-data.png" width="960" alt="Protected Data on a clean installation, with session protection active and no folders registered yet">
</p>

# Protected authentication and Administration

Type `sudo` in an ordinary terminal in an enrolled session. GREYWARD opens **Administration**, where you can review the request, authenticate and work in a dedicated terminal. Run pipelines, redirect output or open a root shell there. The credentials and privileged interaction stay in that workspace.

The protection starts at sign-in. Before showing the greeter, GREYWARD checks that its private D-Bus helper matches the installed Fedora packages. If an update interrupted the replacement, the system can finish it before you log in.

The authentication cache lasts two minutes and belongs to that terminal. **An existing root shell stays privileged until you exit it.** Elevated commands can read protected data and change system policy, so close the shell when you finish.

# Security Center

<details>
<summary>Watch an Overview and Administration session</summary>

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/greyward-desktop-overview.gif" width="1200" alt="GREYWARD Security Center Overview alongside the protected Administration terminal">
</p>

</details>

**Overview** puts the most urgent finding first. Select a check to see which part of the system needs attention. Press **Ctrl+K** and search in English or French to jump straight to a page.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/overview.png" width="960" alt="Security Center reporting active session protection and incomplete system evidence in the offline test VM">
  <br><sub>On an offline first boot, the session can be protected while the overall assessment is still incomplete. Security Center shows both.</sub>
</p>

### Follow a connection

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/network-activity-featured.png" width="1200" alt="GREYWARD desktop with Security Center Network Activity and Strata Files">
</p>


**Allowed** tells you what the firewall did. **Risk** tells you where to look first. An allowed connection can deserve immediate attention. A blocked connection may simply mean a rule you wrote is working.

Select a minute in the activity graph, pause the feed and filter by application. Open a connection to see its destination, port, protocol and the evidence behind its **risk score from 1 to 6**. Start with 5–6, then review 3–4. GREYWARD evaluates three signals locally.

| Signal | What GREYWARD looks for |
| --- | --- |
| **Known malware infrastructure** | An exact match on both IP address and port in a current local copy of the Feodo Tracker list of malware command-and-control servers. |
| **Network discovery** | One app trying many TCP ports on a single host, or the same port across many hosts on a local network. A legitimate discovery tool can do this too. |
| **Process behavior** | When the kernel sensor can verify the process, GREYWARD can link a connection to behavior such as an unexpected shell launch, an attempt to start automatically at login or a change in privileges. |

Independent signals can raise the priority. Repeated retries, a firewall denial or the destination country alone add no points. Incomplete connection records stay **Unknown**. The assessment uses connection metadata and local observations without reading packet contents. A low score cannot establish that a destination is safe.

### Block a threat or set your own rule

**Threat Protection** is enabled in the shipped policy. When OpenSnitch asks GREYWARD about a connection, an exact Feodo match can block it before ordinary application rules apply. Open the alert to see which app tried to connect and which indicator matched. If you confirm a false positive, the exception covers only that application, IP address and port.

The risk score guides your investigation. It never silently changes a rule or kills a process. In **Network security**, you can block an application for 15 minutes, an hour, until reboot or permanently. Check whether OpenSnitch has loaded your policy and review firewalld zones separately. The default for other outbound traffic is **Allow**.

### Keep DNS on the intended path

The managed **Secure DNS** profile routes lookups through the system resolver and restricts direct application DNS on ports 53 and 853. GREYWARD follows NetworkManager changes when a VPN connects or disconnects and checks the active resolvers against policy. Those port rules alone do not cover DNS over HTTPS on port 443.

[Read the firewall policy](docs/security-context/OPENSNITCH.md) · [Explore behavioral detection](docs/security-center/BEHAVIORAL_INTELLIGENCE.md)

### Before sharing a file

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/file-scan-jobs.png" width="1200" alt="GREYWARD Files showing completed scan jobs for screenshots">
</p>


Scan a file with ClamAV directly from GREYWARD Files and follow progress in **Jobs**. Open **Properties** later to see the scan information. In **Files & scans**, inspect where a download came from or use **Safe Open** for supported files.

Before sending a document, create a copy with metadata removed. GREYWARD rewrites the PDF and reopens it to verify that document Info and XMP are gone. It refuses signed or encrypted PDFs. For supported single-frame images, it preserves orientation and transparency. Parsing runs in a separate worker with memory, size and time limits.

**Metadata removal is not redaction.** Check visible content, annotations and attachments yourself before sharing.

### Updates you can review

Review DNF packages and Flatpaks together. **Update All** and the automatic timer leave firmware alone. Choose **Review firmware** to compare the installed and proposed versions for a particular device and check power and restart requirements. Approval expires after five minutes, and any change of device or release requires another review.

### Devices and privacy

Review USBGuard decisions when you plug in a device. Check observed camera and microphone activity when you want to know whether a device has been in use.

### What happened while you were away?

Security Center tells you when information is stale or a service cannot be reached. For example, you can distinguish an empty scan list from a list that failed to load. After a signature update, you can check when a file was last scanned and decide whether to scan it again.

<p align="center">
  <img src="docs/assets/readme/evidence-not-reassurance.svg" width="860" alt="GREYWARD evidence before reassurance">
</p>

**Security History** shows which events came from the local timeline and which have supporting records from the privileged system journal. The local timeline can be modified by its owner.

# Recover a system change or restore your files

**Before a system change**, a Btrfs recovery point gives you a local snapshot to return to. It lives on the same disk as the system.

**For files you need to keep if that disk fails**, configure a Restic backup on a separate drive. Backup & recovery distinguishes a connected drive from a configured repository and shows the previous full data check. Restic authenticates the repository before each operation.

# A desktop of its own

GREYWARD pairs a traditional panel, launcher, desktop icons and window controls with a protected Wayland session. Labwc handles windows, DankMaterialShell provides the panel, notifications and settings, PCManFM-Qt manages icons and UWSM starts the session.

**GREYWARD Files** is built on Strata 1.3.1 with the Rune interface. The GREYWARD icon set and window controls carry through to file browsing. Properties shows scan information from Security Context, and supported previews run in isolation.

**VLC** is the default video player. Double-click a video in Files to open the familiar VLC window. GREYWARD gives VLC its own Xwayland display for compatibility with the Qt interface. Codec support depends on the installed packages. The offline image includes a placeholder for OpenH264. See [video playback](docs/patch-notes/0.5.8-sophon.md#video-playback) for H.264 support.

**Mail** opens [MailCraft](https://github.com/UCSLabs/mailcraft). The offline installer includes a signed package and signed repository metadata. The local repository stays at the bundled version until a newer signed generation is supplied. [How Mail updates work](docs/experiments/mailcraft.md).

<details>
<summary>See VLC playing a WebM video opened from Files</summary>

![VLC playing the local test sequence with Strata’s video preview behind it](docs/assets/screenshots/0.5.8/playback.png)

</details>

# Office, powered by ArtCraft

Open a CSV in **Sheets**, annotate a contract in **PDF**, draft a report in **Writer** or present it in **Slides**. All four apps ship on the offline image and open their associated files directly from GREYWARD Files.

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
### Your first five minutes

1. Open **Security Center → Overview**. Check which protections are active and whether the threat feed and antivirus signatures are current.
2. Open a web page in your browser. In **Network Activity**, pause the graph, filter by browser and inspect a connection. Compare the firewall decision with its risk explanation.
3. In **Network security**, choose a supported application that normally connects to the internet and block outbound access for 15 minutes. Trigger a new connection and look for the blocked attempt. Remove the rule when you’re done or let it expire.

The installer works offline. The network walkthrough and initial feed downloads need a connection. See the [release notes](docs/patch-notes/0.5.8-sophon.md) for the tested configuration, checksums and corresponding sources.

<p align="center">
  <img src="docs/assets/screenshots/0.5.8/sign-in.png" width="720" alt="GREYWARD Labwc sign-in on the installed system">
</p>

The installer includes the offline package set. For the tested configuration, checksums and corresponding sources see [0.5.8 release notes](docs/patch-notes/0.5.8-sophon.md).

# Current state and limitations

**Sophon 0.5.8 is a prerelease.** In the [offline VM test](docs/patch-notes/0.5.8-sophon.md#validation-and-limits), the encrypted system reached the desktop on first boot and again after a restart with SELinux enforcing. The release checks covered protected sign-in, service confinement and local WebM playback. GREYWARD has not had an independent security audit.

If an application cannot open a protected file, first check whether its workflow is supported. Launching the entire app as root gives it substantially more authority than opening one file. Report unexpected denials with a reproducible example and remove sensitive paths from your report.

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
