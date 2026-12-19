# How GREYWARD works

[Source guide](../REPOSITORY_MAP.md) · [Threat model](../security/THREAT_MODEL.md) · [Qualification](../STATUS.md)

GREYWARD builds a Fedora desktop around a protected Wayland session. The desktop and Security Center present the same assessment. Each provider enforces its own policy, including when the window is closed.

## From installer to desktop

1. **Compose.** The [image builder](../../environment/image/build.sh) resolves the desktop receipt for the target Fedora release and stages reviewed packages, configuration and artwork. The [installer](ISO_CREATION.md) carries the offline payload.
2. **Install.** Anaconda handles storage and account setup. Keyboard selection precedes the disk passphrase. [Kickstart](../../environment/image/installer.ks.tmpl) verifies the staged files before handing the target system to provisioning.
3. **Prepare the session.** [Provisioning](../../environment/production/provision.sh) and [first boot](../../environment/production/provision-firstboot.sh) install the runtime and prepare the machine for sign-in. [Enrollment](../../packaging/greyward-enrollment/) maintains the protected session inputs.
4. **Authenticate and admit.** The greeter uses greetd and PAM. The session broker must admit the protected session before the desktop starts. If admission times out, the user can retry at the greeter. Bypassing admission would defeat the check.
5. **Run the desktop.** Labwc manages Wayland windows. The [DMS 2.2.1 desktop](../../packaging/greyward-dms/evolution/) runs on Dux Qt. GREYWARD verifies the separate DMS 2.0.0-14 build on Quickshell for protected authentication before admitting the session. [Session sources](../../environment/session/) supply defaults, plugin overrides and display handling. DMS Settings owns desktop preferences. Security Center owns the security and privacy interface.

## From an observation to an action

Consider an outbound connection. OpenSnitch owns its application rules. Security Context exposes observations and scoped controls. Rust adapters and the shared evaluator turn evidence into a view for the desktop and Security Center. An observation can expire or become unavailable while an application is still running.

A user action crosses the provider boundary again. The provider checks the caller and the applicable policy before changing state. Reading a previous assessment never confers permission. For the precise contracts and exceptions see [protection architecture](../security-center/PROTECTION_ARCHITECTURE.md), [network rules](../security-context/NETWORK_RULES.md) and [implementation status](../security-center/GENERATION_2_ACCEPTANCE.md).

## Updates and recovery

[Update Center](UPDATE_CENTER_ARCHITECTURE.md) coordinates provider-specific work. Check each provider's outcome and any held items separately. Offline system transactions require a restart. Firmware has its own review path.

A local [recovery point](../recovery/README.md) records system state. Restoring an old filesystem can reintroduce obsolete permissions, so compare current policy and revocations before accepting restored state. Keep backups on separate storage. See the [validation record](../security-center/PROTECTION_VALIDATION.md) for the scenarios exercised.
