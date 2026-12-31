# GREYWARD source guide

[Documentation](INDEX.md) · [System architecture](architecture/ARCHITECTURE.md) · [Version sources](STATUS.md#where-the-version-comes-from) · [Running tests](contributing/TESTING.md)

[0.7.0 installation and verification](patch-notes/0.7.0-auberon.md) · [Offline package inventory](patch-notes/0.7.0-auberon-packages.tsv)

The [manual Office check](../.github/workflows/office-upstream.yml) compares stable upstream releases with the ISO pins. Only the [separate signed distribution workflow](https://github.com/MANTIS-devlab/GREYWARD-office-updates/actions/workflows/office.yml) promotes updates.

## Where to make a change

| Area | Source | Check |
| --- | --- | --- |
| Strata folder protection | [Menu and unlock integration](../packaging/greyward-files/strata-protected-folders.patch) · [Broker workflow](architecture/FILE_MANAGER_DESKTOP.md#lock-a-folder-in-strata) | [New account test](../tests/test_private_folder.py) |
| Blocked ports and verdict delivery | [OpenSnitch adaptation](../packaging/opensnitch-serial-gso23/) · [Port review](security-context/OPENSNITCH.md#reviewing-blocked-ports) | [Authorization tests](../security-center/security-context/tests/test_port_review.py) |
| Privacy controls | [System connections](security-center/PRIVACY.md#system-connections) · [Location demand](../packaging/greyward-dms/evolution/location-demand.patch) | [Connection tests](../security-center/security-context/tests/test_privacy_connections.py) |
| Installer and offline packages | [Image builder](../environment/image/), [keyboard selection](../environment/image/installer_keyboard.py), [Kickstart](../environment/image/installer.ks.tmpl) | [Installer contract](../tests/test_image_installer_contract.py), [offline closure](../tests/test_image_offline.py) |
| Installed system | [Production inputs](../environment/production/), [provisioning](../environment/production/provision.sh), [first boot](../environment/production/provision-firstboot.sh) | [Installed acceptance](../tests/production-acceptance.sh) |
| Enrollment and sign-in | [Enrollment](../packaging/greyward-enrollment/), [Application Security](../security-center/crates/greyward-application-security/), [session RPM](../packaging/greyward-session/) | [Enrollment](../tests/test_installer_enrollment.py), [admission](../tests/test_session_admission_route.py), [successful boot](../tests/test_protected_boot_success.py) |
| DMS 2.2.2 | [Dux and protected authentication](../packaging/greyward-dms/evolution/), [installer launcher settings](../environment/session/dankmaterialshell/settings.json) | [Account migration](../tests/test_dms22_evolution.py), [first login](../tests/test_dms20_state.py), [display checks](../tests/dms22/desktop.sh) |
| Desktop and displays | [Session defaults](../environment/session/dms-2.0-defaults/), [plugins](../environment/session/dms-2.0-plugins/), [Fedora 45 overrides](../environment/session/dms-fedora45-plugins/), [DMS packaging](../packaging/greyward-dms/) | [Shell](../tests/test_dms20_shell.py), [display recovery](../tests/test_protected_compositor_display.py) |
| Icons and appearance | [Artwork](../branding/source/), [generators](../tools/), [branding package](../packaging/greyward-branding/) | [Branding checks](../tools/validate-branding.ps1) |
| Files, Office and mail | [Strata](../packaging/greyward-files/), [Office](../packaging/greyward-office/), [MailCraft](../packaging/greyward-mailcraft/) | [Application defaults](../tests/test_desktop_application_defaults.py), [MailCraft build](../tests/test_build_host_mailcraft.py) |

## Trace a protection decision

1. Start with the [Security Center frontend](../security-center/tauri/frontend/) and [native commands](../security-center/tauri/src-tauri/src/).
2. Follow the [domain types](../security-center/crates/greyward-security-domain/) and [backend adapters](../security-center/crates/greyward-security-backends/). Identify which provider supplied each observation.
3. For Context operations, compare the [service implementation](../security-center/security-context/greyward_security_context/) with [D-Bus](../security-center/security-context/dbus/), [Polkit](../security-center/security-context/polkit/) and [systemd](../security-center/security-context/systemd/) policy.
4. Verify the [packaged files](../security-center/packaging/), [SELinux policy](../environment/production/selinux/) and [provider tests](../security-center/security-context/tests/). Exercise the installed workflow with an ordinary user as well as an authorized administrator.

## Repository maintenance

[Source validation](../.github/workflows/source-validation.yml) · [Export rules](../tools/publication-policy.json) · [Export tests](../tests/test_public_export.py) · [Research probes](../tools/experiments/README.md) · [Earlier file inventory](patch-notes/README.md#historical-records)
