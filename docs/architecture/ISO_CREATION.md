# Building the offline installer

[Build checklist](ISO_REBUILD_QUICKSTART.md) · [Version sources](../STATUS.md#where-the-version-comes-from) · [Candidate evidence](../patch-notes/0.6.0-cicada.md)

## Inputs

Use a disposable Fedora builder and a verified Fedora Everything netinstall image matching the target release. Review the [baseline reader](../../environment/image/baseline.py), [component builder](../../environment/image/build-components.py) and [offline repository builder](../../environment/image/build-offline.py) before collecting packages. The Git checkout contains source and contracts. Supply the verified media, package inputs and signing material separately.

For Fedora 45, [staging](../../environment/image/build.sh) selects the [desktop receipt](../../environment/production/dms-fedora45-release.json) and [external RPM policy](../../environment/production/external-rpms-fedora45.txt). Check the matched session, enrollment and Security Center packages together. Preserve the signed Office and MailCraft inputs and the offline Flatpak inventory.

## Staging and installation

- Use the argument contract in [build-iso.sh](../../environment/image/build-iso.sh). Keep input and output directories separate. Verify the [production stage](../../environment/image/validate-production-stage.sh) and the [installer contract](../../environment/image/installer-contract.py).
- Check [keyboard selection](../../environment/image/installer_keyboard.py) before entering any disk secret. [Kickstart](../../environment/image/installer.ks.tmpl) supplies the target installation steps.
- Re-read the completed media and test dependency resolution without network access. Boot it on an empty test disk. Check the installed release, protected login, service health and a second boot before recording a result.

Older installer investigations are [archived by revision](../patch-notes/README.md#historical-records). Use the instructions for the release you are building.
