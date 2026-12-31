# Building the offline installer

[Build checklist](ISO_REBUILD_QUICKSTART.md) · [Version sources](../STATUS.md#where-the-version-comes-from) · [Candidate evidence](../patch-notes/0.7.0-auberon.md)

## Inputs

Use a disposable Fedora builder and a verified Fedora Everything netinstall image matching the target release. Review the [baseline reader](../../environment/image/baseline.py), [component builder](../../environment/image/build-components.py) and [offline repository builder](../../environment/image/build-offline.py) before collecting packages. The Git checkout contains source and contracts. Supply the verified media, package inputs and signing material separately.

For Fedora 45, [staging](../../environment/image/build.sh) selects the [desktop receipt](../../environment/production/dms-fedora45-release.json) and [external RPM policy](../../environment/production/external-rpms-fedora45.txt). Check the matched session, enrollment and Security Center packages together. Preserve the signed Office and MailCraft inputs and the offline Flatpak inventory.

## Auberon 0.7.0

The [installer welcome screen](../../environment/image/installer_welcome.py) offers Private by default. [Edition composition](../../environment/image/edition-overlay.py) adds the separately supplied Managed packages. The [release notes](../patch-notes/0.7.0-auberon.md) list both package sets and the validation limits. The public sources do not include the CORE service, signing credentials or a prebuilt Managed endpoint.

## Shared RPM payloads in Cicada 0.6.3

Both offline DNF transactions request file lists to resolve runtime paths supplied by another package. Keep the file lists when regenerating repository metadata. The greeter requires `/usr/lib/dms-greeter/libdux-qt-runtime.so.0`.

After all RPMs are finalized, use [the staging helper](../../environment/image/share-rpm-payloads.py) on a private, disposable copy of `greyward/production`. It previews by default. Pass `--apply` to share byte-identical RPMs across the offline repository, first-boot directory and MailCraft channel. The workspace must support hard links. Keep it separate from source caches and do not write to linked files after this step.

Select hard-link preservation during ISO composition. Verify every path against its expected digest on the mounted image. The [0.6.3 inventory](../patch-notes/0.6.3-cicada-packages.tsv) contains one row per package identity. The shared paths account for the difference between 1,226 RPM paths and 1,206 payloads. [Regression tests](../../tests/test_image_payload_sharing.py) cover repeat runs, different content of equal size, permissions and symlinks.

## Staging and installation

- Use the argument contract in [build-iso.sh](../../environment/image/build-iso.sh). Keep input and output directories separate. Verify the [production stage](../../environment/image/validate-production-stage.sh) and the [installer contract](../../environment/image/installer-contract.py).
- Check [keyboard selection](../../environment/image/installer_keyboard.py) before entering any disk secret. [Kickstart](../../environment/image/installer.ks.tmpl) supplies the target installation steps.
- Re-read the completed media and test dependency resolution without network access. Boot it on an empty test disk. Check the installed release, protected login, service health and a second boot before recording a result.

Older installer investigations are [archived by revision](../patch-notes/README.md#historical-records). Use the instructions for the release you are building.
