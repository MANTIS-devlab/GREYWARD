# GREYWARD release status

[Documentation](INDEX.md) · [All release notes](patch-notes/README.md) · [Source guide](REPOSITORY_MAP.md)

| Track | Version | Evidence |
| --- | --- | --- |
| Current source | [0.6.3 Cicada](patch-notes/0.6.3-cicada.md) | [Installation checks](patch-notes/0.6.3-cicada.md#validation-and-limits) · [Desktop sources](../packaging/greyward-dms/evolution/) |
| Downloadable prerelease | [0.6.3 Cicada](https://drive.proton.me/urls/VTQMS62K7G#uAR0SyiJuZwe) | [SHA-256](patch-notes/GREYWARD-0.6.3-cicada-x86_64.iso.sha256) · [94 RPM updates](patch-notes/0.6.3-cicada-changes.tsv) · [Package inventory](patch-notes/0.6.3-cicada-packages.tsv) |
| Legacy releases | [0.5.8 Sophon](patch-notes/0.5.8-sophon.md) and [earlier versions](../README.md#legacy-downloads) | [SourceForge archive](https://sourceforge.net/projects/greyward/files/) · [Sophon validation](patch-notes/0.5.8-sophon.md#validation-and-limits) |

Choose **GREYWARD - 0.6.3-cicada** in the shared folder and verify the checksum before installation. Earlier Cicada releases have separate folders and checksums.

## Where the version comes from

| Question | Authoritative input |
| --- | --- |
| Which GREYWARD version does the source install? | The `release` object in the [production manifest](../environment/production/manifest.json) |
| Which desktop does the Fedora 45 build select? | The [staging script](../environment/image/build.sh) selects the [Fedora 45 DMS receipt](../environment/production/dms-fedora45-release.json). It covers protected authentication. The [external package pins](../environment/production/external-rpms-fedora45.txt) select the DMS 2.2.1 desktop. |
| Which Security Center and Context revisions are packaged? | The [Center](../security-center/packaging/greyward-security-center.spec) and [Context](../security-center/packaging/greyward-security-context.spec) RPM specs |
| Which applications are included? | [Office source pins](../packaging/greyward-office/source.json), [MailCraft packaging](../packaging/greyward-mailcraft/) and the inventory for the specific image |

## Qualification

The [Generation 2 review](security-center/GENERATION_2_ACCEPTANCE.md) identifies which capabilities were exercised on earlier installed builds. The [validation log](security-center/PROTECTION_VALIDATION.md) records the environments and failures. Check the [remaining work](plans/ROADMAP.md) before relying on a particular hardware or recovery scenario.
