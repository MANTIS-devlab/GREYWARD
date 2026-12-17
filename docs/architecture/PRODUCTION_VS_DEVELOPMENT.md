# Installed system and development tools

[Architecture](ARCHITECTURE.md) · [Source guide](../REPOSITORY_MAP.md)

| Stage | Responsibility | Where to check |
| --- | --- | --- |
| Development | Build components and exercise changes in a disposable environment. | [Development setup](../development/DEVELOPMENT.md) |
| Composition | Select the target release, verify inputs and assemble the offline payload. | [Image builder](ISO_CREATION.md) |
| Installation | Configure the target root, packages, accounts and first boot. | [Production manifest](../../environment/production/manifest.json) and [provisioner](../../environment/production/provision.sh) |
| Runtime | Run installed services, enforce policy and present the desktop. | [Session](../../environment/session/), [Security Center](../security-center/README.md) and [Security Context](../security-context/README.md) |
| Qualification | Test the exact artifact, then record what was exercised and what remains unknown. | [Testing](../contributing/TESTING.md) and [release notes](../patch-notes/README.md) |

Use the selected RPM specs, image inputs and installed evidence to decide what ships. A source folder can contain several generations of the same component. For example, the Fedora 45 branch of the [staging script](../../environment/image/build.sh) selects its own desktop receipt and plugin overrides.

Keep host automation, credentials, test identities and VM-specific configuration outside the runtime payload. [Research probes](../../tools/experiments/README.md) document earlier experiments. Their presence does not enable them on installed machines.
