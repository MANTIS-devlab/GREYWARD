# GREYWARD documentation

[Build status](STATUS.md) · [Release notes](patch-notes/README.md) · [Source guide](REPOSITORY_MAP.md) · [Roadmap](plans/ROADMAP.md)

## Try GREYWARD

| I want to… | Start here |
| --- | --- |
| Explore the current source | [0.7.0 Auberon](patch-notes/0.7.0-auberon.md) and [DMS 2.2.2](../packaging/greyward-dms/evolution/). |
| Download and verify an image | [0.7.0 Auberon](patch-notes/0.7.0-auberon.md) or [legacy releases](../README.md#legacy-downloads). Match the digest to the file you have. |
| Understand what protection covers | [Threat model](security/THREAT_MODEL.md) and [Generation 2 acceptance](security-center/GENERATION_2_ACCEPTANCE.md) |
| Check a display, laptop or dock | [Hardware testing](contributing/HARDWARE_TESTING.md) |
| Plan for a failed update | [Recovery](recovery/README.md) and [update providers](architecture/UPDATE_CENTER_ARCHITECTURE.md) |
| Report a problem | [Bugs and hardware](../CONTRIBUTING.md) or [vulnerability reporting](../SECURITY.md) |

## Understand the system

- **[System architecture](architecture/ARCHITECTURE.md)** follows the machine from installation through sign-in to the protected desktop.
- **[Security Center](security-center/README.md)** explains how the desktop evaluates evidence, presents incidents and requests actions.
- **[Security Context](security-context/README.md)** covers service ownership, application networking and privacy indicators.
- **[Privilege boundaries](security/privilege-model.md)** and [protection architecture](security-center/PROTECTION_ARCHITECTURE.md) explain where decisions are enforced.
- **[Production and development](architecture/PRODUCTION_VS_DEVELOPMENT.md)** separates installed components from build tools and experiments.

## Work on GREYWARD

[Development setup](development/DEVELOPMENT.md) · [Installer inputs](architecture/ISO_CREATION.md) · [Testing](contributing/TESTING.md) · [Review opportunities](contributing/AREAS_FOR_REVIEW.md)

[Publication](PUBLICATION.md) · [Documentation policy](DOCUMENTATION_POLICY.md) · [Historical records](patch-notes/README.md#historical-records)
