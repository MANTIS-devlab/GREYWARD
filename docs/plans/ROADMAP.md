# GREYWARD roadmap

[Release status](../STATUS.md) · [Generation 2 acceptance](../security-center/GENERATION_2_ACCEPTANCE.md) · [Implementation record](../security-center/PROTECTION_IMPLEMENTATION.md)

## Qualify Auberon

- **Managed.** Complete a full encrypted installation, deferred enrollment and live pairing. Verify first sign-in and recovery with the management service offline.

- **Sign-in.** Repeat encrypted installation, first boot and a cold restart on the exact candidate. Include slow storage, denied admission and a successful retry. Record Secure Boot and hypervisor settings.
- **Updates.** Exercise connected discovery, held packages, offline restart, interrupted scheduling and recovery from the previous release. Check that the session remains protected after each transition.
- **Connectivity.** Check VPN transitions, DNS, store access and signature refresh after an offline install. Confirm that stale data is visible during outages and clears after recovery.
- **Hardware.** Expand [hardware coverage](../contributing/HARDWARE_TESTING.md) for graphics, input devices, suspend and external displays.

## Strengthen the security boundary

Keep owner folder locks separate from per-application grants. Require fresh application identity for a response and preserve revocations across restore. Track the remaining provider and hardware gaps in the [validation record](../security-center/PROTECTION_VALIDATION.md).

Record results against the tested build and hardware. Move verified outcomes into the relevant release notes. The [review guide](../contributing/AREAS_FOR_REVIEW.md) lists areas where independent review is especially valuable.
