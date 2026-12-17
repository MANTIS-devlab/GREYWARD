# Security Context

[Implementation](../../security-center/security-context/) · [Service architecture](ARCHITECTURE.md) · [Provider tests](../../security-center/security-context/tests/) · [Acceptance](../security-center/GENERATION_2_ACCEPTANCE.md)

Security Context connects desktop clients to scoped operations and observations. Each operation has a provider, a caller boundary and a result. Review the [D-Bus policy](../../security-center/security-context/dbus/) and [authorization rules](../../security-center/security-context/polkit/) together with the service implementation.

- **Connections.** [OpenSnitch](OPENSNITCH.md) handles application networking. [Network rules](NETWORK_RULES.md) covers rule lifecycle, visibility and incoming access. [Secure DNS](../security/SECURE_DNS_IMPLEMENTATION_PLAN.md) describes resolver policy.
- **Privacy.** [Live privacy indicators](LIVE_PRIVACY_CAPSULE.md) describe the signals surfaced in the panel. [Local event history](../telemetry/README.md) covers retention and queries.
- **Protected resources.** See [folder ownership](../security-center/PROTECTION_ARCHITECTURE.md#owner-folder-locks) and [session enrollment](../security-center/APPLICATION_SECURITY_ENROLLMENT.md). Starting a user service does not enroll an account.
- **Background.** [Implementation plan](IMPLEMENTATION_PLAN.md) · [Portmaster evaluation](PORTMASTER.md) · [Earlier notes](../patch-notes/README.md#historical-records)
