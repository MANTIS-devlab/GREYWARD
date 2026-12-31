# Local behavioral sensor package

See [architecture, operations and limits](../../docs/security-center/BEHAVIORAL_INTELLIGENCE.md).
`source.json` pins upstream source/BPF archives, including the upstream vendored Go dependency tree. The 1.8.0 package
retires the downstream BTF patch and the separate module overrides.
Supply verified archives to `build.sh`. The builder checks digests and builds
userspace offline. The sensor owns a separate BPF prefix and exposes no TCP
control server. Persistence probes observe write attempts in system and user
service, autostart and environment directories. A match alone does not establish
a successful write or malicious intent. Verify both kernel links against the
current boot and sensor PID before accepting an upgrade.
Generated policies carry a private digest receipt: first-boot account refresh may
replace only unmodified generated files, never administrator edits. Unsupported
sensing is reported as unavailable and is not a login prerequisite.
