# Local behavioral sensor package

See [architecture, operations and limits](../../docs/security-center/BEHAVIORAL_INTELLIGENCE.md).
`source.json` pins upstream source/BPF archives, the Go dependency locks and the
zero-fuzz BTF compatibility patch. Supply verified archives to `build.sh`;
the builder checks digests and builds userspace from source. Do not replace
these inputs with an unverified newer release. The unit owns a separate BPF
prefix and exposes no TCP control server.

The [installer builder](../../environment/image/build-iso.sh) requires
`--intelligence-rpm` and verifies the package name before staging. See the
[installer checklist](../../docs/architecture/ISO_REBUILD_QUICKSTART.md) for
current inputs and the [0.5.4 release record](../../docs/patch-notes/0.5.4-sophon.md#selected-component-tuple)
for the earlier package set.

Generated policies carry a private digest receipt: first-boot account refresh may
replace only unmodified generated files, never administrator edits. Unsupported
sensing is reported as unavailable and is not a login prerequisite.
