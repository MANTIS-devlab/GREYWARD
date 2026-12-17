# Protection review 160

This continues [the 159 review](PROTECTION_REVIEW_159.md). Candidate packages
are Security Center 160, Security Context 160 and Session 49 for Fedora 45.
The reference laptop retained its installed versions. Only the isolated guest
received packages signed by the disposable test key.

## Design decisions

- Keep detection, review and permission separate. ClamAV still reports the
  original verdict. A system-owned SQLite transaction controls the active
  review queue, expiry and action record. All summaries must use current
  owner-scoped evidence. Historical text cannot establish a current threat.
  See [File Security](FILE_SECURITY.md#temporary-false-positive-review).
- Keep filesystem changes recoverable across the SQLite boundary. A durable
  deletion intent permits an explicit retry. The session removes the original
  relative to a checked directory descriptor. A final name swap is still
  possible between the identity check and unlink. An interrupted copy can
  still require manual reconciliation. Never delete an untracked object
  merely because an index is missing.
- Share the private temporary file, file sync, replacement and directory sync
  implementation across DNS, backup, recovery and startup persistence.
  A directory sync error after rename leaves the new file potentially visible.
  Read back before retrying. This helper does not serialize competing writers.
- Keep desktop portal ownership in the session package. The installer used
  to reinstall capture routes that the protected compositor rejects. Use GTK
  for supported requests and leave generic screenshot and screencast routes
  disabled on the protected profile. Preserve locally modified configurations.

## Evidence and boundaries

All 15 routes rendered with fixtures in WebKitGTK at 1100 × 700. Layout
checks cover selected controls and headings. They cannot establish enforcement.
The Fedora 45 guest had SELinux enforcing, LUKS and no network adapter.

| Workflow | Evidence collected | Remaining gate |
| --- | --- | --- |
| Overview, System, Evidence | Signed-in desktop showed unavailable checks offline. Tested provider loss and current detection counts. | Suspend and age transitions on hardware. |
| Applications and Protected Data | Protected login and active protection visible after offline reboot. Checked broker confinement on reference host. | Full application launch matrix and non-admin graphical session. |
| Files, scans and exceptions | Real system bus and ClamAV using a harmless local test signature. Administrator grant survived reboot, other UID denied, revoke restored the count. Quarantine, restore by ACL and delete verified. Injected storage errors, expiry and file changes in tests. | Destructive power loss and physical removable media. The live review command used the bus. Buttons exercised with fixtures. |
| Devices and arrivals | Missing watches and unverifiable USB discovery expose partial coverage and retry. Tested queue and watch recovery. | Hardware hotplug, sensors and mount removal during scan. |
| Network, rules, activity, threats | Reference host returned loaded default allow, zero custom rules and active firewalld to both caller types. Offline guest reported stale data. Invalid DNS policy stops changes until readable. | Live flow decisions, DNS cutover, threat feeds and VPN transitions require a connected test network. |
| Privacy and history | Journal evidence after reboot scoped to caller. Local history stays separate. | Journal rotation, exports and longer retention. |
| Updates | Built WebKitGTK RPM. Upgraded installed pair, then reinstalled final pair through signature-checked DNF5 offline transaction. Restart marker and overlap refusal verified. Final login and package verification passed. | Full Security Center repository transaction, timer catch-up, mixed versions and hardware firmware. Direct RPM installation emitted a transient user-service transport warning. No failed system units after final login. |
| Backup and recovery | Real read-only Btrfs checkpoints and retention. Reject damaged boot archives before pruning. Restic backup, verification and staged restore recovered original bytes alongside edited source. | Full boot into a rolled-back system and recovery from physically independent storage. |
| Desktop integration | Session payload compared to deployed 48. Protected portal login stopped repeated wlr startup failures. | Fresh ISO install and external capture-device tests. |

OpenSnitch, Tetragon and history evidence still need individual SELinux
domain validation. A blanket permission change would obscure service-specific
requirements. No change was made to the reference host's network policy.
