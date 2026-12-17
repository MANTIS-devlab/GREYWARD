# Protection review for candidate 159

The reference installation ran Security Center and Context 158. The changes
below are candidates. A successful unit test does not certify the installed
desktop. The host was observed without switching policy or applying updates.

## Where decisions are made

The webview requests bounded commands from Tauri. Rust projects evidence and
evaluates posture. The session bus assembles user activity and forwards
privileged operations to dedicated system providers. Treat session history
as context. Use the system provider and its authenticated caller identity
for permissions, action outcomes and current enforcement.

| Surface | Evidence and enforcement | Verification and remaining boundary |
| --- | --- | --- |
| Overview, System, Evidence | Rust posture evaluator, shell summary, freshness and provider state | Domain and frontend tests. Recheck expiration while suspended on a real desktop. |
| Applications, Protected Data | Enrolled launcher, resource descriptors, AppSec workflow broker, SELinux | Rust selection and intent tests on Btrfs, login and manifest fixtures. Workflow and guard domains observed. Full protected sign-in still required. |
| Files, scans | Authenticated ClamAV provider, scan receipts, session file operations | Two real UIDs on a private bus, tamper, collision, outage, interrupted transfer and retry. Repeat under the packaged SELinux domains. |
| Devices | USBGuard, approved device entrypoint and sensor providers | Lifecycle and UI contracts. Physical hotplug and suspend remain open. |
| Network, rules, activity, threats | OpenSnitch policy and engine, firewalld, flow collector, Feodo, secure DNS | Authorization, rule transactions, age, split DNS and transport fixtures. Verify the policy against live traffic in a guest. |
| Privacy and history | Profile provider, notification preferences, local activity, journal-backed evidence | Provider and projection tests. Review journal availability and export handling after rotation. |
| Updates | Native DNF worker, desktop dependency verifier, Flatpak and separate firmware provider | Real advisory data, real lock contention and mocked preparation. No firmware or system transaction was started. |
| Recovery | Pre-update Btrfs checkpoint, separate backup and restore workflows | Failure and recovery fixtures. A clean boot and a restore to disposable storage remain release gates. |

## Material findings

1. The enabled timer had elapsed with no next run. Its read-only check also
   held a lock required by its own worker. Candidate 159 uses a persistent
   calendar and hands the lock back before the worker validates and serializes
   the plan. Desktop exclusions apply to both check and preparation.
2. Version suffix matching attached other packages' advisories to updates.
   Matching the entire package identifier eliminated 132 wrong associations in
   a 30-upgrade sample. These were associations, not 132 distinct CVEs.
3. A scanner outage could project a clean-looking empty list. Missing media
   could hide a detection. A response without a successful terminal state
   could still display success. All three now retain uncertainty or review.
4. The confined scanner lacked the capability used to change ownership.
   Root-owned temporary files with recipient-only read ACLs preserve that
   limit. A real user test exposed a second issue with search-only directory
   traversal. The fix preserves readable descriptors for scan label checks.
   The production two-phase flow replaces a separate, test-only direct restore.
5. The first-boot, enrollment, desktop and MailCraft fixtures passed. The host
   journal showed a failed MailCraft refresh followed by signed publication.
   The earlier failure cause was not established.

## Remaining release gates

- Build the Tauri RPM with WebKitGTK development files. Install both RPMs
  together on a disposable Fedora 45 guest. Verify timer catch-up, mixed
  versions during upgrade, offline reboot, protected login and rollback.
- Exercise the real administrator and standard-user sessions. The protected
  host session bus refused remote inspection. Check ACL creation and cleanup
  with SELinux enforcing and the scanner's actual private mount namespace.
- Simulate disk exhaustion after object publication and during deletion.
  Directory sync and stored digests improve recovery but the filesystem and
  SQLite are separate transactions. A crash can still leave orphaned objects.
  The source name can change between the last identity check and unlink.
- Review remaining unconfined service domains (including OpenSnitch, Tetragon
  and history evidence) separately. Domain names alone do not measure access.
  Do not remove capabilities without workload and recovery tests.
