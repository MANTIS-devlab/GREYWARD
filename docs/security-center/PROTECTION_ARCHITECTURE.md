# Protection architecture

[Implementation queue](PROTECTION_IMPLEMENTATION.md) · [Verification](PROTECTION_VALIDATION.md)

## Authority

Each privileged provider owns its policy, identity checks and enforcement.
Rust computes device posture through the same library in the GUI and the
fixed read-only helper. Neither is required to enforce policy. UI actions
must cross the original provider boundary with a fresh authorization and
revision check. Never let a cached snapshot authorize an operation.

The helper preserves its v1 digest and includes a v2 assessment envelope.
Check the boot ID, evaluator, observation deadline and check inventory.
A legacy helper lacks boot binding. Accept its valid timestamped check
list only within the short local lease. Discard missing or inconsistent
information. This detects drift and replay across boots, not a compromised
host or an attacker capable of replacing the executable. Session caches
are disposable. [Posture semantics](POSTURE_MODEL.md) govern aggregation.

## Identity and incidents

Preserve separate facts for a firewall decision, process observation and
current feed lookup. Match a process only within the same kernel instance
and incident window at or before the connection, scoped to the caller.
Future observations cannot increase past risk. The bounded query can miss
old evidence. Missing observations cannot justify automatic restrictions.
Path identity does not authorize containment. A later execution in the
same process requires independent executable identity before taking action.

The system journal can attest to completed scan, file disposition and
exception actions by service, UID and event ID. A local timeline is context.
Absent evidence stays unavailable. Journal provenance does not imply sealing.

## Recovery

A captured point, verified archive, bootable system and safe rollback are
four different claims. Administration can run the fixed recovery helper with
`review-restore POINT_ID` to validate the retained point and compare
selected policy and RPM database files without loading snapshot code.
Only match, changed and unknown results leave the helper. Differences can
reflect database maintenance. A match never authorizes a restore.

Desktop reads list sanitized metadata without a challenge. For manual
creation, cleanup and comparison the native Polkit action forwards only
those exact arguments to the existing single-request update socket. Both
ends validate the request. The worker checks its root peer, uses the same
snapshot lock and returns the original JSON and exit status. Never grant
the desktop domain write access to snapshot state. A new service instance
handles each accepted request and exits. Recovery does not expose a restore
command or a general update dispatcher to the desktop.

Before offering rollback, place provider-owned continuity state outside the
root snapshot on the encrypted volume. Require a consistent generation of
revocations, quarantine inventory, USB trust, application and network rules.
Never silently import old approvals. Check package advisories independently.
An unreadable or incompatible generation must allow local recovery without
starting a normal networked session with superseded permissions.

## Failure boundaries and upgrades

Security History keeps the local cursor independent of the recent system
journal sample. Only the first unfiltered security page may add events
absent from SQLite. A category filter is applied by the provider. Requests
with other constraints never append unrelated recent events. Local storage
can fail independently. The journal reader uses the bus peer UID, root
journal fields and a service-specific event allowlist. It has a dedicated
SELinux domain, zero capabilities and a read-only view of the persistent
journal with other persistent logs masked. It still needs access to system
journal contents, so preserve the small, typed response contract.

Enrollment 105 adds the history label and D-Bus association to the existing
eight-module set. Fresh enrollment installs the module before relabel and
bus reload. An already enrolled machine needs explicit policy migration.
Updating the two Security RPMs alone does not migrate that machine.
Activate ReadEvidence before running the extended runtime check. A missing
process fails inspection. Enrollment 109 also confines the observer, sensor, resolver and both OpenSnitch services. Use the extended gate to inspect all eight.

The launcher writes a bounded page request inside the private session
directory. Security Center claims it by rename. A nonblocking kernel lock
arbitrates normal launches and expires with the process. File-context
windows remain independent. Country data has no authority over network
decisions. A transient connection failure returns EX_TEMPFAIL, retains the
last receipt and uses the persistent timer for retry. Integrity failures
still fail the refresh.

## Reviewed response and recovery boundaries

The same event ID travels from an owner-filtered history row or a preceding
kernel process assessment to a rule preview. Only the authenticated policy
service can request the private proof. It resolves the ID again after
authorization and checks the executable generation and policy under lock.
Public rows carry a review hint. A hint cannot authorize an edit. Evidence
must be recent by wall and boot clocks. Earlier boots remain historical.
The host generation is a stat fingerprint observed at ingestion. It cannot
establish signer provenance or prove which inode ran inside a namespace.

The runtime classifier is shared by the picker, policy evaluator, evidence
collector and pattern analysis. A versioned interpreter can carry unrelated
scripts. Never merge its instances into an application scan pattern, read
arguments to guess a script, or issue a script grant by executable name.
The observer reads a bounded systemd Flatpak scope within the PID lifetime
check. A user can name a scope. Display it as a hint and keep deployment
authority with Applications. The hint cannot permit traffic.

A reviewed deny covers future decisions for that path and account for
15 minutes. Shared runtimes require a recorded public IP and port.
Network Activity compares that endpoint with the selected socket before
offering review. The network provider derives scope from the event again
after authorization. Other scripts at the same endpoint can be affected.
Existing connections can survive. The rule stays independent of the sensor. Undo is bound to
caller and exact saved policy. Missing readback clears the undo affordance.

One writer serializes policy and recovery under the revision lock. It
invalidates obsolete recovery bytes durably before primary replacement.
The recovery copy can support degraded reads. A reader never promotes
it to primary. The writer can restore a damaged primary only from an exact, independently
witnessed copy without pending firewall changes. A readable conflict
requires review. The one-minute retry never imports an earlier revision.
After interrupted firewalld edits, affected incoming grants remain
disabled for review. Existing out-of-band grants have separate ownership.

Continuity receipts contain hashes only. Single-device LUKS is required.
The nested subvolume excludes receipts from ordinary root snapshots.
An encrypted receipt is locally mutable by root. A match establishes no
authority to restore access or run earlier packages. No safe automatic
rollback exists without independent revocation and advisory evidence.

## Service activation after enrollment

Package installation does not replay account enrollment. Full protected
desktop migration invokes a fixed, locked service refresh before accepting
an unchanged shell. It requires quiescent enrolled accounts and enforcing
SELinux. First boot and upgrade share label repair and D-Bus association
installation. Refresh checks each critical service domain against a stable
main PID. The history reader refuses to own its bus name outside its own
domain. Upgrade both packages and migrate before evaluating journal health.

## Incident review and policy continuity · 165 / 107

Keep authority with each provider. The confined intelligence observer owns
the correlation database. It reads a sensor export mounted read-only and
uses native systemd status and journal interfaces. Its launcher requires
greyward_intelligence_t. A stale heartbeat or conflicting execution
identity withdraws the incident response action, including during approval.
Independent scanning and policy editing remain available.

One event can open two independent workflows. An exact process link can
support a reviewed outbound deny. An observed home executable or parent
can request a current ClamAV receipt through the caller's user bus. History
and Network Activity share that disclosure. A filename establishes neither
execution-time content nor permission to move the file. Review detections
in Files & scans. A false-positive review changes presentation for one
owner, file, digest and signature for up to one day or reboot. Scanning
continues. No risk score authorizes any action.

New specific application grants bind a root-owned host file generation.
Temporary outbound grants require both wall and boot clocks. Threat
exceptions require that generation, UID, destination and a 15-minute lease.
Older permanent path rules retain their semantics. Scripts, sandbox app
instances, package provenance and executing bytes remain distinct issues.

The network writer invalidates the old recovery copy, persists a pending
digest, publishes the primary, settles the checkpoint and refreshes the
copy. Readers accept only the new digest while pending. A crash before
primary publication can therefore require explicit operator reconciliation.
Keep both files and the checkpoint for review. Never delete the witness
to force acceptance. An untagged legacy primary without a checkpoint is
a first-enrollment trust decision. A missing checkpoint after a tagged
write fails closed for this policy reader.

Recovery comparison checks the retained network rules against a settled
checkpoint on an independently verified encrypted Btrfs subvolume. Ordinary
directories lack snapshot independence. Neither witness prevents root
tampering, complete volume replay or downgrade to an older reader. An
unverified advisory status always precludes automatic rollback.

### Evidence and version compatibility

Disk status joins the exact mount point to a block device and kernel sysfs
evidence. Ext4 and XFS require matching device numbers. Btrfs requires a
single present member with no replacement in progress. A mapped name
alone cannot confirm encryption. The probe recognizes LUKS1 and LUKS2
device-mapper identifiers. Unsupported stacks, inaccessible devices and
ambiguous mounts remain unknown. This does not attest keys or hardware
encryption. Missing SELinux and EFI evidence also stays unknown.

## Installed contract · Center 168, Context 175, enrollment 112

The test set includes session 50 and AppSec 97. Use the complete
set even when the resolver can satisfy a lower minimum. An exact older
AppSec dependency can cause DNF to skip the new reader without failing
the rest of an upgrade. Check the planned NEVRAs and installed versions.

The protected desktop can report the Wayland identity `exe`. Match only
the exact main-window title for decoration. During an explicit signed-out
migration, only the previous known factory layout can move to the exact
new layout. Customized files stay untouched. Decoration carries no authority.

Center and Context require matching minimum releases. Context conflicts with
older enrollment inputs when installed. Keep the 2.0.0-9 and 2.0.0-9.1 DMS
receipts separate. DNF cannot establish that the running service labels and
desktop match. Follow the quiescent migration with the installed gate and
a real protected sign-in. Never refresh a running user's manifest.

* Keep packet interception alive when the decision service restarts. The
  OpenSnitch fallback denies undecided connections once. Ordinary decisions
  use reviewed policy. This does not cover loss of the queue owner itself.
* DNS and rule mutations share a fresh local seat challenge. Each provider
  verifies its own inputs again. The resolver commits to an independent
  checkpoint before repairing the ordinary policy file. A tagged mirror
  cannot establish authority alone. First import of a legacy untagged file
  assumes a trusted installation. Whole-volume rollback remains undetectable.
* A cached observation file is no longer a fallback for a lost DNS service.
  The preferred provider is independent of observed transport and ownership.
* The picker and network service share the host executable classifier.
  Denials can cover shared interpreters. New generation-bound allows and
  threat exceptions require a native executable outside the known shared
  runtime list. This does not identify every plugin, script or app running
  under a host. Flatpak deployment data stays separate from packet identity.
* USB approval binds daemon owner, device number and attachment attributes,
  then verifies live state and persistence. The fixed projection has a D-Bus
  peer grant to USBGuard. SELinux does not filter individual methods here.
  The background service no longer exports unused raw-ID mutations.
  Security Center and the taskbar use the same protected client. A fresh
  attachment projection lists connected devices separately from local
  history, including duplicates. Match allow rules in provider order and
  recheck inventory, policy and owner after joining. Mask quoted USB strings
  before reading rule syntax. Emit only a digest for the stable identifier.
  A legacy history identity may appear new once. Never infer revocation,
  persistent access or recovery authority from this local record.
* Engine readiness depends on installed definition headers and the engine
  probe. A separate desktop read joins systemd unit state with a bounded
  FreshClam result from HistoryEvidence1. Only the result enum leaves the
  journal service. A healthy daemon can have a failed download. Missing
  observations never count as a successful update.
* For private selected files the capability-free parser reads the inherited
  handle into unnamed, short-lived storage only if reopening it fails.
  Staging is bounded to 256 MiB per invocation, matching the single-file
  limit. A larger private selection may be partial. Every submitted child
  needs a result before a folder can be called clean.
* GREYWARD checks RPM signatures and records the SHA-256 of the operation,
  immutable DNF state, transaction and ordered archive digests before
  scheduling restart. The native DNF5 service rechecks these inputs before
  replay. [Upstream replay](https://github.com/rpm-software-management/dnf5/blob/main/dnf5/commands/offline/offline.cpp)
  assumes prior signature verification. Native cleanup handles a rejected
  boot. Manual DNF operations retain their own policy. A root-owned receipt
  detects staged drift, with no protection against a compromised root,
  an older boot environment or replay of the entire storage volume.
  DNF state v2 and transaction v1.0 are explicit compatibility gates.
* Retain the subsecond time of a live network decision. A matching,
  whole-second daemon sample for the same TCP endpoints, source port,
  owner, PID, executable and verdict may confirm that original observation.
  Keep its original identity and time. Never attach that identity to a
  different or unverified packet. A kernel process link can be normal and
  does not imply a suspicious incident.

## Observer and recovery boundaries

The optional inbound importer reads the system journal. The separate flow
observer reads conntrack and a projection of OpenSnitch decisions. Each
has a dedicated SELinux entry point and writable runtime directory. The flow
observer still needs CAP_NET_ADMIN for conntrack. Treat it as privileged
even though it has no policy-writing interface. The inbound importer has
no such capability. Both check their own labels at startup.
Queue arrivals wake the flow observer immediately. Idle periods require
only a five-second heartbeat. Address refresh runs with work pending.
A healthy collector alone cannot certify fresh application decisions.
A lost event, failed dump or subscriber restart during a boot marks the
live history incomplete until a full 30-minute observation window passes
without another gap. The marker counts interruptions, not lost packets.

Continuity v2 extends the encrypted receipt with bounded directory digests
for permanent firewalld configuration, USBGuard and system Flatpak overrides.
It includes the root detection and event database. This last comparison is
coarse because unrelated events also modify the database. A changed digest
cannot establish that a specific permission changed. Missing files, unsafe
links and pending SQLite writes produce unknown evidence. A valid v1 receipt
can verify only its original seven inputs. No receipt replays settings or
authorizes a rollback. Live network and resolver checkpoints retain separate
authority. Per-user overrides, the advisory floor and independent provider
revocation records remain necessary for any future automatic restore.

## Release qualification changes after aee758dc5f

**The next boot has one owner.** The helper stores a signed-package measurement
under the update lock. Only DNF arms it. After arming, require one root-owned
marker, the matching operation, ready state and receipt. Flush metadata and
directories and repeat the identity check. A disappearing claim can mean
cancellation. Never recreate it automatically. The live desktop withdraws a
stale restart action. The boot guard repeats the content verification. Only
one successful root DNF history record with that exact token can confirm
completion after restart. An inaccessible record leaves the outcome unverified.

**A match has a generation.** The encrypted subvolume now holds one bounded
policy-epochs file across recovery points. Capture and review run under the
recovery lock. Each input has an opaque epoch bound to its content and the
Btrfs inode and change times of its files and directories. A change or
unknown observation breaks continuity for that input. Identical replacement
bytes cannot revive a previous epoch. On review only the live root advances
the epochs. Old receipts can show a difference but cannot establish continuity.
This independent veto complements the network and resolver writers. It cannot
reconstruct missed decisions across a rollback of the witness itself or
prove semantic revocation through a provider's transient state. No positive
result authorizes replay.

**Execution evidence is scoped.** The collector classifies a system script
only from a trusted executable path and observed magic. An explicit system
Flatpak deployment path must agree with the root-owned active commit, current
branch and any scope. Neither path establishes the bytes running in a different
mount namespace. Neither is a network rule target. Shared interpreters still
require an exact destination. No argument collection or cross-user memory
access was introduced.

**No new daemon.** The OpenSnitch listener multiplexes long-lived streams
on the async gRPC server, with blocking decisions on its bounded worker pool.
Interface zone reads use firewalld D-Bus directly. Only the provider can
change policy. The resolver consults resolved's routing table for competing
root routes and distinguishes tunnel presence, DNS ownership and independently
verified transport properties.

## Installed contract · 171/183/51/97/117

Center, Context, session, AppSec and enrollment form the tested set.
DMS 2.0.0-9 and 9.1 have separate receipts. The physical trial used 9.1.

**One seat, one publication.** With the seat quiescent and the migration
lock held, prepare the desktop, compositor and Administration files in
one protected sibling tree. Verify the inputs and both manifests, sync
the tree and record the old and new digest sets before exchanging the
parent directories. Authentication bus preparation reconciles a pending
receipt against the complete live pair. Only a recognized state can
retire the intent. A pre-exchange cut can require rerunning migration
against the installed packages. A post-exchange cut must finish recording
the published pair. Never infer approval from a leftover staging directory.
Only known factory key bindings migrate. The terminal must inherit the
user environment without the compositor's private XDG overrides.

**Observe once.** Capture execution evidence at the first kernel exec
observation. Later probes cannot re-identify a process from files that may
have changed. Host file generations and scoped sandbox or script hints do
not attest bytes across namespaces. Keep ambiguous identities out of grants.
Review of a bad recovery receipt still advances live observations. A failed
read of the witness cannot establish a match. Restore remains review-only.

**One scheduler.** The existing timer owns recurrence. Repair an enabled,
elapsed timer on upgrade without starting a stopped or masked unit.
Parse the DNF JSON for both exit codes 0 and 100. Only zero with an empty
upgrade list means current. Before preparation, selected transient network
errors can request a delayed systemd retry using the existing lock file.
Reacquire locks and inspect both claims before doing work. Never synthesize
an offline boot marker from a timer state or an old transaction.

## Production authority and failure boundaries

A protected login, readable inventory and authority to publish kernel policy
are three distinct facts. The installed workflow broker cannot install CIL
or relabel arbitrary home directories. Never give it that authority to make
a review button work. The development compiler remains fixture-only. The
broker gates new registrations and expanded access before preview and again
before commit. Existing revocation requests retain their separate path.
A confined session with no registered folders proves no folder coverage.

The session client verifies capabilities and revision before passing an
O_PATH descriptor. Losing that private bus connection invalidates reviews,
launch leases and their event cursor even when the broker itself is still
alive. Reauthenticate on the next request. Never replay a mutation.

Reopening production enrollment for folders requires a separate publisher
with a fixed operation vocabulary, root-owned durable intent, independent
regeneration from validated inputs, and a verified recovery path for
interrupted relabels. Never accept arbitrary CIL, commands or paths from
the workflow service. Demonstrate revocation and reboot recovery before
advertising the capability.

Protected-seat migration verifies the current authorization receipt and
tool pins, then binds the terminal, worker and fonts to the installed RPM
before exchange. A consistent old receipt alone cannot establish freshness.
Successful GRUB readback keeps a completed oneshot active without a running
process, stopping the retry timer for this boot.

A false-positive decision is a temporary reduction of review urgency. Its
database entry alone carries no authority. The scanner checks an independent
boot-local fingerprint over the complete lease. Under the SQLite writer lock
it replaces the owner's proof set before commit, retaining only previously
witnessed rows and the exact new decision. An interruption may demand another
review. Restored history cannot mint consent. This does not protect against a
compromised kernel or a privileged actor reverting both stores together.

## Overview and incident review

System readiness and observed incidents are independent. An incident does
not change a verified control into a failed control. A passing control does
not dismiss a suspicious process. The provider projects retained evidence
by caller and boot into a [bounded summary](BEHAVIORAL_INTELLIGENCE.md).
The session cannot select another owner. A failed read has a separate
state from an empty result. Reopen by case ID for current evidence before
any response. Conflicting process identity invalidates earlier hints for
that instance, including observations without an actionable file or endpoint.

## Owner folder locks

Use a single static denial type for objects that **no** ordinary desktop app
may open. Never attach grants to it. Individual tool access uses a different
provider and resource identity. The two policy models are intentionally
disjoint. An unavailable provider cannot act as the other's fallback.

- Fresh installations prepare an empty `~/GREYWARD/Private` for the
  initial account and in `/etc/skel` for later accounts. Both components
  start at mode 0700. Existing GREYWARD trees are left alone. No login job
  recreates deleted folders. Unix permissions exclude other ordinary accounts,
  but applications running as the owner still have access until locked.
- Add files in Strata, close them and choose **Lock this folder** in Protected
  Data. The native shortcut accepts only a fixed target, checks owner and
  mode, rejects aliases and nested mounts, and verifies the returned relative
  path. It uses the same approval, readback and unlock flow as the chooser.
  Availability of the shortcut never counts as protection. Existing profiles
  can create the same two private directories or use the normal chooser.
- The system bus activates the confined folder service on demand. Only the
  enrolled caller's kernel credentials select the owner. The service can
  traverse metadata, relabel normal documents and maintain a private ledger.
  The kernel excludes reading document contents or loading policy.
- The chooser hands over a held directory. No webview-selected pathname or
  generic command crosses the boundary. Preview binds the owner, operation,
  object stamps, policy generation and original contexts. Approval requires
  a fresh owner decision, then fresh credential, membership and policy checks.
- Persist intent first. Lock directories from the root down, release in
  reverse, sync and independently verify before declaring completion.
  A partial change is visible. Repair only relocks. Even an interrupted
  unlock needs a fresh explicit decision before releasing anything else.
- A lock affects subsequent access. It cannot revoke prior copies or mapped
  data. It is not encryption. A moved parent needs its original location
  restored. Exact objects and filesystem identity must match. Never guess
  based on names or authorize replacement files.
- Treat the ledger as a veto input in the encrypted recovery comparison.
  Receipts before v4 cannot attest to it. A match never authorizes release.
  Removing the protected session is refused while locks remain. Keep the
  signed provider and the SELinux module available through any recovery.

## Forward upgrades and provider ownership

The enrollment RPM witnesses the previous installation receipt before a
forward upgrade. A condition-only systemd job runs before greetd on the next
normal boot. It verifies the target release, enforcing mode, RPM payloads,
previous receipt and quiescence. It reuses the existing seat publisher and
checks the installed broker before retiring the intent. No timer, new login
authority, automatic downgrade or permission replay. A stale or inconsistent
intent requires review. The previous enrollment and publication journals
remain authoritative. Update enrollment alongside changes to seat inputs.

The fixed worker owns the offline preparation lock. It asks an idle
PackageKit to yield and defers on concurrent work. The PackageKit activation
condition shares that lock and excludes DNF's live offline link. A normal
cancellation or completed offline transaction ends the exclusion. No link
watcher, synthetic reboot claim, package-manager mask or forced shutdown.
One DNF result decoder handles discovery, review and unattended preparation.

DNS provider history is a probe-order hint. Reuse requires the same interface,
scope, configured order and current encrypted provider settings. Every pass
requires fresh authenticated network evidence plus server address, port and
TLS name. A new selection resets the hint. A failure retries the ordered
chain. Split DNS uses the same logic without changing private routes.
