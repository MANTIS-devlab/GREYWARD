# Generation 2 validation record

Historical baseline through 165, latest qualification below · isolated Fedora 45 · [Architecture](PROTECTION_ARCHITECTURE.md)

| Boundary | Test | Evidence |
|---|---|---|
| Rust evaluator and Tauri | Workspace tests, formatting and Clippy | 214 passed, 22 ignored. No GUI automation implied. |
| Provider contracts | Fedora Python tests | 588 passed and four privilege-dependent tests run separately. |
| File actions | Private system bus and actual UID changes, ACL readback | 11 privileged tests passed including the four above. |
| Status | Stale clock, missing checks, foreign boot, contradictory required evidence | Rejected by the session decoder. An old v1 helper cannot attest its boot. |
| Correlation | Same instance before and after new behavior, unrelated owner, expired observations | A later score no longer changes an earlier connection. |
| Network queue | Four concurrent producers, overflow and cursor paging | No skipped burst in the retained window. |
| Recovery | Root-owned fixture, change, journal sidecar, symlink | Match, changed and unknown never authorize restoration. |
| Service privileges | Reference host, running processes | Two dedicated domains checked. Six additional capability ceilings passed at 161. The new history domain is required by the 162+ extended check. |

Release gates include current and previous provider combinations, real GUI
acceptance, externally connected VPN and DNS transitions, physical devices,
a separately retained policy generation and a successful recovery boot.
Never infer these results from a successful package transaction.

## Update reminders and compatibility holds

Use the last completed system upgrade from the native DNF5 history. Checks, failed operations,
queued restarts and individual package installs do not reset this clock. The posture reader and
the user service use the same [classifier](../../security-center/security-context/greyward_security_context/update_window.py).
A missing or invalid history cannot suppress a known security advisory.

* Before 24 hours, keep pending system updates visible and installable without a maintenance alarm.
* At the first successful refresh at or after 24 hours, notify once per day if system updates are
  actionable or a security fix is held. Restart requests and failed operations remain independent.
* At 72 hours, show Review needed for pending system work. The protection overview escalates
  outstanding security advisories. Routine compatibility holds alone never require review.

Check DNF rows against the pinned transaction, including after fallback to CLI enumeration.
Keep one candidate per name and architecture, prefer the selected version and include security
advisories between installed and proposed versions. Verify that a solver outage reports degraded
coverage, a held-only result offers no install loop, and an unrelated actionable update retains
its install button. Recheck with the desktop session active after an offline upgrade.

## Offline restart handoff

16 December 2026 · Encrypted Fedora 45 guest, SELinux enforcing, no NIC,
disposable signed DNF repository. With Context 198 the timer service prepared
the fixture upgrade and a fresh unprivileged Update1 session reported IDLE.
After cleaning and installing Context 199, the same service prepared the
upgrade. GetTransactionStatus, ResolveSystemUpdate and ApplySystemUpdate
all returned READY_TO_RESTART with one matching ID. After dnf5 offline clean,
a new user bus reported FAILED and refused RestartAndApply. This tested the
installed backend, not a graphical click or the post-reboot history for 199.

## Closed-lid desktop qualification

16 December 2026 · [Reproduction and package inputs](../architecture/DMS_MONITOR_CONFIGURATION.md#closed-lid-kvm).
The physical reference reported a Qt placeholder and DBar errors when both
external screens disappeared with the lid closed. The separate wlroots abort
was reproduced **in isolation** with Fedora 0.20.2-2.fc45 and a persistent
output-management client. No physical crash attribution or KVM timing is implied.

- Packaged Labwc and DMS, backported wlroots, private bus, headless outputs.
  Three runs of six explicit disable/enable cycles included zero displays
  for 0.2–6 seconds, both arrival orders, rotation, a surviving Zenity surface
  on the original output and responsive shell IPC. A queued DeferredAction
  previously ran during teardown. The final three runs had no QML type errors.
- Test-only connector destruction and creation exposed two additional faults.
  A head without make/model was rejected. Allowing it revealed a stale mode
  being interpreted as an instruction to disable both outputs. Two working
  720p heads now stay enabled despite an incompatible saved profile.
  On reconnect the shell restored 2560×1440 at (0,0) and 1920×1080 rotated
  270° at (2560,0), preserving the saved timing and window assignment.
  From triggering the second virtual head to readback, the original 400 ms
  delay gave 606 and 621 ms. The shorter known-pair delay gave 308, 398, 382,
  329, 455 and 377 ms in three runs, both orders. These include IPC and
  sampling, exclude cable detection and panel wake, and have a further
  650 ms stability check. Virtual timings do not establish physical refresh.
- A longer run left both connectors absent for 60 s and delayed the second
  return by another 6 s. The same surface and mixed layout were verified
  422 ms after triggering the second head. The reverse order with 5 s away
  took 361 ms.
- With the same headless fixture started with no outputs, IPC responded
  before the first head. The pair appeared with the expected layout after
  attachment. QuickShell still logged transient layer placement warnings.
- The final DMS 12 test shell digest was
  `93ec57fd1850a07c3e834d8c9b64f6e565435f1d02b4c457b05cc03c2c3039a6`.
  DNF5 offline upgraded an earlier encrypted Fedora 45 guest with the signed
  test package group, including Enrollment 131, AppSec 103, Session 55,
  Center 183, Context 198 and the wlroots backport. Verified this digest in
  the installed receipt and clean RPM file checks for DMS, Enrollment,
  Session and wlroots. SELinux enforcing, no failed units. Graphical login,
  Super+L, lock and password unlock returned the same shell PID. This guest
  had no NIC and used virtual VGA. No release signing key was used.
- Separate locked-seat fixture with synthetic input reconnected the keyboard
  while both outputs were off. No focus while dark. The returning lock surface
  received the key. Test-only protocol access is excluded from production.
- In an earlier build of this package group the upgraded encrypted guest
  skipped repeat migration on a second boot. A guest USB hub, mouse and
  keyboard initially required approval. After explicit trust they reappeared
  on both unlocked and locked reconnects with the same desktop process.
  Unlock succeeded. This exercised USBGuard separately from the display test.

Hardware gates remain in [Hardware testing](../contributing/HARDWARE_TESTING.md#closed-lid-kvm-qualification).
Check transient QuickShell layer warnings and real panel wake times there.
No production install, USB policy exception or change to the user's lid policy.

## Update and hardware rehearsal

16 December 2026. Two disposable UEFI guests used the same encrypted Fedora 45 base, kernel 7.3.8-300.fc45, SELinux enforcing and no network adapter. Temporary local keys signed the test RPMs and repository metadata. Fedora supplied the signed WireGuard dependency. The entry point was DNF5 offline upgrade, with later runs through the installed GREYWARD worker and timer.

| Exercise | Observation |
| --- | --- |
| Upgrade from Enrollment 101, AppSec 95, Session 48, Context 158 and Center 156 | Enrollment 127, AppSec 102, Session 52, Context 196, Center 183 and DMS 2.0.0-11 installed on standard virtual VGA. Seat migration took 31 s. The protected desktop opened. The next boot skipped the completed migration. |
| Interrupted or damaged update | The worker created a recovery point and armed a signed test package. Truncating its stored RPM made the boot verifier reject it. DNF cleanup removed the restart marker. The previous version remained installed and the next preparation and offline upgrade succeeded without manual cleanup. |
| Repeated automatic update | The installed service prepared Context 197. A second invocation preserved the marker inode. After reboot, package verification passed and a no-update check left no marker. One earlier attempt reported PackageKit busy. An idle daemon yielded on retry. |
| Driver request | The installed worker rejected an unrelated package after the repository check. It reported degraded status and left no pending restart. Simulated repeated aliases, an unavailable RPM inventory and non-UTF-8 device labels have separate regression coverage. |
| Two CPUs, 2560 MiB and QEMU VMware SVGA emulation | The kernel rejected this emulated device before and after the upgrade. With no DRM card, Labwc crashed repeatedly. Session 52 with Context 197 completed migration in 32 s. A basic graphics boot restored the firmware framebuffer, protected desktop and verified GRUB success. This does not qualify VMware hardware. |
| Session 53 | Installed the signed RPM in the second guest. Unbound the simple framebuffer before starting greetd. The greeter waited unprivileged through a 22 s outage with zero restarts. Rebinding restored the graphical prompt. A second interactive login opened the desktop. SELinux stayed enforcing and the four changed RPMs verified. |
| Power loss in the installed seat upgrade | Repeated the Gen 1 upgrade with Session 53 and Context 197. Reset the encrypted VM 14 s into migration at Enrollment 127 and again at 128. The original boot recovered but left 48 MiB. The second retry cleared both workspaces, kept greetd inactive during verification, finished in 30.17 s and started greetd 0.10 s later. Graphical login passed with SELinux enforcing. |
| Interrupted RPM pre-install | Ran the signed 129 pre-install script with a synthetic intermediate release (128.1), leaving the installed RPM at 128. A real offline transaction to 129 superseded that intent, reconciled in 28.98 s and opened the desktop. RPM verification passed. Separate tests interrupt before and after the directory exchange, after receipt replacement and after intent removal. Changed account fields, a changed source RPM, missing inputs and reversed version ordering fail closed. |
| Protected login under failure | An injected D-Bus check failure previously left greetd active. Installed the signed Enrollment 130 offline. A 2 s lock holder delayed startup by 1.85 s and recovered automatically. An 8 s holder stopped startup at 5.13 s and tty1 showed recovery instructions. After release, started greetd with a simulated pre-install-only record for 131. The service reverified the installed 130, removed only the pending intent and returned to the greeter. A further normal encrypted boot skipped migration, ran the D-Bus check and opened the protected desktop with no failed units. |
| Session 54 | Black Box reported a Git prompt initialization error in the upgraded guest. Verified the pinned Powerlevel10k archive and extracted helper digest. The GREYWARD boot verifier checked the signed transaction for Session 54. On the next desktop, Black Box opened without the error and displayed the Git revision in the Oh My Zsh repository. The FileManager1 ShowFolders call opened Strata even with both Strata and Nautilus registered. |
| Security Context 198 | Verified the signed offline transaction at boot. In the actual desktop, GetPrivacyCapsule showed Secure DNS waiting for a network. Masking and stopping the DNS owner inside the guest changed the response to needs attention and raised the desktop warning. Restoring it returned to waiting. Enrollment 130, Session 54, AppSec 102, Center 183 and Context 198 passed RPM verification. SELinux was enforcing and systemd reported no failed units. This guest had no NIC, downloaded threat feed or antivirus database. Their warnings remained visible. |
| ISO input rejection | Ran the staging checks on actual RPM payloads. The protected startup check accepted Enrollment 130 and rejected 129 at the missing greetd drop-in. The connectivity check accepted Context 198 and rejected 197 at the stale privacy capsule. |
| Build and interruption checks | The isolated Session builder produced an RPM and reused it on the next run. Staging accepted the matching launchers and rejected each stale fixture. Tests also cover disappearing ports, missing policies, helper timeouts, partial writes, changed boot claims, app-provider failures and transient publisher errors. |

Release gates remain open for the final combined clean ISO, real Polkit and connected application updates, live MailCraft publication, power-loss rollback, sustained load, physical GPU and dock transitions and firmware diversity. No kernel argument or production policy was changed outside the test guest. A machine without a usable framebuffer still needs hardware or driver recovery.

## Fedora 45 qualification

Use a disposable LUKS/Btrfs installation. Keep the release key outside
the guest and sign QA copies with a disposable key. Start with Center 156,
Context 158 and session 48. DNF5 with local package signature checking and
all repositories disabled installed both 161 builds and session 49 offline,
then the 162 and 163 pairs in separate transactions. All three completed
across encrypted restarts. RPM verification passed, SELinux stayed enforcing
and the native helper and session decoder agreed on unavailable coverage
without a user portal or current security update evidence.

The guest retained enrollment 100. Loaded the services module and bus
association from 105 separately, relabeled the reader, reloaded D-Bus
and reactivated the reader. A process using the same domain without the
service mount restrictions could not read a home file, shadow or application
policy and could not create an IPv4 socket. Rechecked history after stopping
the unit. All eight running checks passed after activation. Five are
capability checks only. The full enrollment upgrade still needs a protected
login and compositor migration test.

Run `python3 -I security-center/tests/scan-history.py` as a regular user
with current definitions. The test scans one benign file, checks its
contents and verifies owner-scoped journal evidence with the local timeline
unreadable. Missing definitions rejected the guest scan. Supplying definitions
enabled the scan. The first receipt survived the 162 update. A second scan
produced a separate receipt. A real retained point rejected unprivileged
inspection, detected a private mount with different rules and detected the
changed RPM database after the update. DNS was unknown. No restore was run.

An isolated 1,500-flow insert run took 4.051 s on the previous code and
0.315 s with the index. Both retained 1,500 rows. This excludes persistence
and country lookups and is not end-to-end throughput. Enrollment passed
four compositor tests. Installer enrollment passed 23 tests and the image
input checks passed 15. Checked enrollment and context inputs directly
against the built RPM payloads.

On 163 the journal retained three real scan outcomes. An unrelated UID
received zero. Temporarily masking the history service prevented activation
while the scanner and workflow broker remained active. After unmasking,
the same three records were available with SQLite offline. The reader ran
in greyward_history_t with no history AVCs on that boot. The disconnected
GeoIP refresh reported DEFERRED, left the receipt alone and scheduled no
new worker. The existing timer owns retries. The greeter was active with
zero failed system units at final readback.

The 162 graphical binary failed to restart when an isolated PID namespace
reused the previous process ID. With 163 the packaged binary suppressed
a duplicate, survived a forced termination followed by relaunch, consumed
a History navigation request and opened a 1440 × 900 window under Xvfb.
This is a window-lifecycle check. It cannot certify a protected Wayland
session. Frontend tests passed 201 cases. Repository, static and branding
checks passed. Cargo tests ran independently of RPM assembly.

The QA RPMs are unsigned locally. Only disposable guest copies were signed.
No public release or live migration has been authorized.

## Post-163 isolated integration

Disposable Fedora 45 QEMU/KVM, no external NIC, enforcing SELinux,
LUKS/Btrfs, enrollment 100. Initial trials used staged modules and
unit overrides. These trials preceded final freshness, interrupted
firewalld handling and desktop comparison changes.

* A real kernel observation for UID 1000 produced a reviewable host event.
  The manager resolved it over the system bus. The authorization callback
  was a test substitute. With a veth and isolated network namespace,
  connections to a local listener succeeded before review. During the deny
  UID 1000 timed out and UID 1001 connected. Stopping intelligence did not
  undo enforcement. After removal UID 1000 connected again.
* Deleted recovery data regenerated on the service timer. With the backup
  truncated and writes synced, forced power loss and a cold boot preserved
  the active revision 4. Readback confirmed reconstructed content.
* Checked 0700 continuity storage outside the retained root snapshot.
  Network policy initially matched, then showed changed across restart.
  Absent DNS evidence remained unknown. Newer desktop and Administration
  inputs matched. Directory exchange and its reversal preserved inode identity.
* Observed read-only policy and recovery mounts and writable telemetry
  and quarantine inside the scanner. Real ClamAV used an isolated harmless
  test signature. A clean file passed. A detection rejected an unprivileged
  review, accepted an authorized temporary exception, and detected again
  after revocation. Quarantine and restore completed with digest readback.
* Separate local tests used a private bus with real peer UID changes.
  Tested cancellation, changed identity and expiry, malformed policy,
  competing revisions, interrupted grants, late service availability and
  receipt mismatch. Native firewalld recovery was exercised with a model.
  The graphical Polkit agent, desktop login and removable devices still
  require full qualification.

### RPM and live session qualification

In the same isolated guest, DNF5 with repositories disabled and local
package signature checking installed the QA-signed 164 pair. Removed the
control plane and observer test overrides before reboot. Four active
providers, current policy LOADED, zero custom rules. RPM verification
reported only the deliberately modified network configuration. A live
comparison reported changed packages, unavailable DNS and an older
receipt mismatch. Earlier prototype receipts omitted two checks.

The original standalone builder selected 1.6.2-26 on Fedora 45. Fixed the
selection in both builders. The current enrollment 106 receipt requires
DMS 2.0.0-9.1. The guest has 2.0.0-9. Used the explicit matched factory
receipt to build a separate guest-only enrollment 106 for that generation.
Installed with AppSec 96 and session 49 from 95, 48 and enrollment 100.
Full migration refreshed authentication and session inputs. A second run
reported already current. Desktop and Administration hashes matched on
reboot. No dependency bypass or production signing key was used.

The extended check exposed history running unconfined on the old policy.
Rebuilt and reinstalled Context and guest enrollment. Direct invocation
outside the history domain was refused. Quiescent migration applied the
service module, executable labels and D-Bus associations. All eight
running checks then passed, including after another encrypted restart
with the history unit activated. Three domains verified, five ceilings
only. D-Bus reactivation returned AVAILABLE under greyward_history_t.
An active user prevented another service refresh before mutation.

Signed in through greetd with a temporary disposable guest credential.
Verified active protected Wayland labwc and DMS, opened Security Center
via Spotlight and navigated to Backup & recovery via keyboard. Session
coverage was active. Overall posture correctly remained unavailable
with missing evidence offline. Three recovery points were visible.
Did not complete graphical comparison authorization, interactive
containment or Administration console qualification.

Local runs on the integration tree included 608 Python tests with 10
environment skips, 17 separate privileged checks covering the skipped
cases, 215 Rust tests with 22 ignored, 205 frontend tests, 18 migration,
24 installer and 15 DMS build-input tests. Recheck real firewalld power
cuts, 104 upgrades, the actual 9.1 desktop, hardware and connected
workflows before promotion. The 9.1 RPM and pinned source, vendor and
toolchain archives were absent from the local builders.

## Integration from 8ee6fd21 · 165 and enrollment 107

**Runtime evidence.** A disposable Fedora 45 guest ran two boots with
SELinux enforcing, LUKS, Btrfs and no external network. Source payloads,
labels, D-Bus associations and the systemd override were staged directly
in the guest. The full RPM migration remains a separate gate.

- The intelligence provider ran in greyward_intelligence_t with a read-only
  export mount. Both sensor links were verified. Native unit and journal
  reads reached ACTIVE. A longer run caught a SQLite sort failure. After
  switching temporary storage to memory the same workflow succeeded.
  A denial reading the OpenSSL configuration remains under investigation.
- A user-owned launcher started a host shell. Kernel evidence identified
  the parent. The caller's bus read a clean scan, then detected changed
  content and a real ClamAV verdict from a harmless local test signature.
- A temporary allow expired at reboot. After removal, replay of both older
  policy files caused unavailable status and a deny default in the reader.
  A damaged primary with matching recovery data was restored byte for byte
  after service restart. Runtime network evidence later aged out offline.
  There was no packet delivery claim or interactive Polkit acceptance.

**Follow-up tests.** Later changes include the independent snapshot comparison,
pending-write veto, sensor health recheck and effective mount gate. They were
tested separately from the guest. The tests killed a separate writer at
each of five rename boundaries, checked a warm decision reader, restarted
the writer and replayed the old primary. They cover process loss, not an
actual power cut. A real mount namespace passed with a read-only bind and
failed with a writable bind.

The packaged Context modules ran 620 Python tests with four fixture skips.
The two private bus tests ran separately with actual UID separation and the
two GeoIP tests ran with a real MMDB. Enrollment passed 24 checks and
desktop migration passed 18. The 206 frontend contracts passed. Headless
Chromium exercised English and French controls, long paths, duplicate
binding and the full History to Files navigation with a simulated Tauri
bridge. Native graphical authentication and live user switching remain open.

The WebKitGTK test in `security-center/tests/incident-webkit.py` used
headless labwc and a private bus. It opened detection review and cancelled
the network block preview with simulated IPC. This exercised rendering
and navigation without invoking a real authorization agent. A separate
read-only probe with the storage backend reported encrypted root and
home on the physical reference machine and unknown on an isolated root.
The Windows repository, branding and static checks passed.

**Fedora 45 package rehearsal.** Built Center and Context 165 and enrollment
107 in isolated roots. Rust formatting and workspace Clippy passed. RPM
checks ran 217 Rust tests with 22 ignored. The extracted Center executable
ran under isolated headless labwc with no host bus. Overview, History,
Activity, Files, Recovery and System opened. System displayed unknown
encryption for the inaccessible backing device.

On a private copy of the reference RPM database, transiently signed test
copies passed signature verification and dependency checks through
164/106 then 165/107. Both individual Center and Context upgrades from
164 were rejected. A truncated package failed verification. This used
test transactions and database-only updates without scripts or triggers.
It does not qualify enrollment, production signatures, installed updates
or reboot. Local QA packages are unsigned and outside the release tree.

## Installed rehearsal from 7733b8c9 · 2026-12-15

Private Fedora 45 KVM overlay of an enrolled system, LUKS and Btrfs, enforcing,
DMS 2.0.0-9. No external NIC. A veth pair and a separate network namespace
provided local HTTP. All package keys and signed test copies were disposable.
No production install, public artifacts or factory input changes.

| Exercise | Result |
|---|---|
| Installed upgrades | Started on enrollment 101, Context 158 and Center 156. Upgraded prerequisites, ran the protected DMS migration while signed out, then rehearsed 166/108 and 167/109. Repeated the migration. Encrypted restarts and protected graphical login succeeded. |
| Desktop | Reproduced inherited read-only storage failure. On Center 167 opened Overview, Network security and Files & scans through the normal protected terminal. Administration reviewed and ran a harmless command, then returned to the ordinary desktop. History activated on demand. The USB projection returned an empty list with no error. |
| Authorization | Cancelled native graphical DNS authorization and confirmed unchanged Quad9. Approved Control D on retry, confirmed both copies and subsequent boots. Used the session API and graphical authorization to deny one account's curl for 15 minutes. Its request timed out, the control account got HTTP 200. Authorized deletion restored HTTP 200. |
| Failure injection | Before the queue change a decision-service crash let the restricted account connect. On 167, a real process kill left the queue up, the restricted request timed out and permitted HTTP recovered. The independent queue owner's loss remains unqualified. |
| Recovery | Created a real recovery point. Seven inputs initially matched. After revocation, network comparison showed changed and checkpoint conflict while the old receipt still verified. Replaying old policy did not authorize traffic. The resolver reconciled a weaker mirror back to the checkpoint. Package comparison changed across upgrade. No live rollback. |
| Scan | 168 separated an active updater from a failed offline download and missing definitions. With current definitions, reproduced a private 0600 file failure. On 169 and 170 the capability-free parser completed the benign scan. The same receipt remained valid on the next boot. On 171 Files & scans showed current definitions, active daemon, failed refresh and completed scan together. |
| Offline integrity | Native DNF5 reported skipped signature checks at replay for both local and signed-repository staging. Bootstrapped the 170 guard on the disposable guest. Changing one byte of transaction metadata vetoed the boot transaction, preserved 169 and triggered native marker cleanup. Cleaned and restaged, verified signatures, then booted 170. The installed GREYWARD prepare_dnf worker path staged 171 from a QA-only signed metadata and package repository. The guard passed again, DNF completed, and the ordinary account's history check matched exactly the intended operation and rejected an unrelated ID. |
| Correlation | A local user connection on 170 lost process attribution when seconds were rounded. On 171 the desktop API linked the live decision and the kernel outbound observation to the same process instance. No suspicious incident was expected. This proves one TCP path only. |
| Installed gate | After activating History and observing traffic, seven of eight checks passed, including all eight service domains and ceilings, sensor startup, encrypted checkpoints and the loaded policy. Disconnected DNS kept the overall result false. The on-demand History provider must be exercised before the read-only check. |

Run tests/qualify_installed_generation2.py as root with isolated Python after
exercising the desktop. Preserve its nonzero exit on missing evidence. On the
reference DMS 2.0.0-9.1 package set only a disposable signed RPM transaction
test against a copy of the installed database passed. Scripts and triggers
were excluded. Available space was checked separately from the read-only
builder. Unsigned local QA RPMs are outside the release tree.

Context 171 ran 632 Python cases with 14 skipped in the unprivileged run.
A separate isolated root run passed 74 cases covering the skips, including
private buses, actual MMDB data, descriptors and interrupted policy saves.
Enrollment passed 24 cases. Center passed 218 Rust and 206 frontend cases.
Webdriver suites requiring the unavailable Tauri service were not run.

Outstanding evidence includes connected VPN and DNS, device hotplug,
a production-channel graphical upgrade, physical DMS, complete power-loss
recovery and multi-account incident response. Nonfatal denials remain for
optional process metadata and parser probes. The isolated desktop also
reported a shell gitstatus startup failure. The comparison below supersedes this earlier baseline.

## Installed convergence qualification · 2026-12-15

Private Fedora 45 KVM guest, SELinux enforcing, encrypted system, no external
NIC. The installed baseline used Center 156, Context 158, enrollment 101,
session 48 and AppSec 95. Final installed versions were 168, 175, 112, 50 and
97 respectively, with DMS 2.0.0-9. A disposable key signed test media only.

| Boundary | Observation |
|---|---|
| Upgrade | Bootstrapped prerequisite packages and the protected session migration, then installed 167/171. The DNF5 offline boot guard accepted signed 168/172. An altered stored transaction for 173 was refused. The guest retained 172 and the unscheduled plan. A new request through the installed worker succeeded on reboot. |
| Repeatability | Applied 174 with live DNF. One session 50 attempt returned to a normal boot with a prepared plan but no marker. No cause established. Explicit DNF rescheduling succeeded. Both subsequent offline operations for 175 and the matched 97/112 pair passed. Enforce the AppSec dependency because DNF previously skipped an incompatible update. |
| Login | Repeated quiescent migration preserved both desktop and Administration manifest hashes. Verified those hashes again after sign-in. One set of window controls visible. No failed units. The workflow cache write denial count went from 57 on one earlier boot to zero after sign-in and device review. Other optional probes and the shell gitstatus warning remain open. |
| Authorization | Observed snapshot lock denial after successful graphical authentication. Reused the restricted worker socket. Verified graphical cancellation, retry, comparison and manual creation after the fix. No general write grant to the desktop guard. |
| Continuity | A v1 receipt reported partial coverage. A current v2 receipt matched eleven inputs. Added a USB rules fragment in the disposable guest. The comparison detected USB drift despite an unchanged primary file. No settings were replayed. |
| Devices | A virtual USB tablet was blocked again on reboot after temporary approval. The previous projection omitted it. Verified its presence in System & devices as an external input requiring review after the fix. |
| Failure injection | Killed the optional flow collector. It restarted once and reported degraded coverage with one interruption. The desktop reported the gap. A clock test covers expiry. Observed the inbound journal cursor, confined conntrack child and flow spool. No collection claim for periods of lost evidence. |
| Evidence | Brave exposed an owner-specific Flatpak scope in real events. Some helpers had no scope. Both remain hints. Guest-local HTTP returned 200 using a test network namespace. A repeat namespace setup was blocked by automatic approval review. No external traffic or full graphical containment chain was qualified. |
| Installed gate | Seven of eight after exercising History and fresh traffic. All checked service domains verified. After idling the network policy became STALE and six checks passed. Fresh local discovery traffic restored LOADED and seven checks. DNS stayed disconnected. Overall gate correctly remained closed. |

### Generation 1 comparison

Run tests/benchmark_generation2.py in a fresh process with each version's
security-context on PYTHONPATH. Same isolated host, alternating A/B/B/A,
five warmups then 50 pages per run. Each page contains 120 decisions and
64 process keys with eight candidate observations each. The fixture injects
the feed and process snapshots. This measures decoration CPU time, excluding
IPC, collection, disk and rendering. Values are from the final rerun.

| Version | Indicators | Median ms per page | p95 ms | Peak RSS KiB |
|---|---:|---|---|---|
| 967fcd1 | 0 | 4.779 / 4.654 | 5.161 / 4.808 | 26460 / 26776 |
| Context 175 | 0 | 5.397 / 5.498 | 5.580 / 5.811 | 26876 / 26924 |
| 967fcd1 | 1024 | 15.959 / 15.891 | 16.359 / 16.527 | 26716 / 27032 |
| Context 175 | 1024 | 6.348 / 6.367 | 6.905 / 6.503 | 27132 / 27180 |

Building one indicator index per page cut median CPU by about 60% with the
feed. The empty-feed path cost roughly 0.73 ms more per page. Peak process
memory increased slightly. The idle flow loop now wakes on queued work or
a five-second timeout instead of a half-second timeout.

Before optional observer activation the installed guest had seven active
GREYWARD services at both endpoints. Installed service definitions rose from
21 to 23 and timers from three to four. Summed active service MemoryCurrent
was 372011008 then 318345216 bytes. Userspace boot times were 9.601 and
9.580 seconds. These are single samples with different warm-up periods.
They establish neither a memory saving nor a faster boot. The observed
upgrade behavior is qualitative. No long-term maintenance rate was measured.

### Matched policy recovery faults

Run tests/compare_generation2_recovery.py with the same two source versions
in separate disposable root namespaces. Each test uses fresh directories
and the real policy writer, locks and recovery code. A reader remembers
allow before a second writer changes the default to deny. A cold reader
has no cache. Each pair below gives the warm then cold reader outcome.

| Fault after policy change | 967fcd1 | Context 175 |
|---|---|---|
| Malformed primary | allow / deny, primary stays broken | deny / deny, primary repaired on startup |
| Both files damaged | allow / refused | refused / refused |
| Both files restored to earlier version | allow / allow | refused / refused |
| Interrupted directly after primary rename, then both files restored | allow / allow | refused / refused |

The original in-memory reader returned an obsolete allow in four of four
fixtures. The current reader returned zero. Refusal means the provider
could not read a trusted policy. The fixture measures no packet verdicts.
The witness remains outside the restored files. This is an interrupted
writer simulation, not rollback of the witness or a hardware power cut.

The 967fcd1 helper checked the DNF5 scheduling marker but lacked the
additional GREYWARD offline integrity hook. Only the newer boot path
underwent the installed tamper test. No inference about native DNF5
signature enforcement on the older installation follows from this.

### Build coverage and exclusions

Built all five local packages. The unprivileged Python run had 641 cases
with 15 skips. The isolated privileged run passed 80 cases. Protected session
migration passed 19 cases. Node passed 206. Center RPM Rust checks passed
218 with 22 ignored. AppSec RPM checks passed 213 with 22 ignored and overlap
the Center checks. Three Webdriver suites and the PowerShell repository
checks did not run. The latter require pwsh on the working checkout host.
Manual guest testing exercised the protected desktop and native prompts.

The separate DMS 2.0.0-9.1 variant passed RPM dependency simulation against
a copy of the reference database without scripts or triggers. This does
not qualify that desktop. Unsigned local packages and SHA256SUMS are
retained under .local/gen2-response/unsigned-175 in separate guest and
reference directories. No production, factory or public release change.

## Installed qualification from aee758dc5f · Center 169 and Context 179

### Upgrade and recovery

Used an isolated enforcing Fedora 45 guest with encrypted storage, session 50,
AppSec 97 and enrollment 112. Installed the first guarded pair 168/175 through
a separate trusted local install. Subsequent upgrades used a disposable signed
repository with both package and metadata checks enabled. No key ships in the
candidate. Five successful offline cycles included test package 1 → 2, test
package 3 with Context 176, test package 4 after a native cancellation, test
package 5 with 169/177, then Context 179. The last two used Update All and
Restart in the actual desktop with protected prompts. Verified signatures
again at boot despite DNF skipping its own offline OpenPGP recheck.

- Native offline clean removed the marker. Only a new explicit request staged
  the next transaction. DNF recorded it as transaction 8. Escape from the
  graphical prompt left no marker. Fixed the incorrect failure message for
  dismissal (126) separately from denial (127). The revised mapping has
  automated coverage. The observed dismissal was on 176.
- Reboot alone and elapsed time no longer establish success. Verify matching
  root DNF history. Desktop confirmed transaction 9 after login. The old
  history projection lost upgraded RPMs when they left the pending list.
  Context 179 pairs completed replacement rows by package and architecture.
  The user timeline is a convenience view of the latest transaction and can
  miss intervening changes. It has no authorization role.
- Failure tests cover synchronization errors, cancellation during sync, wrong
  operation, an alternate systemd claim and altered input. The original
  intermittent marker loss did not recur spontaneously. Durability, ownership
  checks and honest failure reporting close observed gaps. Causality for the
  earlier loss and real power-cut behavior remain open.
- In the guest, created and reviewed a manual recovery point. Encrypted v3
  receipt verified, all eleven comparisons matched and DNS and network
  checkpoints matched. Touching the USBGuard rules without changing their
  SHA256 left the service active. Only usb and usb_policy became SUPERSEDED.
  Independent generations veto reuse on observed change. They cannot detect
  every unobserved write or rollback of the entire storage volume. No grant
  replay or automatic package downgrade is authorized.

### Desktop and enforcement

After upgrade 10 the authenticated desktop showed Context 177 → 179,
SUCCESS and DNF5 #10 in Update history. The transaction read COMPLETE.
All three user state files were 0600. Update sources correctly showed
degraded with the removable repository detached. SELinux enforcing and
no failed units on the final boot.

- On 168/176 an inert executable copied to Downloads produced a real sensor
  incident. In History, reviewed the sleep process and approved a 15-minute
  user-scoped outbound block for /usr/bin/sleep, verified the persisted rule,
  separately authorized Undo and verified removal. No packet claim for sleep.
  Corrected an erroneous broad-change summary for a reorder-only difference.
- On 169/177, opened an incident file with no scan record. Missing definitions
  prevented scanning. Loaded the signed ClamAV database in the guest, verified
  daily 28212, restarted the scanner and scanned through the same desktop
  workflow. One file, no threats or errors.
- Installed classifier smoke covered an active system Brave deployment, a
  firewall-cmd script, python3.15 and a sandbox /app path. Only the canonical
  deployment identified a specific Flatpak revision. Scripts and sandbox
  hints cannot authorize grants. No execution-time attestation was proven.
- The [peer fixture](../../tests/fixtures/generation2/peer.sh) connected a
  private NetworkManager WireGuard profile (prtnqa, 10.77.0.2/24) to a
  separate namespace with [DNS](../../tests/fixtures/generation2/labdns.py)
  at 10.77.0.1. A tunnel without confirmed DNS was recognized as unconfirmed.
  With the resolver active, the [installed gate](../../tests/qualify_installed_generation2.py)
  with --vpn-test passed all nine checks including the uncached answer on
  the correct link. Killing the OpenSnitch control plane on 179 produced one
  automatic restart, LOADED and nine passes after fresh traffic. Stopping only
  the DNS server preserved VPNOwned but failed the answer check and overall
  gate. Restart restored all nine. This isolates ownership from reachability.
  No public egress, commercial server or phone gateway was involved.

### Same-guest resource comparison

[Sampler](../../tests/measure_generation2_guest.py), two 30-second greeter
windows per endpoint. Seven running system GREYWARD service cgroups in both.
CPU is percent of a core. Wakeups are sched_wakeup events for stable service
threads in a private tracefs instance. Memory includes charged cache. Growth
is allocated bytes under /var/lib/greyward and /var/log/journal excluding
recovery. Boot is systemd userspace only. This small sample does not predict
battery life, long-run log retention or physical boot performance.

| Installed Center/Context | CPU % | Wakeups/s | Memory bytes | Growth bytes | Boot seconds |
|---|---|---|---|---|---|
| 156/158 | 2.984 / 3.032 | 984.91 / 997.79 | 275222528 / 274581504 | 28672 / 45056 | 9.207 |
| 169/179 | 0.400 / 0.348 | 65.86 / 54.33 | 267218944 / 268777472 | 24576 / 8192 | 9.085 |

The synchronous gRPC listener alone woke about 920 times per second.
Changing the poll strategy still gave 923. The async listener with a bounded
decision pool gave 3.4 on 176. Five simultaneous notification streams left
a single decision worker available for a denial in the socket integration
test. Memory varied with sensor startup. On 177, service memory fell from
365 MB to 296 MB as sensor anonymous memory dropped from 127 to 57 MB.
No durable memory or boot improvement inferred.

Desktop IPC timings in milliseconds, one warmup then 20 calls per method
from a logged-in session. These measure provider response, not rendering.

| Method | 156/158 median / p95 | 169/177 median / p95 |
|---|---|---|
| GetShellSummary | 675.315 / 1253.33 | 123.375 / 229.52 |
| GetSummary | 0.230 / 0.26 | 0.255 / 0.39 |
| GetNetworkProtection | 10.91 / 11.75 | 10.78 / 12.53 |

Profile reads accounted for 1091 of 1104 ms in one slow intermediate
sample. Removed redundant firewall-cmd startup from projection via the
native firewalld read API. Baseline GUI launch returned 13, so the baseline
measurement used the desktop API directly. No paint-time comparison.

### Build and limits

Fedora Python 638 passed, 16 skipped. An overlapping privileged selection
passed 52 with one skip. Rust RPM checks passed 218 with 22 ignored.
Frontend Node checks passed 193. Three Webdriver suites lacked WDIO.
The manual desktop checks above cover specific paths only. Local unsigned
five-package set and verified SHA256SUMS in .local/gen2-response/unsigned-179/guest.
The ephemeral QA signer is excluded. No factory pin, production install or
publication. See [remaining engineering and owner tests](PROTECTION_IMPLEMENTATION.md#release-qualification).

## 2026-12-15 · signed reference trial from a9373dbf5b

| Test | Result and boundary |
|---|---|
| Reference host | Upgraded 158/158/48/96/104 through 170/182/50/97/116 to Center 171, Context 183, session 51, AppSec 97, enrollment 117. DMS 2.0.0-9.1. Signed RPM checks, exact installed header comparison, rpm verification and trust list readback passed. No public promotion. |
| Live services | Eight installed checks passed on both completed sets. Eight enforcing provider domains verified. Network policy LOADED and DNS SecureProvider. Connected lookup and unprivileged inert ClamAV scan passed. No failed system units. Sensor links present, pre-existing namespace attribution can be incomplete. |
| Session migration | Fixed stale compositor, external receipt, auth directory labeling and transient SSH session enumeration. Tested process exits before and after the full seat exchange. Reference host at greeter with matching receipt. No host reboot or owner authentication. |
| Timer | Reproduced an elapsed timer with no next run across daemon reload in Fedora 45. Upgrade rearmed it. On the host the catch-up deferred on the deployment lock. Next check scheduled Dec 17. No offline claim left behind. A controlled retry service exercised systemd restart behavior. |
| Offline transaction | Guest DNF5 reported two JSON upgrades with exit 0, text exit 100. Context 182 processed the JSON and scheduled the signed upgrade. Across two boots DNF transaction 8 recorded success for Center 169 to 170, matching the operation and consuming the marker. This does not explain every historic missing marker. |
| Isolated graphics | DMS 2.0.0-9 guest. Reviewed eleven routes on 170. On 171/183 verified Protected Data empty state, private XDG isolation on terminal launch, unavailable firmware checks, degraded offline sources and transaction history. Rebooted the final set, unlocked, signed in, cancelled and approved a protected sudo request. Verified sysadm_t. Portal mount and unmount scores fell from 40 to 0. |
| Service refresh | Fedora RPM user-manager triggers logged transient bus errors. The host had only root and greeter managers. Both had the units inactive and no reload pending. In the rebooted guest the actual session started both providers. Direct inspection across the protected user bus was denied. Verified startup through the journal, cgroups and UI. |
| Networking | Guest applied Public to Trusted and back to Public with WireGuard active. Personal gateway service PIDs and tunnel route retained on reference host. Desktop VPN ended at logout. No live owner VPN, link loss or phone traffic test. |
| Build | Rust 220 passed, 22 ignored. Node 211 passed. Python 665 run, 17 skipped. Overlapping privileged selection 55 run, one skipped. Migration, enrollment and authentication sync checks 21, 25 and 4. Three WDIO suites unavailable. |
| Recovery | Verified five retained originals against re-signed downgrade headers. Dry-run downgrade against cloned RPM database. Local root-only rollback instructions and read-only integrity check. Neither full host rollback nor physical power loss was exercised. |

The [queue](PROTECTION_IMPLEMENTATION.md) tracks owner checks and authority
limits. Earlier measurements are historical. No claim of new boot or CPU
measurements for this trial.

## Follow-up · 2026-12-15 · protected desktop and authorization

- Reproduced a stale protected Administration copy despite a valid old
  manifest. The migrator now checks the terminal, worker and fonts against
  installed package bytes. Verified the protected terminal on a signed
  update, encrypted guest reboot, login and privileged Administration run.
- GRUB kept scheduling a check every 45 seconds even after success. On
  an encrypted guest the flag stayed clear until a qualified login and
  then persisted. The completed oneshot retained no running process and
  the timer had no next monotonic wakeup. This also held on the reference.
- Guest only, enforcing. Reproduced directory descriptor rejection, a
  workflow restart and separate system bus client loss. A temporary
  metadata-only SELinux test rule reached the protected password dialog.
  With valid authorization the subsequent policy install was denied.
  One saved intent, zero grants and zero label journals remained. The
  temporary rule is absent from both source and final packages.
- Rebooted with that incomplete intent. Protected Data reported degraded
  coverage and an unknown folder. No new registration action was offered.
  The disconnected client test verifies that stale leases are invalidated.
  Real file picker cancellation kept backup unconfigured. An offline
  definitions failure disabled scanning and an offline metadata failure
  left both update claims absent. Guest internet was deliberately disabled.
- The enrollment publisher writes explicit 0644 public systemd drop-ins
  under a restrictive umask, keeping private receipts 0600. A guest upgrade
  verified both intelligence overrides. No service authority added.
- Workspace Rust 223 passed, 22 ignored. AppSec subset 216 passed, 22 ignored.
  Node 212 passed. Context 667 ran, 17 skipped. The first sandbox used /tmp
  as HOME, correctly excluding its fake executable. The rerun gave HOME and
  temporary files separate roots. Enrollment 26, migration 22, boot 8.
  GUI evidence is private. No publication.

### Installed result · 172/184/51/99/120

- Isolated Fedora 45 DMS 9. Two more encrypted boots after the upgrades,
  login, five package verification, no systemd public drop-in warning,
  healthy enforcement processes. Restarted the workflow service while the
  UI was open. Navigated to Applications and back. The incomplete record
  remained degraded, one intent and zero grants. The service stayed up.
- DMS 9.1 reference at greeter. Four signed replacements, session 51
  unchanged. Header comparison, RPM verification, seat and transaction
  hashes, enrollment, protected authentication, eight aggregate checks
  twice and original keyring verified. Zero failed system units. An RPM
  user restart helper reported transport errors. Only root and greeter
  managers existed, both desktop units inactive in each with no pending
  reload. No reference graphical login or reboot claimed.
- The reference had no folder intents, label journals or grants before or
  after. DNS resolved. Network and personal gateway state matched the
  pre-update observation. Tunnel route retained. No phone traffic test.
  Signed install and three fallback paths checked on a cloned RPM database.
  These were dependency checks, not a physical rollback.

### Context 185 · independent file-review revocation

Reproduced an old history image restoring a revoked exception during the
same boot. Added recovery, quarantine, owner, prior-reader, missing proof,
symlink, I/O and audit failure cases. 670 Context tests ran with 17 skips.
An isolated systemd mount namespace used the packaged code and real enforcing
scanner domain with private telemetry and runtime paths. A second process
honored a live exception, revoked it, restored the pre-revocation SQLite
image, and counted the detection active. This tested process replacement,
not an electrical failure.

Checked signed sets and 184 → 185 → 184 dependency resolution using a
cloned RPM database. Installed 185. Verified the scanner restarted and
eight temporary owner-only inputs completed via system D-Bus without skips.
Eight reference checks passed, routing and key trust matched, and no system
unit failed. User restart helpers again reported transport warnings for
inactive root and greeter units. Neither manager required a reload.

### Context 186 · repeat scan integrity

A repeated detection previously produced a nonzero count with no actionable
row on the second operation. Both scanner paths now deduplicate inside the
writer transaction. A bounded link to the original finding preserves review
history and is pruned with the operation. Regression red on 185, green on
186. Context suite ran 670 tests with 17 skipped.

Validated twice, with the candidate payload then the installed modules,
in the enforcing scanner domain with private telemetry, runtime, definitions,
home and no network. A harmless local signature matched the fixture on
two real ClamAV scans. Both returned one finding with the same ID. Another
UID saw neither report. An exception stayed visible on rescan and revoking
it restored the active count. No production signature changes. Verified
the signed set, cloned RPM database upgrade and downgrade resolution, live
system bus, network invariants, key trust and eight acceptance checks.

### Center 173 and Context 187 · Overview to Security History

- Signed local validation RPMs. Frontend 213 passed. Rust workspace
  223 passed and 22 ignored. Python 672 ran with 17 skipped. WebKit tested
  opening a case, returning to the list, detection review, cancelling a rule
  and escaping markup. English and French previews simulated missing,
  incomplete and empty evidence separately.
- Isolated Fedora 45 guest. Migrated the protected DMS 9 seat on
  172/186/51/99/120, rebooted through LUKS and staged 173/187 through
  the installed update helper using a signed local repository. Verified
  offline completion, login, SELinux enforcing, running sensor links,
  OpenSnitch, boot success and empty update state. A subsequent encrypted
  boot retained both RPMs without another transaction. The old guest's
  non-executable gitstatus daemon produced a terminal warning. Restoring
  0755 on the matching binary corrected it. The physical host already
  had that mode. This test did not build a new installer.
- A harmless timeout binary in Downloads started a shell running true.
  The owner received one case, a second UID received zero. The actual
  desktop showed 45/100. Keyboard review opened the same case and both
  contributing factors. Stopping the observer made the summary unavailable.
  The kernel sensor and firewall stayed up. The case returned after fresh
  probes. Firmware and Secure Boot status remained unknown in the VM.
- Physical DMS 9.1 reference at greeter. Both local sets passed signature
  checks and upgrade/downgrade resolution against a cloned RPM database.
  Installed the same two RPMs. The outbound 186 user-unit postun reported
  transient manager errors with only root and greeter present. No failed
  system units. After probe warmup the ordinary UID read ACTIVE, zero cases.
  Eight system checks passed with original key trust, network services,
  DNS, gateway route and timer scheduling intact. No personal login,
  physical reboot, phone traffic or VPN transition inferred from those checks.

### Interrupted native firewall revocation

Used the installed Context 187 adapter in an isolated Fedora 45 QEMU guest
with a private root-owned policy and checkpoint. Firewalld confirmed a real
restricted incoming grant on both planes. Exited after deleting the permanent
entry with runtime access still present, then reset the guest through the
hypervisor. After the encrypted boot, repeated explicit manager recovery
kept the grant paused at revision 3. Both rule lists stayed clear.
This covers abrupt guest reset without a clean shutdown. It does not prove
physical loss of host storage writes or automatic daemon startup recovery
of the private fixture. See `security-center/tests/disposable-firewall-interruption.py`.

## 2026-12-15 · devices and desktop approval

- Isolated Fedora 45 guest, enforcing SELinux. Signed offline update from
  173/187 to 174/188, encrypted boot, then local DNF upgrade of DMS and
  enrollment at the greeter. Removed the test policy module. Rebooted,
  signed in, opened the terminal and Security Center. Boot success recorded.
- Replacing a device before approval left the replacement blocked. The
  protected dialog needed socket parent traversal and a UTF-8 locale.
  Rechecked both fixes with DMS 9.2 and enrollment 121. One-time approval
  set kernel authorization to 1 without a new rule. Replug returned 0.
  Escape left 0. Persistent approval added a matching rule and replug
  returned 1. The earlier tablet rule survived encrypted boots.
- WebKit covered keyboard cancellation, untrusted names, mixed HID and
  storage functions and unavailable history. Reviewed English and French.
  Rust 224 passed, 22 ignored. Python 676 run, 17 skipped. Frontend 213
  passed excluding WebDriver. DMS 121 run, 11 skipped. USB inputs 13 passed.
- Physical system at greeter. Four signed replacements, session 51 and
  AppSec 99 unchanged. Verified all nine source input groups against the
  installed files. Six-package rollback transaction exercised on a cloned
  RPM database only. Restored key inventory and verified rollback assets.
  Eight acceptance checks and eight runtime domain checks passed. Resolver
  status recovered after about 20 seconds. DNS lookup, SSH and gateway
  route retained. No physical reboot, personal login or handset traffic
  test. No physical USB or desktop VPN switching claim.

## Convergence · read and recovery preflight

- Repeated the Gen 1 greeter baseline on an encrypted Fedora 45 overlay
  with no network. Center 156 and AppSec 95, seven running services, two
  stable 30 s windows. CPU 2.957 / 2.962 percent, 971.92 / 964.55 wakeups/s,
  memory 361404416 / 361777152 bytes, userspace boot 9.513 s. The listener
  contributed 920.52 / 920.55 wakeups/s. Journal rotation during the second
  window makes this pair unsuitable for a storage trend.
- Moved legacy label readback out of store construction. Each assessment
  checks one owner's current records within a shared deadline and rechecks
  revision, enrollment, kernel sequence and membership. This is a cooperative
  deadline, not a way to interrupt a blocked kernel syscall. Publication
  still requires an independent worker. Captured labels cannot authorize it.
- Isolated Fedora AppSec library 62 passed, 6 ignored. Separately ran the
  real filesystem test under an unprivileged UID on a labeled private tree.
  It detected replacement, a second hard link, a symlink, an unexpected
  label and expiry, then revalidated the corrected tree. Clippy passed.

## 2026-12-15 · integrated folder trial

- On the isolated Gen 1 desktop with the new service and policy, a real
  SELinux relabel denial left an incomplete transaction. After correcting
  the policy, fresh owner approval repaired the three-item tree. The ordinary
  session could not read the file. Escape in protected authentication kept
  access denied. A fresh approved release restored the original synthetic
  contents. This was the direct bus client with diagnostic instrumentation.
- Replaced the setup overlay for package testing. QA credentials and
  diagnostic binaries are outside the source archive. Never ship either.
- Rust folder library 64 passed, six ignored. Clippy passed. Security
  Context 676 tests with 17 skipped and 86 isolated privileged cases passed.
  Frontend 214 passed excluding WebDriver. Enrollment, seat migration and
  boot success 56 passed in the isolated root fixture.
- Building two packages against a shared Cargo target produced a missing
  profile helper after the other job cleaned first-party binaries. No RPM
  was published. Use separate target directories for parallel RPM jobs.

## Installed convergence · Center 176, Context 191, AppSec 100, enrollment 123

The six-package set retains session 51 and DMS 9.2. Only private trial
signatures were used. The production ISO and public branches did not change.

- Enforcing Fedora 45 guest, synthetic account, disconnected NIC, signed
  local repository. First transition from Center 156 to 175 installed all
  six RPMs. The old desktop receipt blocked login until explicit migration.
  The next DNF offline transition installed 176 and 123. The new service
  completed in 31.7 seconds before greetd, consumed the intent and passed
  enrollment. A subsequent boot skipped it and reached graphical.target in
  9.02 seconds of userspace. This migration cost applies to an enrollment
  upgrade, not every login.
- Before the upgrade, a real protected WebKit session locked a two-object
  synthetic tree through the native chooser and protected prompt. After
  the two encrypted boots the same ordinary account still got EACCES.
  The installed panel reported Locked. A fresh approved Unlock restored
  the exact contents. Three list reads took 35–37 ms. The guest terminal's
  startup error was an older ISO's non-executable gitstatusd. Matched its
  digest against the reference and fixed the mode in the guest only.
- Same guest at greeter, two 30-second samples per build. 156 versus 175
  monitored units 7 to 8, threads 28 to 29, CPU 2.96% to 0.25%,
  wakeups/s 968 to 47, cgroup memory including cache 362 to 263 MB,
  userspace boot 9.51 to 9.01 s. The OpenSnitch control plane accounted
  for most of the wakeups. Samples exclude encrypted boot wait and are
  not a whole-machine battery or long-run storage measurement.
- Center RPM workspace 229 passed, 23 ignored. Enrollment suite 57 passed.
  Context 191 isolated suite 680 run, 15 skipped, plus 86 privileged checks.
  The privileged set overlaps the broader suite.

### Connected and offline acceptance

- On the reference laptop a working encrypted DNS fallback was being
  replaced three times every 30 seconds. Context 190 rechecked the live
  fallback first. Zero resolver-list rewrites over ten minutes after
  convergence. No VPN profile or routing changes. An isolated stale policy
  sample and an observer STARTING reply were not counted as passes. Then
  35 consecutive two-second samples were LOADED and SecureProvider.
- Guest fanotify on the root directory identified packagekitd unlinking
  /system-update during an explicit cache refresh. This reproduces a real
  loss path without attributing every earlier loss to it. Bootstrapped the
  signed 191 worker and unit condition in the disposable 190 guest only.
  Two timer runs with PackageKit active yielded the daemon cleanly. The
  protected marker survived a repeat refresh. Native clean allowed
  activation again. A direct pkcon client reported a generic daemon error
  during exclusion. systemd recorded a skipped condition, no crash.
- The next offline boot installed 191. The next normal boot consumed the
  marker, started PackageKit, passed rpm verification and allowed login.
  Actual DNF 5.4.9 exit 0 with {} had caused the timer to fail. The same
  check now exited successfully with no update. WebKit showed the successful
  transaction in History and unavailable providers on the disconnected VM.
- Physical delivery used the complete signed transition, then the DNS and
  scheduling corrections after live failures. All six headers and installed
  files, seat manifests, eight checks, owner incident brief, trust baseline,
  network snapshot, DNS and phone namespace route verified. A rescue check
  initially used the old bus-context hash. Compared both signed RPMs, kept
  the prior record and pinned a distinct current manifest. RPM systemd
  transient user-manager triggers warned during live updates. System units
  reloaded, udev was reloaded explicitly. Physical user login still pending.
  The laptop was left at greetd. No public release or physical reboot.

### Installed release checks · 176/191

Run these as root from a reviewed checkout with isolated Python. No personal
rollback, private credentials, policy changes or interactive sign-in required.

- `python3 -I tests/qualify_installed_generation2.py --release` passed the 14
  checks with the publisher idle. After explicit service activation,
  `--require-worker` verified the running domain, executable, two capabilities,
  no-new-privileges and seccomp. It returned to idle. Simulated missing
  PackageKit condition, missing seat ordering, disabled timer, expanded
  capabilities and a required but idle worker all failed their own checks.
- `python3 -I tests/qualify_generation2_continuity.py` twice on encrypted
  Btrfs. A real read-only snapshot of synthetic inputs matched, then
  all 12 became SUPERSEDED after byte-identical replacements between
  observations and writer exit. Pending ledger WAL yielded UNKNOWN.
  Missing epochs could not re-enroll the snapshot or hide a changed file.
  Scratch subvolumes were deleted. No boot archive or power-loss claim.
- `python3 -I tests/qualify_generation2_identity.py` twice. New sensor
  events for four UID 1000 children were projected in a disposable database.
  A live native process had a process key. A Python launch, a system script
  and a Flatpak launcher yielded three distinct non-grant identities.
  Four installed system deployments matched active refs. Mismatched scopes
  remained hints. This does not attest bytes in a running sandbox.

### Connected discovery at Context 192

- The private deployment shell's umask 0077 made six generated DNF TOMLs
  unreadable to the desktop. Compared three earlier reference snapshots,
  restored only the previous 0644 modes and verified unchanged bytes.
  Use umask 0022 for the DNF transaction alone. The 15th release check
  covers the native state files.
- An unused Fedora OCI remote prevented reading Flathub updates outside
  an active seat. Query only origins in each installed scope, including
  runtimes and extensions. Missing metadata stays degraded. Commit prefixes
  distinguish same-version rebuilds and verify readback. They confer no trust.
- Real disposable Flatpak runtime upgrade in an isolated offline namespace.
  Unchanged deployment rejected, new build confirmed and inaccessible
  repository degraded. No installed owner applications were updated.
- Signed RPM payload changes limited to the two update modules. 682 tests
  run with 15 skipped, plus 86 overlapping privileged tests passed.
  Verified signatures and rehearsed 191 → 192 → 191 against a cloned RPM DB.
- Installed 192 at the greeter. A fresh ordinary UID session bus and
  disposable history returned all four providers, 11 security package
  records, 19 Flatpak refs and two rebuilds. Initial and forced refresh
  replied in 1.6 and 3.4 ms, finishing in 3.27 and 3.29 seconds.
  This was the installed service outside the graphical session.
  The VM offline transition remains qualified through 191.

### Updates review at Center 177

- The installed 176 view listed 45 packages with the same status, followed
  by two holds. The desktop now leads with the holds and security group.
  Grouping uses provider decisions. It does not change eligibility, grant
  approval or include firmware in the bulk transaction.
- 214 frontend checks passed. In a disposable Wayland session, run
  `security-center/tests/incident-webkit.py` with `GREYWARD_TEST_LANGUAGE`
  set to en and fr separately. Both locales passed rendered WebKit checks
  for incident review and cancellation, USB decision, compatibility holds,
  advisory escaping and same-version builds, using a fixture bridge.
- Isolated RPM build, 229 workspace tests passed and 23 ignored. The two
  helper ELF differences were confined to build IDs and embedded RPM version.
  Dependencies and scriptlets matched. Checked both signed six-package sets
  and rehearsed 176 → 177 → 176 on a cloned RPM database.
- Installed only Center at the greeter. Rechecked signed payloads, package
  trust baseline, enrollment and all 15 release checks. No failed units.
  An ordinary account on a disposable display opened the installed binary
  with live discovery. All four providers returned AVAILABLE. 45 ready,
  including 11 security package records, and two held. No bulk update,
  interactive owner login or physical reboot. The offline guest qualification
  covers 176/191. The next natural timer remains an observation.
- DNS resolved. Routing, service and policy sample matched the reference.
  The gateway route remained on its VPN interface. This checks routing,
  not a handset connection or server change. Six ordinary incident brief
  reads returned ACTIVE in at most 0.88 ms on the sampled host.

## Idle network and partial updates at Context 193

December 15, reference installation, Center 177. The OpenSnitch daemon can
stop sending statistics on an idle subscription. A live notification RPC
renews the observation, with cancellation, replacement and timeout handling.
No policy changes or expanded evidence lifetime. All 65 successive samples
showed LOADED and OPERATING over 129 seconds. Maximum age 17.8 seconds.
Installed UI on private Wayland reported Protected with a public firewall
zone and secure DNS. With system bus access withheld from the renderer it
reported Unavailable. A connected desktop VPN still needs a post-login check.

DNF5 resolved with warnings. Count only selected changes and keep skipped
candidates out of approval. Repeated the failed transaction twice on an
isolated copy of the user's state with the installed bus and real repositories.
The installed UI offered Update all for 27 RPMs and 2 Flatpak updates, with
18 separate desktop holds. MailCraft 0.18.0 included. Verified signatures
and ran an RPM test transaction for all 27. No offline marker or application
upgrade requested. All 15 release checks and rollback verification passed.
686 isolated Python tests, 4 skipped. No reboot or claim of post-update boot.

The separate public Office channel still serves generation 41. Its Writer
adaptation failed after the upstream window identity moved. Private factory
revision 7b6b12c prepared Writer 0.21.0 twice with identical family locks,
passed candidate validation and 79 tests against each lock. Build, graphical
tests, signing and publication of generation 42 remain unverified.

## Connectivity recovery

Security Context 194 and the Software launcher ship through the image factory.
Complete staging compares the selected RPM to the recovery sources for both
reference and clean builds. The Software input gate also checks the extracted ISO.
Include wireguard-tools in the offline package set.

- OpenSnitch 1.8 falls back to the default decision on overlapping requests.
  One packet worker serializes policy decisions. Keep the existing deny fallback.
  Recheck queue latency under load before changing worker counts or daemon versions.
- NetworkManager starts a bounded oneshot on proton0 up or reapply. Only one
  volatile Proton app peer with repeated outgoing handshakes and no reply qualifies.
  Try alternate UDP ports on the same address and key. Stop on profile or peer
  changes. Restore the original port on exhausted attempts while still silent.
  No persistent profile edits, link cycling, DNS fallback or kill-switch changes.
  The service can be masked. It does not repair established tunnels or other VPNs.
- On Fedora 45 the isolated OpenSnitch fixture passed 6/12 allowed datagrams
  with 16 workers and 12/12 with one. Both transmitted 0/12 denied datagrams.
  The WireGuard namespace test authenticated on 51820 after a silent 443 and
  passed a tunnel ping. NetworkManager profile data was simulated for this test.
- The installed trial passed RPM verification, extended confinement, a healthy
  VPN no-op and native repository preflight. Nine uncached dual-stack queries
  completed below 0.2 s each. In a private Bazaar 0.10.1 session the catalogue
  repopulated in 108 s including an 85 s outage. Normal startup and warm,
  running and delayed cases contained application records.
- Still qualify an actual NetworkManager activation with a silent endpoint,
  sustained high concurrency, an authorized offline update through reboot,
  and a fresh ISO install. The protected user manager declined a hot service
  restart. Check the new progress phases after a fresh login.

## Security cards and desktop icons

Fedora 45 private trial, DMS 10, Context 195, Center 178, AppSec 101, enrollment 124, branding 28 and Files 7. The local Center build preserves 177 binaries and changes exactly 105 SVGs. Office document icons ship with Office, independently of the theme aliases. The signed local builds predate the final spec changelog entries.

- Check icon sheets at desktop and small sizes, then check the four scan marks and score boundaries in the generated mirrors. Compare numbers and glyphs without relying on color.
- In an isolated desktop with the packaged shell, run `bash tests/security-notices/check.sh` as a non-root user. The private labwc session uses DMS, a fixture publisher, the actual response handler and a disposable owner-scoped SQLite store. The clicked sequence verified an exception, revocation and quarantine, including removal of the source. A separate refusal run displayed a refusal. These checks do not authorize a physical peripheral.
- Fedora peer isolation used a private bus and real UID changes. The five DMS plugin tests covered stale USB refusal and compact layouts. The protected shell assembled from the installed candidate tree. Signed forward, reverse and repeated forward transactions passed against a copy of the package database. This is not a live downgrade or physical login test.

### Installed desktop qualification

Enrollment 125 supersedes 124. The first live attempt correctly refused an active isolated test process. After it exited, publication completed but the verifier compared the workflows process with the main broker executable. The updated verifier checks each fixed unit against its own installed binary. The resumed pending transaction verified the linked receipts. A second signed update through the normal upgrade service completed without a pending marker.

- Run `bash tests/security-notices/check-pair.sh` as root on a disposable Fedora test host with UID 1000 in wheel, outside enrollment. The script isolates home, runtime, network, both buses, provider database and quarantine. It uses the installed session handlers and ClamAvScan service with a harmless seeded finding. Graphical Allow, Undo and Quarantine all passed provider readback and the vault contained the fixture. The test does not simulate scanner detection or a physical USB approval.
- A mixed three-popup test produced one custom renderer. Reusing the ticket with a different native ID produced a standard notification. Privacy mode produced zero custom renderers. The five native plugin tests and 23 migration tests passed.
- The seven installed package headers and payloads, protected compositor, linked seat receipts, boot images, enforcing SELinux, gateway service identity and network configuration were checked. The final rollback set passed reverse and forward transactions with matching headers in a cloned RPM database. RPM user-unit restart attempts reported a disconnected transport at the greeter. Both units remain enabled. Personal login, real USB approval and phone traffic remain outside this test.
