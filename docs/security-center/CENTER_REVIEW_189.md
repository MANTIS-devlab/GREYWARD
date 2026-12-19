# Security Center 189 desktop review

This historical review predates the [0.6.2 package set](../patch-notes/0.6.2-cicada.md). The candidate paired Center 189, Context 206, DMS 2.0.0-13, Application Security 105 and Enrollment 133. The shell pin changes with the popup patch. Upgrade the protected desktop as a set, while signed out. Keep the previous set and the protected receipts. A pending upgrade must reconcile before the next login.

## Review matrix

WebKitGTK on a private Wayland display rendered the frontend with deterministic provider data. English at 1230 × 788 and French at 916 × 638 exercise desktop and compact layouts. The installed Tauri binary and QuickShell exercises are separate gates. Fixture states establish layout and interaction only.

| Workspace | Inspected states | Workflow or limit |
| --- | --- | --- |
| Overview | Protected, needs review, unavailable | Open a check or locate a task with Ctrl+K. Search does not execute commands. |
| Finder | All destinations, filtered, no matches | Nine section links open parent disclosures and move focus. |
| Applications | Inventory, access details, Flatpak review, search and reset | Search includes permission text. A refresh retains the active filter. |
| Protected Data | Private folder, locked row, application coverage | Existing grant and lock authority remains with the broker. |
| File security | Ready, unavailable, running, threat, exception, history, review copy | Inspect a file, review the path, signature and hash, revoke, quarantine, restore for review, rescan or delete the isolated copy. |
| System checks | Check result and incomplete evidence | Keep unavailable evidence explicit. |
| Devices | Blocked device, once and persistent confirmation, TPM | A persistent choice requires explicit provider support. No hardware grant issued. |
| Network protection | Policy loaded with incomplete runtime evidence | Policy alone cannot establish protection. |
| Network rules | Application list, editor, change preview, IP filter, unavailable editor | No host firewall changes. |
| Threat protection | Feed loaded, unavailable block history | Preserve independent feed and enforcement states. |
| Network activity | Unavailable, per-minute chart and decision split | Preserve the existing monitor and snapshot controls. |
| Security history | Event, provenance and details | Keep local and verified claims distinct. |
| Updates | Available, held, failed, downloading, restart, complete, firmware | Inspect the separate firmware review. No installation or firmware changes in the walkthrough. |
| Backup and recovery | Recovery point, unavailable destination, backup actions | No rollback or personal backup restored. |
| Privacy | Sensor preference, profiles, local data and clear confirmation | No personal data cleared. |

## Notification gates

- One native delivery with a transient ticket. The popup and taskbar require a matching live event. A toast cannot add a command or choose a destination.
- Unresolved decisions request no expiration. Informational and warning popups get at least 20 seconds when their observation remains current. Interaction pauses the presentation timer. Dismissal, expiration and evidence loss never approve a request.
- Test both [the owner store](../../tests/security-notices/check.sh) and [the paired private buses](../../tests/security-notices/check-pair.sh). The latter uses a harmless invoice, fresh synthetic scan evidence, the real packaged transfer code and a temporary home. Verify exception, revoke, quarantine, cancel restore, then restore. Check both the retained isolated object and the mode 0600 review copy.
- Check mismatch, provider loss, expiry and scan readback separately. A queued scan is not a clean result. A restored copy is not trusted.
- The lab cannot establish a physical USB approval, the host authentication dialog, every upstream error translation, a real malware verdict, a firmware install or a reboot. Review the installed desktop separately.

## Qualification record

- On Fedora 45 the private display exercises covered the 14 workspaces above, Finder and the review states in this matrix. All nine section shortcuts reached visible keyboard targets in both languages. A simulated backup restore failure exposed feedback above the compact viewport. Retesting confirmed the error appears next to the retained selection. The successful path closed the picker and showed the staging destination.
- A WebKitGTK exercise verified preference failure, rollback and save, plus refresh, failure, retry and focus restoration. One 1,200-row fixture mounted in 37 ms and six refreshes took 45 ms total. These are isolated samples, not startup times or hardware guarantees.
- In the live QuickShell timer test, hovering paused a 20-second camera notice. After the pointer left, the camera notice expired and both the device and detection alerts remained. The owner and paired-bus exercises completed the exception, revoke, quarantine and review-copy cycle. The system scan command also has negative and readback tests with a simulated scan service.
- Automated checks cover 229 frontend tests, 16 shell contracts, 733 context tests (18 skipped), 108 shell and enrollment checks (24 skipped), Rust formatting and Clippy. The Rust workspace exercised 231 tests with 23 ignored. Privileged and hardware-specific cases are not implied by these totals.
- A prepared offline update can be invalidated by a local upgrade. Preserve its signed packages before the transaction. Re-solve with the cached repository and compare every action, package, reason and repository before producing a fresh receipt. Never copy a receipt across an RPM database change or arm a previously unscheduled reboot.

The review captures use a local test fixture. Some provider labels remain in their original language. A modal handled by another process, such as a file picker, firmware authorization or a real hardware challenge, needs a separate live test. The tests do not attest to every upstream dialog or real-device combination.

## Installed trial


Systemd's RPM triggers could not reach the user manager during logout. Both installed user services answered over isolated buses at cold start. The installed owner and paired service tests passed. In one provider-disconnected launch the context process aborted with an allocator error. Thirteen further starts with 206 and eleven with 205 passed. A separate 35-second run with the installed application and both installed services also passed. The one abort remains unexplained. One early frame in the software-rendered desktop showed white before WebKit painted the overview.
