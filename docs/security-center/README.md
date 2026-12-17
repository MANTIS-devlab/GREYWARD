# GREYWARD Security Center planning system

Status: Sessions 1–9 describe the original implementation sequence. The former
Session 10 report is retained as a dated validation backlog, not as the current
project release gate. GREYWARD is now in alpha/beta development, with intensive
bare-metal and edge-case testing still required. See
[SESSION_10_REPORT.md](SESSION_10_REPORT.md). The admitted
OpenSnitch application-network backend is surfaced through the bounded Network
Protection surface, including the GREYWARD Feodo Threat Protection view.
OpenSnitch remains the enforcement owner; GREYWARD owns only the fixed-feed
snapshot, policy tiering, activity projection, and notification handoff.
The upstream OpenSnitch GUI is not part of GREYWARD.

Threat Protection distinguishes a delayed Feodo refresh from an expired
list. It rechecks a failed report locally while visible, respecting the
original expiry deadline. The [updater and decision path](../security-context/OPENSNITCH.md#feodo-threat-blocking)
own retries and enforcement.

## Generation 2

Read [architecture](PROTECTION_ARCHITECTURE.md), [implementation](PROTECTION_IMPLEMENTATION.md)
and [validation](PROTECTION_VALIDATION.md) together. The status of a candidate
does not describe what is installed on a workstation.

## Candidate 160

[Protection review and validation](PROTECTION_REVIEW_160.md) updates the 159
release gates. See [File Security](FILE_SECURITY.md#detection-lifecycle) for
time-limited false-positive review and interrupted deletion.

## Release 159 review

[File Security](FILE_SECURITY.md#quarantine-and-restore) covers recovery,
access and rechecking a review copy. [Update Center](../architecture/UPDATE_CENTER_ARCHITECTURE.md)
describes the unattended handoff. [Protection review](PROTECTION_REVIEW_159.md)
records what was tested and what remains before deployment.

## Desktop assessment and navigation

The desktop overview uses the Tauri posture summary. The Rust evaluator
(version 2) includes actionable optional checks in the review decision. The
desktop ranks action-required findings before other review items and exposes
the earliest evidence expiry as `fresh_until`. The DMS interface is unchanged.
The perimeter around the mark follows the order of the labelled domain rows.
It conveys the individual states without assigning a percentage or score.

The overview and system checks require dated observations. When evidence
expires, the desktop drops the old assessment and requests a fresh one.
A failed refresh offers a retry. Accepted deviations remain visible separately.
Unavailable file counts, incomplete scans and expired observations must not
produce a clean result. A partially available update check still lists known
updates, with a coverage warning. Firmware remains a separate review.
The file-copy call allows 40 seconds on D-Bus and 45 in the view for the
existing 30-second worker limit. A timeout does not establish that the worker
cancelled the operation.

Use Ctrl+K to find a page in English or French. Search ignores accents.
Arrow keys select a result, Enter opens it and Escape closes the dialog.
Navigation and presentation are unprivileged. The existing typed services own
authorization, access decisions, revision checks and installation.

Hover a perimeter segment or focus a domain row to see the corresponding
check. An incomplete assessment directs the user to the underlying checks.

The network inspector captures one observation before table filters. A rolling
30-minute window can span 31 minute buckets. Keep both partial endpoints and
distinguish missing observations from zero events. Use the arrow keys to move
one interval or Home and End to compare the edges. Restoring a hidden activity
view resumes polling. A paused snapshot keeps its original observation time.

Firmware has its own review even when no ordinary updates are available.
The desktop starts its five-minute countdown when it requests the review
and checks both elapsed time and the wall clock before submission. The
service still owns expiry, release validation and authorization. Update
calls run off the UI thread, with conflicting actions disabled while pending.

### Regression checks

- Exercise minimum and default window sizes in WebKitGTK with unavailable,
  expired and current observations. Open the file tools and search dialog.
- Delay a request, change pages, then complete the first request. The active
  view must keep its own result. Force a refresh failure and retry.
- Change the rules revision or actor during a read. Discard outdated reviews.
  Verify that a failed read clears the previous selection and export.
- Run the Rust workspace checks and frontend tests. The isolated renderer can
  validate layout and interaction with fixtures. A release still needs a
  signed package test inside an enrolled session, including policy prompts,
  scan completion and a separate firmware review with a test provider.

The Network Protection view shows the configured OpenSnitch default, custom-rule
count, and whether fresh engine evidence confirms the current revision.
The packaged OpenSnitch v1.8.0 bindings use the native protobuf runtime.
Administrators can inspect full rule details. Ordinary users receive their own
application rules and aggregate policy status. The policy store maintains a
validated recovery copy and reports degraded durability after a partial save.

The file workspace creates separate metadata-stripped copies. Supported images
retain orientation and transparency. The PDF rewrite removes document-level
Info and XMP metadata. The operation has file, pixel, memory and time limits and
refuses encrypted PDFs, signed PDFs and multi-frame images. Safe Open and
malware scanning remain separate actions.

This directory is the complete planning authority for the standalone GREYWARD
Security Center. It is the production GREYWARD-specific security/privacy surface
alongside DMS Settings, which owns general desktop/system settings. The former
standalone GREYWARD Settings application has been removed. The documents define a local-first, privacy-first,
evidence-based product that observes and explains the security posture of a
Fedora desktop before it attempts narrowly scoped remediation.

The current performance audit and its measured limits are recorded in
[PERFORMANCE.md](PERFORMANCE.md).

Current Application Guard/Protected Data source and scoped evidence are in
[APPLICATION_SECURITY_PLAN.md](APPLICATION_SECURITY_PLAN.md). Its dated audit
supersedes earlier prototype descriptions. [Production enrollment](APPLICATION_SECURITY_ENROLLMENT.md)
has an active, confined normal development session on `<development-host>`. Center 89 /
Context 81 / runtime 32 and session package 8 have actual normal-seat
Administration, native lock, portal, Flatpak and reviewed grant/revocation
evidence in the 9 October compatibility receipt (private development evidence).
Automatic production enrollment, clean-image and authenticated offline recovery
acceptance remain unpassed; ordinary screen sharing remains unavailable.
The earlier runtime 20 unenrolled and Center 64 / Context 67 observations are
historical, recorded in the
live integration receipt (private development evidence).
Historical experiment/package receipts are explicitly archived under
`docs/history/security-center/` rather than treated as current architecture.

## Reading order

The approved [Application Security platform plan](APPLICATION_SECURITY_PLAN.md)
owns the new Guard/Protected Data delivery and its release gates. Its phase
table records implementation evidence; existing product contracts remain
current until their replacement passes validation.

1. [PRODUCT.md](PRODUCT.md) defines the product promise, audience, principles,
   scope, and non-goals.
2. [ACCEPTANCE.md](ACCEPTANCE.md) defines the original V0 validation contract
   independently of what is easy to implement.
3. [THREAT_MODEL.md](THREAT_MODEL.md),
   [PRIVILEGE_MODEL.md](PRIVILEGE_MODEL.md), and [PRIVACY.md](PRIVACY.md) define
   the security boundaries and non-negotiable safeguards.
4. [RESEARCH.md](RESEARCH.md),
   [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md), and
   [BACKENDS.md](BACKENDS.md) record dated evidence and prevent the UI from
   promising unsupported capabilities.
5. [ARCHITECTURE.md](ARCHITECTURE.md), [DATA_MODEL.md](DATA_MODEL.md), and
   [POSTURE_MODEL.md](POSTURE_MODEL.md) define components, interfaces, data, and
   deterministic posture semantics.
6. [UX_SPEC.md](UX_SPEC.md) defines the canonical user experience and content
   contract; [DESIGN.md](DESIGN.md) defines durable visual rules; and
   [UX_REMEDIATION_PLAN.md](UX_REMEDIATION_PLAN.md) defines active delivery
   order. Superseded UX and visual material is in `docs/history/`.
7. [ROADMAP.md](ROADMAP.md), [EXECUTION_PLAN.md](EXECUTION_PLAN.md),
   [TESTING.md](TESTING.md), and [LUNA_RUNBOOK.md](LUNA_RUNBOOK.md) define how
   Luna implements and validates the product.
8. [DECISIONS.md](DECISIONS.md) records accepted decisions and deviations;
   [OPEN_QUESTIONS.md](OPEN_QUESTIONS.md) contains only unresolved evidence
   gates.

## Sources of truth

| Subject | Authority |
|---|---|
| Product promise and exclusions | `PRODUCT.md` |
| Security Center validation contract | `ACCEPTANCE.md` |
| Threats and mitigations | `THREAT_MODEL.md` |
| Privileged operations and Polkit | `PRIVILEGE_MODEL.md` |
| Capability maturity and phase | `CAPABILITY_MATRIX.md` |
| Backend contracts | `BACKENDS.md` |
| File Security workflow and operation lifecycle | `FILE_SECURITY.md` |
| Component boundaries | `ARCHITECTURE.md` |
| Serialized/runtime types | `DATA_MODEL.md` |
| Posture states and aggregation | `POSTURE_MODEL.md` |
| Data collection and external services | `PRIVACY.md` |
| GREYWARD normalized telemetry and historical retention | `../telemetry/README.md` |
| Navigation, interaction, and content | `UX_SPEC.md` |
| UX delivery order | `UX_REMEDIATION_PLAN.md` |
| Appearance and visual validation | `DESIGN.md` and `VISUAL_QA.md` |
| Phase outcomes | `ROADMAP.md` |
| Ordered implementation work | `EXECUTION_PLAN.md` |
| Test strategy | `TESTING.md` |
| Operational session protocol | `LUNA_RUNBOOK.md` |

Normative rules are stated once in the authority above. Other documents link to
the authority instead of restating it. Dated versions, runtime observations,
prototype measurements, and implementation status belong in `RESEARCH.md`,
`CAPABILITY_MATRIX.md`, or session reports rather than stable product documents.

## Delivery tracks

- **V0:** exactly ten implementation sessions. V0 observes, explains,
  recommends, and offers only two bounded control families: active-network trust
  zone changes and verified portal-permission revocation/restoration.
- **V1 / post-V0:** separately planned milestones such as the DMS posture widget
  and USBGuard control. The Network Protection surface is implemented in the
  current GREYWARD Security Center and does not rewrite the completed V0
  contract.
- **Prototype:** evidence-gathering work that may end in rejection. Portmaster,
  Sensitive Files, Travel Mode, and advanced policy remain prototype/deferred
  work; OpenSnitch admission is complete but its live Network Protection gate
  remains mandatory.
- **Deferred:** ideas with no safe, generally enforceable implementation yet,
  including autonomous AI security actions.

## Current repository and runtime basis

The plan was grounded on the repository and a reachable GREYWARD development
VM on 2026-08-20. That runtime evidence is dated. As of 2026-08-30, a
reachable internal-alpha Fedora VM is available for diagnosis, but it is
development-contaminated and does not replace clean-install or bare-metal
evidence. Canonical desktop functionality is DMS v1.5.3
on Labwc. The
former QML `SecurityPlaceholder.qml` shell code was removed and is not an
active DMS surface. The plan creates no replacement placeholder.

Runtime evidence and upstream citations are maintained in `RESEARCH.md`. A
development VM is not a production-security reference device: its unencrypted
root, absent usable TPM, and missing optional backends must be reported honestly,
not special-cased into protected results.

## Implementation status

- Planning documents: complete when the validation checks described in this
  directory pass.
- The original V0 implementation sequence is complete enough for continued
  alpha/beta testing. Session 10 is a historical validation backlog, not a
  feature-completion counter or project-wide release gate.
- Session 1: PASS; report recorded in `docs/history/security-center/sessions/SESSION_1_REPORT.md`.
- Historical OpenSnitch admission and Network Protection runtime acceptance are
  recorded as PASS for real GREYWARD-DEV curl/Python traffic, typed policy
  save/remove, and unavailable/degraded recovery. The current live Network
  Protection runtime evidence remains relevant; interactive prompts remain
  deferred.





