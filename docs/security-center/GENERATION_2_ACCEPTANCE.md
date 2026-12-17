# Generation 2 · convergence

The [Cicada candidate](../patch-notes/0.6.0-cicada.md) pairs Center 188,
Context 205, Session 55, Application Security 104, Enrollment 132 and DMS 12.
Its installation checks are recorded independently of the earlier review below.

## Earlier reference installation

Installed 177/193/51/100/123 and DMS 9.2 on the reference laptop.
See [installed evidence](PROTECTION_VALIDATION.md#idle-network-and-partial-updates-at-context-193) and the [offline upgrade](PROTECTION_VALIDATION.md#connected-and-offline-acceptance).
This evidence covers the reference installation only.

| Capability | State | Exit criterion |
|---|---|---|
| Independent enforcement | Eight named domains and a separate on-demand folder authority verified on reference. Core and consumer leases partial. | Stale, foreign and failed evidence remains visible during provider and session changes. |
| Identity and incidents | Owner-scoped evidence, incident drill-down, temporary denial and undo working. Live script, interpreter and launcher projections passed. All four active system deployments matched. Origin remains a hint. | Scope every action to evidence available at decision time. Never authorize from a script path or shared executable. |
| Protected Data | Installed owner lock, repair and unlock. Enforcing VM publisher succeeded after a real relabel failure. Per-app registration remains gated. Fedora 44 tool pin cannot establish a Fedora 45 grant. | Real protected lock, encrypted upgrade, denial and authorized unlock passed. Preserve the separation from per-app access. |
| Updates and login | Guest offline upgrade, enrollment interruption and readback passed. Connected reference discovery returned all four sources. See [192](PROTECTION_VALIDATION.md#connected-discovery-at-context-192). | Repeated encrypted upgrades, marker collision fix and guest login passed. Check the next natural reference timer and owner login. |
| Continuity | Network and resolver have separate checkpoints. Encrypted snapshot comparison vetoed identical replacements of all 12 inputs, including the folder ledger. It cannot authorize applying old grants. | Do not replay permissions during rollback. Verify interrupted operations retain revocations and produce actionable status. |
| Devices and file decisions | Signed deployment and guest USB approval, replug, scanner leases and deduplication passed. | Recheck after upgrade. Keep physical hotplug and cold boot separate. |
| Performance and UI | Matched guest comparison through 175. Lock workflow passed on 175 and 176. Center 177 rendered live update groups and holds. English and French WebKit fixture interactions passed. | Exercise the protected review, cancellation and unavailable states in both languages on real rendered pages. |

## Personal acceptance

1. Sign in normally. Check Overview and Protected Data, then open Administration.
2. On a disposable folder review lock, cancellation, denial and owner unlock.
   Keep the test separate from per-application access.
3. In Updates, expand compatibility holds and app rebuilds. Counts vary with
   provider freshness. Confirm the next automatic check appears in History.
4. Verify Proton WireGuard UDP and DNS after a server change. Replug a known
   USB device. Perform one supervised cold start with disk unlock and sign-in.

## Folder design decision

Avoid installing a fresh kernel module on each selection. Use a packaged
SELinux denial type and an independently confined, metadata-only publisher.
One shared denial type may **never** receive a per-app read grant. The
existing per-resource grants remain separate. Scope the first live operation
to regular user-owned document trees. Before exposing any action, verify
real denials, fresh owner approval, rollback after an interrupted change,
and an explicit way for the owner to recover access. No generic CIL, paths
from the webview, automatic unseal, or policy-loader access for the broker.
