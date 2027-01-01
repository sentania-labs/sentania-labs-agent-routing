# Self-review

Author's own review. No independent reviewer has read this code.

## Revision

Base commit `461bb26`, branch `durable`. Everything is uncommitted and unstaged. The test
run prints a SHA-256 manifest of every file in the tree; that is the revision identifier.

## Evidence

`python3 -B -m unittest discover`: 58 tests, OK. Offline, temporary databases, fake
clock and agents. One test class kills real child processes and recovers in the parent.

## Correction brief

| Finding | Disposition | Regressions |
|---|---|---|
| P1 in-flight delivery | Fixed. An unfinished send blocks any new attempt | `F1InFlightDelivery` |
| P1 lead holds | Fixed. Held tasks apply no report | `F2LeadHolds` |
| P1 revocation and replacement | Fixed at send and at inbox insert | `F3RevalidateAtDelivery` |
| P1 lead authority | Fixed for CLI and API; database writers are out of reach | `F4LeadAuthority` |
| P2 pre-send recovery | Fixed | `F5PreSendRecovery`, `test_claim_that_dies_...` |
| P2 authorization deadline | Fixed | `F6AuthorizationDeadline` |
| P1 reports on unsent attempts | Fixed. Recorded as `unsent`, no effect | `S1UnsentAttempts` |
| P1 inbox generations | Fixed on write and read | `S2InboxGenerations` |
| P2 hold-causing reports | Now an explicit column. Old kind filter already excluded ack and reject | `S3HoldTracking` |
| Reservations vs newer status | Fixed | `S4Reservations` |

The regressions were not run against the earlier code to watch them fail.

The busy-peer incident (`test_busy_peer`) is retained. It was rebuilt from its written
description. No logs or original code were used.

## Limits

- No daemon. Escalation timing depends on whoever calls `tick`.
- `/etc/routing/bindings.json` has not been created or exercised. Until an administrator
  provisions it, the CLI fails closed. File checks were tested on temporary files.
- Database write access defeats lead authority (see README).
- Any local caller can re-register a worker and take its identity.
- Only the local inbox rechecks at insertion. Another transport cannot be recalled once
  `send` starts.
- `sender-stopped` is the lead's word. The router cannot verify it.
- A task with a timed-out send cannot be redelivered until the lead attests.
- An attempt that entered sending but was refused still accepts its recipient's reports.
- A replaced peer's delivered assignment is not redelivered; `missed_ack` goes to the lead.
  A replaced lead does not receive old messages; they return to `incidents`.
- A replaced lead stays recorded as owner of unacknowledged tasks.
- A peer that reports idle while still working can be given a second task.
- "Exactly once" covers this router's dispatch, not what a recipient does.
- No real peer transport. The CLI test covers one path and a few refusals.
- Wall-clock time: clock jumps move deadlines.
- No schema migration (now version 3, older files are refused) or retention.

## Judgment calls to confirm

- A parked task past its deadline still dispatches once the peer is idle. The lead is
  escalated and can cancel.
- A completion without a prior ack counts as the ack.
- The previous owner's completion is accepted while a transfer has not yet been claimed.
- After a lead `unblock`, nothing is resent; the owner continues.
