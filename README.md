# Durable routing

A local, channel-independent task router on SQLite. Standard library only, no Slack.

**Nothing runs by itself.** Dispatch, recovery and escalation happen when something calls
`tick`. Run it on a schedule you trust, or deadlines will pass unnoticed until someone
runs `tick` or `incidents`.

## Model

| Term | Meaning |
|---|---|
| sender | Verified by token at submit; name and generation are stored |
| role / lead | Each receiving role has one lead, named by a trusted binding, who alone authorizes, denies, assigns and reconciles |
| owner | Accountable agent. The lead at submit; an assignee becomes owner only by acknowledging |
| assignee | Who the task is offered to |
| attempt | One dispatch. Reports must name it; earlier attempts are superseded |
| revision | Lead commands carry it; a stale one is refused |
| hold | A late completion or block is waiting for the lead. Nothing is dispatched |

States: `parked → claimed → sending → delivered → acked → completed`, plus `uncertain`,
`blocked`, `undeliverable`, `denied`, `cancelled`.

Assignment and authorization are independent columns. Payload text, reminders, renewals and
resubmits never change authorization.

## Delivery rules

- A busy or offline peer is not claimed and uses no retries.
- A claim marks the peer busy, so one idle signal admits one assignment.
- A claim that expires before sending is returned to `parked`, and the peer is idle again
  unless it has reported something newer. Reports against such an attempt are recorded as
  `unsent` and change nothing.
- `sending` is committed before the transport is called. A timeout, unknown error, or
  dispatcher death after that point is `uncertain` and is never resent automatically.
- Until a send is known to be over (success or `NotDelivered`), no new attempt is made for
  that task. If it will never return, the lead runs `sender-stopped` after checking that,
  then `reconcile`. If it succeeds after that attestation, the task is held.
- Only `NotDelivered` counts as known-undelivered. It retries after the next idle signal,
  three attempts, then `undeliverable`.
- Identity, authorization, assignment and task revision are rechecked at send, and again
  by the local inbox in the same transaction as the insert. A refusal there uses no retry.
- The local inbox also requires an unexpired send lease, so nothing is inserted once a send
  is `uncertain`.
- A report moves a task only while the lead binding is available; otherwise it raises and
  writes nothing. After the owner lease expires, `renew` is refused and a completion or
  block is held for the lead.
- `renew` is refused while the task is held, and the lease is left as it was.
- `unblock` is refused while the task is held or after the owner was replaced.
- An embedder may pass `Router(verifier=...)` to check completion evidence. It runs outside
  the transaction. If the task, reporter or binding changed meanwhile, or the verifier
  raised, an otherwise applicable report is refused and nothing is written: report again.
  Any answer but `True` records the report as `unverified`. The CLI configures none.
- Inbox messages belong to one identity generation. A replacement agent sees none of its
  predecessor's.

## Supervised mode

`Router(path, supervised=True, verifier=...)`. The default, `supervised=False`, is the
prototype's behavior.

The mode is pinned in the database by whoever creates it (`user_version` 1003 supervised,
3 unsupervised), in the same transaction as the schema:

- `supervised=True` needs a new or completely empty database, or one already supervised.
  An unsupervised database is never converted, even one with no tasks.
- Opening a supervised database without `supervised=True` raises `RoutingError`. **That
  includes the CLI, which cannot use a supervised database.** Leads, dispatchers and
  workers all go through the API.
- A refused open changes nothing. Of concurrent first opens in different modes, one mode
  wins and the other is refused.
- The verifier is not stored. Each instance that accepts completions must be given one.
- Anyone who can write the database file can change the pin.

The verifier gets `task`, `attempt`, `agent`, `generation`, `revision` and `payload`.
When `expected_revision` is given, `revision` equals it.

```python
router.report(token, task_id, attempt_id, kind, evidence, report_key,
              expected_revision=router.show(task_id)["revision"])
```

- `expected_revision` is required. A stale one raises `Conflict` and writes nothing,
  including when it went stale during verification.
- An exact retry (same key, kind, evidence and attempt) is answered first, whatever the
  revision. It returns `duplicate` only if the original took effect. Otherwise it returns
  the original disposition: `late`, `unverified`, `held`, `stale_identity`, `unsent` or
  `dismissed`.
- **Success is `applied` or `duplicate`. Treat every other result as not done.**
- A completion applies only with a configured verifier that returns `True`, on the current
  attempt, in state `acked`, from its current assignee and owner, with a live lease and no
  hold. Without a verifier, an otherwise applicable completion raises and writes nothing.
- A `parked` or `undeliverable` task takes no report from an earlier attempt.
- `resolve-report` cannot accept; it can only dismiss. To verify the same evidence again,
  report it under a new key. If the lease has expired, dismiss and then `assign`.

## Commitments

`routing.commitments.CommitmentRouter` adds what a lead owes beyond execution. It needs
`supervised=True` and pins its own `user_version` (3003), so a plain `Router` cannot open it.
`submit` is refused.

- A lead records a root only under a single-use `grant_root` from the host, which fixes the
  originating route and caps authority and deadline. A child is offered to another role,
  returns to its parent, and cannot exceed either. The child lead's `authorize` is its
  acceptance. A held parent blocks child authorization, dispatch and closure.
- Closing a root needs a summary that `approve_summary` accepts. Only it leaves the router.
- `channel.send(route, {task, attempt, route, digest, summary})` returns a receipt, and
  `channel.confirm(receipt)` must return exactly `{task, attempt, route, digest}`. The
  digest is fixed at closure. Overlapping `deliver_returns` calls send once.
- A worker's verified completion moves a commitment to `verifying`. Only the accountable
  lead's `close_commitment`, checked by the verifier (context `attempt` is 0), completes it.
- Open dependencies, unanswered decisions and unverified children block closure.
- A root is `closed` only after `deliver_returns` gets the route to confirm a receipt.
- `register`, wake flags, incident correlation, answers and returns need the `registrar`
  object the host passed in.
- A supervision incident is tied to one task attempt, once. The lead's `pickup_incident`
  ends only that wake obligation; a replaced attempt cannot, and no task state changes.
  Pickup also needs the host's `process_check`: the worker's live process must be the one
  the attempt was dispatched to.
- A worker's report on the current attempt ends that attempt's `wake_unavailable` only.
- `lead_ready` and `lead_incidents` are for the currently bound lead only. The list covers
  open, unpicked incidents on that lead's role, holds no prose and changes nothing.

## Stalled leads

Host only, on `CommitmentRouter`, and observation only: nothing here changes a task,
attempt, escalation or inbox, or what may be claimed or sent.

- `outstanding(registrar=)` reads what leads owe and which attempts are still sending
  or uncertain.
- `watch_leads(leads, coordinators, stall_after, registrar=)` records, atomically, one
  open incident per task, attempt and role for a lead that is unavailable or makes no
  progress, with the lead's process generation. The coordinator is never that role's
  lead or member. The host must call it; nothing schedules it.
- The coordinator sees it in `lead_incidents` and takes it with `pickup_incident`,
  which only acknowledges. It closes when nothing is owed (`recovered`), when the
  attempt, assignee or lead process is replaced (`superseded`), or by
  `reconcile_stall` (`reconciled`).
- A grant with no recorded root is watched the same way, by grant id, role and route
  digest: one incident per grant, closed only by a matching root or `reconcile_stall`.
- An incident not picked up within `stall_after` is marked once;
  `monitor_view(registrar=)` reads those for a monitor outside every role.

## Holds

A late completion or block puts the task on hold. While held, nothing is dispatched and no
report is applied. `resolve-report` is the decision: accept one completion, or dismiss
until no hold-causing report remains. `deny` and `cancel` also end it. Acknowledging an
escalation that is owed a decision (hold, permission block, missing authorization) sets the
deadline but leaves it open.

## Escalations

Reasons: `missed_ack`, `missed_deadline`, `permission_blocked`, `abandoned_ownership`,
`delivery_uncertain`, `undeliverable`, `rejected`, `late_report`.

One open escalation per task and reason. Sent to the lead when idle; otherwise kept.
`incidents` lists each one the lead has not received or has not acknowledged in time, with
what to do. Acknowledging requires a new next action and deadline.

## Lead provisioning

Leads come from `/etc/routing/bindings.json`. The file and every directory above it must be
owned by root and not group or world writable. No symlinks. If it is missing or unsafe, no
one is a lead: submit, lead commands and dispatch are refused.

```json
{"roles": {"build": {"lead": "boss", "token_sha256": "<64 hex>"}}}
```

An administrator generates the lead's token, puts its hash in the file
(`ROUTING_TOKEN=$T python3 -m routing hash-token`), and hands the token to the lead, who
runs `enroll-lead`. Nothing in this project creates that file.

## CLI

Tokens go in `ROUTING_TOKEN`, not on the command line. `--db` comes before the command.

```sh
ROUTING_TOKEN=$BOSS python3 -m routing enroll-lead --role build
python3 -m routing register ann --role build             # prints a token
ROUTING_TOKEN=$BOSS python3 -m routing submit --role build --origin cli \
    --payload "build it" --key req-1 --within 3600 --assignee ann
ROUTING_TOKEN=$BOSS python3 -m routing authorize 1 --revision 1 --note "approved"
ROUTING_TOKEN=$ANN  python3 -m routing status idle
python3 -m routing tick
ROUTING_TOKEN=$ANN  python3 -m routing inbox             # gives the attempt number
ROUTING_TOKEN=$ANN  python3 -m routing report 1 1 ack --evidence "starting"
ROUTING_TOKEN=$ANN  python3 -m routing report 1 1 complete --evidence "commit abc"
```

Others: `deny`, `cancel`, `assign`, `unblock`, `reconcile`, `resolve-report`,
`ack-escalation`, `sender-stopped`, `remind`, `renew`, `list`, `show`, `incidents`.

The CLI transport is a local `inbox` table: "delivered" means the row is committed, not that
an agent read it. The ack deadline covers that. Another transport implements
`send(recipient, envelope)`, raises `NotDelivered` only when certain, and must time out.

## Trust boundary

The bindings file stops CLI and API callers from making themselves leads. It does not stop
anyone who can write the database directly or run modified code: they can rewrite task
state, including authorization. A real boundary needs a service account that alone can open
the database, which this project does not provide.

`register` needs no token, so any local caller can re-register an existing worker and take
over its identity. `list`, `show`, `incidents` and `tick` need no token either.

## Tests

```sh
python3 -B -m unittest discover
```
