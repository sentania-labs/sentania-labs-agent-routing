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
- Inbox messages belong to one identity generation. A replacement agent sees none of its
  predecessor's.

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
