"""Local CLI. Credentials come from ROUTING_TOKEN so they stay out of argv."""
import argparse
import json
import os
import sqlite3
import sys
import time

from .bindings import BindingUnavailable
from .store import LocalInbox, Router, RoutingError, token_hash


def parser():
    p = argparse.ArgumentParser(prog="routing")
    p.add_argument("--db", default="routing.db")
    sub = p.add_subparsers(dest="cmd", required=True)

    def cmd(name, *args):
        c = sub.add_parser(name)
        for flag, kw in args:
            c.add_argument(flag, **kw)

    num = {"type": int}
    task, rev = ("task", num), ("--revision", {"type": int, "required": True})
    req = {"required": True}
    within = ("--within", {"type": float, "required": True, "help": "seconds from now"})
    note = ("--note", req)

    cmd("register", ("name", {}), ("--role", req))
    cmd("enroll-lead", ("--role", req))
    cmd("hash-token")
    cmd("sender-stopped", task, rev, note)
    cmd("status", ("status", {"choices": ["idle", "busy", "offline"]}))
    cmd("submit", ("--role", req), ("--origin", req), ("--payload", req), ("--key", req),
        within, ("--assignee", {}))
    cmd("authorize", task, rev, note)
    cmd("deny", task, rev, note)
    cmd("cancel", task, rev, note)
    cmd("assign", task, ("assignee", {}), rev, note)
    cmd("unblock", task, rev, note, within)
    cmd("reconcile", task, rev, note, ("outcome", {"choices": ["delivered", "not-delivered"]}))
    cmd("remind", task, note)
    cmd("renew", task, ("attempt", num))
    cmd("report", task, ("attempt", num), ("kind", {"choices": ["ack", "complete", "blocked", "reject"]}),
        ("--evidence", req), ("--key", {}))
    cmd("resolve-report", task, ("report", num), ("decision", {"choices": ["accept", "dismiss"]}),
        rev, note)
    cmd("ack-escalation", ("escalation", num), ("--next-action", req), within)
    cmd("tick")
    cmd("list")
    cmd("show", task)
    cmd("inbox")
    cmd("incidents")
    return p


def run(a, r):
    token = os.environ.get("ROUTING_TOKEN", "")
    due = time.time() + a.within if getattr(a, "within", None) is not None else None
    c = a.cmd
    if c == "register":
        return {"token": r.register(a.name, a.role)}
    if c == "enroll-lead":
        return r.enroll_lead(token, a.role)
    if c == "hash-token":
        return {"token_sha256": token_hash(token)}
    if c == "sender-stopped":
        return r.sender_stopped(token, a.task, a.revision, a.note)
    if c == "status":
        return r.set_status(token, a.status)
    if c == "submit":
        return {"task": r.submit(token, role=a.role, origin=a.origin, payload=a.payload,
                                 dedupe_key=a.key, deadline=due, assignee=a.assignee)}
    if c in ("authorize", "deny", "cancel"):
        return getattr(r, c)(token, a.task, a.revision, a.note)
    if c == "assign":
        return r.assign(token, a.task, a.revision, a.assignee, a.note)
    if c == "unblock":
        return r.unblock(token, a.task, a.revision, a.note, due)
    if c == "reconcile":
        return r.reconcile(token, a.task, a.revision, a.outcome == "delivered", a.note)
    if c == "remind":
        return r.remind(token, a.task, a.note)
    if c == "renew":
        return r.renew(token, a.task, a.attempt)
    if c == "report":
        return {"disposition": r.report(token, a.task, a.attempt, a.kind, a.evidence, a.key)}
    if c == "resolve-report":
        return r.resolve_report(token, a.task, a.revision, a.report, a.decision == "accept", a.note)
    if c == "ack-escalation":
        return r.ack_escalation(token, a.escalation, a.next_action, due)
    if c == "tick":
        r.tick(LocalInbox(r))
        return {"incidents": r.incidents()}
    if c == "list":
        return r.list_tasks()
    if c == "show":
        return r.show(a.task)
    if c == "inbox":
        return r.inbox(token)
    r.sweep()  # never show a stale picture just because no tick has run
    return r.incidents()


def main(argv=None, *, bindings=None):
    """`bindings` is for embedding and tests. The command line cannot choose it."""
    a = parser().parse_args(argv)
    try:
        router = Router(a.db, bindings=bindings)
        try:
            out = run(a, router)
        finally:
            router.close()
    except (RoutingError, BindingUnavailable, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": True} if out is None else out, indent=2))
    return 0
