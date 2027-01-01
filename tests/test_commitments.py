"""Commitments against a disposable database with synthetic identities."""
import hashlib
import os
import sqlite3
import tempfile
import unittest

from routing import BindingUnavailable, NotDelivered, Router, RoutingError, StaticBindings
from routing.commitments import CommitmentRouter
from routing.store import Conflict, Denied, LocalInbox


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


class Channel:
    def __init__(self):
        self.sent, self.error, self.held = [], None, {}
        self.during = None  # run while a send is in progress
        self.forced = None  # answer every send with this receipt

    def supports(self, route):
        return route.startswith("slack:")

    def send(self, route, message):
        if self.during:
            hook, self.during = self.during, None
            hook()
        if self.error:
            raise self.error
        self.sent.append((route, message))
        receipt = self.forced or f"receipt-{len(self.sent)}"
        self.held.setdefault(receipt, {k: message[k]
                                       for k in ("task", "attempt", "route", "digest")})
        return receipt

    def confirm(self, receipt):
        return self.held.get(receipt)


class CommitmentTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, "tasks.db")
        self.clock, self.host = Clock(), object()
        self.bindings = StaticBindings({"executive": ("exec", digest("exec-token")),
                                        "build": ("boss", digest("boss-token"))})
        self.router = self.open_router()
        self.router.enroll_lead("exec-token", "executive")
        self.router.enroll_lead("boss-token", "build")
        self.worker = self.router.register("ann", "build", registrar=self.host)

    def open_router(self):
        router = CommitmentRouter(
            self.path, self.clock, bindings=self.bindings, supervised=True,
            verifier=lambda context, evidence: evidence.startswith("good"), registrar=self.host,
            approve_summary=lambda context, summary: summary.startswith("done"))
        self.addCleanup(router.close)
        return router

    def rev(self, task):
        return self.router.show(task)["revision"]

    def grant(self, key, role="build", authority=("read", "change")):
        self.router.grant_root(key, role, "slack:thread-1", list(authority), 20000,
                               registrar=self.host)

    def request(self, role="build", **extra):
        values = {"role": role, "payload": "do it", "criteria": "it works",
                  "authority": ["read", "change"], "dedupe_key": "r1", "deadline": 11000,
                  "grant": "g1"}
        values.update(extra)
        return values

    def root(self, token="boss-token", role="build", key="g1"):
        self.grant(key, role)
        task = self.router.open_commitment(
            token, **self.request(role, grant=key, dedupe_key=key))
        if self.router.show(task)["authorization"] == "pending":
            self.router.authorize(token, task, self.rev(task), "approved")
        return task

    def child(self, parent, authority=("read",), key="c1"):
        return self.router.open_commitment(
            "exec-token", role="build", payload="part", criteria="part works",
            authority=list(authority), dedupe_key=key, deadline=6000,
            parent=parent, parent_revision=self.rev(parent))

    def dispatch(self, task):
        self.router.assign("boss-token", task, self.rev(task), "ann")
        self.router.set_status(self.worker, "idle")
        self.router.tick(LocalInbox(self.router))
        return self.router.show(task)["attempt_id"]

    def send_report(self, task, attempt, kind, text):
        return self.router.report(self.worker, task, attempt, kind, text, f"{kind}{attempt}",
                                  expected_revision=self.rev(task))

    def execute(self, task):
        attempt = self.dispatch(task)
        for kind, text in (("ack", "started"), ("complete", "good-worker")):
            self.assertEqual(self.send_report(task, attempt, kind, text), "applied")

    def close(self, task, token="boss-token"):
        summary = None if self.router.commitment(task)["parent_id"] else "done"
        self.router.close_commitment(token, task, self.rev(task), "good-lead", summary)

    def deliver(self, channel):
        self.router.deliver_returns(channel, registrar=self.host)

    def status(self, task):
        return self.router.return_status(task)

    def reasons(self, task):
        return [e["reason"] for e in self.router.show(task)["escalations"]]

    def test_lead_view_is_scoped_current_and_survives_restart(self):
        task = self.root()
        attempt = self.dispatch(task)
        self.assertTrue(self.router.correlate_incident(
            "inc-1", "ann", task, attempt, registrar=self.host))
        self.router.process_check = lambda *args: True
        wanted = [{"incident_id": "inc-1", "task_id": task, "attempt_id": attempt,
                   "role": "build", "pickable": True}]
        before = self.router.show(task)
        self.assertEqual(self.router.lead_incidents("boss-token"), wanted)
        self.assertEqual(self.router.lead_incidents("exec-token"), [])
        self.assertEqual(self.router.show(task), before)
        for call in (self.router.lead_incidents, self.router.lead_ready):
            with self.assertRaises(RoutingError):
                call(self.worker)
        # A restart has no process check until the host supplies one.
        self.router.close()
        self.router = self.open_router()
        self.assertEqual(self.router.lead_incidents("boss-token"),
                         [{**wanted[0], "pickable": False}])
        self.router.bindings = StaticBindings({"build": ("boss", digest("rotated"))})
        for call in (self.router.lead_incidents, self.router.lead_ready):
            with self.assertRaises(BindingUnavailable):
                call("boss-token")

    def test_direct_root_needs_the_lead_and_the_return(self):
        task = self.root()
        self.execute(task)
        self.assertEqual(self.router.show(task)["state"], "acked")
        self.assertEqual(self.router.commitment(task)["phase"], "verifying")
        self.assertEqual(self.router.show(task)["owner"], "boss")
        with self.assertRaises(Denied):
            self.router.close_commitment("boss-token", task, self.rev(task), "bad", "done")
        self.close(task)
        self.assertEqual(self.router.commitment(task)["phase"], "verified")
        channel = Channel()
        self.deliver(channel)
        self.deliver(channel)
        self.assertEqual(len(channel.sent), 1)
        route, message = channel.sent[0]
        self.assertEqual(route, "slack:thread-1")
        self.assertEqual(set(message), {"task", "attempt", "route", "digest", "summary"})
        self.assertNotIn("good-lead", repr(message))
        self.assertNotIn("good-worker", repr(message))
        self.assertEqual(self.router.commitment(task)["phase"], "closed")

    def test_only_an_approved_summary_leaves(self):
        task = self.root()
        for summary in (None, "", "not approved", "done\nmore", "done good-lead", "done" * 200):
            with self.subTest(summary=summary), self.assertRaises(Denied):
                self.router.close_commitment(
                    "boss-token", task, self.rev(task), "good-lead", summary)
        self.assertNotEqual(self.router.show(task)["state"], "completed")

    def test_child_completion_cannot_close_the_root(self):
        root = self.root("exec-token", "executive")
        child = self.child(root)
        with self.assertRaises(Conflict):
            self.close(root, "exec-token")
        self.router.authorize("boss-token", child, self.rev(child), "accepted")
        self.execute(child)
        with self.assertRaises(Conflict):
            self.close(root, "exec-token")
        self.close(child)
        self.assertNotEqual(self.router.show(root)["state"], "completed")
        self.assertIsNone(self.status(root))
        self.close(root, "exec-token")

    def test_roots_need_a_host_grant(self):
        opened = self.router.open_commitment
        with self.assertRaises(Denied):
            opened("boss-token", **self.request(grant="missing"))
        with self.assertRaises(Denied):
            self.router.grant_root("g1", "build", "slack:x", ["read"], 20000,
                                   registrar=object())
        self.grant("g1", authority=["read"])
        for bad in ({"authority": ["read", "change"]}, {"deadline": 30000}):
            with self.assertRaises(Denied):
                opened("boss-token", **self.request(**{"authority": ["read"], **bad}))
        self.grant("e1", "executive")
        with self.assertRaises(Denied):
            opened("boss-token", **self.request(grant="e1"))
        with self.assertRaises(Denied):
            opened(self.worker, **self.request(authority=["read"]))
        task = opened("boss-token", **self.request(authority=["read"]))
        self.assertEqual(opened("boss-token", **self.request(authority=["read"])), task)
        with self.assertRaises(Denied):
            opened("boss-token", **self.request(authority=["read"], dedupe_key="again"))
        with self.assertRaises(Denied):
            self.router.submit("boss-token", role="build", origin="slack:forged",
                               payload="x", dedupe_key="x", deadline=5000)

    def test_authority_ceiling_and_registration(self):
        self.grant("g1", "executive", ["read"])
        root = self.router.open_commitment(
            "exec-token", **self.request("executive", authority=["read"]))
        self.router.authorize("exec-token", root, self.rev(root), "ok")
        with self.assertRaises(Denied):
            self.child(root, ["read", "change"])
        with self.assertRaises(Denied):
            self.router.register("eve", "build")

    def test_json_true_is_not_revision_one(self):
        self.grant("g1")
        task = self.router.open_commitment("boss-token", **self.request())
        self.assertEqual((task, self.rev(task)), (1, 1))
        for task_id, revision in ((task, True), (True, 1), (task, 1.0)):
            with self.assertRaises(RoutingError):
                self.router.authorize("boss-token", task_id, revision, "no")
            with self.assertRaises(RoutingError):
                self.router.assign("boss-token", task_id, revision, "ann")
        self.assertEqual(self.router.show(task)["authorization"], "pending")

    def test_held_parent_cannot_authorize_or_dispatch_children(self):
        root = self.root("exec-token", "executive")
        pending, ready = self.child(root), self.child(root, key="c2")
        self.router.authorize("boss-token", ready, self.rev(ready), "ok")
        self.router.assign("boss-token", ready, self.rev(ready), "ann")
        self.router.set_status(self.worker, "idle")
        claim = self.router.claim(ready)
        self.router.db.execute("UPDATE tasks SET hold=1 WHERE id=?", (root,))
        with self.assertRaises(Conflict):
            self.router.send(ready, claim, LocalInbox(self.router))
        self.assertEqual(self.router.inbox(self.worker), [])
        self.router.set_status(self.worker, "idle")
        self.assertIsNone(self.router.claim(ready))
        with self.assertRaises(Denied):
            self.router.authorize("boss-token", pending, self.rev(pending), "no")
        with self.assertRaises(Denied):
            self.child(root, key="c3")

    def test_correlation_rechecks_assignment_and_generation(self):
        task = self.root()
        attempt = self.dispatch(task)
        self.send_report(task, attempt, "ack", "started")

        def correlate(incident):
            return self.router.correlate_incident(
                incident, "ann", task, attempt, registrar=self.host)

        self.assertTrue(correlate("before"))
        self.router.assign("boss-token", task, self.rev(task), "ann")  # not yet dispatched
        self.assertFalse(correlate("after-reassign"))
        with self.assertRaises(Conflict):
            self.router.pickup_incident("boss-token", "before", attempt)
        # The reassigned task is still waiting and would take the worker first.
        self.router.cancel("boss-token", task, self.rev(task), "done with this case")
        other = self.root(key="g2")
        second = self.dispatch(other)
        self.assertIsNotNone(second)
        self.assertNotEqual(second, attempt)
        self.assertEqual(self.router.show(other)["state"], "delivered")
        self.assertIn((other, second), self.router.live_attempts("ann"))
        self.router.register("ann", "build", registrar=self.host)  # a new generation
        self.assertNotIn((other, second), self.router.live_attempts("ann"))
        self.assertFalse(self.router.correlate_incident(
            "after-replace", "ann", other, second, registrar=self.host))

    def test_other_routers_cannot_open_the_database(self):
        for supervised in (True, False):
            with self.assertRaises(RoutingError):
                Router(self.path, bindings=self.bindings, supervised=supervised)

    def test_dependencies_and_decisions_survive_restart_and_block_closure(self):
        task = self.root()
        self.router.add_dependency("boss-token", task, self.rev(task), "dns", "needs a record")
        self.router.raise_decision(
            "boss-token", task, self.rev(task), "D1", question="q", recommendation="r",
            alternatives="a", consequence="c", continuing="w")
        self.assertEqual(self.open_router().commitment(task)["decisions"][0]["ref"], "D1")
        with self.assertRaises(Conflict):
            self.close(task)
        self.router.satisfy_dependency("boss-token", task, self.rev(task), "dns", "added")
        with self.assertRaises(Conflict):
            self.close(task)
        with self.assertRaises(Denied):
            self.router.answer_decision(task, "D1", "yes", "slack:other", registrar=self.host)
        self.router.answer_decision(task, "D1", "yes", "slack:thread-1", registrar=self.host)
        self.close(task)

    def test_another_tasks_receipt_closes_nothing(self):
        first, second = self.root(), self.root(key="g2")
        self.close(first)
        channel = Channel()
        self.deliver(channel)
        self.close(second)
        channel.forced = "receipt-1"  # same route, the first task's receipt
        self.deliver(channel)
        self.assertEqual(self.status(second), "uncertain")
        with self.assertRaises(Denied):
            self.router.reconcile_return(second, channel, "receipt-1", registrar=self.host)
        self.assertEqual(self.router.commitment(second)["phase"], "verified")

    def test_every_field_of_the_binding_must_match(self):
        task = self.root()
        self.close(task)
        channel = Channel()
        channel.during = lambda: None
        channel.confirm = lambda receipt: None
        self.deliver(channel)
        message = channel.sent[0][1]
        good = {k: message[k] for k in ("task", "attempt", "route", "digest")}
        for key, wrong in (("task", True), ("attempt", good["attempt"] + 1),
                           ("route", "slack:thread-2"), ("digest", "0" * 64)):
            channel.confirm = lambda receipt, key=key, wrong=wrong: {**good, key: wrong}
            with self.subTest(key), self.assertRaises(Denied):
                self.router.reconcile_return(task, channel, "r", registrar=self.host)
        with self.assertRaises(sqlite3.DatabaseError):
            self.router.db.execute("UPDATE returns SET digest='x' WHERE task_id=?", (task,))
        channel.confirm = lambda receipt: dict(good)
        self.router.reconcile_return(task, channel, "r", registrar=self.host)
        self.assertEqual(self.status(task), "delivered")

    def test_overlapping_delivery_sends_once(self):
        task = self.root()
        self.close(task)
        other, channel = self.open_router(), Channel()
        channel.during = lambda: other.deliver_returns(channel, registrar=self.host)
        self.deliver(channel)
        self.assertEqual(len(channel.sent), 1)
        self.assertEqual(self.status(task), "delivered")
        self.assertNotIn("return_uncertain", self.reasons(task))

    def test_a_late_sender_cannot_settle_a_newer_attempt(self):
        task = self.root()
        self.close(task)
        other, channel, late = self.open_router(), Channel(), Channel()

        def overtaken():
            self.clock.now += 60  # the lease expires while this send is still running
            other.deliver_returns(channel, registrar=self.host)
            self.assertEqual(self.status(task), "uncertain")
            with self.assertRaises(Conflict):
                other.reconcile_return(task, channel, None, registrar=self.host)
            other.reconcile_return(task, channel, None, registrar=self.host,
                                   sender_stopped=True)  # wrongly attested
            other.deliver_returns(channel, registrar=self.host)

        late.during, late.forced = overtaken, "late-receipt"
        self.deliver(late)
        self.assertEqual(self.router.commitment(task)["return"]["receipt"], "receipt-1")

    def test_unsupported_and_uncertain_returns(self):
        task = self.root()
        self.close(task)
        self.deliver(None)
        self.deliver(None)
        self.assertEqual(self.reasons(task).count("return_unsupported"), 1)
        channel = Channel()
        channel.error = RuntimeError("timeout")
        self.deliver(channel)
        channel.error = None
        self.deliver(channel)
        self.assertEqual(channel.sent, [])
        self.assertEqual(self.status(task), "uncertain")
        self.router.reconcile_return(task, channel, None, registrar=self.host,
                                     sender_stopped=True)
        self.deliver(channel)
        self.assertEqual(self.router.commitment(task)["phase"], "closed")

    def test_known_undelivered_return_is_bounded(self):
        task = self.root()
        self.close(task)
        channel = Channel()
        channel.error = NotDelivered("no")
        for _ in range(5):
            self.deliver(channel)
        self.assertEqual(self.router.commitment(task)["return"]["failures"], 3)
        self.assertEqual(self.reasons(task).count("return_undeliverable"), 1)

    def test_unaccepted_child_escalates_to_the_executive_once(self):
        root = self.root("exec-token", "executive")
        self.child(root)
        self.clock.now += 400
        self.router.sweep()
        self.router.sweep()
        self.assertEqual(self.reasons(root).count("child_missed_pickup"), 1)


if __name__ == "__main__":
    unittest.main()
