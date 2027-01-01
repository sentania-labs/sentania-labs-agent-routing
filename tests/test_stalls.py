"""Stalled-lead incidents against a disposable database with synthetic identities."""
import hashlib
import os
import tempfile
import threading
import unittest

from routing import StaticBindings
from routing.commitments import CommitmentRouter
from routing.store import Conflict, Denied, IdentityError, LocalInbox


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


class Transport:
    """SYNTHETIC: counts sends; `during` runs while one is in progress."""

    def __init__(self, error=None, during=None):
        self.calls, self.error, self.during = 0, error, during

    def send(self, recipient, envelope):
        self.calls += 1
        if self.during:
            self.during()
        if self.error:
            raise self.error


class StallTest(unittest.TestCase):
    AFTER = 100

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
        self.ann = self.router.register("ann", "build", registrar=self.host)
        self.bob = self.router.register("bob", "build", registrar=self.host)

    def open_router(self, cleanup=True):
        router = CommitmentRouter(
            self.path, self.clock, bindings=self.bindings, supervised=True,
            verifier=lambda *args: True, registrar=self.host,
            approve_summary=lambda *args: True)
        if cleanup:
            self.addCleanup(router.close)
        return router

    def restart(self):
        self.router.close()
        self.router = self.open_router()

    def watch(self, condition="ok", generation="g1", after=AFTER, router=None):
        return (router or self.router).watch_leads(
            {"boss": (generation, condition)}, {"build": "exec"}, after,
            registrar=self.host)

    def rev(self, task):
        return self.router.show(task)["revision"]

    def pending(self):
        """A root the lead has recorded and not yet authorized."""
        self.router.grant_root("g1", "build", "slack:thread-1", ["change"], 20000,
                               registrar=self.host)
        return self.router.open_commitment(
            "boss-token", role="build", payload="do it", criteria="it works",
            authority=["change"], dedupe_key="r1", deadline=11000, grant="g1")

    def claimed(self):
        task = self.pending()
        self.router.authorize("boss-token", task, self.rev(task), "ok")
        self.router.assign("boss-token", task, self.rev(task), "ann")
        self.router.set_status(self.ann, "idle")
        return task, self.router.claim(task)

    def dispatch(self, transport=None):
        task, claim = self.claimed()
        self.router.send(task, claim, transport or LocalInbox(self.router))
        return task, self.router.show(task)["attempt_id"]

    def report(self, token, task, attempt, kind):
        return self.router.report(token, task, attempt, kind, "evidence", f"{kind}{attempt}",
                                  expected_revision=self.rev(task))

    def history(self):
        return [dict(r) for r in self.router._all("SELECT * FROM stalls ORDER BY id")]

    def pickup(self, stall, token="exec-token"):
        self.router.pickup_incident(token, f"stall-{stall['id']}", stall["attempt_id"])

    def test_a_stalled_lead_reaches_its_coordinator_and_nothing_changes(self):
        task = self.pending()
        self.assertEqual(self.watch(), [])
        self.clock.now += self.AFTER

        def state():  # all but the history, which records the incident
            return {k: v for k, v in self.router.show(task).items() if k != "events"}

        before = state()
        (stall,) = self.watch()
        self.assertEqual(
            (stall["task_id"], stall["attempt_id"], stall["role"], stall["generation"],
             stall["coordinator"], stall["causes"]),
            (task, 0, "build", "g1", "exec", "authorize"))
        self.assertEqual(self.router.lead_incidents("boss-token"), [])
        self.assertEqual(self.router.lead_incidents("exec-token"), [
            {"incident_id": f"stall-{stall['id']}", "task_id": task, "attempt_id": 0,
             "role": "build", "pickable": True, "coordinating": True}])
        for token in ("boss-token", self.ann):
            with self.assertRaises(IdentityError):
                self.pickup(stall, token)
        self.pickup(stall)
        self.pickup(stall)
        self.assertEqual(self.router.lead_incidents("exec-token"), [])
        (still,) = self.watch()  # pickup acknowledges; it resolves nothing
        self.assertEqual((still["id"], still["picked_by"]), (stall["id"], "exec"))
        self.assertEqual(state(), before)
        self.router.authorize("boss-token", task, self.rev(task), "ok")
        self.router.assign("boss-token", task, self.rev(task), "ann")
        self.assertEqual(self.watch(), [])
        self.assertEqual(self.history()[0]["resolution"], "recovered")

    def test_no_role_coordinates_itself(self):
        self.pending()
        for name in ("boss", "ann"):
            with self.assertRaises(Denied):
                self.router.watch_leads({}, {"build": name}, 0, registrar=self.host)
        with self.assertRaises(Denied):
            self.router.watch_leads({}, {"build": "exec"}, 0, registrar=object())
        self.assertEqual(self.history(), [])
        (stall,) = self.router.watch_leads({}, {}, 0, registrar=self.host)
        self.assertIsNone(stall["coordinator"])
        self.assertEqual(self.router.lead_incidents("exec-token"), [])

    def test_restart_before_and_after_pickup_keeps_one_incident(self):
        self.pending()
        self.watch()
        self.restart()  # the grace period is not restarted
        self.clock.now += self.AFTER
        (first,) = self.watch()
        self.restart()
        (second,) = self.watch()
        self.assertEqual(second["id"], first["id"])
        self.pickup(second)
        self.restart()
        (third,) = self.watch("gone")
        self.assertEqual((third["id"], third["picked_by"]), (first["id"], "exec"))
        self.assertEqual(len(self.history()), 1)

    def test_concurrent_sweeps_raise_one_incident(self):
        self.pending()
        gate, results, errors = threading.Barrier(4), [], []

        def sweep():
            try:
                router = self.open_router(cleanup=False)
                try:
                    gate.wait(10)
                    results.append(self.watch("gone", router=router))
                finally:
                    router.close()
            except Exception as error:
                errors.append(error)

        threads = [threading.Thread(target=sweep) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 4)
        self.assertEqual(len(self.history()), 1)

    def test_a_held_prompt_is_raised_at_once(self):
        self.pending()
        (stall,) = self.watch("prompt-held")
        self.assertEqual(stall["condition"], "prompt-held")

    def test_process_loss_and_a_replacement_that_also_stalls(self):
        self.pending()
        (first,) = self.watch("gone")
        self.pickup(first)
        (kept,) = self.watch("ok", "g2")  # a new process is not yet a recovery
        self.assertEqual((kept["id"], kept["generation"]), (first["id"], "g1"))
        self.clock.now += self.AFTER
        (second,) = self.watch("ok", "g2")
        self.assertNotEqual(second["id"], first["id"])
        self.assertEqual((second["generation"], second["picked_by"]), ("g2", None))
        self.assertEqual(self.history()[0]["resolution"], "superseded")
        with self.assertRaises(Conflict):  # the late acknowledgement of the old one
            self.pickup(first)

    def test_a_sending_timeout_is_observed_and_never_resent(self):
        seen = {}

        def during():
            self.clock.now += self.router.claim_lease + 1
            seen["stalls"] = self.watch(after=0)
            seen["outstanding"] = self.router.outstanding(registrar=self.host)

        transport = Transport(TimeoutError(), during)
        task, attempt = self.dispatch(transport)
        (stall,) = seen["stalls"]
        self.assertEqual((stall["attempt_id"], stall["causes"]), (attempt, "reconcile-delivery"))
        (sending,) = seen["outstanding"]["attempts"]
        self.assertEqual((sending["state"], sending["send_open"], sending["expired"]),
                         ("sending", True, True))
        (same,) = self.watch()
        self.assertEqual(same["id"], stall["id"])
        self.router.set_status(self.ann, "idle")
        self.router.tick(transport)
        self.assertEqual(self.router.show(task)["state"], "uncertain")
        self.assertEqual(self.router.show(task)["attempt_id"], attempt)
        self.assertEqual(len(self.router.show(task)["attempts"]), 1)
        self.assertEqual(transport.calls, 1)

    def test_uncertain_delivery_closes_only_on_reconciliation(self):
        transport = Transport(TimeoutError())
        task, attempt = self.dispatch(transport)
        (stall,) = self.watch(after=0)
        self.pickup(stall)
        (attempted,) = self.router.outstanding(registrar=self.host)["attempts"]
        self.assertEqual(attempted["state"], "uncertain")
        self.assertEqual(len(self.watch(after=0)), 1)
        self.router.sender_stopped("boss-token", task, self.rev(task), "checked")
        self.router.reconcile("boss-token", task, self.rev(task), False, "nothing arrived")
        self.assertEqual(self.watch(after=0), [])
        self.assertEqual(self.history()[0]["resolution"], "recovered")
        self.assertEqual(transport.calls, 1)

    def test_a_late_ack_is_a_verified_recovery(self):
        task, attempt = self.dispatch(Transport(TimeoutError()))
        self.watch(after=0)
        self.assertEqual(self.report(self.ann, task, attempt, "ack"), "applied")
        self.assertEqual(self.watch(after=0), [])
        self.assertEqual(self.history()[0]["resolution"], "recovered")

    def test_reassignment_supersedes_and_a_late_ack_revives_nothing(self):
        task, attempt = self.dispatch()
        self.report(self.ann, task, attempt, "ack")
        self.report(self.ann, task, attempt, "blocked")
        (stall,) = self.watch(after=0)
        self.assertEqual(stall["causes"], "decide-block")
        self.router.assign("boss-token", task, self.rev(task), "bob")
        self.assertEqual(self.watch(after=0), [])
        self.assertEqual(self.history()[0]["resolution"], "superseded")
        self.assertEqual(
            self.router.report(self.ann, task, attempt, "ack", "late", "late-ack",
                               expected_revision=self.rev(task)), "late")
        self.assertEqual(self.watch(after=0), [])

    def test_an_unpicked_worker_incident_is_owed_by_the_lead(self):
        task, attempt = self.dispatch()
        self.report(self.ann, task, attempt, "ack")
        self.router.process_check = lambda *args: True
        self.router.correlate_incident("inc-1", "ann", task, attempt, registrar=self.host)
        (stall,) = self.watch(after=0)
        self.assertEqual((stall["attempt_id"], stall["causes"]), (attempt, "pickup"))
        self.router.pickup_incident("boss-token", "inc-1", attempt)
        self.assertEqual(self.watch(after=0), [])

    def test_explicit_reconciliation_holds_until_something_changes(self):
        task = self.pending()
        (stall,) = self.watch("gone")
        with self.assertRaises(IdentityError):
            self.router.reconcile_stall(f"stall-{stall['id']}", 0, "no", token="boss-token")
        self.router.reconcile_stall(f"stall-{stall['id']}", 0, "handled", token="exec-token")
        self.restart()
        self.assertEqual(self.watch("gone"), [])
        self.assertEqual(self.router.show(task)["authorization"], "pending")
        (again,) = self.watch("gone", "g2")  # a different process is a new matter
        self.assertNotEqual(again["id"], stall["id"])


class HandoffTest(unittest.TestCase):
    """A grant whose root the lead has not recorded."""

    AFTER = StallTest.AFTER
    setUp = StallTest.setUp
    open_router = StallTest.open_router
    restart = StallTest.restart
    watch = StallTest.watch
    history = StallTest.history
    pickup = StallTest.pickup

    def grant(self, key="g1", route="slack:Ev1", deadline=20000):
        self.router.grant_root(key, "build", route, ["change"], deadline,
                               registrar=self.host)

    def root(self, key="g1"):
        return self.router.open_commitment(
            "boss-token", role="build", payload="SECRET words", criteria="SECRET criteria",
            authority=["change"], dedupe_key=key, deadline=11000, grant=key)

    def monitor(self):
        return self.router.monitor_view(registrar=self.host)

    def count(self, table):
        return self.router._one(f"SELECT COUNT(*) FROM {table}")[0]

    def test_a_missing_lead_is_raised_once_and_no_work_is_made(self):
        self.grant()
        self.assertEqual(self.watch("absent", ""), [])
        self.restart()  # the handoff and its grace period are durable
        self.clock.now += self.AFTER
        (first,) = self.watch("absent", "")
        self.assertEqual(
            (first["grant_id"], first["role"], first["origin_digest"], first["task_id"],
             first["coordinator"]),
            ("g1", "build", digest("slack:Ev1"), None, "exec"))
        for generation in ("g1", "g2", "g3"):
            self.clock.now += self.AFTER
            (same,) = self.watch("ok", generation)
            self.assertEqual(same["id"], first["id"])
        self.assertEqual(len(self.history()), 1)
        for table in ("tasks", "attempts", "inbox", "escalations"):
            self.assertEqual(self.count(table), 0, table)

    def test_an_unavailable_lead_or_an_expired_grant_is_raised_at_once(self):
        self.grant()
        self.assertEqual(len(self.watch("gone")), 1)
        self.grant("g2", "slack:Ev2", deadline=self.clock.now + 5)
        self.clock.now += 5
        self.assertEqual([s["grant_id"] for s in self.watch()], ["g1", "g2"])

    def test_pickup_survives_restart_and_a_replacement_coordinator_takes_over(self):
        self.grant()
        (stall,) = self.watch("gone")
        self.pickup(stall)
        self.restart()
        (kept,) = self.watch("gone")
        self.assertEqual((kept["id"], kept["picked_by"]), (stall["id"], "exec"))
        self.router.bindings = StaticBindings({
            "executive": ("exec", digest("exec-token")), "build": ("boss", digest("boss-token")),
            "review": ("rev", digest("rev-token"))})
        self.router.enroll_lead("rev-token", "review")
        (moved,) = self.router.watch_leads(
            {"boss": ("g1", "gone")}, {"build": "rev"}, self.AFTER, registrar=self.host)
        self.assertEqual((moved["id"], moved["coordinator"], moved["picked_by"]),
                         (stall["id"], "rev", None))
        with self.assertRaises(IdentityError):
            self.pickup(moved)
        self.pickup(moved, "rev-token")

    def test_only_the_matching_root_retires_it(self):
        self.grant()
        self.grant("g2", "slack:Ev2")
        self.watch("gone")
        other = self.root("g2")
        self.assertEqual([s["grant_id"] for s in self.watch("ok")
                          if s["grant_id"]], ["g1"])
        # SYNTHETIC damage: the grant is pointed at another request's root.
        self.router.db.execute("UPDATE grants SET task_id=? WHERE id='g1'", (other,))
        self.restart()
        self.assertIn("g1", [s["grant_id"] for s in self.watch("ok")])

    def test_a_late_root_retires_the_handoff_for_good(self):
        self.grant()
        (stall,) = self.watch("absent", "", after=0)
        self.root()
        self.assertEqual(self.watch(), [])
        self.assertEqual(self.history()[0]["resolution"], "recovered")
        self.assertEqual(self.monitor(), [])
        with self.assertRaises(Conflict):
            self.pickup(stall)

    def test_authorized_reconciliation_retires_without_creating_work(self):
        self.grant()
        (stall,) = self.watch("gone")
        name = f"stall-{stall['id']}"
        with self.assertRaises(IdentityError):
            self.router.reconcile_stall(name, 0, "no", token="boss-token")
        with self.assertRaises(Denied):
            self.router.reconcile_stall(name, 0, "no", registrar=object())
        self.router.reconcile_stall(name, 0, "handled", token="exec-token")
        self.restart()
        self.assertEqual(self.watch("gone", "g2", after=0), [])
        self.assertEqual(self.count("tasks"), 0)

    def test_a_missed_pickup_reaches_the_monitor_once(self):
        self.grant()
        self.watch("gone")
        self.assertEqual(self.monitor(), [])
        self.clock.now += self.AFTER
        self.watch("gone")
        (first,) = self.monitor()
        self.clock.now += self.AFTER
        self.restart()
        (stall,) = self.watch("gone")
        self.assertEqual(self.monitor(), [first])
        self.pickup(stall)
        (taken,) = self.monitor()
        self.assertEqual((taken["picked_by"], taken["escalated"]), ("exec", first["escalated"]))

    def test_a_pickup_in_time_is_not_escalated(self):
        self.grant()
        (stall,) = self.watch("gone")
        self.pickup(stall)
        self.clock.now += self.AFTER
        self.watch("gone")
        self.assertEqual(self.monitor(), [])

    def test_no_raw_content_or_route_is_recorded(self):
        self.grant()
        self.watch("gone", after=0)
        self.root()
        self.watch("gone", after=0)  # the root's own obligation, too
        seen = repr([self.history(), self.monitor(),
                     self.router.outstanding(registrar=self.host),
                     self.router.lead_incidents("exec-token"),
                     [tuple(r) for r in self.router._all("SELECT * FROM handoffs")]])
        for private in ("SECRET", "slack:", "Ev1"):
            self.assertNotIn(private, seen)


if __name__ == "__main__":
    unittest.main()
