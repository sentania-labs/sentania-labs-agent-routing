import contextlib
import hashlib
import io
import json
import os
import pathlib
import threading
from unittest import mock

from routing import Conflict, Denied, IdentityError, Router
from routing.cli import main

from .fakes import Case, Crash


class Claims(Case):
    def test_concurrent_claims_have_one_winner(self):
        task = self.ready()
        self.idle(self.ann)
        wins, errors, gate = [], [], threading.Barrier(8)

        def race():
            router = Router(self.path, self.clock, bindings=self.bindings)
            try:
                gate.wait()
                wins.append(router.claim(task))
            except Exception as exc:
                errors.append(exc)
            finally:
                router.close()

        threads = [threading.Thread(target=race) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len([w for w in wins if w]), 1)

    def test_one_idle_signal_takes_one_task(self):
        self.ready(key="a"), self.ready(key="b")
        self.idle(self.ann)
        self.r.tick(self.peers)
        self.assertEqual(len(self.peers.assignments()), 1)

    def test_expired_or_fenced_claim_cannot_send(self):
        task = self.ready()
        self.idle(self.ann)
        token = self.r.claim(task)
        for _ in range(5):
            self.clock.advance(20)
            self.r.renew_claim(task, token)
        self.clock.advance(31)
        with self.assertRaises(Conflict):
            self.r.renew_claim(task, token)
        with self.assertRaises(Conflict):
            self.r.send(task, token, self.peers)
        self.assertEqual(self.peers.got, [])

    def test_denial_between_claim_and_send_sends_nothing(self):
        task = self.ready()
        self.idle(self.ann)
        token = self.r.claim(task)
        self.r.deny(self.boss, task, self.rev(task), "revoked")
        with self.assertRaises(Conflict):
            self.r.send(task, token, self.peers)
        self.assertEqual(self.peers.got, [])

    def test_stale_revision_and_dedupe(self):
        task = self.submit()
        old = self.rev(task)
        self.assertEqual(self.submit(), task)
        with self.assertRaises(Conflict):
            self.r.submit(self.sender, role="build", origin="cli:test", payload="other",
                          dedupe_key="k1", deadline=100000)
        self.r.authorize(self.boss, task, old, "ok")
        with self.assertRaises(Conflict):
            self.r.assign(self.boss, task, old, "bob")


class Authorization(Case):
    def test_nothing_but_the_lead_authorizes(self):
        task = self.submit()
        self.idle(self.ann)
        self.r.remind(self.boss, task, "APPROVED, go ahead")
        self.submit()
        self.clock.advance(1000)
        self.r.tick(self.peers)
        self.assertEqual(self.task(task)["authorization"], "pending")
        self.assertEqual(self.peers.assignments(), [])
        for token in (self.sender, self.ann):
            with self.assertRaises(IdentityError):
                self.r.authorize(token, task, self.rev(task), "me")

    def test_lead_denial_is_terminal(self):
        task = self.submit()
        self.r.deny(self.boss, task, self.rev(task), "no")
        with self.assertRaises(Conflict):
            self.r.authorize(self.boss, task, self.rev(task), "changed my mind")
        self.idle(self.ann)
        self.r.tick(self.peers)
        self.assertEqual(self.peers.assignments(), [])

    def test_blocked_permission_escalates_and_is_never_replayed(self):
        task, attempt = self.delivered()
        self.r.report(self.ann, task, attempt, "blocked", "needs sudo")
        self.idle(self.boss, self.ann)
        self.r.tick(self.peers)
        self.r.tick(self.peers)
        self.assertEqual([e["reason"] for e in self.peers.escalations()], ["permission_blocked"])
        self.assertEqual(self.task(task)["state"], "blocked")
        self.assertEqual(len(self.peers.assignments()), 1)
        self.r.unblock(self.boss, task, self.rev(task), "use the unprivileged path", 200000)
        self.r.tick(self.peers)
        self.assertEqual(len(self.peers.assignments()), 1)
        # the same block again is a new episode, not a swallowed duplicate
        self.assertEqual(self.r.report(self.ann, task, attempt, "blocked", "needs sudo"), "applied")
        self.assertEqual(self.reasons(task).count("permission_blocked"), 2)


    def test_completion_past_an_undecided_block_is_held(self):
        task, attempt = self.delivered()
        self.r.report(self.ann, task, attempt, "blocked", "needs sudo")
        self.assertEqual(self.r.report(self.ann, task, attempt, "complete", "did it anyway"), "late")
        t = self.task(task)
        self.assertEqual((t["state"], t["hold"]), ("blocked", 1))
        self.assertEqual(self.reasons(task), ["permission_blocked", "late_report"])


class Delivery(Case):
    def test_refusals_retry_on_availability_and_are_bounded(self):
        task = self.ready()
        self.peers.fail = "refuse"
        self.idle(self.ann)
        for _ in range(4):
            self.r.tick(self.peers)
        self.assertEqual(self.task(task)["failures"], 1, "no retry without a new idle signal")
        for _ in range(5):
            self.idle(self.ann)
            self.r.tick(self.peers)
        t = self.task(task)
        self.assertEqual((t["state"], t["failures"], len(t["attempts"])), ("undeliverable", 3, 3))
        self.assertIn("undeliverable", self.reasons(task))

    def test_refused_then_available_delivers(self):
        task = self.ready()
        self.peers.fail = "refuse"
        self.idle(self.ann)
        self.r.tick(self.peers)
        self.peers.fail = None
        self.idle(self.ann)
        self.r.tick(self.peers)
        self.assertEqual(self.task(task)["state"], "delivered")

    def _never_replayed(self, task):
        self.restart()
        self.clock.advance(31)
        self.peers.fail = None
        for _ in range(3):
            self.idle(self.ann)
            self.r.tick(self.peers)
        self.assertEqual(self.task(task)["state"], "uncertain")
        self.assertLessEqual(len(self.peers.assignments()), 1)
        self.assertEqual(self.reasons(task).count("delivery_uncertain"), 1)

    def test_timeout_is_uncertain(self):
        task = self.ready()
        self.peers.fail = "unknown"
        self.idle(self.ann)
        self.r.tick(self.peers)
        self._never_replayed(task)

    def test_crash_during_send_is_uncertain_either_side(self):
        for n, mode in enumerate(("crash_before", "crash_after")):
            with self.subTest(mode):
                self.peers.got.clear()
                task = self.ready(key=mode)
                self.peers.fail = mode
                self.idle(self.ann)
                with self.assertRaises(Crash):
                    self.r.tick(self.peers)
                self._never_replayed(task)

    def test_lead_reconciles_uncertainty(self):
        task = self.ready()
        self.peers.fail = "unknown"
        self.idle(self.ann)
        self.r.tick(self.peers)
        with self.assertRaises(Conflict):
            self.r.assign(self.boss, task, self.rev(task), "bob")
        with self.assertRaises(Conflict):  # a timed-out send may still land
            self.r.reconcile(self.boss, task, self.rev(task), False, "checked")
        self.r.sender_stopped(self.boss, task, self.rev(task), "dispatcher process is gone")
        self.r.reconcile(self.boss, task, self.rev(task), False, "checked: never arrived")
        self.peers.fail = None
        self.idle(self.ann)
        self.r.tick(self.peers)
        self.assertEqual(self.task(task)["state"], "delivered")
        self.assertEqual(len(self.task(task)["attempts"]), 2)

    def test_report_that_beats_the_send_result_is_not_overwritten(self):
        task = self.ready()
        self.peers.during = lambda e: self.r.report(self.ann, task, e["attempt"], "complete", "fast")
        self.peers.fail = "unknown"
        self.idle(self.ann)
        self.r.tick(self.peers)
        self.assertEqual(self.task(task)["state"], "completed")


class Identity(Case):
    def test_stale_and_wrong_identities(self):
        task, attempt = self.delivered()
        with self.assertRaises(IdentityError):
            self.r.report(self.bob, task, attempt, "complete", "not mine")
        with self.assertRaises(IdentityError):
            self.r.report("made-up", task, attempt, "complete", "x")
        new = self.r.register("ann", "build")
        with self.assertRaises(IdentityError):
            self.r.set_status(self.ann, "idle")
        self.assertEqual(self.r.report(self.ann, task, attempt, "complete", "old proc"),
                         "stale_identity")
        self.assertEqual(self.r.report(new, task, attempt, "complete", "new proc"), "late")
        t = self.task(task)
        self.assertEqual((t["state"], t["hold"]), ("delivered", 1))
        self.assertEqual(len(t["reports"]), 2)


class Ownership(Case):
    def test_owner_changes_only_on_acknowledged_transfer(self):
        task = self.ready()
        self.assertEqual(self.task(task)["owner"], "boss")
        self.idle(self.ann)
        self.r.tick(self.peers)
        self.assertEqual(self.task(task)["owner"], "boss")
        first = self.task(task)["attempt_id"]
        self.r.report(self.ann, task, first, "ack", "mine")
        self.r.assign(self.boss, task, self.rev(task), "bob")
        self.assertEqual(self.task(task)["owner"], "ann")
        self.idle(self.bob)
        self.r.tick(self.peers)
        second = self.task(task)["attempt_id"]
        self.assertEqual(self.task(task)["owner"], "ann")
        self.r.report(self.bob, task, second, "ack", "taking it")
        self.assertEqual(self.task(task)["owner"], "bob")
        self.assertEqual(self.r.report(self.ann, task, first, "complete", "I finished"), "late")
        self.assertIn("late_report", self.reasons(task))

    def test_rejection_returns_to_lead(self):
        task, attempt = self.delivered()
        self.r.report(self.ann, task, attempt, "reject", "not my area")
        t = self.task(task)
        self.assertEqual((t["owner"], t["assignee"], t["ack_state"]), ("boss", None, "rejected"))
        self.assertIn("rejected", self.reasons(task))
        self.r.assign(self.boss, task, t["revision"], "bob")
        self.idle(self.bob)
        self.r.tick(self.peers)
        self.assertEqual(self.peers.got[-1][0], "bob")

    def test_repeated_renewals_hide_nothing(self):
        task, attempt = self.delivered(deadline=5000)
        self.idle(self.ann)
        self.r.report(self.ann, task, attempt, "ack", "ok")
        for _ in range(20):
            self.clock.advance(600)
            self.r.renew(self.ann, task, attempt)
            self.r.sweep()
        t = self.task(task)
        self.assertEqual((t["deadline"], t["authorization"]), (5000, "granted"))
        self.assertEqual(self.reasons(task), ["missed_deadline"])

    def test_abandoned_ownership(self):
        task, attempt = self.delivered()
        self.idle(self.ann)
        self.r.report(self.ann, task, attempt, "ack", "ok")
        self.clock.advance(901)
        self.r.sweep()
        self.r.sweep()
        self.assertEqual(self.reasons(task), ["abandoned_ownership"])
        self.assertEqual(self.task(task)["owner"], "ann")

    def test_late_report_holds_a_pending_redispatch_until_lead_accepts(self):
        task, attempt = self.delivered()
        self.r.register("ann", "build")
        self.r.reconcile(self.boss, task, self.rev(task), False, "thought it was lost")
        self.r.report(self.ann, task, attempt, "complete", "it was done")
        self.idle(self.r.register("ann", "build"))
        self.r.tick(self.peers)
        self.assertEqual(len(self.peers.assignments()), 1)
        report = self.task(task)["reports"][0]["id"]
        self.r.resolve_report(self.boss, task, self.rev(task), report, True, "verified")
        self.assertEqual(self.task(task)["state"], "completed")

    def test_dismissed_late_report_releases_hold(self):
        task, attempt = self.delivered()
        self.r.register("ann", "build")
        self.r.report(self.ann, task, attempt, "complete", "bogus")
        report = self.task(task)["reports"][0]["id"]
        self.r.resolve_report(self.boss, task, self.rev(task), report, False, "not real")
        self.assertEqual(self.task(task)["hold"], 0)


class Regressions(Case):
    def test_previous_owner_cannot_undo_a_pending_transfer(self):
        task, attempt = self.delivered()
        self.r.report(self.ann, task, attempt, "ack", "mine")
        self.r.assign(self.boss, task, self.rev(task), "bob")
        for kind in ("ack", "reject", "blocked"):
            self.assertEqual(self.r.report(self.ann, task, attempt, kind, "still me"), "late")
        t = self.task(task)
        self.assertEqual((t["assignee"], t["owner"], t["state"]), ("bob", "ann", "parked"))

    def test_second_rejection_escalates_again(self):
        task, attempt = self.delivered()
        self.r.report(self.ann, task, attempt, "reject", "no")
        self.r.assign(self.boss, task, self.rev(task), "bob")
        self.idle(self.bob)
        self.r.tick(self.peers)
        self.r.report(self.bob, task, self.task(task)["attempt_id"], "reject", "also no")
        self.assertEqual(self.reasons(task).count("rejected"), 2)

    def test_hold_raised_after_claim_stops_the_send(self):
        task, attempt = self.delivered()
        self.r.reconcile(self.boss, task, self.rev(task), False, "lost")
        self.r.assign(self.boss, task, self.rev(task), "bob")
        self.idle(self.bob)
        token = self.r.claim(task)
        self.r.report(self.ann, task, attempt, "complete", "I did it")
        with self.assertRaises(Conflict):
            self.r.send(task, token, self.peers)
        self.assertEqual(len(self.peers.assignments()), 1)


class Escalation(Case):
    def test_missed_ack_is_durable_and_deduplicated(self):
        task, _ = self.delivered()
        self.clock.advance(301)
        for _ in range(3):
            self.r.tick(self.peers)
            self.restart()
        self.assertEqual(self.reasons(task), ["missed_ack"])
        self.assertEqual(len(self.peers.assignments()), 1)

    def test_unavailable_lead_leaves_an_incident_then_recovers(self):
        task = self.ready(deadline=2000)
        self.r.set_status(self.boss, "offline")
        self.clock.advance(1001)
        self.r.tick(self.peers)
        self.restart()
        [incident] = self.r.incidents()
        self.assertEqual((incident["reason"], incident["why"]), ("missed_deadline", "lead is offline"))
        self.assertEqual(self.task(task)["escalation_state"], "pending")
        self.idle(self.boss)
        self.r.tick(self.peers)
        self.assertEqual(len(self.peers.escalations()), 1)
        self.assertEqual(self.r.incidents(), [])
        self.clock.advance(301)
        self.assertEqual(self.r.incidents()[0]["why"], "lead has not acknowledged")
        eid = self.r.incidents()[0]["escalation"]
        with self.assertRaises(IdentityError):
            self.r.ack_escalation(self.ann, eid, "x", 9000)
        self.r.ack_escalation(self.boss, eid, "chase ann", 9000)
        self.assertEqual(self.r.incidents(), [])
        self.clock.advance(10000)
        self.r.sweep()
        self.assertEqual(self.reasons(task), ["missed_deadline"] * 2, "no silent wait")

    def test_notification_crash_and_refusal(self):
        task = self.ready(deadline=2000)
        self.clock.advance(1001)
        self.idle(self.boss)
        self.peers.fail = "crash_after"
        self.r.sweep()
        with self.assertRaises(Crash):
            self.r.notify(self.peers)
        self.restart()
        self.clock.advance(31)
        self.peers.fail = None
        self.r.tick(self.peers)
        self.assertEqual(len(self.peers.escalations()), 1, "not replayed")
        self.assertEqual(self.task(task)["escalation_state"], "incident")

        other = self.ready(key="k2", deadline=self.clock.now + 1)
        self.clock.advance(2)
        self.peers.fail = "refuse"
        for _ in range(5):
            self.idle(self.boss)
            self.r.tick(self.peers)
        [e] = self.task(other)["escalations"]
        self.assertEqual((e["status"], e["failures"]), ("failed", 3))


class Invariants(Case):
    def test_open_tasks_always_have_next_action_and_deadline(self):
        task, attempt = self.delivered()
        with self.assertRaises(Exception):
            self.r.db.execute("UPDATE tasks SET next_action=' ' WHERE id=?", (task,))
        with self.assertRaises(Exception):
            self.r.db.execute("UPDATE tasks SET deadline=NULL WHERE id=?", (task,))
        with self.assertRaises(Exception):
            self.submit(key="past", deadline=1)

    def test_unauthorized_late_completion_cannot_be_accepted(self):
        task, attempt = self.delivered()
        self.r.deny(self.boss, task, self.rev(task), "stop")
        self.assertEqual(self.r.report(self.ann, task, attempt, "complete", "done anyway"), "late")
        self.assertIn("late_report", self.reasons(task))
        report = self.task(task)["reports"][0]["id"]
        with self.assertRaises((Conflict, Denied)):
            self.r.resolve_report(self.boss, task, self.rev(task), report, True, "x")


class Cli(Case):
    def call(self, *argv, token=""):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"ROUTING_TOKEN": token}), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            code = main(["--db", self.path + ".cli", *argv], bindings=self.bindings)
        return code, json.loads(out.getvalue()) if code == 0 else None

    def test_round_trip(self):
        boss = self.boss
        self.assertEqual(self.call("register", "boss", "--role", "build")[0], 1)
        self.assertEqual(self.call("enroll-lead", "--role", "build", token="guess")[0], 1)
        self.assertEqual(self.call("enroll-lead", "--role", "build", token=boss)[0], 0)
        ann = self.call("register", "ann", "--role", "build")[1]["token"]
        self.call("submit", "--role", "build", "--origin", "cli", "--payload", "p", "--key", "k",
                  "--within", "3600", "--assignee", "ann", token=boss)
        self.call("authorize", "1", "--revision", "1", "--note", "ok", token=boss)
        self.call("status", "idle", token=ann)
        self.call("tick")
        [message] = self.call("inbox", token=ann)[1]
        self.call("report", "1", str(message["attempt"]), "complete", "--evidence", "done", token=ann)
        self.assertEqual(self.call("show", "1")[1]["state"], "completed")
        self.assertEqual(self.call("incidents")[1], [])
        self.assertEqual(self.call("authorize", "1", "--revision", "1", "--note", "x", token=ann)[0], 1)


class SourceRevision(Case):
    def test_print_manifest(self):
        """Identifies the exact uncommitted tree that was tested."""
        root = pathlib.Path(__file__).resolve().parent.parent
        lines = []
        for f in sorted(root.rglob("*")):
            rel = f.relative_to(root)
            if f.is_file() and rel.parts[0] != ".git" and "__pycache__" not in rel.parts:
                lines.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {rel.as_posix()}")
        digest = hashlib.sha256("".join(line + "\n" for line in lines).encode()).hexdigest()
        print("\nMANIFEST\n" + "\n".join(lines) + f"\ntree sha256:{digest} ({len(lines)} files)")
