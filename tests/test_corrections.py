"""One or more regressions per correction-brief finding (P1-P6 numbered as in the brief)."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile

from routing import (BindingUnavailable, Conflict, Denied, Fenced, FileBindings,
                     IdentityError)
from routing.store import LocalInbox, token_hash

from .fakes import LEAD_TOKEN, Case, Peers


class F1InFlightDelivery(Case):
    def test_suspended_sender_blocks_every_redelivery_until_it_succeeds(self):
        task = self.ready()
        other, second = self.open(), Peers()

        def while_suspended(envelope):
            self.clock.advance(31)
            self.idle(self.ann)
            other.tick(second)                       # concurrent dispatcher
            self.assertEqual(self.task(task)["state"], "uncertain")
            with self.assertRaises(Conflict):
                other.reconcile(self.boss, task, self.rev(task), False, "looks lost")
            other.tick(second)

        self.peers.during = while_suspended
        self.idle(self.ann)
        self.r.tick(self.peers)                      # late success
        self.assertEqual(second.assignments(), [])
        t = self.task(task)
        self.assertEqual((t["state"], len(t["attempts"])), ("delivered", 1))

    def test_rejection_during_an_open_send_does_not_free_a_second_send(self):
        task = self.ready()

        def while_suspended(envelope):
            self.r.report(self.ann, task, envelope["attempt"], "reject", "no")
            self.r.assign(self.boss, task, self.rev(task), "bob")
            self.idle(self.bob)
            self.assertIsNone(self.r.claim(task))
            self.clock.advance(31)
            self.r.sweep()
            self.assertIn("delivery_uncertain", self.reasons(task))

        self.peers.during = while_suspended
        self.idle(self.ann)
        self.r.tick(self.peers)
        self.peers.during = None
        self.idle(self.bob)
        self.r.tick(self.peers)                      # first send is over, so this may go
        self.assertEqual([r for r, e in self.peers.got if e["type"] == "assignment"],
                         ["ann", "bob"])

    def test_success_after_a_wrong_attestation_holds_the_task(self):
        task = self.ready()

        def while_suspended(envelope):
            self.clock.advance(31)
            self.r.sweep()
            self.r.sender_stopped(self.boss, task, self.rev(task), "believed dead")
            self.r.reconcile(self.boss, task, self.rev(task), False, "believed lost")

        self.peers.during = while_suspended
        self.idle(self.ann)
        token = self.r.claim(task)
        self.r.send(task, token, self.peers)
        self.idle(self.ann)
        self.r.tick(self.peers)
        self.assertEqual(len(self.peers.assignments()), 1)
        self.assertEqual(self.task(task)["hold"], 1)
        self.assertIn("late_report", self.reasons(task))


class F2LeadHolds(Case):
    def held(self):
        task, first = self.delivered()
        self.r.report(self.ann, task, first, "ack", "mine")
        self.r.assign(self.boss, task, self.rev(task), "bob")
        self.idle(self.bob)
        self.r.tick(self.peers)
        second = self.task(task)["attempt_id"]
        self.r.report(self.ann, task, first, "complete", "old result")
        return task, second

    def test_current_completion_cannot_erase_a_hold(self):
        task, second = self.held()
        self.assertEqual(self.r.report(self.bob, task, second, "ack", "taking"), "held")
        self.assertEqual(self.r.report(self.bob, task, second, "complete", "new result"), "late")
        t = self.task(task)
        self.assertEqual((t["owner"], t["hold"], t["state"]), ("ann", 1, "delivered"))
        self.assertIsNone(t["evidence"])
        self.assertEqual(t["next_action"], "lead: reconcile late report")
        self.assertTrue({"old result", "new result"} <= {r["evidence"] for r in t["reports"]})

        [late] = [e for e in t["escalations"] if e["reason"] == "late_report"]
        self.r.ack_escalation(self.boss, late["id"], "compare them", 200000)
        [late] = [e for e in self.task(task)["escalations"] if e["id"] == late["id"]]
        self.assertIsNone(late["resolved_at"], "acknowledging is not deciding")

        chosen = [r["id"] for r in t["reports"] if r["evidence"] == "new result"][0]
        self.r.resolve_report(self.boss, task, self.rev(task), chosen, True, "checked both")
        t = self.task(task)
        self.assertEqual((t["state"], t["evidence"]), ("completed", "new result"))

    def test_after_dismissal_the_assignee_can_report_again(self):
        task, second = self.held()
        self.r.report(self.bob, task, second, "ack", "taking")
        [old] = [r["id"] for r in self.task(task)["reports"] if r["evidence"] == "old result"]
        self.r.resolve_report(self.boss, task, self.rev(task), old, False, "not real")
        self.assertEqual(self.r.report(self.bob, task, second, "ack", "taking"), "applied")


class F3RevalidateAtDelivery(Case):
    def claimed(self):
        task = self.ready()
        self.idle(self.ann)
        return task, self.r.claim(task)

    def inbox_rows(self):
        return self.r.db.execute("SELECT COUNT(*) FROM inbox").fetchone()[0]

    def test_revocation_between_claim_and_insertion(self):
        task, token = self.claimed()
        other, inner = self.open(), LocalInbox(self.r)

        class Revoked:
            def send(_, recipient, envelope):
                other.deny(self.boss, task, self.rev(task), "revoked")
                inner.send(recipient, envelope)

        self.assertEqual(self.r.send(task, token, Revoked()), "fenced")
        self.assertEqual(self.inbox_rows(), 0)
        self.assertEqual(self.task(task)["state"], "denied")

    def test_peer_replacement_between_claim_and_insertion(self):
        task, token = self.claimed()
        other, inner, new = self.open(), LocalInbox(self.r), []

        class Replaced:
            def send(_, recipient, envelope):
                new.append(other.register("ann", "build"))
                inner.send(recipient, envelope)

        self.assertEqual(self.r.send(task, token, Replaced()), "fenced")
        self.assertEqual(self.inbox_rows(), 0)
        t = self.task(task)
        self.assertEqual((t["state"], t["failures"]), ("parked", 0))
        self.idle(new[0])
        self.r.tick(LocalInbox(self.r))
        self.assertEqual(len(self.r.inbox(new[0])), 1)

    def test_replacement_and_revision_change_before_send(self):
        task, token = self.claimed()
        self.r.register("ann", "build")
        with self.assertRaises(Conflict):
            self.r.send(task, token, self.peers)
        self.assertEqual(self.peers.got, [])
        self.assertEqual(self.task(task)["state"], "parked")

    def test_direct_insert_without_an_open_send_is_refused(self):
        task, _ = self.claimed()
        with self.assertRaises(Fenced):
            LocalInbox(self.r).send("ann", {"type": "assignment", "task": task,
                                            "attempt": self.task(task)["attempt_id"],
                                            "message_key": "x"})

    def test_revoked_or_superseded_messages_are_not_shown(self):
        task = self.ready()
        self.idle(self.ann)
        self.r.tick(LocalInbox(self.r))
        self.assertEqual(len(self.r.inbox(self.ann)), 1)
        self.r.deny(self.boss, task, self.rev(task), "revoked")
        self.assertEqual(self.r.inbox(self.ann), [])


class F4LeadAuthority(Case):
    def test_unauthorized_registration_and_role_substitution(self):
        for role in ("build", "ops"):
            with self.assertRaises(Denied):
                self.r.register("boss", role)
        with self.assertRaises(IdentityError):
            self.r.enroll_lead(self.ann, "build")
        with self.assertRaises(BindingUnavailable):
            self.r.enroll_lead(self.boss, "ops")
        self.bindings.roles["ops"] = ("olive", token_hash("fake-ops-token"))
        with self.assertRaises(IdentityError):
            self.r.enroll_lead(self.boss, "ops")
        self.r.enroll_lead("fake-ops-token", "ops")
        task = self.submit()
        with self.assertRaises(IdentityError):
            self.r.authorize("fake-ops-token", task, self.rev(task), "not my role")
        with self.assertRaises(TypeError):
            self.r.register("eve", "build", lead=True)

    def test_rotated_or_missing_binding_fails_closed(self):
        task = self.ready(deadline=2000)
        self.bindings.roles["build"] = ("boss", token_hash("fake-rotated-token"))
        with self.assertRaises(BindingUnavailable):
            self.r.deny(self.boss, task, self.rev(task), "old token")
        self.bindings.roles.clear()
        with self.assertRaises(BindingUnavailable):
            self.submit(key="k2")
        self.idle(self.ann)
        self.clock.advance(1001)
        self.r.tick(self.peers)
        self.assertEqual(self.peers.got, [])
        self.assertEqual(self.r.incidents()[0]["why"], "lead binding unavailable")

    def test_file_bindings_reject_untrusted_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "bindings.json")
            me = os.getuid()

            def load(uid=me):
                return FileBindings(path, trusted_uid=uid, root=directory).binding("build")

            with self.assertRaises(BindingUnavailable):
                load()                                        # missing
            with open(path, "w") as handle:
                json.dump({"roles": {"build": {"lead": "boss", "token_sha256": "ab"}}}, handle)
            os.chmod(path, 0o644)
            self.assertEqual(load(), ("boss", "ab"))
            with self.assertRaises(BindingUnavailable):
                load(me + 1)                                  # wrong owner
            os.chmod(path, 0o666)
            with self.assertRaises(BindingUnavailable):
                load()                                        # writable by others
            os.chmod(path, 0o644)
            os.chmod(directory, 0o777)
            with self.assertRaises(BindingUnavailable):
                load()                                        # replaceable
            os.chmod(directory, 0o700)
            os.symlink(path, path + ".link")
            with self.assertRaises(BindingUnavailable):
                FileBindings(path + ".link", trusted_uid=me, root=directory).binding("build")
            with open(path, "w") as handle:
                handle.write("{")
            with self.assertRaises(BindingUnavailable):
                load()                                        # malformed


class F5PreSendRecovery(Case):
    def test_peers_own_busy_report_is_not_overridden(self):
        task = self.ready()
        self.idle(self.ann)
        self.r.claim(task)
        self.r.set_status(self.ann, "busy")
        self.clock.advance(31)
        self.r.tick(self.peers)
        self.assertEqual(self.peers.got, [])


class F6AuthorizationDeadline(Case):
    def test_assignment_keeps_the_decision_owed(self):
        task = self.submit(assignee=None)
        due = self.task(task)["ack_by"]
        self.r.assign(self.boss, task, self.rev(task), "ann")
        t = self.task(task)
        self.assertEqual((t["ack_by"], t["owner"], t["next_action"]),
                         (due, "boss", "lead: authorize or deny"))
        self.clock.advance(301)
        self.r.sweep()
        self.r.assign(self.boss, task, self.rev(task), "bob")
        [e] = self.task(task)["escalations"]
        self.assertEqual((e["reason"], e["resolved_at"]), ("missed_ack", None))
        self.r.ack_escalation(self.boss, e["id"], "decide tomorrow", 200000)
        self.assertIsNone(self.task(task)["escalations"][0]["resolved_at"])
        self.r.authorize(self.boss, task, self.rev(task), "ok")
        self.assertIsNotNone(self.task(task)["escalations"][0]["resolved_at"])


class S1UnsentAttempts(Case):
    def assert_unsent(self, task, attempt):
        before = self.task(task)
        for kind in ("ack", "blocked", "complete", "reject"):
            self.assertEqual(self.r.report(self.ann, task, attempt, kind, "never got it"), "unsent")
        after = self.task(task)
        for field in ("state", "owner", "assignee", "hold", "evidence", "revision"):
            self.assertEqual(after[field], before[field], field)
        self.assertEqual(after["escalations"], before["escalations"])

    def test_claimed_and_expired_claims_authorize_no_report(self):
        task = self.ready()
        self.idle(self.ann)
        self.r.claim(task)
        attempt = self.task(task)["attempt_id"]
        self.assert_unsent(task, attempt)
        self.clock.advance(31)
        self.r.sweep()
        self.assertEqual(self.task(task)["state"], "parked")
        self.assertEqual(self.r.report(self.ann, task, attempt, "complete", "other"), "unsent")
        self.assertEqual(self.task(task)["state"], "parked")


class S2InboxGenerations(Case):
    def test_rotation_before_delivery_leaves_nothing_to_inherit(self):
        task = self.ready()
        self.idle(self.ann)
        token = self.r.claim(task)
        new = []

        class Rotated:
            def send(_, recipient, envelope):
                new.append(self.r.register("ann", "build"))
                LocalInbox(self.r).send(recipient, envelope)

        self.r.send(task, token, Rotated())
        self.assertEqual(self.r.inbox(new[0]), [])

    def test_rotation_after_delivery_before_read(self):
        self.ready()
        self.idle(self.ann)
        self.r.tick(LocalInbox(self.r))
        new = self.r.register("ann", "build")
        self.assertEqual(self.r.inbox(new), [])
        with self.assertRaises(IdentityError):
            self.r.inbox(self.ann)

    def test_replacement_lead_does_not_inherit_messages(self):
        self.submit(deadline=2000)
        self.clock.advance(1001)
        self.idle(self.boss)
        self.r.tick(LocalInbox(self.r))
        self.assertTrue(self.r.inbox(self.boss))
        self.bindings.roles["build"] = ("boss", token_hash("fake-rotated-token"))
        self.r.enroll_lead("fake-rotated-token", "build")
        self.assertEqual(self.r.inbox("fake-rotated-token"), [])


class S3HoldTracking(Case):
    def test_late_ack_and_rejection_do_not_block_release(self):
        task, first = self.delivered()
        self.r.report(self.ann, task, first, "ack", "mine")
        self.r.assign(self.boss, task, self.rev(task), "bob")
        self.assertEqual(self.r.report(self.ann, task, first, "ack", "late ack"), "late")
        self.assertEqual(self.r.report(self.ann, task, first, "reject", "late no"), "late")
        self.assertEqual(self.task(task)["hold"], 0)
        self.r.report(self.ann, task, first, "blocked", "late block")
        self.r.report(self.ann, task, first, "complete", "late done")
        holding = [r for r in self.task(task)["reports"] if r["holds"]]
        self.assertEqual([r["kind"] for r in holding], ["blocked", "complete"])
        self.r.resolve_report(self.boss, task, self.rev(task), holding[0]["id"], False, "no")
        self.assertEqual(self.task(task)["hold"], 1)
        self.r.resolve_report(self.boss, task, self.rev(task), holding[1]["id"], False, "no")
        self.assertEqual(self.task(task)["hold"], 0)


class S4Reservations(Case):
    def test_expiry_keeps_a_newer_status(self):
        for status in ("busy", "offline"):
            with self.subTest(status):
                task = self.ready(key=status)
                self.idle(self.ann)
                self.assertIsNotNone(self.r.claim(task))
                self.r.set_status(self.ann, status)
                self.clock.advance(31)
                self.r.sweep()
                [row] = self.r.db.execute("SELECT status, reserved_by FROM agents "
                                          "WHERE name='ann'").fetchall()
                self.assertEqual(tuple(row), (status, None))
                self.r.cancel(self.boss, task, self.rev(task), "done with this case")

    def test_router_marking_a_lead_busy_is_newer_than_its_reservation(self):
        task = self.ready(assignee=None)
        self.r.assign(self.boss, task, self.rev(task), "boss")
        overdue = self.submit(key="late", deadline=1001)
        self.clock.advance(2)
        self.idle(self.boss)
        self.r.claim(task)
        self.r.set_status(self.boss, "idle")
        self.r.db.execute("UPDATE agents SET reserved_by=? WHERE name='boss'",
                          (self.task(task)["attempt_id"],))  # reservation and idle notification
        self.r.sweep()
        self.peers.fail = "refuse"
        self.r.notify(self.peers)
        self.clock.advance(31)
        self.r.sweep()
        self.assertEqual(self.r.db.execute("SELECT status FROM agents WHERE name='boss'")
                         .fetchone()[0], "busy")
        self.assertTrue(self.reasons(overdue))


CHILD = """
import os, sys
from routing import Router, StaticBindings
from routing.store import LocalInbox, token_hash
path, mode, lead = sys.argv[1:4]
router = Router(path, lambda: 1000.0,
                bindings=StaticBindings({"build": ("boss", token_hash(lead))}))
inner = LocalInbox(router)
class Dies:
    def send(self, recipient, envelope):
        if mode == "after_insert":
            inner.send(recipient, envelope)
        os._exit(9)
token = router.claim(1)
if mode == "after_claim":
    os._exit(9)
router.send(1, token, Dies())
"""


class RestartAcrossProcesses(Case):
    def die(self, mode):
        root = pathlib.Path(__file__).resolve().parent.parent
        done = subprocess.run([sys.executable, "-B", "-c", CHILD, self.path, mode, LEAD_TOKEN],
                              cwd=root, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 9, done.stderr)

    def recover(self):
        self.restart()
        self.clock.advance(31)
        self.r.tick(LocalInbox(self.r))

    def test_killed_after_claim_is_delivered_once(self):
        task = self.ready()
        self.idle(self.ann)
        self.die("after_claim")
        self.recover()
        self.recover()
        self.assertEqual(self.task(task)["state"], "delivered")
        self.assertEqual(len(self.r.inbox(self.ann)), 1)

    def test_killed_during_send_stays_uncertain(self):
        task = self.ready()
        self.idle(self.ann)
        self.die("after_insert")
        self.recover()
        self.idle(self.ann)
        self.recover()
        t = self.task(task)
        self.assertEqual((t["state"], len(t["attempts"])), ("uncertain", 1))
        self.assertEqual(len(self.r.inbox(self.ann)), 1)
