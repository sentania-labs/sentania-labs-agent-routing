"""Interleavings forced through a second connection, at fixed points. No sleeps."""
import contextlib
import io
import os
import pathlib
import sqlite3
import subprocess
import sys
import threading
from unittest import mock

from routing import BindingUnavailable, Conflict, Denied, Router, RoutingError
from routing.cli import main
from routing.store import LocalInbox, token_hash

from .fakes import LEAD_TOKEN, Case, Crash

ROOT = pathlib.Path(__file__).resolve().parent.parent


class Before:
    """Run a change, then hand the envelope to the local inbox."""

    def __init__(self, router, change):
        self.inbox, self.change = LocalInbox(router), change

    def send(self, recipient, envelope):
        self.change()
        self.inbox.send(recipient, envelope)


class Base(Case):
    def verified(self, hook):
        router = Router(self.path, self.clock, bindings=self.bindings, verifier=hook)
        self.addCleanup(router.close)
        return router

    def acked(self):
        task, attempt = self.delivered()
        self.r.report(self.ann, task, attempt, "ack", "mine")
        return task, attempt

    def revoke_binding(self):
        self.bindings.roles = {}

    def restore_binding(self):
        self.bindings.roles = {"build": ("boss", token_hash(LEAD_TOKEN))}

    def inbox_rows(self):
        return self.r.db.execute("SELECT COUNT(*) FROM inbox").fetchone()[0]


class Verification(Base):
    def race(self, change, prepare=None):
        """Complete through a verifier that makes `change` on another connection."""
        task, attempt = (prepare or self.acked)()
        other = self.open()

        def hook(context, evidence):
            change(other, task, attempt)
            return True

        router = self.verified(hook)
        return task, attempt, lambda: router.report(self.ann, task, attempt, "complete", "done")

    def completions(self, task):
        return [r for r in self.task(task)["reports"] if r["kind"] == "complete"]

    def test_runs_outside_any_transaction(self):
        # A write from another connection would block if a transaction were held.
        task, _, complete = self.race(lambda other, t, a: other.remind(self.boss, t, "hi"))
        self.assertEqual(complete(), "applied")
        self.assertEqual(self.task(task)["state"], "completed")

    def test_concurrent_reassignment_is_refused_and_writes_nothing(self):
        task, _, complete = self.race(
            lambda other, t, a: other.assign(self.boss, t, self.rev(t), "bob"))
        with self.assertRaises(Conflict):
            complete()
        t = self.task(task)
        self.assertEqual((t["state"], t["assignee"]), ("parked", "bob"))
        self.assertEqual(self.completions(task), [])

    def test_concurrent_revocation(self):
        task, _, complete = self.race(
            lambda other, t, a: other.deny(self.boss, t, self.rev(t), "stop"))
        self.assertEqual(complete(), "late")
        self.assertEqual(self.task(task)["state"], "denied")

    def test_concurrent_replacement(self):
        task, _, complete = self.race(lambda other, t, a: other.register("ann", "build"))
        self.assertEqual(complete(), "stale_identity")
        t = self.task(task)
        self.assertEqual((t["state"], t["hold"]), ("acked", 1))

    def test_concurrent_hold(self):
        def change(other, task, attempt):
            other.report(self.ann, task, attempt, "blocked", "needs sudo")
            other.report(self.ann, task, attempt, "complete", "other claim")

        task, _, complete = self.race(change)
        self.assertEqual(complete(), "late")
        t = self.task(task)
        self.assertEqual((t["state"], t["hold"]), ("blocked", 1))

    def test_concurrent_new_attempt(self):
        def change(other, task, attempt):
            other.reconcile(self.boss, task, self.rev(task), False, "lost")
            other.set_status(self.ann, "idle")
            other.tick(self.peers)

        task, attempt, complete = self.race(change, self.delivered)
        self.assertEqual(complete(), "late")
        t = self.task(task)
        self.assertNotEqual(t["attempt_id"], attempt)
        self.assertEqual(t["hold"], 1)

    def test_lease_expiring_during_verification(self):
        task, _, complete = self.race(lambda other, t, a: self.clock.advance(901))
        self.assertEqual(complete(), "late")
        t = self.task(task)
        self.assertEqual((t["state"], t["hold"]), ("acked", 1))

    def test_binding_revoked_during_verification(self):
        task, attempt, complete = self.race(lambda other, t, a: self.revoke_binding())
        with self.assertRaises(BindingUnavailable):
            complete()
        self.assertEqual(self.task(task)["state"], "acked")
        self.assertEqual(self.completions(task), [])
        self.restore_binding()
        self.assertEqual(self.r.report(self.ann, task, attempt, "complete", "done"), "applied")

    def test_only_true_applies(self):
        task, attempt = self.acked()
        for n, answer in enumerate((False, None, "yes", 1)):
            router = self.verified(lambda context, evidence: answer)
            self.assertEqual(
                router.report(self.ann, task, attempt, "complete", f"claim {n}"), "unverified")
        self.assertEqual(router.report(self.ann, task, attempt, "complete", "claim 0"), "duplicate")
        t = self.task(task)
        self.assertEqual((t["state"], t["hold"]), ("acked", 0))

    def test_verifier_error_writes_nothing(self):
        task, attempt = self.acked()

        def hook(context, evidence):
            raise OSError("evidence store down")

        with self.assertRaises(RoutingError):
            self.verified(hook).report(self.ann, task, attempt, "complete", "done")
        self.assertEqual(self.completions(task), [])
        self.assertEqual(self.task(task)["state"], "acked")


class Dispatch(Base):
    def test_change_between_claim_and_send(self):
        changes = {
            "revocation": lambda o, t: o.deny(self.boss, t, self.rev(t), "stop"),
            "binding": lambda o, t: self.revoke_binding(),
            # last: it makes the fixture's token for ann stale
            "replacement": lambda o, t: o.register("ann", "build"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.restore_binding()
                task = self.ready(key=name)
                self.idle(self.ann)
                claim = self.r.claim(task)
                change(self.open(), task)
                with self.assertRaises(Conflict):
                    self.r.renew_claim(task, claim)
                with self.assertRaises(Conflict):
                    self.r.send(task, claim, self.peers)
                self.assertEqual(self.peers.got, [])

    def test_change_between_send_and_inbox_insert(self):
        def sweep_expired(other):
            self.clock.advance(31)
            other.sweep()

        changes = {
            "revocation": lambda o, t: o.deny(self.boss, t, self.rev(t), "stop"),
            "binding": lambda o, t: self.revoke_binding(),
            "lease": lambda o, t: self.clock.advance(31),
            "swept": lambda o, t: sweep_expired(o),
            # last: it makes the fixture's token for ann stale
            "replacement": lambda o, t: o.register("ann", "build"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.restore_binding()
                task = self.ready(key=name)
                self.idle(self.ann)
                claim = self.r.claim(task)
                other = self.open()
                outcome = self.r.send(task, claim, Before(self.r, lambda: change(other, task)))
                self.assertEqual(outcome, "fenced")
                self.assertEqual(self.inbox_rows(), 0)

    def test_hold_raised_during_send(self):
        task, first = self.delivered()
        self.r.reconcile(self.boss, task, self.rev(task), False, "lost")
        self.idle(self.ann)
        claim = self.r.claim(task)
        other = self.open()
        change = lambda: other.report(self.ann, task, first, "complete", "did it")
        self.assertEqual(self.r.send(task, claim, Before(self.r, change)), "fenced")
        self.assertEqual(self.inbox_rows(), 0)
        self.assertEqual(self.task(task)["hold"], 1)

    def test_escalation_lease_expiring_before_insert(self):
        self.ready(deadline=2000)
        self.clock.advance(1001)
        self.idle(self.boss)
        self.r.sweep()
        self.r.notify(Before(self.r, lambda: self.clock.advance(31)))
        self.assertEqual(self.inbox_rows(), 0)
        self.r.notify(LocalInbox(self.r))
        self.assertEqual(self.inbox_rows(), 1)

    def test_revision_drift_refuses_a_lead_command(self):
        task = self.submit()
        seen = self.rev(task)
        self.open().assign(self.boss, task, seen, "bob")
        with self.assertRaises(Conflict):
            self.r.authorize(self.boss, task, seen, "approved ann")
        self.assertEqual(self.task(task)["authorization"], "pending")


class Ownership(Base):
    def test_renew_revalidates(self):
        task, attempt = self.acked()
        self.revoke_binding()
        with self.assertRaises(BindingUnavailable):
            self.r.renew(self.ann, task, attempt)
        self.restore_binding()
        self.r.renew(self.ann, task, attempt)
        self.clock.advance(900)
        with self.assertRaises(Conflict):
            self.r.renew(self.ann, task, attempt)

    def test_completion_after_lease_expiry_is_held_until_the_lead_accepts(self):
        task, attempt = self.acked()
        self.clock.advance(900)
        self.assertEqual(self.r.report(self.ann, task, attempt, "complete", "done"), "late")
        report = self.task(task)["reports"][-1]["id"]
        self.r.resolve_report(self.boss, task, self.rev(task), report, True, "verified")
        self.assertEqual(self.task(task)["state"], "completed")

    def test_unblock_refused_for_replaced_owner(self):
        task, attempt = self.delivered()
        self.r.report(self.ann, task, attempt, "blocked", "needs sudo")
        self.open().register("ann", "build")
        with self.assertRaises(Conflict):
            self.r.unblock(self.boss, task, self.rev(task), "go", 200000)
        self.assertEqual(self.task(task)["state"], "blocked")

    def test_unblock_refused_while_held(self):
        task, attempt = self.delivered()
        self.r.report(self.ann, task, attempt, "blocked", "needs sudo")
        self.r.report(self.ann, task, attempt, "complete", "did it anyway")
        with self.assertRaises(Conflict):
            self.r.unblock(self.boss, task, self.rev(task), "go", 200000)


class Supervised(Base):
    def open(self, verifier=None):
        """The whole fixture is supervised: setUp creates the database through this."""
        router = Router(self.path, self.clock, bindings=self.bindings, verifier=verifier,
                        supervised=True)
        self.addCleanup(router.close)
        return router

    def supervised(self, verifier=lambda context, evidence: True):
        return self.open(verifier)

    def say(self, router, task, attempt, kind, evidence, key=None):
        return router.report(self.ann, task, attempt, kind, evidence, key,
                             expected_revision=self.rev(task))

    def acked(self):
        task, attempt = self.delivered()
        self.say(self.r, task, attempt, "ack", "mine")
        return task, attempt

    def test_verifier_context_carries_the_fenced_revision(self):
        task, attempt = self.acked()
        seen = []
        router = self.supervised(lambda context, evidence: seen.append(context) or True)
        revision = self.rev(task)
        with self.assertRaises(Conflict):
            router.report(self.ann, task, attempt, "complete", "done",
                          expected_revision=revision - 1)
        self.assertEqual(seen, [], "a stale request is not verified")
        self.assertEqual(self.say(router, task, attempt, "complete", "done"), "applied")
        self.assertEqual(seen, [{"task": task, "attempt": attempt, "agent": "ann",
                                 "generation": 1, "revision": revision, "payload": "build it"}])

    def held_while_acked(self):
        """Acked second attempt, then a late completion for the first."""
        task, first = self.delivered()
        self.r.reconcile(self.boss, task, self.rev(task), False, "lost")
        self.idle(self.ann)
        self.r.tick(self.peers)
        second = self.task(task)["attempt_id"]
        self.say(self.r, task, second, "ack", "mine")
        self.say(self.r, task, first, "complete", "old work")
        t = self.task(task)
        self.assertEqual((t["state"], t["hold"]), ("acked", 1))
        return task, second

    def test_ack_then_verified_completion_and_exact_retry(self):
        router = self.supervised()
        task, attempt = self.delivered()
        self.assertEqual(self.say(router, task, attempt, "ack", "mine"), "applied")
        before = self.rev(task)
        self.assertEqual(self.say(router, task, attempt, "complete", "done", "k"), "applied")
        self.assertEqual(router.report(self.ann, task, attempt, "complete", "done", "k",
                                       expected_revision=before), "duplicate")
        self.assertEqual(self.task(task)["state"], "completed")

    def test_revision_is_required_and_fenced(self):
        router = self.supervised()
        task, attempt = self.delivered()
        with self.assertRaises(RoutingError):
            router.report(self.ann, task, attempt, "ack", "mine")
        with self.assertRaises(Conflict):
            router.report(self.ann, task, attempt, "ack", "mine",
                          expected_revision=self.rev(task) - 1)
        self.assertEqual(self.task(task)["reports"], [])

    def test_revision_drift_during_verification(self):
        task, attempt = self.acked()
        other = self.open()

        def hook(context, evidence):
            other.assign(self.boss, task, self.rev(task), "bob")
            return True

        with self.assertRaises(Conflict):
            self.say(self.supervised(hook), task, attempt, "complete", "done")
        t = self.task(task)
        self.assertEqual((t["state"], t["assignee"], len(t["reports"])), ("parked", "bob", 1))

    def test_retry_of_a_refusal_is_never_success(self):
        task, attempt = self.acked()
        router = self.supervised(lambda context, evidence: False)
        for _ in range(2):
            self.assertEqual(self.say(router, task, attempt, "complete", "x", "no"), "unverified")
        self.clock.advance(900)
        for _ in range(2):
            self.assertEqual(self.say(router, task, attempt, "complete", "y", "slow"), "late")
        self.assertEqual(self.task(task)["state"], "acked")

    def test_completion_requires_a_verifier(self):
        task, attempt = self.acked()
        with self.assertRaises(RoutingError):
            self.say(self.supervised(None), task, attempt, "complete", "done")
        t = self.task(task)
        self.assertEqual((t["state"], len(t["reports"])), ("acked", 1))

    def test_completion_requires_an_ack(self):
        task, attempt = self.delivered()
        self.assertEqual(self.say(self.supervised(), task, attempt, "complete", "done"), "late")
        t = self.task(task)
        self.assertEqual((t["state"], t["hold"]), ("delivered", 1))

    def test_completion_refused_while_held(self):
        task, attempt = self.held_while_acked()
        self.assertEqual(self.say(self.supervised(), task, attempt, "complete", "new"), "late")
        self.assertEqual(self.task(task)["state"], "acked")

    def test_former_owner_cannot_close_a_reassigned_task(self):
        router = self.supervised()
        for name in ("bob", "ann"):  # ann last: the parked task would take ann's next idle
            with self.subTest(name):
                task, attempt = self.delivered(key=name)
                self.say(router, task, attempt, "ack", "mine")
                self.r.assign(self.boss, task, self.rev(task), name)
                self.assertEqual(self.say(router, task, attempt, "ack", "again"), "late")
                self.assertEqual(self.say(router, task, attempt, "complete", "done"), "late")
                t = self.task(task)
                self.assertEqual((t["state"], t["assignee"]), ("parked", name))

    def test_held_evidence_cannot_be_accepted_only_dismissed(self):
        router = self.supervised()
        task, attempt = self.delivered()
        self.say(router, task, attempt, "complete", "early")
        report = self.task(task)["reports"][0]["id"]
        with self.assertRaises(Denied):
            router.resolve_report(self.boss, task, self.rev(task), report, True, "looks fine")
        t = self.task(task)
        self.assertEqual((t["state"], t["hold"], t["reports"][0]["disposition"]),
                         ("delivered", 1, "late"))
        router.resolve_report(self.boss, task, self.rev(task), report, False, "not verified")
        self.assertEqual(self.task(task)["hold"], 0)

    def test_renew_refused_while_held_and_lease_unchanged(self):
        task, attempt = self.held_while_acked()
        lease = self.task(task)["lease_until"]
        self.clock.advance(100)
        with self.assertRaises(Conflict):
            self.r.renew(self.ann, task, attempt)
        self.assertEqual(self.task(task)["lease_until"], lease)


class ModePin(Case):
    def connect(self, path, supervised):
        router = Router(path, self.clock, bindings=self.bindings, supervised=supervised)
        router.close()

    def version(self, path):
        with contextlib.closing(sqlite3.connect(path)) as db:
            return db.execute("PRAGMA user_version").fetchone()[0]

    def test_supervised_database_refuses_other_modes(self):
        path = self.path + ".sup"
        self.connect(path, True)
        with self.assertRaises(RoutingError):
            self.connect(path, False)
        with self.assertRaises(RoutingError):
            Router(path)  # every default
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--db", path, "list"], bindings=self.bindings), 1)
        self.connect(path, True)
        self.assertEqual(self.version(path), 1003)

    def test_unsupervised_database_is_never_converted(self):
        # self.path holds agents; the other one is initialized but has no rows.
        empty = self.path + ".empty"
        self.connect(empty, False)
        for path in (self.path, empty):
            with self.subTest(path=path):
                with self.assertRaises(RoutingError):
                    self.connect(path, True)
                self.assertEqual(self.version(path), 3)
                self.connect(path, False)

    def test_foreign_or_old_database_is_left_untouched(self):
        for n, (table, modes) in enumerate((("other", (True,)), ("tasks", (True, False)))):
            with self.subTest(table):
                path = pathlib.Path(f"{self.path}.{n}")
                with contextlib.closing(sqlite3.connect(path)) as db:
                    db.execute(f"CREATE TABLE {table}(x)")
                before = path.read_bytes()
                for supervised in modes:
                    with self.assertRaises(RoutingError):
                        self.connect(str(path), supervised)
                self.assertEqual(path.read_bytes(), before)

    def race(self, path, modes):
        opened, refused, errors, gate = [], [], [], threading.Barrier(len(modes))

        def attempt(supervised):
            try:
                gate.wait()
                self.connect(path, supervised)
                opened.append(supervised)
            except RoutingError:
                refused.append(supervised)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=attempt, args=(m,)) for m in modes]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        return opened, refused

    def test_concurrent_first_opens_agree_on_one_mode(self):
        # Either mode may win; what must hold does not depend on which.
        for n in range(10):
            path = f"{self.path}.mixed{n}"
            opened, refused = self.race(path, [True, False] * 4)
            winner = self.version(path) == 1003
            self.assertEqual((opened, refused), ([winner] * 4, [not winner] * 4))

    def test_concurrent_first_opens_in_one_mode_all_succeed(self):
        for supervised in (True, False):
            opened, refused = self.race(f"{self.path}.{supervised}", [supervised] * 8)
            self.assertEqual((len(opened), refused), (8, []))


class Atomicity(Base):
    def test_concurrent_duplicate_reports_apply_once(self):
        task, attempt = self.delivered()
        results, errors, gate = [], [], threading.Barrier(8)

        def race():
            router = Router(self.path, self.clock, bindings=self.bindings)
            try:
                gate.wait()
                results.append(router.report(self.ann, task, attempt, "complete", "done", "k"))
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
        self.assertEqual(sorted(results), ["applied"] + ["duplicate"] * 7)
        self.assertEqual(len(self.task(task)["reports"]), 1)

    def assert_nothing_applied_then_retry(self, task, attempt):
        t = self.open().show(task)
        self.assertEqual((t["state"], t["reports"]), ("delivered", []))
        self.assertEqual(self.open().report(self.ann, task, attempt, "complete", "done", "k"),
                         "applied")

    def test_crash_after_mutation_rolls_back_report_and_state(self):
        task, attempt = self.delivered()
        for step in ("_record", "_log"):
            with self.subTest(step), mock.patch.object(Router, step, side_effect=Crash):
                with self.assertRaises(Crash):
                    self.r.report(self.ann, task, attempt, "complete", "done", "k")
        self.assert_nothing_applied_then_retry(task, attempt)

    def test_process_death_before_commit(self):
        task, attempt = self.delivered()
        code = (
            "import os, sys\n"
            "from routing import Router, StaticBindings\n"
            "path, digest, task, attempt = sys.argv[1:]\n"
            "r = Router(path, lambda: 1000.0, bindings=StaticBindings({'build': ('boss', digest)}))\n"
            "Router._log = lambda *a: os._exit(9)\n"
            "r.report(os.environ['ROUTING_TOKEN'], int(task), int(attempt), 'complete', 'done', 'k')\n"
        )
        done = subprocess.run(
            [sys.executable, "-B", "-c", code, self.path, token_hash(LEAD_TOKEN), str(task),
             str(attempt)],
            cwd=ROOT, env={**os.environ, "ROUTING_TOKEN": self.ann}, timeout=60)
        self.assertEqual(done.returncode, 9)
        self.assert_nothing_applied_then_retry(task, attempt)

    def test_reserved_report_key(self):
        task, attempt = self.delivered()
        with self.assertRaises(RoutingError):
            self.r.report(self.ann, task, attempt, "complete", "x", f"delivery:{attempt}")
