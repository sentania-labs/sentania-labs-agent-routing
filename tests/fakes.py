"""Fake clock, fake agents and temporary databases."""
import os
import tempfile
import unittest

from routing import NotDelivered, Router, StaticBindings
from routing.store import token_hash

LEAD_TOKEN = "fake-lead-token"  # test fixture, not a credential


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class Crash(BaseException):
    """Process death: not an Exception, so the router cannot handle it."""


class Peers:
    """Fake transport. Set .fail to 'refuse', 'unknown', 'crash_before' or 'crash_after'."""

    def __init__(self):
        self.got = []
        self.fail = None
        self.during = None

    def send(self, recipient, envelope):
        if self.fail == "refuse":
            raise NotDelivered("peer refused")
        if self.fail == "crash_before":
            raise Crash
        self.got.append((recipient, envelope))
        if self.during:
            self.during(envelope)
        if self.fail == "unknown":
            raise TimeoutError("no response")
        if self.fail == "crash_after":
            raise Crash

    def assignments(self):
        return [e for _, e in self.got if e["type"] == "assignment"]

    def escalations(self):
        return [e for _, e in self.got if e["type"] == "escalation"]


class Case(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, "routing.db")
        self.clock = Clock()
        self.peers = Peers()
        self.bindings = StaticBindings({"build": ("boss", token_hash(LEAD_TOKEN))})
        self.r = self.open()
        self.boss = LEAD_TOKEN
        self.r.enroll_lead(self.boss, "build")
        self.ann = self.r.register("ann", "build")
        self.bob = self.r.register("bob", "build")
        self.sender = self.r.register("sam", "requests")

    def open(self):
        router = Router(self.path, self.clock, bindings=self.bindings)
        self.addCleanup(router.close)
        return router

    def restart(self):
        self.r.close()
        self.r = self.open()

    def idle(self, *tokens):
        for token in tokens:
            self.r.set_status(token, "idle")

    def submit(self, key="k1", assignee="ann", deadline=100000, **kw):
        return self.r.submit(self.sender, role="build", origin="cli:test", payload="build it",
                             dedupe_key=key, deadline=deadline, assignee=assignee, **kw)

    def task(self, task_id):
        return self.r.show(task_id)

    def rev(self, task_id):
        return self.task(task_id)["revision"]

    def ready(self, **kw):
        task_id = self.submit(**kw)
        self.r.authorize(self.boss, task_id, self.rev(task_id), "approved by lead")
        return task_id

    def delivered(self, **kw):
        task_id = self.ready(**kw)
        self.idle(self.ann)
        self.r.tick(self.peers)
        return task_id, self.task(task_id)["attempt_id"]

    def reasons(self, task_id):
        return [e["reason"] for e in self.task(task_id)["escalations"]]
