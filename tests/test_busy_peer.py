"""The busy-peer incident, rebuilt from its description."""
from .fakes import Case


class BusyPeerIncident(Case):
    def test_parked_request_survives_and_runs_exactly_once(self):
        self.r.set_status(self.ann, "busy")
        task = self.submit(assignee=None)          # parked before assignment
        self.r.authorize(self.boss, task, self.rev(task), "ok")
        self.clock.advance(10_000)                  # far past every lease
        self.r.tick(self.peers)
        self.restart()
        self.assertEqual(self.task(task)["state"], "parked")
        self.r.assign(self.boss, task, self.rev(task), "ann")
        for _ in range(5):
            self.r.tick(self.peers)
        self.assertEqual(self.peers.assignments(), [])
        self.assertEqual(self.task(task)["failures"], 0, "a busy peer burns no retries")

        self.idle(self.ann)
        other = self.open()                         # two dispatchers race
        self.r.tick(self.peers)
        other.tick(self.peers)
        self.idle(self.ann)
        self.r.tick(self.peers)
        self.assertEqual(len(self.peers.assignments()), 1)

        attempt = self.peers.assignments()[0]["attempt"]
        self.restart()
        self.assertEqual(self.r.report(self.ann, task, attempt, "ack", "got it"), "applied")
        self.assertEqual(self.r.report(self.ann, task, attempt, "complete", "sha abc"), "applied")
        self.assertEqual(self.r.report(self.ann, task, attempt, "complete", "sha abc"), "duplicate")
        self.assertEqual(self.r.report(self.ann, task, attempt, "complete", "sha def"), "late")
        t = self.task(task)
        self.assertEqual((t["state"], t["evidence"], t["owner"]), ("completed", "sha abc", "ann"))
        self.assertIn("sha def", [r["evidence"] for r in t["reports"]])
        self.assertEqual(len([e for e in t["events"] if e["kind"] == "report:complete"]), 2)

    def test_claim_that_dies_before_send_is_retried_after_expiry(self):
        task = self.ready()
        self.idle(self.ann)
        token = self.r.claim(task)
        self.assertIsNotNone(token)
        self.restart()                              # dispatcher died holding the claim
        self.clock.advance(31)
        self.r.tick(self.peers)                     # no second idle signal needed
        self.assertEqual(len(self.peers.assignments()), 1)
        self.assertEqual([a["outcome"] for a in self.task(task)["attempts"]],
                         ["not_delivered", "delivered"])
