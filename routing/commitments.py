"""Accountable outcomes on top of supervised routing.

A commitment is a task plus what its lead owes for it. The task row stays the one
authoritative record. A worker's verified completion only moves the commitment to
'verifying'; the accountable lead's own verified `close` completes it. A root is
opened only under a host grant, and closed only once the route it came from
confirms a receipt bound to that task, return attempt and outcome digest.

The database is pinned to its own version, so a Router that does not know these
rules refuses to open it. Host operations take the `registrar` capability.
"""
import hashlib
import json
import re
import time

from .store import (SCHEMA, SCHEMA_VERSION, TERMINAL, Conflict, Denied, IdentityError,
                    NotDelivered, Router, RoutingError, _text, token_hash)

COMMITMENT_VERSION = 3000 + SCHEMA_VERSION
ROUTE = re.compile(r"[a-z][a-z0-9-]{0,15}:[A-Za-z0-9._/-]{1,80}\Z")
LABEL = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}\Z")
SUMMARY_LIMIT = 500
LIVE = ("delivered", "acked", "blocked")

EXTRA = """
CREATE TABLE IF NOT EXISTS commitments(
  task_id INTEGER PRIMARY KEY REFERENCES tasks(id),
  parent_id INTEGER REFERENCES tasks(id),
  authority TEXT NOT NULL, criteria TEXT NOT NULL,
  phase TEXT NOT NULL DEFAULT 'executing'
    CHECK(phase IN ('executing','verifying','verified','closed')),
  executor_evidence TEXT, verified_evidence TEXT, waived TEXT);
CREATE TABLE IF NOT EXISTS grants(
  id TEXT PRIMARY KEY, role TEXT NOT NULL, route TEXT NOT NULL,
  authority TEXT NOT NULL, deadline REAL NOT NULL,
  task_id INTEGER REFERENCES tasks(id));
CREATE TABLE IF NOT EXISTS dependencies(
  task_id INTEGER NOT NULL REFERENCES tasks(id), name TEXT NOT NULL,
  detail TEXT NOT NULL, evidence TEXT, satisfied REAL,
  PRIMARY KEY(task_id, name));
CREATE TABLE IF NOT EXISTS decisions(
  task_id INTEGER NOT NULL REFERENCES tasks(id), ref TEXT NOT NULL,
  question TEXT NOT NULL, recommendation TEXT NOT NULL, alternatives TEXT NOT NULL,
  consequence TEXT NOT NULL, continuing TEXT NOT NULL, answer TEXT, answered REAL,
  PRIMARY KEY(task_id, ref));
CREATE TABLE IF NOT EXISTS returns(
  task_id INTEGER PRIMARY KEY REFERENCES tasks(id), route TEXT NOT NULL,
  summary TEXT NOT NULL, digest TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','sending','delivered','uncertain','failed')),
  failures INTEGER NOT NULL DEFAULT 0, attempt INTEGER, lease_until REAL,
  receipt TEXT UNIQUE, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS return_attempts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL REFERENCES tasks(id),
  started REAL NOT NULL, finished INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS correlations(
  incident_id TEXT PRIMARY KEY, task_id INTEGER NOT NULL REFERENCES tasks(id),
  attempt_id INTEGER NOT NULL REFERENCES attempts(id), picked_by TEXT, picked REAL);
"""

# Separate: it holds a ';' that the splitting above would cut.
IMMUTABLE = ("CREATE TRIGGER IF NOT EXISTS return_binding BEFORE UPDATE OF route, summary, "
             "digest ON returns BEGIN SELECT RAISE(ABORT, 'immutable'); END")

DECISION = ("question", "recommendation", "alternatives", "consequence", "continuing")


def _exact(*values):
    """JSON true equals 1. Revisions and identifiers must be integers exactly."""
    if any(type(value) is not int for value in values):
        raise RoutingError("revisions and identifiers must be integers")


def _labels(authority):
    if (not isinstance(authority, (list, tuple)) or not authority
            or not all(isinstance(a, str) and LABEL.match(a) for a in authority)):
        raise RoutingError("authority must be a list of labels")
    return sorted(set(authority))


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class CommitmentRouter(Router):
    def __init__(self, path, clock=time.time, *, registrar=None, approve_summary=None, **options):
        """`approve_summary(context, summary)` is True only for text safe to send out."""
        if options.get("supervised") is not True:
            raise RoutingError("commitments require supervised mode")
        super().__init__(path, clock, **options)
        self.registrar = registrar
        self.approve_summary = approve_summary
        # Set by the host: (task, attempt, recipient) -> True only if the recipient's live
        # kernel process is the one that attempt was dispatched to. Unset refuses pickup.
        self.process_check = None

    def _pin_mode(self):
        with self._tx():
            version = self._one("PRAGMA user_version")[0]
            if version != COMMITMENT_VERSION and (
                    version != 0 or self._one("SELECT 1 FROM sqlite_master")):
                raise RoutingError("database has an incompatible schema or mode")
            for statement in (SCHEMA + EXTRA).split(";"):
                if statement.strip():
                    self.db.execute(statement)
            self.db.execute(IMMUTABLE)
            self.db.execute(f"PRAGMA user_version={COMMITMENT_VERSION}")

    # ---- strict types on the inherited operations -------------------------

    def _as_lead(self, token, task_id, revision=None):
        _exact(task_id, *(() if revision is None else (revision,)))
        return super()._as_lead(token, task_id, revision)

    def report(self, token, task_id, attempt_id, kind, evidence, report_key=None, *,
               expected_revision=None):
        _exact(task_id, attempt_id,
               *(() if expected_revision is None else (expected_revision,)))
        return super().report(token, task_id, attempt_id, kind, evidence, report_key,
                              expected_revision=expected_revision)

    def resolve_report(self, token, task_id, revision, report_id, accept, note):
        _exact(report_id)
        super().resolve_report(token, task_id, revision, report_id, accept, note)

    def submit(self, token, **request):
        raise Denied("use open_commitment; a plain task would have no granted origin")

    # ---- host only --------------------------------------------------------

    def _host(self, registrar):
        if self.registrar is None or registrar is not self.registrar:
            raise Denied("only the trusted host may do this")

    def register(self, name, role, *, registrar=None):
        self._host(registrar)
        return super().register(name, role)

    def grant_root(self, grant, role, route, authority, deadline, *, registrar):
        """The host authenticated a request on `route`; one root may be opened for it."""
        self._host(registrar)
        if not isinstance(grant, str) or not REFERENCE.match(grant):
            raise RoutingError("invalid grant id")
        if not isinstance(route, str) or not ROUTE.match(route) or route.startswith("task:"):
            raise RoutingError("a grant needs an originating route")
        values = (_text(role, "role"), route, json.dumps(_labels(authority)), deadline)
        with self._tx():
            old = self._one("SELECT role,route,authority,deadline FROM grants WHERE id=?", grant)
            if old is not None:
                if tuple(old) != values:
                    raise Conflict("grant id reused")
                return
            self._future(deadline)
            self.db.execute("INSERT INTO grants(id,role,route,authority,deadline) "
                            "VALUES(?,?,?,?,?)", (grant, *values))

    def owed_wake(self, task_id, attempt_id, *, registrar):
        """The current attempt is in the inbox but nobody was woken. Flag it once."""
        self._host(registrar)
        with self._tx():
            task = self._task(task_id)
            if task["attempt_id"] != attempt_id or task["state"] in TERMINAL:
                return
            episode = f"assign:{attempt_id}"
            self.db.execute(
                "UPDATE escalations SET status='closed', resolved_at=?, resolution='superseded', "
                "claim_token=NULL WHERE task_id=? AND reason='wake_unavailable' AND episode!=? "
                "AND resolved_at IS NULL", (self.clock(), task_id, episode))
            self._escalate(task_id, "wake_unavailable", episode)
            self._sync(task_id)

    def wake_eligible(self, message_key, recipient):
        """Is the work this inbox message announced still waiting for this recipient?"""
        kind, _, rest = str(message_key).partition(":")
        number = rest.split(":")[0]
        if not number.isdigit():
            return False
        if kind == "assign" and rest == number:
            attempt = self._attempt(int(number))
            if attempt is None or attempt["recipient"] != recipient:
                return False
            task = self._task(attempt["task_id"])
            return (task["attempt_id"] == attempt["id"] and task["assignee"] == recipient
                    and task["authorization"] == "granted" and not task["hold"]
                    and task["state"] in ("sending", "delivered")
                    and self._agent(recipient)["generation"] == attempt["recipient_generation"]
                    and self._parent_open(self._commitment(task["id"])))
        if kind == "escalation":
            row = self._one("SELECT e.status, e.resolved_at, t.role FROM escalations e "
                            "JOIN tasks t ON t.id=e.task_id WHERE e.id=?", int(number))
            if row is None or row["resolved_at"] is not None or row["status"] not in (
                    "sending", "delivered"):
                return False
            lead = self._available_lead(row["role"])
            return lead is not None and lead["name"] == recipient
        return False

    def _close_one(self, task_id, reason, episode, resolution):
        self.db.execute(
            "UPDATE escalations SET status='closed', resolved_at=?, resolution=?, "
            "claim_token=NULL WHERE task_id=? AND reason=? AND episode=? AND resolved_at IS NULL",
            (self.clock(), resolution, task_id, reason, episode))
        self._sync(task_id)

    # ---- supervision incidents --------------------------------------------

    def live_attempts(self, worker):
        """(task, attempt) pairs this generation of `worker` is executing now."""
        marks = ",".join("?" * len(LIVE))
        return [(r["id"], r["attempt_id"]) for r in self._all(
            "SELECT t.id, t.attempt_id FROM tasks t "
            "JOIN attempts a ON a.id=t.attempt_id "
            "JOIN agents g ON g.name=a.recipient AND g.generation=a.recipient_generation "
            "LEFT JOIN commitments c ON c.task_id=t.id "
            f"WHERE t.assignee=? AND a.recipient=? AND t.state IN ({marks}) "
            "AND NOT (t.state='acked' AND COALESCE(c.phase,'')='verifying')",
            worker, worker, *LIVE)]

    def _correlation(self, incident_id):
        return self._one("SELECT * FROM correlations WHERE incident_id=?", incident_id)

    def _current_correlation(self, row):
        recipient = self._attempt(row["attempt_id"])["recipient"]
        return (row["task_id"], row["attempt_id"]) in self.live_attempts(recipient)

    def _pickable(self, row):
        """The attempt is current and its very process still runs."""
        if not self._current_correlation(row) or self.process_check is None:
            return False
        recipient = self._attempt(row["attempt_id"])["recipient"]
        try:
            return self.process_check(row["task_id"], row["attempt_id"], recipient) is True
        except Exception:
            return False

    def may_pick_up(self, incident_id):
        """True for an incident tied to no task: there is nothing here to contradict."""
        row = self._correlation(incident_id)
        return row is None or self._pickable(row)

    def correlate_incident(self, incident_id, worker, task_id, attempt_id, *, registrar):
        """Tie an incident to the attempt it concerns, once. It is never moved."""
        self._host(registrar)
        _text(incident_id, "incident_id")
        _exact(task_id, attempt_id)
        with self._tx():
            if (self._correlation(incident_id) is not None
                    or (task_id, attempt_id) not in self.live_attempts(worker)):
                return False
            self.db.execute(
                "INSERT INTO correlations(incident_id,task_id,attempt_id) VALUES(?,?,?)",
                (incident_id, task_id, attempt_id))
            self._escalate(task_id, f"incident_wake:{incident_id}", incident_id)
        return True

    def _picked(self, row, name, resolution):
        self.db.execute(
            "UPDATE correlations SET picked_by=?, picked=? WHERE incident_id=? "
            "AND picked IS NULL", (name, self.clock(), row["incident_id"]))
        self._close_one(row["task_id"], f"incident_wake:{row['incident_id']}",
                        row["incident_id"], resolution)

    def pickup_incident(self, token, incident_id, attempt_id):
        """The lead has the incident. Only its wake obligation ends; no task changes."""
        _exact(attempt_id)
        with self._tx():
            row = self._correlation(incident_id)
            if row is None:
                raise Conflict("no correlated incident")
            lead, _ = self._as_lead(token, row["task_id"])
            if attempt_id != row["attempt_id"] or not self._pickable(row):
                raise Conflict("stale or replaced attempt or process")
            self._picked(row, lead["name"], "picked up")

    def settle_incident(self, incident_id, name, resolved=False, *, registrar):
        """The supervisor recorded a pickup, or (`resolved`) verified the incident over."""
        self._host(registrar)
        with self._tx():
            row = self._correlation(incident_id)
            if row is not None and (resolved or self._pickable(row)):
                self._picked(row, name, "resolved" if resolved else "picked up")

    def incident_picked_up(self, incident_id):
        """Who picked it up, or None."""
        row = self._correlation(incident_id)
        return row and row["picked_by"]

    # ---- the bound lead's own view ----------------------------------------

    def _as_bound_lead(self, token):
        """The currently enrolled lead holding the bound token. Inside a transaction."""
        agent = self._verify(token)
        lead, digest = self._bound(agent["role"])
        if agent["name"] != lead["name"] or token_hash(token) != digest:
            raise IdentityError(f"only the {agent['role']} lead may do this")
        return lead

    def lead_ready(self, token):
        """The lead can take notifications. Decides and dispatches nothing by itself."""
        with self._tx():
            lead = self._as_bound_lead(token)
            self.db.execute("UPDATE agents SET status='idle', reserved_by=NULL WHERE name=?",
                            (lead["name"],))

    def lead_incidents(self, token):
        """Open incidents on this lead's own role: identifiers only, and nothing changes.

        `pickable` is what pickup_incident would require now. A stale one stays listed.
        """
        with self._tx():
            lead = self._as_bound_lead(token)
            rows = self._all(
                "SELECT c.incident_id, c.task_id, c.attempt_id, t.role FROM correlations c "
                "JOIN tasks t ON t.id=c.task_id "
                "JOIN escalations e ON e.task_id=c.task_id AND e.episode=c.incident_id "
                "AND e.reason='incident_wake:'||c.incident_id "
                "WHERE t.role=? AND c.picked IS NULL AND e.resolved_at IS NULL ORDER BY e.id",
                lead["role"])
            return [{**dict(row), "pickable": self._pickable(row)} for row in rows]

    def ack_escalation(self, token, escalation_id, next_action, deadline):
        _exact(escalation_id)
        row = self._one("SELECT * FROM escalations WHERE id=?", escalation_id)
        if row is not None and row["reason"].startswith("incident_wake:"):
            found = self._correlation(row["episode"])
            if found is not None and self._current_correlation(found):
                raise Denied("use pickup_incident")
        super().ack_escalation(token, escalation_id, next_action, deadline)

    # ---- opening ----------------------------------------------------------

    def _commitment(self, task_id):
        return self._one("SELECT * FROM commitments WHERE task_id=?", task_id)

    def _require(self, task_id):
        _exact(task_id)
        row = self._commitment(task_id)
        if row is None:
            raise RoutingError(f"task {task_id} is not a commitment")
        return row

    def open_commitment(self, token, *, role, payload, criteria, authority, dedupe_key,
                        deadline, grant=None, parent=None, parent_revision=None):
        """A lead records a granted root, or offers a linked child to another role.

        A root takes its route from the grant; a child returns to its parent.
        """
        for value, name in ((payload, "payload"), (criteria, "criteria"),
                            (dedupe_key, "dedupe_key")):
            _text(value, name)
        ceiling = _labels(authority)
        if parent is not None:
            _exact(parent, parent_revision)
        with self._tx():
            sender = self._verify(token)
            lead = self._lead(role)
            if parent is None:
                if sender["name"] != lead["name"]:
                    raise Denied("only the receiving lead records a root")
                granted = self._one("SELECT * FROM grants WHERE id=?", grant)
                if granted is None or granted["role"] != role:
                    raise Denied("no host grant for this root")
                if not set(ceiling) <= set(json.loads(granted["authority"])):
                    raise Denied("authority exceeds the grant")
                if deadline > granted["deadline"]:
                    raise Denied("deadline exceeds the grant")
                route = granted["route"]
            else:
                if grant is not None:
                    raise Denied("a child takes no grant")
                _, above = self._as_lead(token, parent)
                if self._require(parent)["parent_id"] is not None:
                    raise Denied("a child cannot have children")
                route = f"task:{parent}"
            old = self._one("SELECT * FROM tasks WHERE sender=? AND dedupe_key=?",
                            sender["name"], dedupe_key)
            if old is not None:
                row = self._commitment(old["id"])
                same = row is not None and (
                    old["role"], old["origin"], old["payload"], row["criteria"],
                    row["authority"], row["parent_id"]
                ) == (role, route, payload, criteria, json.dumps(ceiling), parent)
                if not same or (parent is None and granted["task_id"] != old["id"]):
                    raise Conflict("dedupe key reused with a different request")
                return old["id"]
            if parent is None:
                if granted["task_id"] is not None:
                    raise Denied("the grant is already used")
            else:
                if parent_revision != above["revision"]:
                    raise Conflict("stale parent revision")
                self._open(above)
                if above["authorization"] != "granted" or above["hold"]:
                    raise Denied("the parent is held or not authorized")
                if role == above["role"]:
                    raise Denied("a child belongs to another domain")
                if not set(ceiling) <= set(json.loads(self._require(parent)["authority"])):
                    raise Denied("a child cannot expand its parent's authority")
                if deadline > above["deadline"]:
                    raise Denied("a child cannot outlast its parent")
            self._future(deadline)
            task_id = self.db.execute(
                "INSERT INTO tasks(dedupe_key,origin,payload,sender,sender_generation,role,"
                "owner,owner_generation,state,next_action,deadline,ack_by) "
                "VALUES(?,?,?,?,?,?,?,?,'parked',?,?,?)",
                (dedupe_key, route, payload, sender["name"], sender["generation"], role,
                 lead["name"], lead["generation"], "lead: accept and authorize", deadline,
                 self.clock() + self.ack_timeout)).lastrowid
            self.db.execute("INSERT INTO commitments(task_id,parent_id,authority,criteria) "
                            "VALUES(?,?,?,?)",
                            (task_id, parent, json.dumps(ceiling), criteria))
            if parent is None:
                self.db.execute("UPDATE grants SET task_id=? WHERE id=?", (task_id, grant))
            self._log(task_id, sender["name"], "open", route)
        return task_id

    # ---- rules applied inside the supervised transactions -----------------

    def _parent_live(self, row):
        """Whether reports on a child may still be applied."""
        if row is None or row["parent_id"] is None:
            return True
        above = self._task(row["parent_id"])
        return above["state"] not in TERMINAL and above["authorization"] == "granted"

    def _parent_open(self, row):
        """Whether a child may be authorized, dispatched or closed. A held parent may not."""
        return self._parent_live(row) and (
            row is None or row["parent_id"] is None or not self._task(row["parent_id"])["hold"])

    def claim(self, task_id):
        if not self._parent_open(self._commitment(task_id)):
            return None
        return super().claim(task_id)

    def _still_valid(self, task, attempt):
        return (super()._still_valid(task, attempt)
                and self._parent_open(self._commitment(task["id"])))

    def authorize(self, token, task_id, revision, note):
        """For a child this is the domain lead's explicit acceptance."""
        _exact(revision)
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            self._open(task)
            if task["authorization"] != "pending":
                raise Conflict("already decided")
            if not self._parent_open(self._commitment(task_id)):
                raise Denied("the parent is held, closed or not authorized")
            self._set(task_id, authorization="granted", ack_by=None,
                      next_action="dispatch when assignee is idle" if task["assignee"]
                      else "lead: assign")
            self._close_escalations(task_id, "lead decided", "missed_ack")
            self._log(task_id, lead["name"], "authorize", _text(note, "note"))

    def _apply(self, task, agent, attempt_id, kind, evidence, verified):
        result = self._apply_owed(task, agent, attempt_id, kind, evidence, verified)
        if result == "applied":  # only the current attempt and generation get here
            self._close_one(task["id"], "wake_unavailable", f"assign:{attempt_id}", "picked up")
        return result

    def _apply_owed(self, task, agent, attempt_id, kind, evidence, verified):
        row = self._commitment(task["id"])
        if row is None:
            return super()._apply(task, agent, attempt_id, kind, evidence, verified)
        if not self._parent_live(row) or (row["phase"] == "verifying" and task["state"] == "acked"):
            return None
        if kind != "complete":
            result = super()._apply(task, agent, attempt_id, kind, evidence, verified)
            if result == "applied" and kind == "ack":
                self.db.execute("UPDATE commitments SET phase='executing', executor_evidence=NULL "
                                "WHERE task_id=?", (task["id"],))
            return result
        if not (not task["hold"] and task["state"] == "acked"
                and agent["name"] == task["assignee"] == task["owner"]
                and task["owner_generation"] == agent["generation"]):
            return None
        lead = self._lead(task["role"])
        if not verified():
            return "unverified"
        self.db.execute("UPDATE commitments SET phase='verifying', executor_evidence=? "
                        "WHERE task_id=?", (evidence, task["id"]))
        self._set(task["id"], owner=lead["name"], owner_generation=lead["generation"],
                  ack_by=None, claim_token=None,
                  lease_until=max(task["deadline"], self.clock() + self.owner_lease),
                  next_action="lead: verify the outcome")
        self._attempt_end(attempt_id, "delivered")
        self._close_escalations(task["id"], "executor returned evidence", "delivery_uncertain",
                                "missed_ack", "undeliverable")
        return "applied"

    def _escalate(self, task_id, reason, episode):
        # A lead that is not polling while it verifies has not abandoned anything.
        # The deadline still escalates.
        row = self._commitment(task_id)
        if (reason == "abandoned_ownership" and row is not None and row["phase"] == "verifying"
                and self.clock() < self._task(task_id)["deadline"]):
            return
        super()._escalate(task_id, reason, episode)

    def sweep(self):
        super().sweep()
        with self._tx():
            for child in self._all(
                    "SELECT t.id, c.parent_id FROM tasks t JOIN commitments c ON c.task_id=t.id "
                    "WHERE c.parent_id IS NOT NULL AND t.authorization='pending' "
                    "AND t.state='parked' AND t.ack_by<=?", self.clock()):
                self._escalate(child["parent_id"], "child_missed_pickup", str(child["id"]))

    # ---- dependencies and decisions ---------------------------------------

    def add_dependency(self, token, task_id, revision, name, detail):
        _exact(revision)
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            self._open(task)
            self._require(task_id)
            if not isinstance(name, str) or not REFERENCE.match(name):
                raise RoutingError("invalid dependency name")
            self.db.execute("INSERT INTO dependencies(task_id,name,detail) VALUES(?,?,?)",
                            (task_id, name, _text(detail, "detail")))
            self._set(task_id, next_action=task["next_action"])
            self._log(task_id, lead["name"], "depend", name)

    def satisfy_dependency(self, token, task_id, revision, name, evidence):
        _exact(revision)
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            self._open(task)
            done = self.db.execute(
                "UPDATE dependencies SET evidence=?, satisfied=? WHERE task_id=? AND name=? "
                "AND satisfied IS NULL",
                (_text(evidence, "evidence"), self.clock(), task_id, name)).rowcount
            if not done:
                raise Conflict("no open dependency with that name")
            self._set(task_id, next_action=task["next_action"])
            self._log(task_id, lead["name"], "satisfy", name)

    def raise_decision(self, token, task_id, revision, ref, **fields):
        _exact(revision)
        if set(fields) != set(DECISION):
            raise RoutingError("a decision needs " + ", ".join(DECISION))
        if not isinstance(ref, str) or not REFERENCE.match(ref):
            raise RoutingError("invalid decision reference")
        values = tuple(_text(fields[key], key) for key in DECISION)
        with self._tx():
            lead, task = self._as_lead(token, task_id)
            self._require(task_id)
            old = self._one("SELECT * FROM decisions WHERE task_id=? AND ref=?", task_id, ref)
            if old is not None:
                if tuple(old[key] for key in DECISION) != values:
                    raise Conflict("decision reference reused")
                return
            if task["revision"] != revision:
                raise Conflict("stale revision")
            self._open(task)
            self.db.execute("INSERT INTO decisions(task_id,ref,question,recommendation,"
                            "alternatives,consequence,continuing) VALUES(?,?,?,?,?,?,?)",
                            (task_id, ref, *values))
            self._set(task_id, next_action=f"await decision {ref}")
            self._log(task_id, lead["name"], "ask", ref)

    def answer_decision(self, task_id, ref, answer, route, *, registrar):
        """The host records an answer that arrived on the root's own route."""
        self._host(registrar)
        _text(answer, "answer")
        with self._tx():
            row = self._require(task_id)
            root = self._task(row["parent_id"] or task_id)
            if route != root["origin"]:
                raise Denied("the answer did not come through the originating route")
            old = self._one("SELECT * FROM decisions WHERE task_id=? AND ref=?", task_id, ref)
            if old is None:
                raise Conflict("no such decision")
            if old["answered"] is not None:
                if old["answer"] != answer:
                    raise Conflict("already answered")
                return
            self.db.execute("UPDATE decisions SET answer=?, answered=? WHERE task_id=? AND ref=?",
                            (answer, self.clock(), task_id, ref))
            if self._task(task_id)["state"] not in TERMINAL:
                self._set(task_id, next_action=f"lead: apply decision {ref}")
            self._log(task_id, "host", "answer", ref)

    def waive_child(self, token, task_id, revision, child, reason):
        """The parent lead records why a denied or cancelled child is not needed."""
        _exact(revision, child)
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            self._open(task)
            row = self._require(child)
            if row["parent_id"] != task_id or self._task(child)["state"] not in ("denied",
                                                                                "cancelled"):
                raise Conflict("only a denied or cancelled child of this task")
            self.db.execute("UPDATE commitments SET waived=? WHERE task_id=?",
                            (_text(reason, "reason"), child))
            self._set(task_id, next_action=task["next_action"])
            self._log(task_id, lead["name"], "waive", str(child))

    # ---- verification -----------------------------------------------------

    def _closable(self, task, row):
        self._open(task)
        if task["authorization"] != "granted" or task["hold"] or not self._parent_open(row):
            raise Denied("not authorized, held, or the parent is held or closed")
        idle = task["state"] == "parked" and task["assignee"] is None
        returned = task["state"] == "acked" and row["phase"] == "verifying"
        if not (idle or returned) or self._open_send(task["id"]) is not None:
            raise Conflict("execution is still outstanding")
        for sql, why in (
                ("SELECT 1 FROM dependencies WHERE task_id=? AND satisfied IS NULL",
                 "a dependency is open"),
                ("SELECT 1 FROM decisions WHERE task_id=? AND answered IS NULL",
                 "a decision is unanswered"),
                ("SELECT 1 FROM commitments c JOIN tasks t ON t.id=c.task_id WHERE "
                 "c.parent_id=? AND t.state!='completed' AND c.waived IS NULL",
                 "a child is not verified")):
            if self._one(sql, task["id"]):
                raise Conflict(why)

    def _approved(self, context, summary, evidence):
        """A root's outbound text: short, one line, no evidence, approved by the host."""
        if (not isinstance(summary, str) or not summary.strip() or len(summary) > SUMMARY_LIMIT
                or not summary.isprintable() or any(e and e in summary for e in evidence)):
            raise Denied("unsafe summary")
        if self.approve_summary is None or self.approve_summary(context, summary) is not True:
            raise Denied("summary not approved")

    def close_commitment(self, token, task_id, revision, evidence, summary=None):
        """The accountable lead's own verification. The verifier sees attempt 0.

        A root also needs the summary that will be returned; evidence never leaves.
        """
        _exact(revision)
        if self.verifier is None:
            raise RoutingError("closing requires a verifier")
        _text(evidence, "evidence")
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            row = self._require(task_id)
            self._closable(task, row)
            fence = self._fence(task, lead)
            context = {"task": task_id, "attempt": 0, "agent": lead["name"],
                       "generation": lead["generation"], "revision": revision,
                       "payload": task["payload"]}
        if self.verifier(context, evidence) is not True:
            raise Denied("unverified evidence")
        root = row["parent_id"] is None
        if root:
            self._approved(context, summary, (evidence, row["executor_evidence"]))
        elif summary is not None:
            raise Denied("a child sends nothing outside")
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            row = self._require(task_id)
            self._closable(task, row)
            if self._fence(task, lead) != fence:
                raise Conflict("state changed during evidence verification")
            self.db.execute("UPDATE commitments SET phase=?, verified_evidence=? WHERE task_id=?",
                            ("verified" if root else "closed", evidence, task_id))
            self._set(task_id, state="completed", evidence=evidence, lease_until=None, ack_by=None,
                      claim_token=None,
                      next_action="host: return to the originating route" if root
                      else "none: closed")
            if root:
                outcome = {"task": task_id, "route": task["origin"], "criteria": row["criteria"],
                           "summary": summary, "evidence_sha256": _sha(evidence)}
                self.db.execute(
                    "INSERT INTO returns(task_id,route,summary,digest,updated) VALUES(?,?,?,?,?)",
                    (task_id, task["origin"], summary,
                     _sha(json.dumps(outcome, sort_keys=True)), self.clock()))
            self._close_escalations(task_id, "completed")
            self._log(task_id, lead["name"], "close")

    # ---- return -----------------------------------------------------------

    def _return_row(self, task_id):
        return self._one("SELECT * FROM returns WHERE task_id=?", task_id)

    def return_status(self, task_id):
        """None when the task owes no return."""
        row = self._return_row(task_id)
        return row and row["status"]

    @staticmethod
    def _expected(row, attempt):
        return {"task": row["task_id"], "attempt": attempt, "route": row["route"],
                "digest": row["digest"]}

    @staticmethod
    def _confirmed(channel, expected, receipt):
        """The route must report exactly this binding for the receipt."""
        try:
            found = channel.confirm(receipt)
            return (type(found) is dict and found.keys() == expected.keys()
                    and all(type(found[k]) is type(v) and found[k] == v
                            for k, v in expected.items()))
        except Exception:
            return False

    def _claim_return(self, task_id):
        """Exactly one caller moves a pending return to sending."""
        with self._tx():
            row = self._return_row(task_id)
            if row is None or row["status"] != "pending":
                return None
            attempt = self.db.execute(
                "INSERT INTO return_attempts(task_id,started) VALUES(?,?)",
                (task_id, self.clock())).lastrowid
            self.db.execute(
                "UPDATE returns SET status='sending', attempt=?, lease_until=?, updated=? "
                "WHERE task_id=? AND status='pending'",
                (attempt, self.clock() + self.claim_lease, self.clock(), task_id))
        return row, attempt

    def _move_return(self, task_id, status, reason=None, episode=None, **fields):
        """Inside a transaction."""
        fields.update(status=status, updated=self.clock())
        columns = ",".join(f"{key}=?" for key in fields)
        self.db.execute(f"UPDATE returns SET {columns} WHERE task_id=?",
                        (*fields.values(), task_id))
        if status == "delivered":
            self.db.execute("UPDATE commitments SET phase='closed' WHERE task_id=?", (task_id,))
            self._close_escalations(task_id, "returned")
        self._set(task_id, next_action={
            "delivered": "none: closed",
            "uncertain": "host: reconcile the return",
            "failed": "host: reconcile the return",
        }.get(status, "host: return to the originating route"))
        if reason:
            self._escalate(task_id, reason, str(episode))

    def _settle_return(self, task_id, attempt, status, reason=None, finished=False, **fields):
        """A sender's result counts only while its own attempt is the open one."""
        with self._tx():
            if finished:
                self.db.execute("UPDATE return_attempts SET finished=1 WHERE id=?", (attempt,))
            row = self._return_row(task_id)
            if row["attempt"] != attempt or row["status"] not in ("sending", "uncertain"):
                self._log(task_id, "router", "return_result_ignored", status)
                return
            if status == "delivered" and self._one(
                    "SELECT 1 FROM returns WHERE receipt=? AND task_id!=?",
                    fields["receipt"], task_id):
                status, reason, fields = "uncertain", "return_uncertain", {}
            self._move_return(task_id, status, reason, attempt, **fields)

    def deliver_returns(self, channel, *, registrar):
        """Send verified outcomes. A retry never repeats work; uncertainty is never resent.

        channel.supports(route) -> True
        channel.send(route, {"task","attempt","route","digest","summary"}) -> receipt
        channel.confirm(receipt) -> {"task","attempt","route","digest"} as the route holds it

        Calls may overlap. A send is presumed lost only once its lease has expired.
        """
        self._host(registrar)
        with self._tx():
            for row in self._all("SELECT * FROM returns WHERE status='sending' "
                                 "AND lease_until<=?", self.clock()):
                self._move_return(row["task_id"], "uncertain", "return_uncertain", row["attempt"])
        for pending in self._all("SELECT task_id, route FROM returns WHERE status='pending' "
                                 "ORDER BY task_id"):
            task_id = pending["task_id"]
            try:
                supported = channel is not None and channel.supports(pending["route"]) is True
            except Exception:
                supported = False
            if not supported:
                with self._tx():
                    if self._return_row(task_id)["status"] == "pending":
                        self._escalate(task_id, "return_unsupported", str(task_id))
                continue
            claimed = self._claim_return(task_id)
            if claimed is None:
                continue
            row, attempt = claimed
            expected = self._expected(row, attempt)
            try:
                receipt = channel.send(row["route"], {**expected, "summary": row["summary"]})
            except NotDelivered:
                failures = row["failures"] + 1
                spent = failures >= self.max_attempts
                self._settle_return(task_id, attempt, "failed" if spent else "pending",
                                    "return_undeliverable" if spent else None, True,
                                    failures=failures)
                continue
            except Exception:  # it may still complete: the attempt is not finished
                self._settle_return(task_id, attempt, "uncertain", "return_uncertain")
                continue
            if isinstance(receipt, str) and self._confirmed(channel, expected, receipt):
                self._settle_return(task_id, attempt, "delivered", finished=True, receipt=receipt)
            else:
                self._settle_return(task_id, attempt, "uncertain", "return_uncertain", True)

    def reconcile_return(self, task_id, channel, receipt, *, registrar, sender_stopped=False):
        """Resolve an uncertain or failed return.

        A receipt must be bound to this task's current return attempt and digest.
        receipt=None attests nothing arrived; if the sender was never seen to end,
        the host must also attest sender_stopped.
        """
        self._host(registrar)
        _exact(task_id)
        row = self._return_row(task_id)
        if row is None or row["status"] not in ("uncertain", "failed"):
            raise Conflict("nothing to reconcile")
        attempt = row["attempt"]
        if receipt is not None and not (
                isinstance(receipt, str)
                and self._confirmed(channel, self._expected(row, attempt), receipt)):
            raise Denied("the route did not confirm that receipt for this return")
        with self._tx():
            now = self._return_row(task_id)
            if now["attempt"] != attempt or now["status"] != row["status"]:
                raise Conflict("the return changed; read it again")
            if receipt is None:
                ended = self._one("SELECT finished FROM return_attempts WHERE id=?", attempt)
                if not ended["finished"] and sender_stopped is not True:
                    raise Conflict("the send may still complete; confirm the sender stopped")
                self._move_return(task_id, "pending", failures=0)
            else:
                if self._one("SELECT 1 FROM returns WHERE receipt=? AND task_id!=?",
                             receipt, task_id):
                    raise Denied("that receipt already closed another task")
                self._move_return(task_id, "delivered", receipt=receipt)

    # ---- reads ------------------------------------------------------------

    def commitment(self, task_id):
        """The whole record, for the trusted host."""
        row = dict(self._require(task_id))
        task = self._task(task_id)
        row["authority"] = json.loads(row["authority"])
        row.update(route=task["origin"], deadline=task["deadline"], state=task["state"],
                   role=task["role"], revision=task["revision"])
        for table in ("dependencies", "decisions"):
            row[table] = [dict(r) for r in self._all(
                f"SELECT * FROM {table} WHERE task_id=? ORDER BY rowid", task_id)]
        row["children"] = [dict(r) for r in self._all(
            "SELECT t.id, t.role, t.state, c.waived IS NOT NULL AS waived FROM commitments c "
            "JOIN tasks t ON t.id=c.task_id WHERE c.parent_id=? ORDER BY t.id", task_id)]
        found = self._return_row(task_id)
        row["return"] = dict(found) if found else None
        return row
