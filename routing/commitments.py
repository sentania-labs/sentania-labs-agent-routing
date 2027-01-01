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

from .bindings import BindingUnavailable
from .store import (SCHEMA, SCHEMA_VERSION, TERMINAL, Conflict, Denied, IdentityError,
                    NotDelivered, Router, RoutingError, _text, token_hash)

COMMITMENT_VERSION = 3000 + SCHEMA_VERSION
ROUTE = re.compile(r"[a-z][a-z0-9-]{0,15}:[A-Za-z0-9._/-]{1,80}\Z")
LABEL = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}\Z")
SUMMARY_LIMIT = 500
LIVE = ("delivered", "acked", "blocked")
# What a lead's process can be seen to be. The first three cannot recover unaided.
UNAVAILABLE = ("gone", "channel-broken", "prompt-held", "unbound")
CONDITIONS = UNAVAILABLE + ("ok", "absent")
# Open escalations only the lead can answer, beyond what the task's state already says.
OWED_ESCALATIONS = ("missed_deadline", "missed_ack", "abandoned_ownership", "child_missed_pickup")
STALL = "stall-"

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
CREATE TABLE IF NOT EXISTS lead_watch(
  task_id INTEGER NOT NULL REFERENCES tasks(id), attempt_id INTEGER NOT NULL, role TEXT NOT NULL,
  generation TEXT NOT NULL, causes TEXT NOT NULL, since REAL NOT NULL, reconciled TEXT,
  PRIMARY KEY(task_id, attempt_id, role));
CREATE TABLE IF NOT EXISTS handoffs(
  grant_id TEXT PRIMARY KEY REFERENCES grants(id), role TEXT NOT NULL,
  origin_digest TEXT NOT NULL, since REAL NOT NULL, retired TEXT);
CREATE TABLE IF NOT EXISTS stalls(
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER REFERENCES tasks(id),
  attempt_id INTEGER NOT NULL, role TEXT NOT NULL, generation TEXT NOT NULL, lead TEXT,
  assignee TEXT, causes TEXT NOT NULL, condition TEXT NOT NULL, coordinator TEXT,
  opened REAL NOT NULL, picked_by TEXT, picked REAL, resolved REAL, resolution TEXT,
  evidence TEXT, grant_id TEXT REFERENCES handoffs(grant_id), origin_digest TEXT,
  offered REAL NOT NULL, escalated REAL);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_stall
  ON stalls(task_id, attempt_id, role) WHERE resolved IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS one_handoff_stall
  ON stalls(grant_id) WHERE grant_id IS NOT NULL;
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
        """The lead has the incident. Only its wake obligation ends; no task changes.

        For a 'stall-' incident the caller is the designated coordinator instead.
        """
        _exact(attempt_id)
        if isinstance(incident_id, str) and incident_id.startswith(STALL):
            return self._pickup_stall(token, incident_id, attempt_id)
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
        Stalled leads this lead coordinates for follow, marked `coordinating`.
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
            stalls = self._all(
                "SELECT id, task_id, attempt_id, role FROM stalls WHERE coordinator=? "
                "AND role!=? AND resolved IS NULL AND picked IS NULL ORDER BY id",
                lead["name"], lead["role"])
            return [{**dict(row), "pickable": self._pickable(row)} for row in rows] + [
                {"incident_id": f"{STALL}{row['id']}", "task_id": row["task_id"],
                 "attempt_id": row["attempt_id"], "role": row["role"], "pickable": True,
                 "coordinating": True} for row in stalls]

    def ack_escalation(self, token, escalation_id, next_action, deadline):
        _exact(escalation_id)
        row = self._one("SELECT * FROM escalations WHERE id=?", escalation_id)
        if row is not None and row["reason"].startswith("incident_wake:"):
            found = self._correlation(row["episode"])
            if found is not None and self._current_correlation(found):
                raise Denied("use pickup_incident")
        super().ack_escalation(token, escalation_id, next_action, deadline)

    # ---- stalled leads ----------------------------------------------------
    #
    # Observation only. Nothing in claim, send, report or close reads these tables,
    # and nothing here writes a task, attempt, escalation or inbox row.

    def _lead_causes(self, task):
        """What the lead of this task's role owes now. None if it cannot act at all."""
        if task["state"] in TERMINAL:
            return set()
        row = self._commitment(task["id"])
        if not self._parent_open(row):
            return None  # suspended by the parent: neither a stall nor a recovery
        now, state, causes = self.clock(), task["state"], set()
        sending = self._open_send(task["id"])
        waiting = self._one(
            "SELECT 1 FROM dependencies WHERE task_id=? AND satisfied IS NULL UNION ALL "
            "SELECT 1 FROM decisions WHERE task_id=? AND answered IS NULL UNION ALL "
            "SELECT 1 FROM commitments c JOIN tasks t ON t.id=c.task_id WHERE c.parent_id=? "
            "AND t.state NOT IN ('completed','denied','cancelled')",
            task["id"], task["id"], task["id"])
        if task["hold"]:
            causes.add("reconcile-report")
        if (state == "uncertain"
                or (state == "sending" and task["lease_until"] <= now)
                or (state == "parked" and sending is not None and sending["send_lease"] <= now)):
            causes.add("reconcile-delivery")
        if task["authorization"] == "pending":
            causes.add("authorize")
        elif state == "blocked":
            causes.add("decide-block")
        elif state == "undeliverable":
            causes.add("reassign")
        elif not waiting and not task["hold"]:
            if state == "acked" and row is not None and row["phase"] == "verifying":
                causes.add("verify")
            elif state == "parked" and task["assignee"] is None and sending is None:
                causes.add("assign")
        for found in self._all(
                "SELECT c.* FROM correlations c JOIN escalations e ON e.task_id=c.task_id "
                "AND e.episode=c.incident_id AND e.reason='incident_wake:'||c.incident_id "
                "WHERE c.task_id=? AND c.picked IS NULL AND e.resolved_at IS NULL", task["id"]):
            if self._current_correlation(found):
                causes.add("pickup")
        for found in self._all(
                "SELECT reason FROM escalations WHERE task_id=? AND resolved_at IS NULL",
                task["id"]):
            if found["reason"] in OWED_ESCALATIONS:
                causes.add(found["reason"])
        return causes

    def _bound_name(self, role):
        try:
            return self.bindings.binding(role)[0]
        except BindingUnavailable:
            return None

    def _unfinished(self):
        marks = ",".join("?" * len(TERMINAL))
        return self._all(f"SELECT * FROM tasks WHERE state NOT IN ({marks}) ORDER BY id",
                         *TERMINAL)

    def outstanding(self, *, registrar):
        """Read only: what leads owe, handoffs without a root, and attempts still
        sending or uncertain."""
        self._host(registrar)
        with self._tx():
            obligations = []
            for task in self._unfinished():
                causes = self._lead_causes(task)
                if causes:
                    obligations.append({
                        "task_id": task["id"], "attempt_id": task["attempt_id"] or 0,
                        "role": task["role"], "lead": self._bound_name(task["role"]),
                        "causes": sorted(causes)})
            attempts = [{
                "task_id": r["task_id"], "attempt_id": r["id"], "role": r["role"],
                "recipient": r["recipient"], "generation": r["recipient_generation"],
                "state": r["state"], "current": r["current"] == r["id"],
                "send_open": bool(r["send_open"]),
                "expired": r["send_lease"] <= self.clock(),
            } for r in self._all(
                "SELECT a.*, t.role, t.state, t.attempt_id AS current FROM attempts a "
                "JOIN tasks t ON t.id=a.task_id WHERE a.send_open=1 OR "
                "(t.attempt_id=a.id AND t.state IN ('sending','uncertain')) ORDER BY a.id")]
            handoffs = [
                {"grant_id": g["id"], "role": g["role"], "origin_digest": _sha(g["route"])}
                for g in self._all("SELECT * FROM grants ORDER BY id")
                if not self._rooted(g, g["role"], _sha(g["route"]))
                and not self._one("SELECT 1 FROM handoffs WHERE grant_id=? "
                                  "AND retired IS NOT NULL", g["id"])]
        return {"obligations": obligations, "attempts": attempts, "handoffs": handoffs}

    def _open_stall(self, task_id, attempt_id, role):
        return self._one("SELECT * FROM stalls WHERE task_id=? AND attempt_id=? AND role=? "
                         "AND resolved IS NULL", task_id, attempt_id, role)

    def _resolve_stall(self, stall_id, resolution, evidence=None):
        self.db.execute("UPDATE stalls SET resolved=?, resolution=?, evidence=? "
                        "WHERE id=? AND resolved IS NULL",
                        (self.clock(), resolution, evidence, stall_id))

    def watch_leads(self, leads, coordinators, stall_after, *, registrar):
        """One atomic observation. Returns the open stall incidents.

        leads: {lead name: (process generation or "", one of CONDITIONS)}, as the
        host sees them; a lead left out is 'absent'. coordinators: {role: name},
        who is never that role's lead or a member of it. A lead is stalled when it
        is UNAVAILABLE, or has made no progress for `stall_after` seconds. A handoff
        whose root is not recorded is watched the same way, by grant, and is overdue
        past its deadline. An incident nobody picks up within `stall_after` is marked
        once for the external monitor (see `monitor_view`).
        """
        self._host(registrar)
        if type(stall_after) not in (int, float) or not stall_after >= 0:
            raise RoutingError("stall_after must be a number of seconds")
        if any(condition not in CONDITIONS for _, condition in leads.values()):
            raise RoutingError("unknown lead condition")
        with self._tx():
            for role, name in coordinators.items():
                if name == self._bound_name(role) or self._agent(name)["role"] == role:
                    raise Denied("a coordinator must be independent of the role")
            seen = set()
            for task in self._unfinished():
                causes = self._lead_causes(task)
                key = (task["id"], task["attempt_id"] or 0, task["role"])
                if causes is None:
                    seen.add(key)
                elif causes:
                    seen.add(key)
                    self._watch(task, key, causes, leads, coordinators.get(task["role"]),
                                stall_after)
            self._settle_stalls(seen)
            self._watch_handoffs(leads, coordinators, stall_after)
            self.db.execute(
                "UPDATE stalls SET escalated=? WHERE resolved IS NULL AND picked IS NULL "
                "AND escalated IS NULL AND offered<=?",
                (self.clock(), self.clock() - stall_after))
            return [dict(r) for r in self._all(
                "SELECT * FROM stalls WHERE resolved IS NULL ORDER BY id")]

    def _lead_seen(self, role, leads):
        """(bound lead name, process generation, condition)."""
        lead = self._bound_name(role)
        generation, condition = leads.get(lead, ("", "absent"))
        if self._available_lead(role) is None:
            condition = "unbound"
        return lead, generation, condition

    def _offer_to(self, stall, coordinator):
        """A replacement coordinator has acknowledged nothing. An escalation already
        made is not made again."""
        if stall["coordinator"] != coordinator:
            self.db.execute("UPDATE stalls SET coordinator=?, offered=?, picked_by=NULL, "
                            "picked=NULL WHERE id=?", (coordinator, self.clock(), stall["id"]))

    def _rooted(self, grant, role, origin_digest):
        """The router's own record shows the root this exact handoff asked for."""
        if grant["task_id"] is None:
            return False
        row = self._one(
            "SELECT t.role, t.origin, c.parent_id FROM tasks t JOIN commitments c "
            "ON c.task_id=t.id WHERE t.id=?", grant["task_id"])
        return (row is not None and row["parent_id"] is None
                and grant["role"] == row["role"] == role
                and _sha(grant["route"]) == _sha(row["origin"]) == origin_digest)

    def _watch_handoffs(self, leads, coordinators, stall_after):
        """Inside a transaction. One incident per grant, ever: a replaced lead process
        does not raise another."""
        now = self.clock()
        for grant in self._all("SELECT * FROM grants ORDER BY id"):
            held = self._one("SELECT * FROM handoffs WHERE grant_id=?", grant["id"])
            if held is not None and held["retired"] is not None:
                continue
            role, digest, since = (
                (held["role"], held["origin_digest"], held["since"]) if held is not None
                else (grant["role"], _sha(grant["route"]), now))
            stall = self._one("SELECT * FROM stalls WHERE grant_id=? AND resolved IS NULL",
                              grant["id"])
            if self._rooted(grant, role, digest):
                if held is not None:
                    self.db.execute("UPDATE handoffs SET retired='recovered' WHERE grant_id=?",
                                    (grant["id"],))
                if stall is not None:
                    self._resolve_stall(stall["id"], "recovered")
                continue
            if held is None:
                self.db.execute("INSERT INTO handoffs(grant_id,role,origin_digest,since) "
                                "VALUES(?,?,?,?)", (grant["id"], role, digest, since))
            lead, generation, condition = self._lead_seen(role, leads)
            coordinator = coordinators.get(role)
            if stall is not None:
                self.db.execute(
                    "UPDATE stalls SET condition=?, generation=?, lead=? WHERE id=?",
                    (condition, stall["generation"] or generation, lead, stall["id"]))
                self._offer_to(stall, coordinator)
            elif (condition in UNAVAILABLE or now - since >= stall_after
                    or now >= grant["deadline"]):
                self.db.execute(
                    "INSERT INTO stalls(attempt_id,role,generation,lead,causes,condition,"
                    "coordinator,opened,offered,grant_id,origin_digest) "
                    "VALUES(0,?,?,?,'record-root',?,?,?,?,?,?)",
                    (role, generation, lead, condition, coordinator, now, now, grant["id"],
                     digest))
                self._log(None, "router", "lead_stalled", "record-root")

    def monitor_view(self, *, registrar):
        """Read only, for the external monitor: open incidents whose coordinator
        pickup was missed. Identifiers and digests, never content."""
        self._host(registrar)
        fields = ("role", "task_id", "attempt_id", "grant_id", "origin_digest",
                  "coordinator", "picked_by", "opened", "escalated")
        return [{"incident_id": f"{STALL}{r['id']}", **{f: r[f] for f in fields}}
                for r in self._all("SELECT * FROM stalls WHERE resolved IS NULL AND "
                                   "escalated IS NOT NULL ORDER BY id")]

    def _watch(self, task, key, causes, leads, coordinator, stall_after):
        """Inside a transaction: one outstanding obligation."""
        now = self.clock()
        lead, generation, condition = self._lead_seen(task["role"], leads)
        marker = ",".join(sorted(causes))
        watch = self._one(
            "SELECT * FROM lead_watch WHERE task_id=? AND attempt_id=? AND role=?", *key)
        since, reconciled = now, None
        if watch is not None:
            before = set(watch["causes"].split(","))
            replaced = bool(generation and watch["generation"]
                            and generation != watch["generation"])
            # Something discharged, or a new process: the grace period starts again.
            # Another obligation piling up does not restart it.
            if not (before - causes or replaced):
                since = watch["since"]
            if before == causes and not replaced:
                reconciled = watch["reconciled"]
            generation = generation or watch["generation"]
        self.db.execute("INSERT OR REPLACE INTO lead_watch VALUES(?,?,?,?,?,?,?)",
                        (*key, generation, marker, since, reconciled))
        due = condition in UNAVAILABLE or now - since >= stall_after
        stall = self._open_stall(*key)
        if (stall is not None and due and generation and stall["generation"]
                and stall["generation"] != generation):
            # Replaced in the same transaction: the obligation is never left uncovered.
            self._resolve_stall(stall["id"], "superseded")
            stall = None
        if stall is not None:
            self.db.execute(
                "UPDATE stalls SET causes=?, condition=?, generation=?, lead=? WHERE id=?",
                (marker, condition, stall["generation"] or generation, lead, stall["id"]))
            self._offer_to(stall, coordinator)
        elif due and reconciled is None:
            self.db.execute(
                "INSERT INTO stalls(task_id,attempt_id,role,generation,lead,assignee,causes,"
                "condition,coordinator,opened,offered) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (*key, generation, lead, task["assignee"], marker, condition, coordinator, now,
                 now))
            self._log(task["id"], "router", "lead_stalled", marker)

    def _settle_stalls(self, seen):
        """Inside a transaction: close what the router's own record shows is over."""
        for stall in self._all("SELECT * FROM stalls WHERE resolved IS NULL "
                               "AND grant_id IS NULL"):
            if (stall["task_id"], stall["attempt_id"], stall["role"]) in seen:
                continue
            task = self._task(stall["task_id"])
            replaced = (task["state"] in ("denied", "cancelled")
                        or (stall["attempt_id"]
                            and (task["attempt_id"] or 0) != stall["attempt_id"])
                        or (stall["assignee"] and task["assignee"] != stall["assignee"]))
            self._resolve_stall(stall["id"], "superseded" if replaced else "recovered")
        for watch in self._all("SELECT task_id, attempt_id, role FROM lead_watch"):
            if tuple(watch) not in seen:
                self.db.execute("DELETE FROM lead_watch WHERE task_id=? AND attempt_id=? "
                                "AND role=?", tuple(watch))

    def _stall(self, incident_id, attempt_id):
        """The open stall with exactly this identifier and attempt."""
        number = str(incident_id)[len(STALL):]
        row = None
        if str(incident_id).startswith(STALL) and number.isdigit() and len(number) < 19:
            row = self._one("SELECT * FROM stalls WHERE id=? AND resolved IS NULL", int(number))
        if row is None or row["attempt_id"] != attempt_id:
            raise Conflict("no open incident for that attempt")
        return row

    def _as_coordinator(self, token, stall):
        lead = self._as_bound_lead(token)
        if lead["name"] != stall["coordinator"] or lead["role"] == stall["role"]:
            raise IdentityError("only the designated coordinator may do this")
        return lead["name"]

    def _pickup_stall(self, token, incident_id, attempt_id):
        """Acknowledges responsibility. The incident stays open."""
        with self._tx():
            stall = self._stall(incident_id, attempt_id)
            name = self._as_coordinator(token, stall)
            if stall["picked"] is None:
                self.db.execute("UPDATE stalls SET picked_by=?, picked=? WHERE id=?",
                                (name, self.clock(), stall["id"]))
                self._log(stall["task_id"], name, "stall_pickup", incident_id)

    def reconcile_stall(self, incident_id, attempt_id, evidence, *, token=None, registrar=None):
        """The coordinator, or the host, states that this has been dealt with.

        Only the incident closes: no task, attempt or send changes. It is not raised
        again for the same process and the same obligations.
        """
        _exact(attempt_id)
        _text(evidence, "evidence")
        with self._tx():
            stall = self._stall(incident_id, attempt_id)
            if token is None:
                self._host(registrar)
                name = "host"
            else:
                name = self._as_coordinator(token, stall)
            self._resolve_stall(stall["id"], "reconciled", evidence)
            self.db.execute(
                "UPDATE lead_watch SET reconciled=causes WHERE task_id=? AND attempt_id=? "
                "AND role=?", (stall["task_id"], stall["attempt_id"], stall["role"]))
            self.db.execute("UPDATE handoffs SET retired='reconciled' WHERE grant_id=?",
                            (stall["grant_id"],))
            self._log(stall["task_id"], name, "stall_reconciled", incident_id)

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
