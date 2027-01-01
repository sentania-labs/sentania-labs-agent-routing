"""The routing state machine. Every state change is one BEGIN IMMEDIATE transaction.

The only work done outside a transaction is Transport.send and the optional evidence
verifier. 'sending' and send_open are committed before send is called. send_open stays set
until the operation is known to be over, and no new attempt is claimed for a task while it
is set. A verifier's answer is used only if what it was asked about has not changed.
"""
import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager

from .bindings import BindingUnavailable, FileBindings


class RoutingError(Exception):
    pass


class IdentityError(RoutingError):
    """Unknown, stale or insufficient identity."""


class Conflict(RoutingError):
    """Revision fence, dedupe mismatch or wrong state."""


class Denied(RoutingError):
    """The action is not permitted."""


class NotDelivered(Exception):
    """A transport raises this ONLY when the recipient got nothing and never will."""


class Fenced(NotDelivered):
    """Refused at delivery because the decision to send no longer holds."""


TERMINAL = ("completed", "denied", "cancelled")
SCHEMA_VERSION = 3
# The same schema, pinned to supervised mode. Code that does not know it refuses to open it.
SUPERVISED_VERSION = 1000 + SCHEMA_VERSION

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents(
  name TEXT PRIMARY KEY, role TEXT NOT NULL, generation INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('idle','busy','offline')),
  reserved_by INTEGER);
CREATE TABLE IF NOT EXISTS credentials(
  token_hash TEXT PRIMARY KEY, name TEXT NOT NULL, generation INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY,
  dedupe_key TEXT NOT NULL, origin TEXT NOT NULL, payload TEXT NOT NULL,
  sender TEXT NOT NULL, sender_generation INTEGER NOT NULL,
  role TEXT NOT NULL,
  owner TEXT NOT NULL, owner_generation INTEGER NOT NULL,
  assignee TEXT,
  state TEXT NOT NULL CHECK(state IN ('parked','claimed','sending','delivered',
    'uncertain','acked','blocked','undeliverable','completed','denied','cancelled')),
  authorization TEXT NOT NULL DEFAULT 'pending'
    CHECK(authorization IN ('pending','granted','denied')),
  ack_state TEXT NOT NULL DEFAULT 'none'
    CHECK(ack_state IN ('none','awaiting','acknowledged','rejected')),
  next_action TEXT NOT NULL CHECK(length(trim(next_action))>0),
  deadline REAL NOT NULL, ack_by REAL, lease_until REAL,
  claim_token TEXT, attempt_id INTEGER, failures INTEGER NOT NULL DEFAULT 0,
  epoch INTEGER NOT NULL DEFAULT 0, hold INTEGER NOT NULL DEFAULT 0,
  evidence TEXT, escalation_state TEXT NOT NULL DEFAULT 'none',
  revision INTEGER NOT NULL DEFAULT 1,
  UNIQUE(sender, dedupe_key));
CREATE TABLE IF NOT EXISTS attempts(
  id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL REFERENCES tasks(id),
  recipient TEXT NOT NULL, recipient_generation INTEGER NOT NULL,
  outcome TEXT NOT NULL, detail TEXT, started REAL NOT NULL, ended REAL,
  revision INTEGER, send_open INTEGER NOT NULL DEFAULT 0, send_lease REAL);
CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL REFERENCES tasks(id),
  attempt_id INTEGER, agent TEXT NOT NULL, generation INTEGER NOT NULL,
  kind TEXT NOT NULL, evidence TEXT NOT NULL, report_key TEXT NOT NULL,
  disposition TEXT NOT NULL, received REAL NOT NULL,
  holds INTEGER NOT NULL DEFAULT 0,  -- this report put the task on hold
  UNIQUE(task_id, agent, generation, report_key));
CREATE TABLE IF NOT EXISTS escalations(
  id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL REFERENCES tasks(id),
  reason TEXT NOT NULL, episode TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','sending','delivered','uncertain','failed','closed')),
  failures INTEGER NOT NULL DEFAULT 0, claim_token TEXT, lease_until REAL,
  created REAL NOT NULL, delivered_at REAL, resolved_at REAL, resolution TEXT,
  UNIQUE(task_id, reason, episode));
CREATE UNIQUE INDEX IF NOT EXISTS one_open_escalation
  ON escalations(task_id, reason) WHERE resolved_at IS NULL;
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, task_id INTEGER, at REAL NOT NULL,
  actor TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS inbox(
  id INTEGER PRIMARY KEY, recipient TEXT NOT NULL,
  recipient_generation INTEGER NOT NULL, message_key TEXT NOT NULL UNIQUE,
  envelope TEXT NOT NULL, at REAL NOT NULL);
"""


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _text(value, name):
    if not isinstance(value, str) or not value.strip():
        raise RoutingError(f"{name} is required")
    return value


class Router:
    def __init__(self, path, clock=time.time, *, bindings=None, verifier=None, supervised=False,
                 claim_lease=30, ack_timeout=300, owner_lease=900, escalation_ack_timeout=300,
                 max_attempts=3):
        """`verifier(context, evidence)` checks a completion; only True lets it apply.

        `supervised` tightens report and resolve_report. It is pinned in a new database, and
        opening a database in the other mode raises RoutingError. See README.
        """
        self.clock = clock
        self.verifier = verifier
        self.supervised = supervised
        self.bindings = bindings if bindings is not None else FileBindings()
        self.claim_lease = claim_lease
        self.ack_timeout = ack_timeout
        self.owner_lease = owner_lease
        self.escalation_ack_timeout = escalation_ack_timeout
        self.max_attempts = max_attempts
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        try:
            self._open_database()
        except BaseException:
            self.db.close()
            raise

    def _open_database(self):
        # Concurrent first opens can report 'locked' without waiting, notably at the
        # switch to WAL. Both steps are safe to repeat.
        give_up = time.monotonic() + 30
        while True:
            try:
                self._pin_mode()
                self.db.execute("PRAGMA journal_mode=WAL")
                break
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) or time.monotonic() > give_up:
                    raise
                time.sleep(0.01)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA foreign_keys=ON")

    def _pin_mode(self):
        """Check and create in one transaction. A refused database is left untouched."""
        pinned = SUPERVISED_VERSION if self.supervised else SCHEMA_VERSION
        with self._tx():
            version = self._one("PRAGMA user_version")[0]
            if version != pinned:
                if self.supervised:  # only a database with nothing in it
                    usable = version == 0 and not self._one("SELECT 1 FROM sqlite_master")
                else:
                    usable = version != SUPERVISED_VERSION and not self._one(
                        "SELECT 1 FROM sqlite_master WHERE name='tasks'")
                if not usable:
                    raise RoutingError("database has an incompatible schema or supervised mode")
            for statement in SCHEMA.split(";"):  # executescript would commit early
                if statement.strip():
                    self.db.execute(statement)
            if version != pinned:
                self.db.execute(f"PRAGMA user_version={pinned}")

    def close(self):
        self.db.close()

    # ---- plumbing ---------------------------------------------------------

    @contextmanager
    def _tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:  # a failed COMMIT must not leave it open
                self.db.execute("ROLLBACK")
            raise

    def _one(self, sql, *args):
        return self.db.execute(sql, args).fetchone()

    def _all(self, sql, *args):
        return self.db.execute(sql, args).fetchall()

    def _log(self, task_id, actor, kind, detail=None):
        self.db.execute("INSERT INTO events(task_id,at,actor,kind,detail) VALUES(?,?,?,?,?)",
                        (task_id, self.clock(), actor, kind, detail))

    def _task(self, task_id):
        row = self._one("SELECT * FROM tasks WHERE id=?", task_id)
        if row is None:
            raise RoutingError(f"no task {task_id}")
        return row

    def _attempt(self, attempt_id):
        return self._one("SELECT * FROM attempts WHERE id=?", attempt_id)

    def _set(self, task_id, **fields):
        """Update a task and advance its revision."""
        # While held, routine transitions must not hide that the lead owes a decision.
        if ("next_action" in fields and "hold" not in fields
                and fields.get("state") not in TERMINAL and self._task(task_id)["hold"]):
            fields["next_action"] = "lead: reconcile late report"
        cols = ",".join(f"{k}=?" for k in fields)
        self.db.execute(f"UPDATE tasks SET {cols}, revision=revision+1 WHERE id=?",
                        (*fields.values(), task_id))

    def _agent(self, name):
        row = self._one("SELECT * FROM agents WHERE name=?", name)
        if row is None:
            raise RoutingError(f"no agent {name}")
        return row

    def _lead(self, role):
        """The enrolled agent matching the trusted binding, or BindingUnavailable."""
        return self._bound(role)[0]

    def _bound(self, role):
        """(lead row, token digest) from a single read of the binding."""
        name, digest = self.bindings.binding(role)
        row = self._one(
            "SELECT a.* FROM agents a JOIN credentials c ON c.name=a.name AND "
            "c.generation=a.generation WHERE a.name=? AND a.role=? AND c.token_hash=?",
            name, role, digest)
        if row is None:
            raise BindingUnavailable(f"the bound lead for {role} is not enrolled")
        return row, digest

    def _available_lead(self, role):
        try:
            return self._lead(role)
        except BindingUnavailable:
            return None

    def _identify(self, token):
        """Return (agent row, credential generation). Stale is the caller's call."""
        cred = self._one("SELECT * FROM credentials WHERE token_hash=?", token_hash(token))
        if cred is None:
            raise IdentityError("unknown credential")
        return self._agent(cred["name"]), cred["generation"]

    def _verify(self, token):
        agent, generation = self._identify(token)
        if generation != agent["generation"]:
            raise IdentityError(f"stale identity for {agent['name']}")
        return agent

    def _as_lead(self, token, task_id, revision=None):
        agent, task = self._verify(token), self._task(task_id)
        lead, digest = self._bound(task["role"])
        if agent["name"] != lead["name"] or token_hash(token) != digest:
            raise IdentityError(f"only the {task['role']} lead may do this")
        if revision is not None and task["revision"] != revision:
            raise Conflict(f"revision {revision} is stale; task is at {task['revision']}")
        return agent, task

    @staticmethod
    def _open(task):
        if task["state"] in TERMINAL:
            raise Conflict(f"task is {task['state']}")

    def _future(self, deadline):
        if not deadline > self.clock():
            raise RoutingError("deadline must be in the future")
        return deadline

    def _open_send(self, task_id):
        return self._one("SELECT * FROM attempts WHERE task_id=? AND send_open=1", task_id)

    def _close_send(self, attempt_id):
        self.db.execute("UPDATE attempts SET send_open=0 WHERE id=?", (attempt_id,))

    def _release_peer(self, attempt_id):
        """Undo a claim's busy mark, unless the peer has spoken since."""
        self.db.execute("UPDATE agents SET status='idle', reserved_by=NULL WHERE reserved_by=?",
                        (attempt_id,))

    # ---- agents -----------------------------------------------------------

    def _enroll(self, name, role, token):
        old = self._one("SELECT * FROM agents WHERE name=?", name)
        if old is not None and old["role"] != role:
            raise Conflict("an agent cannot change role")
        generation = old["generation"] + 1 if old else 1
        self.db.execute("INSERT OR REPLACE INTO agents VALUES(?,?,?,'offline',NULL)",
                        (name, role, generation))
        self.db.execute("INSERT OR REPLACE INTO credentials VALUES(?,?,?)",
                        (token_hash(token), name, generation))
        self._log(None, name, "enroll", f"g{generation}")

    def register(self, name, role):
        """Register an ordinary agent. A name bound as a lead is refused."""
        _text(name, "name"), _text(role, "role")
        token = secrets.token_urlsafe(24)
        with self._tx():
            if self.bindings.is_lead_name(name):
                raise Denied("that name is a bound lead; only enroll-lead can enroll it")
            self._enroll(name, role, token)
        return token

    def enroll_lead(self, token, role):
        """Enroll the lead the trusted binding names, proven by the bound token."""
        with self._tx():
            name, digest = self.bindings.binding(role)
            if token_hash(token) != digest:
                raise IdentityError("token does not match the role binding")
            if self._available_lead(role) is None:
                self._enroll(name, role, token)

    def set_status(self, token, status):
        with self._tx():
            agent = self._verify(token)
            self.db.execute("UPDATE agents SET status=?, reserved_by=NULL WHERE name=?",
                            (status, agent["name"]))

    def withdraw_idle(self, token):
        """Stop claiming on an idle signal the host no longer vouches for.

        Only 'idle' becomes 'busy'. 'offline' stays, and nothing reads as abandoned.
        """
        with self._tx():
            agent = self._verify(token)
            self.db.execute("UPDATE agents SET status='busy', reserved_by=NULL "
                            "WHERE name=? AND status='idle'", (agent["name"],))

    # ---- intake and lead decisions ----------------------------------------

    def submit(self, token, *, role, origin, payload, dedupe_key, deadline, assignee=None):
        """Park a request. Authorization is always 'pending', whatever the payload says."""
        for value, name in ((origin, "origin"), (payload, "payload"), (dedupe_key, "dedupe_key")):
            _text(value, name)
        with self._tx():
            sender = self._verify(token)
            old = self._one("SELECT * FROM tasks WHERE sender=? AND dedupe_key=?",
                            sender["name"], dedupe_key)
            if old is not None:
                if (old["role"], old["origin"], old["payload"]) != (role, origin, payload):
                    raise Conflict("dedupe key reused with a different request")
                return old["id"]
            lead = self._lead(role)
            if assignee is not None and self._agent(assignee)["role"] != role:
                raise RoutingError("assignee is not in the receiving role")
            self._future(deadline)
            task_id = self.db.execute(
                "INSERT INTO tasks(dedupe_key,origin,payload,sender,sender_generation,role,"
                "owner,owner_generation,assignee,state,next_action,deadline,ack_by) "
                "VALUES(?,?,?,?,?,?,?,?,?,'parked',?,?,?)",
                (dedupe_key, origin, payload, sender["name"], sender["generation"], role,
                 lead["name"], lead["generation"], assignee,
                 "lead: authorize or deny", deadline, self.clock() + self.ack_timeout),
            ).lastrowid
            self._log(task_id, sender["name"], "submit")
        return task_id

    def authorize(self, token, task_id, revision, note):
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            self._open(task)
            if task["authorization"] != "pending":
                raise Conflict("already decided")
            self._set(task_id, authorization="granted", ack_by=None,
                      next_action="dispatch when assignee is idle" if task["assignee"]
                      else "lead: assign")
            self._close_escalations(task_id, "lead decided", "missed_ack")
            self._log(task_id, lead["name"], "authorize", _text(note, "note"))

    def deny(self, token, task_id, revision, reason):
        """Terminal. Also used to revoke authorization mid-flight."""
        self._end(token, task_id, revision, "denied", reason, authorization="denied")

    def cancel(self, token, task_id, revision, reason):
        self._end(token, task_id, revision, "cancelled", reason)

    def _end(self, token, task_id, revision, state, reason, **extra):
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            self._open(task)
            if task["state"] == "claimed":
                self._attempt_end(task["attempt_id"], "not_delivered", state)
                self._release_peer(task["attempt_id"])
            self._set(task_id, state=state, claim_token=None, ack_by=None, lease_until=None,
                      next_action="none: closed", **extra)
            self._close_escalations(task_id, state)
            self._log(task_id, lead["name"], state, _text(reason, "reason"))

    def assign(self, token, task_id, revision, assignee, note="assigned"):
        """Offer (or transfer) the task. The owner does not change until assignee acks."""
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            if task["state"] not in ("parked", "acked", "blocked", "undeliverable"):
                raise Conflict(f"cannot assign while {task['state']}; reconcile delivery first")
            if self._agent(assignee)["role"] != task["role"]:
                raise RoutingError("assignee is not in the receiving role")
            pending = task["authorization"] == "pending"
            self._set(task_id, assignee=assignee, state="parked", ack_state="none", failures=0,
                      claim_token=None, lease_until=None,
                      ack_by=task["ack_by"] if pending else None,
                      next_action="lead: authorize or deny" if pending
                      else "dispatch when assignee is idle")
            # Close only what this answers. An owed authorization is not answered by it.
            self._close_escalations(task_id, "reassigned", "rejected", "undeliverable",
                                    "abandoned_ownership", "permission_blocked",
                                    *(() if pending else ("missed_ack",)))
            self._log(task_id, lead["name"], "assign", f"{assignee}: {_text(note, 'note')}")

    def unblock(self, token, task_id, revision, note, deadline):
        """Record the lead's decision on a permission block. Grants and sends nothing."""
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            if task["state"] != "blocked":
                raise Conflict("task is not blocked")
            if task["hold"]:
                raise Conflict("resolve the held report first")
            if (task["authorization"] != "granted"
                    or self._agent(task["owner"])["generation"] != task["owner_generation"]):
                raise Conflict("the owner was replaced or lacks authority; reassign")
            self._set(task_id, state="acked", epoch=task["epoch"] + 1,
                      deadline=self._future(deadline), lease_until=self.clock() + self.owner_lease,
                      next_action="owner: continue under the lead's decision")
            self._close_escalations(task_id, "unblocked", "permission_blocked", "missed_deadline")
            self._log(task_id, lead["name"], "unblock", _text(note, "note"))

    def sender_stopped(self, token, task_id, revision, evidence):
        """Lead attests that an unfinished transport operation can no longer deliver."""
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            sending = self._open_send(task_id)
            if sending is None:
                raise Conflict("no unfinished send")
            if task["state"] == "sending":
                raise Conflict("the send is still within its lease")
            self._close_send(sending["id"])
            if task["state"] != "uncertain":  # uncertainty itself still needs reconcile
                self._close_escalations(task_id, "sender stopped", "delivery_uncertain")
            self._log(task_id, lead["name"], "sender_stopped", _text(evidence, "evidence"))

    def reconcile(self, token, task_id, revision, delivered, evidence):
        """Lead states what really happened to an uncertain or unacknowledged delivery."""
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            if task["state"] not in ("uncertain", "delivered"):
                raise Conflict("nothing to reconcile")
            if not delivered and self._open_send(task_id) is not None:
                raise Conflict("the send may still complete; confirm the sender stopped first")
            self._close_send(task["attempt_id"])
            self._attempt_end(task["attempt_id"],
                              "reconciled_delivered" if delivered else "reconciled_not_delivered")
            if delivered:
                self._set(task_id, state="delivered", ack_state="awaiting",
                          ack_by=self.clock() + self.ack_timeout,
                          next_action="assignee: acknowledge")
            else:
                self._set(task_id, state="parked", ack_state="none", ack_by=None,
                          claim_token=None, next_action="dispatch when assignee is idle")
            self._close_escalations(task_id, "reconciled", "delivery_uncertain", "missed_ack")
            self._log(task_id, lead["name"], "reconcile", _text(evidence, "evidence"))

    def remind(self, token, task_id, message):
        """A reminder is only a history entry. It changes no state."""
        with self._tx():
            agent = self._verify(token)
            self._task(task_id)
            self._log(task_id, agent["name"], "reminder", message)

    # ---- owner and assignee -----------------------------------------------

    def renew(self, token, task_id, attempt_id):
        """Owner heartbeat. Never moves the deadline or changes authorization."""
        with self._tx():
            agent, task = self._verify(token), self._task(task_id)
            if (task["state"] not in ("acked", "blocked") or task["owner"] != agent["name"]
                    or task["owner_generation"] != agent["generation"]
                    or task["assignee"] != agent["name"]
                    or task["authorization"] != "granted"
                    or task["attempt_id"] != attempt_id):
                raise Conflict("not the current owner of an active attempt")
            if task["hold"]:
                raise Conflict("the task is held for the lead")
            if task["lease_until"] <= self.clock():
                raise Conflict("the owner lease expired")
            self._lead(task["role"])
            self.db.execute("UPDATE tasks SET lease_until=? WHERE id=?",
                            (self.clock() + self.owner_lease, task_id))
            self._log(task_id, agent["name"], "renew")

    def report(self, token, task_id, attempt_id, kind, evidence, report_key=None, *,
               expected_revision=None):
        """Record an ack/complete/blocked/reject report and return its disposition.

        Reports that cannot be applied are kept, never dropped. An exact retry is answered
        before `expected_revision` is checked; a stale revision raises Conflict and writes
        nothing.
        """
        if self.supervised and expected_revision is None:
            raise RoutingError("expected_revision is required in supervised mode")
        if kind not in ("ack", "complete", "blocked", "reject"):
            raise RoutingError("unknown report kind")
        _text(evidence, "evidence")
        if report_key and report_key.startswith("delivery:"):
            raise RoutingError("report keys starting 'delivery:' are reserved")
        checked = None
        if kind == "complete" and self.verifier is not None:
            checked = self._check_evidence(token, task_id, attempt_id, kind, evidence, report_key,
                                           expected_revision)
        with self._tx():
            agent, generation, task, attempt, key, seen = self._report_context(
                token, task_id, attempt_id, kind, evidence, report_key)
            name = agent["name"]
            if seen is not None:
                if (seen["kind"], seen["evidence"], seen["attempt_id"]) != (kind, evidence, attempt_id):
                    raise Conflict("report key reused with different content")
                if self.supervised and seen["disposition"] not in ("applied", "accepted"):
                    return seen["disposition"]  # a retry of a refusal is not a success
                return "duplicate"
            if expected_revision is not None and task["revision"] != expected_revision:
                raise Conflict(f"revision {expected_revision} is stale; "
                               f"task is at {task['revision']}")
            if attempt["send_lease"] is None:  # never entered sending: authorizes nothing
                self._record(task_id, attempt_id, name, generation, kind, evidence, key, "unsent")
                self._log(task_id, name, f"report:{kind}", "unsent")
                return "unsent"

            current = (generation == agent["generation"]
                       and task["state"] not in TERMINAL
                       and task["authorization"] == "granted"
                       and task["attempt_id"] == attempt_id
                       and attempt["recipient_generation"] == generation
                       and name in (task["owner"], task["assignee"]))
            lapsed = task["state"] in ("acked", "blocked") and task["lease_until"] <= self.clock()

            def verified():
                if kind != "complete":
                    return True
                if self.verifier is None:
                    if self.supervised:
                        raise RoutingError("supervised completion requires a verifier")
                    return True
                if checked is None or checked[0] != self._fence(task, agent):
                    raise Conflict("state changed during evidence verification; report again")
                if checked[2] is not None:
                    raise RoutingError("evidence could not be verified") from checked[2]
                return checked[1] is True

            disposition = (self._apply(task, agent, attempt_id, kind, evidence, verified)
                           if current and not lapsed else None)
            holds = False
            if disposition is None:
                disposition = "stale_identity" if generation != agent["generation"] else "late"
                if current and task["hold"] and kind in ("ack", "reject"):
                    disposition = "held"
                # A repeat completion of a completed task needs no decision.
                if kind in ("complete", "blocked") and task["state"] != "completed":
                    if task["state"] not in TERMINAL:
                        holds = True
                        self._set(task_id, hold=1, next_action="lead: reconcile late report")
                    self._escalate(task_id, "late_report", f"{name}:{generation}:{key}")
            self._record(task_id, attempt_id, name, generation, kind, evidence, key, disposition,
                         holds)
            self._log(task_id, name, f"report:{kind}", disposition)
        return disposition

    def _report_context(self, token, task_id, attempt_id, kind, evidence, report_key):
        """What a report is judged against. Call inside a transaction."""
        agent, generation = self._identify(token)
        task = self._task(task_id)
        attempt = self._attempt(attempt_id)
        if (attempt is None or attempt["task_id"] != task_id
                or attempt["recipient"] != agent["name"]):
            raise IdentityError("that attempt was not sent to you")
        key = report_key or token_hash(json.dumps([attempt_id, kind, evidence, task["epoch"]]))
        seen = self._one("SELECT * FROM reports WHERE task_id=? AND agent=? AND "
                         "generation=? AND report_key=?", task_id, agent["name"], generation, key)
        return agent, generation, task, attempt, key, seen

    def _fence(self, task, agent):
        """Changes if the task, the reporting process or the lead binding does."""
        try:
            binding = tuple(self.bindings.binding(task["role"]))
        except BindingUnavailable:
            binding = None
        return task["revision"], agent["generation"], binding

    def _check_evidence(self, token, task_id, attempt_id, kind, evidence, report_key,
                        expected_revision):
        """Run the verifier with no transaction held. Returns (fence, verdict, error)."""
        with self._tx():
            agent, generation, task, _, _, seen = self._report_context(
                token, task_id, attempt_id, kind, evidence, report_key)
            if (seen is not None or generation != agent["generation"]
                    or expected_revision not in (None, task["revision"])):
                return None  # none of these can be applied
            fence = self._fence(task, agent)
            context = {"task": task_id, "attempt": attempt_id, "agent": agent["name"],
                       "generation": generation, "revision": task["revision"],
                       "payload": task["payload"]}
        try:
            return fence, self.verifier(context, evidence), None
        except Exception as exc:  # matters only if the report would otherwise apply
            return fence, None, exc

    def _record(self, task_id, attempt_id, agent, generation, kind, evidence, key, disposition,
                holds=False):
        # A plain INSERT: a duplicate rolls back whatever this transaction changed.
        self.db.execute(
            "INSERT INTO reports(task_id,attempt_id,agent,generation,kind,evidence,"
            "report_key,disposition,received,holds) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (task_id, attempt_id, agent, generation, kind, evidence, key, disposition,
             self.clock(), int(holds)))

    def _apply(self, task, agent, attempt_id, kind, evidence, verified):
        """Apply a current report. Returns None if the state does not allow it.

        Nothing moves without an available lead binding (BindingUnavailable, nothing written).
        """
        task_id, state, name = task["id"], task["state"], agent["name"]
        # 'parked' is reachable with a current attempt after a failed or reconciled send;
        # a report then proves it did arrive, so accept it rather than send again.
        in_flight = state in ("sending", "delivered", "uncertain", "parked", "undeliverable")
        if self.supervised:
            # A parked task may have been reassigned, even to the same name. Only a new
            # dispatch revives it, and only its acknowledged assignee can close it.
            in_flight = state in ("sending", "delivered", "uncertain")
            if kind == "complete" and not (
                    state == "acked" and name == task["assignee"] == task["owner"]
                    and task["owner_generation"] == agent["generation"]):
                return None
        # A held task changes only by an explicit lead decision.
        if task["hold"]:
            return None
        # A completion while a permission block is undecided goes to the lead, not through.
        if state == "claimed" or (state == "blocked" and kind == "complete"):
            return None
        # Only the current assignee may move the task, except that finished work counts.
        # This stops a previous owner from undoing a pending transfer.
        if kind != "complete" and name != task["assignee"]:
            return None
        allowed = {"ack": in_flight, "complete": True,
                   "blocked": in_flight or state == "acked",
                   "reject": in_flight or state in ("acked", "blocked")}
        if not allowed[kind]:
            return None
        self._lead(task["role"])
        if not verified():
            return "unverified"
        taken = {"owner": name, "owner_generation": agent["generation"], "assignee": name,
                 "ack_state": "acknowledged", "ack_by": None, "claim_token": None,
                 "lease_until": self.clock() + self.owner_lease}
        if kind == "ack":
            self._set(task_id, state="acked", next_action="owner: complete with evidence", **taken)
        elif kind == "complete":
            self._set(task_id, state="completed", evidence=evidence,
                      next_action="none: closed", **{**taken, "lease_until": None})
        elif kind == "blocked":
            self._set(task_id, state="blocked", next_action="lead: decide on blocked permission",
                      **taken)
        elif in_flight:  # reject
            self._set(task_id, state="parked", assignee=None, ack_state="rejected",
                      claim_token=None, ack_by=None, next_action="lead: reassign or deny")
        else:
            # Ownership stays until someone else acknowledges it.
            self._set(task_id, next_action="lead: transfer or cancel")
        self._attempt_end(attempt_id, {"reject": "rejected"}.get(kind, "delivered"))
        self._close_escalations(task_id, f"report:{kind}", "delivery_uncertain", "missed_ack",
                                "undeliverable")
        if kind == "complete":
            self._close_escalations(task_id, "completed")
        elif kind == "blocked":
            self._escalate(task_id, "permission_blocked", f"{attempt_id}:{task['epoch']}")
        elif kind == "reject":
            self._escalate(task_id, "rejected", str(attempt_id))
        return "applied"

    def resolve_report(self, token, task_id, revision, report_id, accept, note):
        """Lead accepts a preserved completion as the result, or dismisses it."""
        with self._tx():
            lead, task = self._as_lead(token, task_id, revision)
            self._open(task)
            report = self._one("SELECT * FROM reports WHERE id=? AND task_id=? AND "
                               "disposition IN ('late','stale_identity')", report_id, task_id)
            if report is None:
                raise Conflict("no unresolved report with that id")
            _text(note, "note")
            if accept and self.supervised:
                raise Denied("supervised mode cannot accept unverified evidence; dismiss it")
            self.db.execute("UPDATE reports SET disposition=? WHERE id=?",
                            ("accepted" if accept else "dismissed", report_id))
            if accept:
                if report["kind"] != "complete" or task["authorization"] != "granted":
                    raise Denied("only a completion of authorized work can be accepted")
                if task["state"] == "claimed":
                    self._release_peer(task["attempt_id"])
                self._set(task_id, state="completed", evidence=report["evidence"], hold=0,
                          claim_token=None, ack_by=None, lease_until=None,
                          next_action="none: closed")
                self._close_escalations(task_id, "completed")
            elif task["hold"] and self._one(
                    "SELECT 1 FROM reports WHERE task_id=? AND holds=1 AND "
                    "disposition IN ('late','stale_identity')", task_id) is None:
                self._set(task_id, hold=0, epoch=task["epoch"] + 1,
                          next_action="lead: confirm next step")
                self._close_escalations(task_id, "dismissed", "late_report")
            self._log(task_id, lead["name"], "resolve_report", note)

    # ---- escalation -------------------------------------------------------

    def _escalate(self, task_id, reason, episode):
        """Durable and deduplicated: once per episode, one open per reason."""
        added = self.db.execute(
            "INSERT OR IGNORE INTO escalations(task_id,reason,episode,created) VALUES(?,?,?,?)",
            (task_id, reason, episode, self.clock())).rowcount
        if added:
            self._log(task_id, "router", "escalate", reason)
            self._sync(task_id)

    def _close_escalations(self, task_id, resolution, *reasons):
        sql = ("UPDATE escalations SET status='closed', resolved_at=?, resolution=?, "
               "claim_token=NULL WHERE task_id=? AND resolved_at IS NULL")
        if reasons:
            sql += f" AND reason IN ({','.join('?' * len(reasons))})"
        self.db.execute(sql, (self.clock(), resolution, task_id, *reasons))
        self._sync(task_id)

    def _sync(self, task_id):
        states = {r["status"] for r in self._all(
            "SELECT status FROM escalations WHERE task_id=? AND resolved_at IS NULL", task_id)}
        state = ("none" if not states else
                 "incident" if states & {"uncertain", "failed"} else
                 "pending" if states & {"pending", "sending"} else "notified")
        self.db.execute("UPDATE tasks SET escalation_state=? WHERE id=?", (state, task_id))

    def ack_escalation(self, token, escalation_id, next_action, deadline):
        """Lead takes it, and must say what happens next and by when.

        An escalation that is owed a decision stays open until the decision is made.
        """
        with self._tx():
            row = self._one("SELECT * FROM escalations WHERE id=? AND resolved_at IS NULL",
                            escalation_id)
            if row is None:
                raise Conflict("no open escalation with that id")
            lead, task = self._as_lead(token, row["task_id"])
            owed = task["state"] not in TERMINAL and (
                (row["reason"] == "late_report" and task["hold"])
                or (row["reason"] == "permission_blocked" and task["state"] == "blocked")
                or (row["reason"] == "missed_ack" and task["authorization"] == "pending"))
            if owed:
                self.db.execute("UPDATE escalations SET status='delivered', delivered_at=?, "
                                "claim_token=NULL WHERE id=?", (self.clock(), escalation_id))
            else:
                self.db.execute("UPDATE escalations SET status='closed', resolved_at=?, "
                                "resolution=?, claim_token=NULL WHERE id=?",
                                (self.clock(), f"acknowledged by {lead['name']}", escalation_id))
            if task["state"] not in TERMINAL:
                self._set(task["id"], next_action=_text(next_action, "next_action"),
                          deadline=self._future(deadline))
            self._sync(task["id"])
            self._log(task["id"], lead["name"], "ack_escalation", next_action)

    def incidents(self):
        """Open escalations the lead has not demonstrably received and acted on."""
        now, out = self.clock(), []
        for e in self._all("SELECT e.*, t.role, t.next_action, t.state FROM escalations e "
                           "JOIN tasks t ON t.id=e.task_id WHERE e.resolved_at IS NULL ORDER BY e.id"):
            lead = self._available_lead(e["role"])
            if lead is None:
                why = "lead binding unavailable"
            elif e["status"] == "delivered":
                if now < e["delivered_at"] + self.escalation_ack_timeout:
                    continue
                why = "lead has not acknowledged"
            elif e["status"] == "uncertain":
                why = "notification may or may not have arrived"
            elif e["status"] == "failed":
                why = "notification retries exhausted"
            elif lead["status"] != "idle":
                why = f"lead is {lead['status']}"
            else:
                why = "notification not yet sent"
            name = lead["name"] if lead else None
            out.append({"escalation": e["id"], "task": e["task_id"], "reason": e["reason"],
                        "lead": name, "why": why, "task_state": e["state"],
                        "do": (f"{name}: ack-escalation {e['id']}" if name else
                               f"operator: restore the {e['role']} lead binding and enrollment")
                        + f" (task next action: {e['next_action']})"})
        return out

    def sweep(self):
        """Expire claims and raise escalations for everything overdue."""
        with self._tx():
            now = self.clock()
            for t in self._all("SELECT * FROM tasks WHERE state IN ('claimed','sending') "
                               "AND lease_until<=?", now):
                if t["state"] == "claimed":  # the transport was never called
                    self._abort_claim(t, "claim expired before send")
                else:
                    self._uncertain(t, "dispatcher silent during send")
            for t in self._all("SELECT t.id, a.id AS attempt FROM tasks t JOIN attempts a ON "
                               "a.task_id=t.id WHERE a.send_open=1 AND a.send_lease<=? AND "
                               "t.state='parked'", now):
                self._set(t["id"], next_action="lead: confirm the earlier sender stopped")
                self._escalate(t["id"], "delivery_uncertain", f"open:{t['attempt']}")
            self.db.execute("UPDATE escalations SET status='uncertain', claim_token=NULL "
                            "WHERE status='sending' AND lease_until<=?", (now,))
            marks = ",".join("?" * len(TERMINAL))
            for t in self._all(f"SELECT * FROM tasks WHERE state NOT IN ({marks})", *TERMINAL):
                if now >= t["deadline"]:
                    self._escalate(t["id"], "missed_deadline", str(t["deadline"]))
                if t["ack_by"] is not None and now >= t["ack_by"]:
                    self._escalate(t["id"], "missed_ack", f"{t['attempt_id']}:{t['ack_by']}")
                if t["state"] in ("acked", "blocked"):
                    owner = self._agent(t["owner"])
                    if (owner["generation"] != t["owner_generation"]
                            or owner["status"] == "offline" or now >= t["lease_until"]):
                        self._escalate(t["id"], "abandoned_ownership",
                                       f"{t['owner']}:{t['owner_generation']}:{t['lease_until']}")
            for e in self._all("SELECT DISTINCT task_id FROM escalations WHERE resolved_at IS NULL"):
                self._sync(e["task_id"])

    # ---- dispatch ---------------------------------------------------------

    def _attempt_end(self, attempt_id, outcome, detail=None):
        self.db.execute("UPDATE attempts SET outcome=?, detail=COALESCE(?,detail), ended=? "
                        "WHERE id=?", (outcome, detail, self.clock(), attempt_id))

    def _abort_claim(self, task, detail):
        """Return a task whose current attempt is known to have delivered nothing."""
        self._attempt_end(task["attempt_id"], "not_delivered", detail)
        self._set(task["id"], state="parked", claim_token=None, lease_until=None,
                  next_action="dispatch when assignee is idle")
        self._release_peer(task["attempt_id"])

    def _uncertain(self, task, detail):
        self._attempt_end(task["attempt_id"], "uncertain", detail)
        self._set(task["id"], state="uncertain", claim_token=None, lease_until=None,
                  next_action="lead: reconcile delivery; do not resend blindly")
        self._escalate(task["id"], "delivery_uncertain", str(task["attempt_id"]))

    def _still_valid(self, task, attempt):
        """Is delivering this attempt still what the router has decided?"""
        peer = self._agent(attempt["recipient"])
        return (task["attempt_id"] == attempt["id"]
                and task["revision"] == attempt["revision"]
                and task["authorization"] == "granted" and not task["hold"]
                and task["assignee"] == attempt["recipient"]
                and peer["generation"] == attempt["recipient_generation"]
                and self._available_lead(task["role"]) is not None)

    def claim(self, task_id):
        """Atomically reserve a dispatchable task and its idle assignee, or return None."""
        with self._tx():
            t = self._task(task_id)
            if (t["state"] != "parked" or t["authorization"] != "granted" or t["hold"]
                    or t["assignee"] is None or self._open_send(task_id) is not None
                    or self._available_lead(t["role"]) is None):
                return None
            peer = self._agent(t["assignee"])
            if peer["status"] != "idle":
                return None
            token = secrets.token_hex(12)
            attempt = self.db.execute(
                "INSERT INTO attempts(task_id,recipient,recipient_generation,outcome,started) "
                "VALUES(?,?,?,'claimed',?)",
                (task_id, peer["name"], peer["generation"], self.clock())).lastrowid
            self._set(task_id, state="claimed", claim_token=token, attempt_id=attempt,
                      lease_until=self.clock() + self.claim_lease,
                      next_action="dispatcher: send")
            self.db.execute("UPDATE attempts SET revision=? WHERE id=?",
                            (self._task(task_id)["revision"], attempt))
            # One idle signal admits one assignment.
            self.db.execute("UPDATE agents SET status='busy', reserved_by=? WHERE name=?",
                            (attempt, peer["name"]))
        return token

    def renew_claim(self, task_id, claim_token):
        with self._tx():
            t = self._task(task_id)
            if (t["state"] not in ("claimed", "sending") or t["claim_token"] != claim_token
                    or t["lease_until"] <= self.clock()
                    or not self._still_valid(t, self._attempt(t["attempt_id"]))):
                raise Conflict("claim lost")
            self.db.execute("UPDATE tasks SET lease_until=? WHERE id=?",
                            (self.clock() + self.claim_lease, task_id))

    def send(self, task_id, claim_token, transport):
        with self._tx():
            t = self._task(task_id)
            if (t["state"] != "claimed" or t["claim_token"] != claim_token
                    or t["lease_until"] <= self.clock()):
                raise Conflict("claim lost")
            a = self._attempt(t["attempt_id"])
            attempt, recipient = a["id"], a["recipient"]
            valid = self._still_valid(t, a)
            if not valid:
                self._abort_claim(t, "no longer valid at send")
            else:
                self._set(task_id, state="sending", next_action="dispatcher: confirm delivery")
                self.db.execute(
                    "UPDATE attempts SET outcome='sending', send_open=1, send_lease=?, "
                    "revision=? WHERE id=?",
                    (t["lease_until"], self._task(task_id)["revision"], attempt))
                envelope = {"type": "assignment", "message_key": f"assign:{attempt}",
                            "task": task_id, "attempt": attempt, "role": t["role"],
                            "origin": t["origin"], "sender": t["sender"],
                            "payload": t["payload"], "deadline": t["deadline"],
                            "recipient_generation": a["recipient_generation"]}
        if not valid:
            raise Conflict("the claim is no longer valid; nothing was sent")

        outcome, detail = "delivered", None
        try:
            transport.send(recipient, envelope)
        except Fenced as exc:
            outcome, detail = "fenced", str(exc)
        except NotDelivered as exc:
            outcome, detail = "not_delivered", str(exc)
        except Exception as exc:
            outcome, detail = "uncertain", f"{type(exc).__name__}: {exc}"
        self._finish_send(task_id, attempt, claim_token, outcome, detail)
        return outcome

    def _finish_send(self, task_id, attempt, claim_token, outcome, detail):
        with self._tx():
            t, a = self._task(task_id), self._attempt(attempt)
            if outcome != "uncertain":  # an error or timeout may still complete later
                self._close_send(attempt)
            current = t["attempt_id"] == attempt
            # A report or lead decision may have moved the task meanwhile.
            mine = current and t["state"] == "sending" and t["claim_token"] == claim_token
            late = current and t["state"] == "uncertain"
            if not (mine or late):
                self._log(task_id, "router", "send_result_ignored", outcome)
                if outcome == "delivered" and a["outcome"] == "reconciled_not_delivered":
                    # The attestation was wrong. Stop and ask rather than send again.
                    self._record(task_id, attempt, a["recipient"], a["recipient_generation"],
                                 "delivery", "transport confirmed after reconciliation",
                                 f"delivery:{attempt}", "late", t["state"] not in TERMINAL)
                    if t["state"] not in TERMINAL:
                        self._set(task_id, hold=1, next_action="lead: reconcile late report")
                    self._escalate(task_id, "late_report", f"delivery:{attempt}")
            elif outcome == "delivered":
                self._attempt_end(attempt, "delivered")
                self.db.execute("UPDATE agents SET reserved_by=NULL WHERE reserved_by=?",
                                (attempt,))
                self._set(task_id, state="delivered", ack_state="awaiting", claim_token=None,
                          lease_until=None, ack_by=self.clock() + self.ack_timeout,
                          next_action="assignee: acknowledge")
                self._close_escalations(task_id, "delivery confirmed", "delivery_uncertain")
            elif outcome == "fenced":
                self._abort_claim(t, detail)
                self._close_escalations(task_id, "known undelivered", "delivery_uncertain")
            elif outcome == "not_delivered":
                self._attempt_end(attempt, outcome, detail)
                self.db.execute("UPDATE agents SET reserved_by=NULL WHERE reserved_by=?",
                                (attempt,))
                failures = t["failures"] + 1
                spent = failures >= self.max_attempts
                self._set(task_id, state="undeliverable" if spent else "parked",
                          failures=failures, claim_token=None, lease_until=None,
                          next_action="lead: reassign, retries exhausted" if spent
                          else "retry when assignee is next idle")
                self._close_escalations(task_id, "known undelivered", "delivery_uncertain")
                if spent:
                    self._escalate(task_id, "undeliverable", str(attempt))
            else:
                self._uncertain(t, detail)

    def notify(self, transport):
        """Send pending escalations to leads that are idle. Retain the rest."""
        for row in self._all("SELECT id FROM escalations WHERE resolved_at IS NULL "
                             "AND status='pending' ORDER BY id"):
            token = secrets.token_hex(12)
            with self._tx():
                e = self._one("SELECT e.*, t.role, t.next_action FROM escalations e JOIN tasks t "
                              "ON t.id=e.task_id WHERE e.id=? AND e.status='pending' "
                              "AND e.resolved_at IS NULL", row["id"])
                if e is None:
                    continue
                lead = self._available_lead(e["role"])
                if lead is None or lead["status"] != "idle":
                    continue
                self.db.execute("UPDATE escalations SET status='sending', claim_token=?, "
                                "lease_until=? WHERE id=?",
                                (token, self.clock() + self.claim_lease, e["id"]))
            envelope = {"type": "escalation", "escalation": e["id"], "task": e["task_id"],
                        "reason": e["reason"], "next_action": e["next_action"],
                        "recipient_generation": lead["generation"],
                        "message_key": f"escalation:{e['id']}:{lead['name']}:"
                                       f"{lead['generation']}:{e['failures']}"}
            status, failures = "delivered", e["failures"]
            try:
                transport.send(lead["name"], envelope)
            except Fenced:
                status = "pending"
            except NotDelivered:
                failures += 1
                status = "failed" if failures >= self.max_attempts else "pending"
            except Exception:
                status = "uncertain"
            with self._tx():
                done = self.db.execute(
                    "UPDATE escalations SET status=?, failures=?, delivered_at=?, claim_token=NULL "
                    "WHERE id=? AND claim_token=?",
                    (status, failures, self.clock() if status == "delivered" else None,
                     e["id"], token)).rowcount
                if done and failures > e["failures"]:
                    # Wait for the lead's next idle signal before retrying.
                    # A newer status, so any reservation on this agent lapses.
                    self.db.execute("UPDATE agents SET status='busy', reserved_by=NULL "
                                    "WHERE name=?", (lead["name"],))
                self._sync(e["task_id"])

    def tick(self, transport):
        """One pass: recover and escalate, dispatch what is ready, notify leads."""
        self.sweep()
        for row in self._all("SELECT id FROM tasks WHERE state='parked' ORDER BY deadline, id"):
            token = self.claim(row["id"])
            if token:
                try:
                    self.send(row["id"], token, transport)
                except Conflict:
                    pass  # the lead or lease expiry took it back before anything was sent
        self.sweep()
        self.notify(transport)

    # ---- reads ------------------------------------------------------------

    def show(self, task_id):
        out = dict(self._task(task_id))
        out.pop("claim_token")
        for table in ("attempts", "reports", "escalations", "events"):
            out[table] = [dict(r) for r in self._all(
                f"SELECT * FROM {table} WHERE task_id=? ORDER BY id", task_id)]
            for r in out[table]:
                r.pop("claim_token", None)
        return out

    def list_tasks(self):
        return [dict(r) for r in self._all(
            "SELECT id,role,owner,assignee,state,authorization,ack_state,next_action,deadline,"
            "escalation_state,revision FROM tasks ORDER BY id")]

    def inbox(self, token):
        """Messages for this exact identity generation. Revoked assignments are withheld."""
        out = []
        with self._tx():  # no rotation between verifying and reading
            agent = self._verify(token)
            for r in self._all("SELECT envelope FROM inbox WHERE recipient=? AND "
                               "recipient_generation=? ORDER BY id",
                               agent["name"], agent["generation"]):
                message = json.loads(r["envelope"])
                if message["type"] == "assignment":
                    task = self._task(message["task"])
                    if (task["attempt_id"] != message["attempt"]
                            or task["authorization"] != "granted" or task["state"] in TERMINAL
                            or task["assignee"] != agent["name"]):
                        continue
                out.append(message)
        return out


class LocalInbox:
    """CLI transport: delivery is a committed row the recipient reads with 'inbox'."""

    def __init__(self, router):
        self.router = router

    def send(self, recipient, envelope):
        r = self.router
        with r._tx():  # the checks and the insert commit together
            if envelope["type"] == "assignment":
                attempt = r._attempt(envelope["attempt"])
                task = r._task(envelope["task"])
                valid = (attempt["send_open"] and attempt["recipient"] == recipient
                         and envelope["recipient_generation"] == attempt["recipient_generation"]
                         and task["state"] == "sending" and task["lease_until"] > r.clock()
                         and r._still_valid(task, attempt))
            else:
                row = r._one("SELECT t.role FROM escalations e JOIN tasks t ON t.id=e.task_id "
                             "WHERE e.id=? AND e.resolved_at IS NULL AND e.status='sending' "
                             "AND e.lease_until>?", envelope["escalation"], r.clock())
                lead = r._available_lead(row["role"]) if row else None
                valid = (lead is not None and lead["name"] == recipient
                         and lead["generation"] == envelope["recipient_generation"])
            if not valid:
                raise Fenced("authorization, assignment or identity changed before delivery")
            r.db.execute(
                "INSERT OR IGNORE INTO inbox(recipient,recipient_generation,message_key,"
                "envelope,at) VALUES(?,?,?,?,?)",
                (recipient, envelope["recipient_generation"], envelope["message_key"],
                 json.dumps(envelope), r.clock()))
