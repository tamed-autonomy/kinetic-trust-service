"""What supervisors are asked before an action is done, and what they answer.

KTP-ENFORCE permits an action that needs supervision only after that took place. By
then the name of the request is used up, because KTP-CORE does that as soon as the
request belongs to its proof. So a refusal asks about the same action with a new name.
The statements are about that one, and the agent sends the action again with it.

Library decides whether the statements are enough, with everything else at that moment.
"""

import json
import uuid
from contextlib import suppress
from dataclasses import dataclass

from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.demand_operation import digest_demand_operation
from kinetic_trust_library.v3.supervision_evidence import (
    SUPERVISION_KINDS,
    AuthenticatedSupervisionContext,
    AuthenticatedSupervisionStatement,
    InstalledSupervisionVerifier,
    SupervisionInvalid,
)

from ..common.documents import read_object
from ..common.entries import bad, conflict, unknown
from ..common.records import new_record, write_time
from ..common.refusal import Refusal
from ..common.rules import ALGORITHM, digest
from ..common.sources import digest_of
from ..common.supervisors import SELF_CHECK, StatementRefused, read_statement
from .target import PROTECTED, Altered, find_reports

__all__ = ["QUESTION_TABLES", "Bond", "Question", "Questions"]

QUESTION_TABLES = (
    # The newest one for an action takes the place of the one before. ``first_id`` is
    # the name that the agent gave its request, and ``body`` what everybody sees.
    """CREATE TABLE questions (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id TEXT NOT NULL UNIQUE,
        first_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        level TEXT NOT NULL,
        declared TEXT NOT NULL,
        opened_at INTEGER NOT NULL,
        ends_at INTEGER NOT NULL,
        body TEXT NOT NULL,
        UNIQUE (agent_id, operation)
    )""",
    # Everybody who is asked has a row, and a statement as soon as they answer.
    """CREATE TABLE answers (
        request_id TEXT NOT NULL,
        place INTEGER NOT NULL,
        participant TEXT NOT NULL,
        favorable INTEGER,
        statement TEXT,
        PRIMARY KEY (request_id, participant)
    ) WITHOUT ROWID""",
    # Every name that a question gave to a request, for good, as the names of requests
    # themselves. An agent that comes back may know only the one that it chose first.
    # ``operation`` and ``parameters_digest`` say which request that was, and ``done``
    # whether exactly that was done with this name.
    """CREATE TABLE renamed (
        agent_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        first_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        parameters_digest TEXT NOT NULL,
        done INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (agent_id, request_id)
    ) WITHOUT ROWID""",
    # A request can get thousands of names, and is done with one in a replay domain.
    # Everybody else waits while the program looks for that one.
    "CREATE INDEX done_names ON renamed (agent_id, first_id) WHERE done",
)

# So many of the oldest ones a supervisor sees at once.
_LISTED = 100


def _content(operation):
    """Return what an agent wants, whatever name it gives the request."""
    return operation["operation"], digest(operation["parameters"])


@dataclass(frozen=True)
class Bond:
    """What a statement is bound to besides the action: the agent's key, and what the
    operator grants. ``ends_at`` is when the proof ends."""

    key_id: str
    grant_digest: str
    ends_at: int


@dataclass(frozen=True)
class Question:
    request_id: str
    first_id: str
    agent: str
    operation: str
    level: str
    ends_at: int
    body: dict
    # For each participant, in the declared order: the name, whether they agree, and
    # their statement. Both are None as long as there is none.
    answers: tuple

    def _says(self, favorable):
        return any(each is favorable for _, each, _ in self.answers)

    def is_bound(self, bound):
        """Say whether an answer can still count. ``bound`` is what a statement would
        have to repeat now."""
        terms = self.body["terms"]
        return all(terms[name] == value for name, value in bound.items())

    def waits_for(self, bound):
        """Say whether an answer is missing that could still permit this."""
        return self.is_bound(bound) and self._says(None) and not self._says(False)

    def is_about(self, operation):
        """Say whether it asks for exactly this, whatever name it gives that."""
        named = {**operation, "request_id": self.request_id}
        return named == self.body["operation"]

    def forbids(self, operation):
        """Say whether somebody does not agree to exactly this."""
        return self.is_about(operation) and self._says(False)

    def shown(self):
        """Return what the agent has to know."""
        return {
            "level": self.level,
            "request_id": self.request_id,
            "ends_at": write_time(self.ends_at * 1000),
            "asked": [name for name, _, _ in self.answers],
        }

    def said(self):
        """Return what a record keeps of the answers."""
        return {
            "level": self.level,
            "request_id": self.request_id,
            "first_request_id": self.first_id,
            "asked": [name for name, _, _ in self.answers],
            "statements": [
                {"participant": name, "favorable": favorable, "statement": statement}
                for name, favorable, statement in self.answers
                if statement is not None
            ],
        }

    @property
    def statements(self):
        return tuple(
            (name, statement.encode("ascii"))
            for name, _, statement in self.answers
            if statement is not None
        )


class Questions:
    """``supervisors`` are the declared ones, or None. ``authority`` issues their
    certificates, and ``revoked(serial, at)`` says which ones do not count any more.
    ``put`` stores a record with a change."""

    def __init__(
        self, rules, store, *, supervisors, put, clock, authority=None, revoked=None
    ):
        self._rules = rules
        self._store = store
        self._supervisors = supervisors
        self._put = put
        self._clock = clock
        self._authority = authority
        self._revoked = revoked
        self._profile = self._digest = None
        if supervisors is not None:
            self._profile = supervisors.profile(rules)
            self._digest = digest_of(self._profile, ALGORITHM)

    @property
    def _declared(self):
        """Return what an open question depends on. If the operator declares something
        else, no answer to it can count any more."""
        return f"{self._digest} {self._rules.replay_domain}"

    def find(self, db, request_id, *, agent=None):
        """Return an open question, or None. With ``agent``, only one about it."""
        found = db.execute(
            """SELECT request_id, first_id, agent_id, operation, level, ends_at, body
               FROM questions
               WHERE request_id = ? AND declared = ? AND ends_at > ?
                   AND agent_id = coalesce(?, agent_id)""",
            (request_id, self._declared, self._clock.read().time, agent),
        ).fetchone()
        return found and self._read(db, found)

    @staticmethod
    def _read(db, row):
        *plain, body = row
        rows = db.execute(
            """SELECT participant, favorable, statement FROM answers
               WHERE request_id = ? ORDER BY place""",
            (row[0],),
        )
        answers = tuple(
            (name, None if favorable is None else bool(favorable), statement)
            for name, favorable, statement in rows
        )
        return Question(*plain, json.loads(body), answers)

    def waits_for(self, question, operation, bond):
        """Say whether nothing can come of this before somebody has answered."""
        return question.waits_for(self._bound(operation, bond))

    @staticmethod
    def _first_name(db, operation):
        """Return the name that the agent chose for exactly this request itself. It can
        also use the name from a question for something else. Then that is the first
        name of the other request."""
        name = operation["request_id"]
        found = db.execute(
            """SELECT first_id FROM renamed
               WHERE agent_id = ? AND request_id = ?
                   AND operation = ? AND parameters_digest = ?""",
            (operation["actor"], name, *_content(operation)),
        ).fetchone()
        return found[0] if found else name

    def asked_before(self, db, operation, bond, *, decision_id):
        """Return the open question about a request whose name is used up, or None. The
        agent can have lost the answer with the new name.

        If no answer to it could count any more, for example because the agent has a new
        key, this asks again. Nobody who does not agree has to say so twice.
        """
        agent, first_id = operation["actor"], self._first_name(db, operation)
        found = db.execute(
            """SELECT request_id FROM questions
               WHERE agent_id = ? AND operation = ? AND first_id = ?""",
            (agent, operation["operation"], first_id),
        ).fetchone()
        question = found and self.find(db, *found)
        if not question or not question.is_about(operation):
            return None
        bound = self._bound(question.body["operation"], bond)
        if question.is_bound(bound) or question.forbids(operation):
            return question
        body = question.body
        return self.open(
            db,
            operation,
            level=question.level,
            bond=bond,
            decision_id=decision_id,
            action_risk=body["action_risk"],
            e_trust=body["e_trust"],
        )

    def result(self, agent, request_id):
        """Return what was done for a request, or None. The agent can ask with each name
        that it had, and hears it as ``earlier_request_id`` if it was another one.

        The agent can use its names again in a new replay domain, and then the result of
        the last one counts. There, what was done with exactly this name comes before
        what was done with another one of its request.
        """
        with self._store.read() as db:
            if self._store.is_altered(db, *PROTECTED):
                raise Altered
            found = self._done(db, agent, request_id)
        if not found:
            return None
        last, *_ = found
        for done in found:
            if (done["request_id"], done["replay_domain"]) == (
                request_id,
                last["replay_domain"],
            ):
                return done
        return {**last, "earlier_request_id": request_id}

    @staticmethod
    def note_done(db, operation):
        """Remember with which name a request was done. This belongs to the transaction
        that does it."""
        db.execute(
            """UPDATE renamed SET done = 1
               WHERE agent_id = ? AND request_id = ?
                   AND operation = ? AND parameters_digest = ?""",
            (operation["actor"], operation["request_id"], *_content(operation)),
        )

    def was_done(self, db, operation):
        """Say whether exactly this was done already in this replay domain, with another
        name of the same request. The names themselves would not show it."""
        content = _content(operation), operation["replay_domain"]
        return any(
            ((done["operation"], done["parameters_digest"]), done["replay_domain"])
            == content
            for done in self._done(db, operation["actor"], operation["request_id"])
        )

    @staticmethod
    def _done(db, agent, request_id):
        """Return what was done with a name, or with another one of the same request. The
        last one comes first."""
        # The first name, if this one is from a question, and what that was about.
        given = db.execute(
            """SELECT first_id, operation, parameters_digest FROM renamed
               WHERE agent_id = ? AND request_id = ?""",
            (agent, request_id),
        ).fetchall()
        names = set(given)
        for start in (request_id, *(first for first, *_ in given)):
            # By itself, SQLite would read every name of the agent.
            rows = db.execute(
                """SELECT request_id, operation, parameters_digest
                   FROM renamed INDEXED BY done_names
                   WHERE agent_id = ? AND first_id = ? AND done""",
                (agent, start),
            )
            names |= {
                (name, *what)
                for name, *what in rows
                if start == request_id or (start, *what) in given
            }
        asked = [request_id, *(name for name, *_ in names)]
        return [
            done
            for done in find_reports(db, agent=agent, names=asked)
            # Whatever was done with the name itself belongs to it.
            if done["request_id"] == request_id
            or (done["request_id"], done["operation"], done["parameters_digest"])
            in names
        ]

    def open(self, db, operation, *, level, bond, **known):
        """Ask everybody whom this level needs. Return the question.

        ``operation`` is the refused one, and ``known`` what they see besides it.
        """
        first_id = self._first_name(db, operation)
        agent, name = operation["actor"], f"request-{uuid.uuid4()}"
        operation = {**operation, "request_id": name}
        now = self._clock.read().time
        ends_at = now + self._supervisors.open_seconds
        body = {
            "request_id": name,
            "first_request_id": first_id,
            "asked_at": write_time(now * 1000),
            "ends_at": write_time(ends_at * 1000),
            "operation": operation,
            **known,
            "terms": {
                "kind": SUPERVISION_KINDS[level],
                "level": level,
                "zone_id": self._rules.zone,
                "exp": ends_at,
                **self._bound(operation, bond),
            },
        }
        self._end(db, "agent_id = ? AND operation = ?", agent, operation["operation"])
        db.execute(
            """INSERT INTO questions (request_id, first_id, agent_id, operation, level,
                                      declared, opened_at, ends_at, body)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                *(name, first_id, agent, operation["operation"], level),
                *(self._declared, now, ends_at, canonical_json(body).decode()),
            ),
        )
        db.execute(
            """INSERT INTO renamed (agent_id, request_id, first_id, operation,
                                    parameters_digest)
               VALUES (?, ?, ?, ?, ?)""",
            (agent, name, first_id, *_content(operation)),
        )
        asked = self._supervisors.asked(level, agent)
        db.executemany(
            "INSERT INTO answers (request_id, place, participant) VALUES (?, ?, ?)",
            [(name, place, participant) for place, participant in enumerate(asked)],
        )
        return self.find(db, name)

    def _bound(self, operation, bond):
        """Return what each statement has to repeat."""
        return {
            "operation_digest": digest_demand_operation(operation, algorithm=ALGORITHM),
            "actor": operation["actor"],
            "cnf_jkt": bond.key_id,
            "grant_digest": bond.grant_digest,
            "topology_epoch": self._rules.policy.topology_epoch,
        }

    def forget(self, db, request_id):
        """Delete a question whose request is used up."""
        for table in ("answers", "questions"):
            db.execute(f"DELETE FROM {table} WHERE request_id = ?", (request_id,))

    def _end(self, db, which, *values):
        """Forget questions that nobody can use any more. What somebody has signed for
        one of them goes to the Flight Recorder."""
        rows = db.execute(
            f"""SELECT request_id, first_id, agent_id, operation, level, ends_at, body
                FROM questions WHERE {which} ORDER BY number""",
            values,
        )
        for row in rows.fetchall():
            question = self._read(db, row)
            if question.statements:
                content = {
                    "event": "supervision_unused",
                    "operation": question.operation,
                    **question.said(),
                }
                self._put(
                    db,
                    new_record(
                        "system_event",
                        at=self._clock.milliseconds(),
                        agent_id=question.agent,
                        content=content,
                    ),
                )
            self.forget(db, question.request_id)

    def tidy(self):
        """Forget what is over, and what was asked by another declaration."""
        now = self._clock.read()
        if not now.healthy:
            return
        which = "ends_at <= ? OR declared IS NOT ?", now.time, self._declared
        with self._store.read() as db:
            query = f"SELECT 1 FROM questions WHERE {which[0]}"
            if db.execute(query, which[1:]).fetchone() is None:
                return
        with self._store.write() as db:
            self._end(db, *which)

    def verifier(self, bond):
        """Return Library's check of the statements, or None without supervisors."""
        if self._profile is None:
            return None
        return InstalledSupervisionVerifier(
            self._rules.policy.deployment,
            self._profile,
            _Context(self, bond),
            _Statements(self),
            ALGORITHM,
        )

    def read(self, compact, at):
        """Return what somebody signed whose certificate counts at this moment."""
        return read_statement(
            compact,
            authority=self._authority,
            zone=self._rules.zone,
            at=at,
            revoked=self._revoked,
        )

    def listed(self, caller):
        """Return the open questions that wait for an answer of this caller, and those
        about its own actions."""
        now = self._trusted_time()
        names = "request_id", "first_request_id", "agent_id", "operation", "level"
        with self._store.read() as db:
            rows = db.execute(
                """SELECT request_id, first_id, agent_id, operation, level, opened_at,
                          ends_at
                   FROM questions
                   WHERE declared = ? AND ends_at > ? AND (agent_id = ? OR EXISTS (
                       SELECT 1 FROM answers
                       WHERE answers.request_id = questions.request_id
                           AND participant = ? AND statement IS NULL))
                   ORDER BY number LIMIT ?""",
                (
                    *(self._declared, now),
                    *(caller.ktp_id, caller.ktp_id, _LISTED),
                ),
            ).fetchall()
        return [
            {
                **dict(zip(names, plain, strict=True)),
                "asked_at": write_time(asked_at * 1000),
                "ends_at": write_time(ends_at * 1000),
            }
            for *plain, asked_at, ends_at in rows
        ]

    def _of(self, db, caller, request_id):
        """Return a question that this caller has something to do with."""
        question = self.find(db, request_id)
        if question is not None:
            names = {question.agent, *(name for name, _, _ in question.answers)}
            if caller.ktp_id in names:
                return question
        raise unknown("open question")

    def shown(self, caller, request_id):
        """Return all of a question, and who has answered it."""
        self._trusted_time()
        with self._store.read() as db:
            question = self._of(db, caller, request_id)
        answers = [
            {"participant": name, "favorable": favorable}
            for name, favorable, _ in question.answers
        ]
        return {**question.body, "answers": answers}

    def _trusted_time(self):
        """Return the time. A clock that is ahead would say that questions are over."""
        reading = self._clock.read()
        if not reading.healthy:
            raise Refusal(503, "UNAVAILABLE", "Nobody can say what time it is")
        return reading.time

    def answer(self, caller, request_id, compact):
        """Keep what a participant signed, if Library takes it for this question."""
        now = self._trusted_time()
        with self._store.write() as db:
            question = self._of(db, caller, request_id)
            before = {name: statement for name, _, statement in question.answers}
            if caller.ktp_id not in before:
                raise unknown("open question")
            if before[caller.ktp_id] not in (None, compact):
                raise conflict("This participant has answered already")
            favorable = self._judge(question, caller, compact, now)
            db.execute(
                """UPDATE answers SET favorable = ?, statement = ?
                   WHERE request_id = ? AND participant = ?""",
                (favorable, compact, request_id, caller.ktp_id),
            )

    def _judge(self, question, caller, compact, now):
        """Return whether the caller agrees, or refuse the statement."""
        try:
            signed = self.read(compact, now)
        except StatementRefused as error:
            raise bad(str(error)) from None
        if signed.signer.ktp_id != caller.ktp_id:
            raise bad("Everybody signs with a certificate of their own")
        terms, operation = question.body["terms"], question.body["operation"]
        bond = Bond(terms["cnf_jkt"], terms["grant_digest"], question.ends_at)
        found = self.verifier(bond).evaluate(
            ((caller.ktp_id, compact.encode("ascii")),),
            level=question.level,
            actual_operation=operation,
            evaluated_at=now,
            clock_healthy=True,
        )
        if not found.statements:
            raise bad("This is no answer to exactly this question")
        for name, _, other in question.answers:
            if other is None or name == caller.ktp_id:
                continue
            with suppress(StatementRefused):
                if self.read(other, now).signer.key_id == signed.signer.key_id:
                    raise conflict("Somebody else has answered with the same key")
        return read_object(signed.payload)["favorable"]


class _Context:
    """What this program knows of an action at the moment of its check."""

    def __init__(self, questions, bond):
        self._questions = questions
        self._bond = bond

    def resolve(
        self,
        *,
        deployment_profile_bytes,
        profile_bytes,
        operation_bytes,
        level,
        evaluated_at,
    ):
        questions = self._questions
        operation, profile = read_object(operation_bytes), read_object(profile_bytes)
        asked = [] if level == SELF_CHECK else profile["participants"][level]
        state = {
            "deployment_digest": digest_of(deployment_profile_bytes, ALGORITHM),
            "profile_digest": digest_of(profile_bytes, ALGORITHM),
            "level": level,
            "checked_at": evaluated_at,
            "expires_at": self._bond.ends_at,
            # The operator's word for it, in the signed declaration.
            "participants": {
                each["id"]: {"authorized": True, "independent": True} for each in asked
            },
            **questions._bound(operation, self._bond),
        }
        return AuthenticatedSupervisionContext(canonical_json(state), b"declared")


class _Statements:
    """Checks each signature again whenever a statement is used."""

    def __init__(self, questions):
        self._questions = questions

    def verify(self, raw, *, participant_id, profile_bytes, evaluated_at, **scope):
        with suppress(StatementRefused, UnicodeDecodeError):
            signed = self._questions.read(raw.decode("ascii"), evaluated_at)
            if signed.signer.ktp_id == participant_id:
                return AuthenticatedSupervisionStatement(
                    payload_bytes=signed.payload,
                    evidence_bytes=raw,
                    key_id=signed.signer.key_id,
                    participant_id=participant_id,
                    profile_digest=digest_of(profile_bytes, ALGORITHM),
                )
        raise SupervisionInvalid("nobody who counts has signed this")
