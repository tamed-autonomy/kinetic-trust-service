"""What the agents have really done, as the enforcement point has seen it.

Each action that was done is one transaction of the agent. If the zone was under stress,
it also earns something: KTP-IDENTITY calls that Proof of Resilience. The enforcement
point says only that it was done. How much stress there was, and how risky the action
is, this Oracle has measured itself, right before the action was permitted.

What an act earns counts once the Flight Recorder has the attestation. It never ends by
itself. An operator can only take it back, and nobody can add anything here.
"""

import re
import uuid
from dataclasses import dataclass
from functools import partial

from kinetic_trust_library.v3.api import (
    SoftwareResilienceTotal,
    software_resilience_act,
    wire_bound,
)
from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.documents import read_object
from ..common.entries import bad, check_moment, checked
from ..common.forms import WORDS, check_object, check_text
from ..common.jws import sign_over
from ..common.keys import KeyInside, KeyRefused
from ..common.proof_check import SIGNED_WITH
from ..common.records import new_record, write_time
from ..common.refusal import Refusal
from .histories import (
    FOREVER,
    HISTORY_TABLES,
    NOTHING,
    add,
    earned,
    gone,
    last_act,
    once_earned,
    read,
    registration,
    taken_back,
    written,
)

__all__ = ["ACT", "ACT_TABLES", "Acts", "Done", "known_until"]

ACT_TABLES = (
    *HISTORY_TABLES,
    # What this Oracle measured for a request that it allowed, and for which history of
    # the agent. ``act`` is what the action earns if it is done, or NULL. The numbers say
    # what came first, also if a clock is wrong.
    """CREATE TABLE measurements (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        taken_at INTEGER NOT NULL,
        history INTEGER NOT NULL,
        act TEXT,
        UNIQUE (agent_id, request_id, taken_at)
    )""",
    "CREATE INDEX stress_by_age ON measurements (taken_at)",
    # ``transactions`` counts those of the same history up to this one. ``act`` is what
    # it earned, if it did. From the receipt of its record on, ``total`` has what all of
    # them earned up to this one. One with ``corrected_at`` counts for nothing, but
    # stands in the numbers of those after it. ``gone`` has what it and all of those
    # before it that were taken back had earned. If a breach was repaired between its
    # measurement and this entry, ``waited`` is the number of the measurement.
    """CREATE TABLE acts (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        decision_id TEXT NOT NULL UNIQUE,
        history INTEGER NOT NULL,
        decided_at INTEGER NOT NULL,
        transactions INTEGER NOT NULL,
        record_id TEXT UNIQUE,
        act TEXT,
        total TEXT,
        corrected_at INTEGER,
        gone TEXT,
        waited INTEGER
    )""",
    # Within a history, no later number has an earlier time.
    "CREATE INDEX acts_in_order ON acts (history, decided_at, number)",
    "CREATE INDEX acts_by_time ON acts (decided_at)",
    """CREATE INDEX credits_in_order ON acts (history, number)
       WHERE total IS NOT NULL""",
    """CREATE INDEX corrections_in_order ON acts (history, number)
       WHERE corrected_at IS NOT NULL""",
    """CREATE INDEX worst_acts
       ON acts (history, json_extract(act, '$.friction_category'), number)
       WHERE total IS NOT NULL AND corrected_at IS NULL""",
    "CREATE INDEX acts_that_waited ON acts (history, waited) WHERE waited IS NOT NULL",
    # The highest numbers when the repair of a breach came into the chain. Whatever the
    # clocks say, no act up to this one lifts its ceiling, and none that was measured up
    # to then.
    "ALTER TABLE reconciled ADD COLUMN acts_until INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE reconciled ADD COLUMN measured_until INTEGER NOT NULL DEFAULT 0",
    # The last act of the agent that counted when a breach was entered. If the
    # enforcement point tells of an earlier one later, the breach stays as it was.
    "ALTER TABLE breaches ADD COLUMN known_until INTEGER NOT NULL DEFAULT 0",
)

# The purpose of the key that signs an attestation.
ACT = "act-attestation"
_KIND = "ktp-act-attestation-v1"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_MEMBERS = (
    *("decision_id", "agent_id", "request_id", "decided_at", "facts_taken_at"),
    "record_hash",
)
# This package's choice: how many come at once, and for how long the enforcement point
# may be silent before nobody knows any more how much stress there was.
_AT_ONCE = 100
_REMEMBERED = 7 * 86_400_000


@dataclass(frozen=True, slots=True)
class Done:
    """What an agent has done since it was registered."""

    transactions: int = 0
    total: SoftwareResilienceTotal = NOTHING


@dataclass(frozen=True, slots=True)
class Act:
    """One act, as this Oracle keeps it. ``record_id`` is that of its attestation, if it
    has earned anything."""

    number: int
    agent: str
    decided_at: int
    record_id: str | None
    corrected_at: int | None


def known_until(db, agent, moment):
    """Return the number of the last act that counts for an agent, in the registration
    that it had at a moment, or 0."""
    found = registration(db, agent, moment)
    query = "SELECT max(number) FROM acts WHERE history = ? AND total IS NOT NULL"
    return found and db.execute(query, (found.history,)).fetchone()[0] or 0


class Acts:
    """``put`` stores a record with a change."""

    def __init__(self, store, *, put, clock):
        self._store = store
        self._put = put
        self._clock = clock

    def note(self, db, measured):
        """Remember a request that this Oracle allows, and its stress.

        That counts only if every sensor has shown it. For the others the worst stands
        in, and that is no achievement.
        """
        if measured.trust is None:
            return
        core = measured.core
        act = software_resilience_act(
            "measured",
            friction=wire_bound(core.risk.measured_risk, up=False),
            action_risk=core.classified_demand.demand,
        )
        if act is not None and not act["action_risk"]:
            act = None
        request, at = measured.operation["request_id"], measured.evidence.taken_at
        self.remember(db, measured.agent, request, at, act)

    @staticmethod
    def remember(db, agent, request, at, act):
        """``act`` is an attestation without its name, or None for one that earns
        nothing."""
        if act is not None:
            act = {name: act[name] for name in act if name != "attestation_id"}
            act = canonical_json(act).decode()
        db.execute(
            """INSERT OR REPLACE INTO measurements (agent_id, request_id, taken_at,
                                                    history, act)
               SELECT agent_id, ?, ?, history, ? FROM agents WHERE agent_id = ?""",
            (request, at, act, agent),
        )

    def enter(self, body, *, keys):
        """Take from the enforcement point what was done. One that is known already
        changes nothing, and neither does one of an agent that is gone."""
        with checked():
            check_object(body, "the message", "acts")
            acts = body["acts"]
            if type(acts) is not list or not 0 < len(acts) <= _AT_ONCE:
                raise bad(f"acts: needs a list of 1 to {_AT_ONCE}")
            for act in acts:
                check_object(act, "an act", *_MEMBERS)
                for name in ("decision_id", "agent_id", "request_id"):
                    check_text(act[name], WORDS, name)
                check_text(act["record_hash"], _DIGEST, "record_hash")
        moments = [
            [check_moment(act[name], name) for name in ("decided_at", "facts_taken_at")]
            for act in acts
        ]
        with self._store.write() as db:
            sign = partial(self._sign, KeyInside(keys, db, ACT))
            for act, (decided_at, taken_at) in zip(acts, moments, strict=True):
                self._add(db, act, decided_at, taken_at, sign)

    def _add(self, db, act, decided_at, taken_at, sign):
        decision, agent = act["decision_id"], act["agent_id"]
        query = "SELECT 1 FROM acts WHERE decision_id = ?"
        if db.execute(query, (decision,)).fetchone():
            return
        query = "SELECT history, registered_at FROM agents WHERE agent_id = ?"
        found = db.execute(query, (agent,)).fetchone()
        if found is None:
            return
        history, registered_at = found
        # A request can be measured several times before it is permitted. It earns once.
        measured = db.execute(
            """DELETE FROM measurements WHERE agent_id = ? AND request_id = ?
               RETURNING taken_at, number, history, act""",
            (agent, act["request_id"]),
        )
        measured = {at: found for at, *found in measured.fetchall()}
        number, former, attested = measured.get(taken_at, (None, None, None))
        if former is None:
            # Nobody knows any more for which registration it was measured. This was the
            # only one, or it does not count.
            query = "SELECT min(number) FROM histories WHERE agent_id = ?"
            (former,) = db.execute(query, (agent,)).fetchone()
        if former != history:
            # That was another registration, and its history ended with it.
            return
        now, name = self._clock.milliseconds(), None
        if attested is not None:
            name = self._attest(db, act, read_object(attested.encode()), now, sign)
        _, transactions, latest = last_act(db, history)
        # The clock of the other computer can be a little ahead, and any clock can go
        # back a little. The enforcement point tells them in their order.
        at = max(min(decided_at, now), latest, registered_at)
        query = "SELECT max(measured_until) FROM reconciled"
        (repaired,) = db.execute(query).fetchone()
        waited = number if number and repaired and number <= repaired else None
        db.execute(
            """INSERT INTO acts (decision_id, history, decided_at, transactions,
                                 record_id, act, waited) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (decision, history, at, transactions + 1, name, attested, waited),
        )

    def _attest(self, db, act, stress, now, sign):
        """Put an attestation into the audit chain, and return the name of its record.

        It has the fields of KTP-IDENTITY. Its transaction is the record in which the
        enforcement point says that the action was done.
        """
        body = {
            "attestation_id": f"act-{uuid.uuid4()}",
            "agent_id": act["agent_id"],
            "transaction_ref": act["record_hash"],
            **stress,
            "timestamp": write_time(now),
        }
        record = new_record(
            "attestation",
            at=now,
            agent_id=act["agent_id"],
            content={
                "event": "act_attested",
                "decision_id": act["decision_id"],
                "attestation": {**body, "oracle_signature": sign(body)},
            },
        )
        self._put(db, record)
        return record["record_id"]

    @staticmethod
    def _sign(key, body):
        try:
            if key.key is None:
                raise KeyRefused("there is no key")
            kid = key.key.kid
            sign = partial(key.sign, algorithm=SIGNED_WITH, kid=kid)
            signed = sign_over(
                body, algorithm=SIGNED_WITH, kid=kid, kind=_KIND, sign=sign
            )
        except KeyRefused:
            raise Refusal(
                503, "UNAVAILABLE", "The Oracle cannot sign what an act has earned"
            ) from None
        return signed["signature"]

    def confirmed(self, db, record_id, record_hash):
        """Hear that a record is in the chain. If it is an attestation, it counts from
        now on. They come into the chain in the order in which they were made."""
        found = db.execute(
            """SELECT number, history, act FROM acts
               WHERE record_id = ? AND total IS NULL AND corrected_at IS NULL""",
            (record_id,),
        ).fetchone()
        if found is None:
            return
        number, history, act = found
        total = add(
            once_earned(db, history, number), record_id, read_object(act.encode())
        )
        query = "UPDATE acts SET total = ? WHERE number = ?"
        db.execute(query, (written(total), number))

    @staticmethod
    def find(db, decision):
        """Return the act for a decision, or None."""
        found = db.execute(
            """SELECT acts.number, agent_id, decided_at, record_id, corrected_at
               FROM acts JOIN histories ON histories.number = history
               WHERE decision_id = ?""",
            (decision,),
        ).fetchone()
        return found and Act(*found)

    @staticmethod
    def take_back(db, number, *, at):
        """Let an act count for nothing any more."""
        query = "UPDATE acts SET corrected_at = ? WHERE number = ? RETURNING history"
        ((history,),) = db.execute(query, (at, number)).fetchall()
        rows = db.execute(
            """SELECT number, record_id, act, gone FROM acts
               WHERE history = ? AND number >= ? AND corrected_at IS NOT NULL
                   AND total IS NOT NULL ORDER BY number""",
            (history, number),
        ).fetchall()
        if not rows or rows[0][0] != number:
            # It has earned nothing.
            return
        _, name, act, _ = rows[0]
        this, before = (
            (name, read_object(act.encode())),
            gone(db, history, number) or NOTHING,
        )
        # Of those after it, each has everything before it already.
        db.executemany(
            "UPDATE acts SET gone = ? WHERE number = ?",
            [
                (written(add(before if raw is None else read(raw), *this)), each)
                for each, _, _, raw in rows
            ],
        )

    @staticmethod
    def latest(db, agent, most):
        """Return the last acts of an agent since it was registered, the newest first:
        the decision, its time, what it earned or None, whether nothing is missing for
        that, and when it was taken back."""
        rows = db.execute(
            """SELECT decision_id, decided_at, act, act IS NULL OR total IS NOT NULL,
                      corrected_at
               FROM acts JOIN agents USING (history)
               WHERE agent_id = ? ORDER BY decided_at DESC, number DESC LIMIT ?""",
            (agent, most),
        )
        return [
            (decision, at, act and read_object(act.encode()), bool(complete), corrected)
            for decision, at, act, complete, corrected in rows.fetchall()
        ]

    def now(self, db, agent):
        """Return what an agent has done until now."""
        return self.then(db, agent, None)

    @staticmethod
    def then(db, agent, moment):
        """Return what an agent had done until a moment, as far as it is known now."""
        found = registration(db, agent, moment)
        if found is None or moment is not None and found.ends < moment:
            return Done()
        number, transactions, _ = last_act(
            db, found.history, FOREVER if moment is None else moment
        )
        return Done(
            transactions - taken_back(db, found.history, number),
            earned(db, found.history, number),
        )

    def forget(self):
        """Forget the stress of requests that nobody will hear about any more."""
        if not self._clock.read().healthy:
            return
        which = "FROM measurements WHERE taken_at < ?"
        until = (self._clock.milliseconds() - _REMEMBERED,)
        with self._store.read() as db:
            if db.execute(f"SELECT 1 {which} LIMIT 1", until).fetchone() is None:
                return
        with self._store.write() as db:
            db.execute(f"DELETE {which}", until)
