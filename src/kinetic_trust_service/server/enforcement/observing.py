"""What became of the decisions, as the protected data shows it.

KTP-CORE 7.6: a decision does not say whether its action was done. Only an observation
at the place where actions are done says that. So this program reads each report again
when the Flight Recorder has confirmed the decision about it, and records what it found.

A refusal has no observation, and that does not say that nothing was done.
"""

from kinetic_trust_library.v3.execution_observation import (
    ExecutionDecision,
    ExecutionObservation,
    ExecutionScope,
    classify_execution_observation,
)

from ..common.records import new_record, read_time
from .target import digests_for, reports_after

__all__ = ["OBSERVING_TABLES", "Observing", "classify", "scope_of"]

# The last one of the year 9999. A record has no later time.
_LAST_SECOND = 253_402_300_799


def _note_older(db):
    """Nobody has noted what older decisions wrote, so what is there now counts."""
    for report in reports_after(db, -(2**63)):
        try:
            "".join(filter(None, report.values.values())).encode()
        except UnicodeEncodeError:
            continue
        # Of two reports for one decision, the second one is not right. Neither is one
        # with values that this program never writes.
        db.execute(
            """INSERT OR IGNORE INTO decisions (decision_id, agent_id, decided_at,
                                                permitted, report_digest)
               SELECT decision_id, agent_id, written_at * 1000, 1, ? FROM reports
               WHERE number = ? AND typeof(decision_id) = 'text'
                   AND typeof(agent_id) = 'text' AND typeof(written_at) = 'integer'
                   AND written_at BETWEEN 0 AND ?""",
            (report.digest, report.number, _LAST_SECOND),
        )


OBSERVING_TABLES = (
    # ``report_digest`` is that of what a permitted decision has written, or NULL if
    # that was a part of a report that was thrown away. ``record_hash`` is the place of
    # its record in the chain.
    """CREATE TABLE decisions (
        number INTEGER PRIMARY KEY,
        decision_id TEXT NOT NULL UNIQUE,
        agent_id TEXT NOT NULL,
        decided_at INTEGER NOT NULL,
        permitted INTEGER NOT NULL,
        supervision TEXT,
        request_digest TEXT,
        report_digest TEXT,
        record_hash TEXT
    )""",
    "CREATE INDEX reports_of ON reports (decision_id)",
    "CREATE INDEX refusals ON decisions (decided_at) WHERE NOT permitted",
    "CREATE INDEX permissions ON decisions (number) WHERE permitted",
    _note_older,
)


def scope_of(rules, agent, operation_digest):
    return ExecutionScope(
        actor=agent,
        operation_digest=operation_digest,
        zone=rules.zone,
        topology_epoch=rules.policy.topology_epoch,
    )


def classify(scope, decision, *, boundary, now):
    """Return what Library says about an action that was done.

    ``decision`` has the columns of the table, or is None if nobody has decided about
    this. Then it went around this program. ``now`` counts milliseconds.
    """
    decided = name = record_hash = None
    seconds = now // 1000
    if decision is not None:
        name, record_hash = decision["decision_id"], decision["record_hash"]
        at = decision["decided_at"] // 1000
        # The clock can have gone back a little.
        seconds = max(seconds, at)
        decided = ExecutionDecision(
            scope=scope,
            decision_id=name,
            record_digest=record_hash,
            decided_at=at,
            execution_permitted=bool(decision["permitted"]),
            supervision=decision["supervision"],
        )
    seen = ExecutionObservation(
        scope=scope,
        decision_id=name,
        decision_digest=record_hash,
        boundary_id=boundary,
        kind="dispatch",
        observed_at=seconds,
    )
    return classify_execution_observation(
        scope=scope,
        decision=decided,
        observation=seen,
        enforcement_point_present=decision is not None,
    )


class Observing:
    """``boundary`` is the identifier of this program. ``put`` stores a record, and
    ``acts`` keeps what the Oracle has to hear."""

    def __init__(self, rules, store, *, boundary, put, clock, acts):
        self._rules = rules
        self._store = store
        self._boundary = boundary
        self._put = put
        self._clock = clock
        self._acts = acts

    def agent_of(self, name):
        """Return the agent that a decision is about, or None if there is none with this
        name."""
        with self._store.read() as db:
            found = db.execute(
                "SELECT agent_id FROM decisions WHERE decision_id = ?", (name,)
            ).fetchone()
        return found and found[0]

    def decided(self, db, record, *, written=None, whole=True):
        """Note a decision in the transaction that stores its record.

        ``written`` is the digest of the report, if it permitted one. Only a ``whole`` one
        is an act of the agent, or many small parts would earn more than one report.
        """
        db.execute(
            """INSERT INTO decisions (decision_id, agent_id, decided_at, permitted,
                                      supervision, request_digest, report_digest)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                *(record["record_id"], record["agent_id"]),
                *(read_time(record["timestamp"]), written is not None),
                *(record["supervision"], record["content"]["request_digest"]),
                written,
            ),
        )
        if written is not None and whole:
            self._acts.decided(db, record)

    def confirmed(self, db, name, record_hash):
        """Hear that a record is in the chain, and look what its decision has done."""
        if self._store.is_altered(db, "reports", "decisions"):
            # Nobody knows what they say. The record of that says why this one is not
            # followed by what was seen.
            self._acts.lost(db, name)
            return
        db.execute(
            "UPDATE decisions SET record_hash = ? WHERE decision_id = ?",
            (record_hash, name),
        )
        names = "agent_id", "decided_at", "supervision", "request_digest"
        # Of a decision from before this version, nobody has noted the request.
        found = db.execute(
            f"""SELECT {", ".join(names)}, report_digest FROM decisions
                WHERE decision_id = ? AND permitted AND request_digest IS NOT NULL""",
            (name,),
        ).fetchone()
        if found is None:
            return
        *plain, written = found
        self._observe(
            db,
            {
                **dict(zip(names, plain, strict=True)),
                "decision_id": name,
                "record_hash": record_hash,
                "permitted": True,
            },
            written,
        )

    def _observe(self, db, decision, written):
        now, agent = self._clock.milliseconds(), decision["agent_id"]
        found = classify(
            scope_of(self._rules, agent, decision["request_digest"]),
            decision,
            boundary=self._boundary,
            now=now,
        )
        name = decision["decision_id"]
        there = digests_for(db, name) == [written]
        record = new_record(
            "system_event",
            at=now,
            agent_id=agent,
            content={
                "event": "execution_observed",
                "decision_id": name,
                "decision_hash": decision["record_hash"],
                "request_digest": decision["request_digest"],
                "boundary_id": self._boundary,
                # Library knows only that it was done. The report shows the effect.
                "evidence_state": "effect_confirmed" if there else found.evidence_state,
                "reason": found.reason,
                "report_digest": written,
            },
        )
        self._put(db, record)
        if there:
            self._acts.seen(db, name, record["record_id"])
        else:
            self._acts.lost(db, name)
