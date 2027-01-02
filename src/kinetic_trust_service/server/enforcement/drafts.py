"""Reports that come in parts.

KTP wants a continuing action to declare its checkpoints, and a bounded end if the
permission is gone. Here each part is one: an action of its own, with its own proof,
facts, decision and record. It lies in the protected data like any other report, but the
whole does not count before its last part is there. If the next one does not come in
time, or something was taken away from the agent, all parts are thrown away.
"""

import json
from dataclasses import dataclass

from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.records import new_record
from ..common.rules import ALGORITHM, LONGEST_PAUSE
from ..common.sources import digest_of
from .target import PROTECTED, digests_for

__all__ = ["DRAFT_TABLES", "Drafts", "Part"]

_OPEN, _FINISHED, _DROPPED = "open", "finished", "dropped"

DRAFT_TABLES = (
    # ``parts`` counts those that are there, and ``size`` their bytes. An open one takes
    # no more from ``ends_at`` on, in milliseconds. ``digest`` is that of everything that
    # names the report, and none counts twice. The name itself can be private.
    """CREATE TABLE drafts (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        digest TEXT NOT NULL UNIQUE,
        agent_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        parts INTEGER NOT NULL,
        size INTEGER NOT NULL,
        ends_at INTEGER NOT NULL,
        state TEXT NOT NULL
    )""",
    f"CREATE INDEX open_drafts ON drafts (ends_at) WHERE state = '{_OPEN}'",
    f"CREATE INDEX drafts_of ON drafts (agent_id) WHERE state = '{_OPEN}'",
    """CREATE TABLE draft_parts (
        decision_id TEXT PRIMARY KEY,
        draft INTEGER NOT NULL
    ) WITHOUT ROWID""",
    "CREATE INDEX parts_of ON draft_parts (draft)",
    # The agents about which a stop came while the other tables were not right. Their
    # reports from before that take no more.
    "CREATE TABLE stopped_agents (agent_id TEXT PRIMARY KEY) WITHOUT ROWID",
    # Whoever looks for deleted reports does not read each part that was thrown away.
    "DROP INDEX permissions",
    """CREATE INDEX permissions ON decisions (number)
       WHERE permitted AND report_digest IS NOT NULL""",
)

# This package's choice. So many are thrown away in one transaction, because others wait
# for that, and so many times in one turn.
_AT_ONCE = 10
_TIMES = 100
# So many can be open for one agent. A stop about it has to reach all of them in time.
_MOST_OPEN = 100
# The clocks of the past can have been a little ahead. In milliseconds.
_LONGEST = (LONGEST_PAUSE + 60) * 1000
_OVER = f"state = '{_OPEN}' AND (ends_at <= ? OR ends_at > ?)"


@dataclass(frozen=True)
class Part:
    """One part that an agent has sent, and what was there before it."""

    # A digest of everything that names the report.
    of: str
    number: int
    last: bool
    # The bytes of all parts before this one.
    size: int
    # Why the report does not take it, or None.
    reason: str | None

    def shown(self, parameters):
        """Return what the record of the decision says about it."""
        return {
            "of": self.of,
            "number": self.number,
            "last": self.last,
            "bytes": self.size + len(parameters),
        }


def _digest(*names):
    return digest_of(canonical_json(list(names)), ALGORITHM)


def _reason(number, last, *, most, parts, state):
    if state == _FINISHED:
        return "REPORT_FINISHED"
    if state == _DROPPED:
        return "REPORT_DROPPED"
    # After the greatest number no other one could follow, and it would never be whole.
    if number != parts + 1 or (number == most and not last):
        return "PART_UNEXPECTED"
    return None


class Drafts:
    """``put`` stores a record. Nothing is thrown away as long as ``waits`` says so."""

    def __init__(self, rules, store, *, put, clock, waits=lambda: False):
        self._domain = rules.replay_domain
        self._store = store
        self._put = put
        self._clock = clock
        self._waits = waits

    def _limits(self):
        """Return until when and after when the end of an open report says that it is over.
        If it is that far away, the clock was ahead when the last part came."""
        now = self._clock.milliseconds()
        return now, now + _LONGEST

    def part(self, db, attempt):
        """Return which part this is, or None if the action has none."""
        if (declared := attempt.action.parts) is None:
            return None
        sent = json.loads(attempt.parameters)
        name, number, last = sent["report"], int(sent["part"]), sent["last"]
        of = _digest(self._domain, attempt.agent, attempt.action.operation, name)
        found = db.execute(
            "SELECT parts, size, ends_at, state FROM drafts WHERE digest = ?", (of,)
        ).fetchone()
        parts, size, ends_at, state = found or (0, 0, None, None)
        if state == _OPEN:
            over, ahead = self._limits()
            if self._is_stopped(db, attempt.agent):
                state = _DROPPED
            elif not over < ends_at <= ahead:
                if not self._clock.read().healthy:
                    # Perhaps its time is not over.
                    return Part(of, number, last, size, "CLOCK_UNTRUSTED")
                # The next turn of ``tidy`` throws it away.
                state = _DROPPED
        reason = _reason(number, last, most=declared.most, parts=parts, state=state)
        if reason is None and found is None and not last:
            reason = self._too_many(db, attempt.agent)
        return Part(of, number, last, size, reason)

    @staticmethod
    def _too_many(db, agent):
        query = f"SELECT count(*) FROM drafts WHERE state = '{_OPEN}' AND agent_id = ?"
        (count,) = db.execute(query, (agent,)).fetchone()
        return "REPORTS_UNFINISHED" if count >= _MOST_OPEN else None

    def add(self, db, attempt, part, *, decision_id):
        """Note a part, in the transaction that writes it."""
        # That stop says nothing about a report that begins now.
        self._end_stopped(db, attempt.agent)
        ends = self._clock.milliseconds() + attempt.action.parts.longest_pause * 1000
        (number,) = db.execute(
            """INSERT INTO drafts (digest, agent_id, operation, parts, size, ends_at,
                                   state)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT DO UPDATE SET
                   parts = excluded.parts, size = excluded.size,
                   ends_at = excluded.ends_at, state = excluded.state
               RETURNING number""",
            (
                *(part.of, attempt.agent, attempt.action.operation),
                *(part.number, part.size + len(attempt.parameters), ends),
                _FINISHED if part.last else _OPEN,
            ),
        ).fetchone()
        db.execute("INSERT INTO draft_parts VALUES (?, ?)", (decision_id, number))

    def stop(self, db, agent):
        """Something was taken away from this agent, so its reports take no more."""
        if agent is None:
            # It was about everybody.
            return
        if self._store.is_altered(db, *PROTECTED):
            # The stop counts all the same. Nothing is permitted as long as that is so,
            # and whoever gives the tables their form again stops the program before.
            db.execute("INSERT OR IGNORE INTO stopped_agents VALUES (?)", (agent,))
        else:
            self._end(db, agent)

    @staticmethod
    def _is_stopped(db, agent):
        query = "SELECT 1 FROM stopped_agents WHERE agent_id = ?"
        return db.execute(query, (agent,)).fetchone() is not None

    def _end_stopped(self, db, agent):
        """Do what a stop about this agent could not do when it came."""
        if self._is_stopped(db, agent):
            self._end(db, agent)
            db.execute("DELETE FROM stopped_agents WHERE agent_id = ?", (agent,))

    @staticmethod
    def _end(db, agent):
        db.execute(
            f"""UPDATE drafts SET ends_at = 0
                WHERE state = '{_OPEN}' AND agent_id = ?""",
            (agent,),
        )

    def tidy(self):
        """Throw away what was not finished in time."""
        for _ in range(_TIMES):
            if not self._drop_some():
                return

    def _drop_some(self):
        """Throw some of them away. Return whether there can be more."""
        limits = self._limits()
        # If the clock has just jumped, that time says nothing. So this comes after it.
        if self._waits() or not self._clock.read().healthy:
            return False
        with self._store.read() as db:
            if self._store.is_altered(db, *PROTECTED):
                return False
            stopped = db.execute("SELECT agent_id FROM stopped_agents").fetchall()
            query = f"SELECT 1 FROM drafts WHERE {_OVER}"
            if not stopped and db.execute(query, limits).fetchone() is None:
                return False
        with self._store.write() as db:
            if self._store.is_altered(db, *PROTECTED):
                return False
            for (agent,) in stopped:
                self._end_stopped(db, agent)
            rows = db.execute(
                f"""SELECT number, digest, agent_id, operation, parts, size, ends_at
                    FROM drafts WHERE {_OVER} ORDER BY ends_at LIMIT ?""",
                (*limits, _AT_ONCE),
            )
            for row in rows.fetchall():
                self._drop(db, *row)
        return True

    def _drop(self, db, number, of, agent, operation, parts, size, ends_at):
        rows = db.execute(
            """SELECT decision_id, report_digest FROM draft_parts
               LEFT JOIN decisions USING (decision_id)
               WHERE draft = ? ORDER BY decisions.number""",
            (number,),
        )
        gone, kept = [], []
        for decision, digest in rows.fetchall():
            there = digests_for(db, decision)
            if there == [digest]:
                db.execute("DELETE FROM reports WHERE decision_id = ?", (decision,))
                gone.append(decision)
            else:
                # Somebody else has changed or deleted it, and that has to be found out.
                kept.append(decision)
            if there:
                # So it is no surprise if nothing is there, and one if anything is.
                db.execute(
                    "UPDATE decisions SET report_digest = NULL WHERE decision_id = ?",
                    (decision,),
                )
        db.execute(
            f"UPDATE drafts SET state = '{_DROPPED}' WHERE number = ?", (number,)
        )
        content = {
            "event": "report_dropped",
            "part_of": of,
            "why": "no_part_came" if ends_at else "agent_stopped",
            "parts": parts,
            "bytes": size,
            "decisions": gone,
            "changed": kept,
        }
        self._put(
            db,
            new_record(
                "system_event",
                at=self._clock.milliseconds(),
                agent_id=agent,
                action=operation,
                content=content,
            ),
        )
