"""What agents say against a breach or a decision, and the answers.

KTP-REPAIR: a breach record is contestable, with the deadlines that the zone declares. And
KTP-HUMAN: the way to contest never depends on what is contested. So this also works for an
agent that sleeps, that a breach stops, or that nobody has registered any more.

A filing changes nothing by itself, and neither does an answer. What was wrong is corrected
where it belongs, and then a new measurement sees that.
"""

import uuid

from ..common.entries import bad, checked, conflict, unknown
from ..common.forms import WORDS, check_object, check_text
from ..common.names import is_request_id
from ..common.records import new_record, write_time

__all__ = ["CONTEST_TABLES", "DECISION_ID", "Contests"]

# ``name`` is that of a breach or a decision. ``due_at`` is NULL if nobody had declared it
# when the agent came.
CONTEST_TABLES = (
    """CREATE TABLE contests (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        contest_id TEXT NOT NULL UNIQUE,
        agent_id TEXT NOT NULL,
        about TEXT NOT NULL,
        name TEXT NOT NULL,
        reason TEXT NOT NULL,
        filed_at INTEGER NOT NULL,
        due_at INTEGER,
        answered_at INTEGER,
        upheld INTEGER,
        answer TEXT,
        UNIQUE (about, name)
    )""",
    "CREATE INDEX waiting_contests ON contests (agent_id) WHERE answered_at IS NULL",
)

_DAY = 86_400_000
DECISION_ID = "decision_id"
_BREACH, _DECISION = "breach_id", DECISION_ID
# So many of one agent can wait. The next ones would only fill the disk.
_MOST = 20
# So many the operator gets with one answer. Each can be long.
_PART = 100


class Contests:
    """``terms`` is what the operator has declared about this, or None. After
    ``kept_days`` nobody needs an answer any more."""

    def __init__(self, store, terms, *, put, clock, calendar, breaches, kept_days):
        self._store = store
        self._terms = terms
        self._put = put
        self._clock = clock
        self._now = clock.milliseconds
        self._calendar = calendar
        self._breaches = breaches
        self._kept = kept_days * _DAY

    @staticmethod
    def read(body):
        """Return what a filing is about, breach_id or decision_id, and its name."""
        with checked():
            check_object(body, "the contest", "reason", optional=(_BREACH, _DECISION))
            about = [name for name in (_BREACH, _DECISION) if name in body]
            if len(about) != 1:
                raise bad("the contest: needs either a breach_id or a decision_id")
            check_text(body["reason"], WORDS, "reason")
        (about,), name = about, body[about[0]]
        # The name of a decision becomes a part of a path.
        if type(name) is not str or not is_request_id(name):
            raise bad(f"{about}: this is no name")
        return about, name

    def file(self, body, *, by):
        """Take what the agent ``by`` says, and return the contest. Whoever calls this
        has asked the enforcement point whether a decision is about this agent."""
        about, name = self.read(body)
        with self._store.write() as db:
            if about == _BREACH and name not in self._breaches_of(db, by):
                raise unknown("breach")
            known = db.execute(
                "SELECT contest_id FROM contests WHERE about = ? AND name = ?",
                (about, name),
            ).fetchone()
            if known is not None:
                raise conflict(f"This was contested already: {known[0]}")
            waiting = db.execute(
                """SELECT count(*) FROM contests
                   WHERE agent_id = ? AND answered_at IS NULL""",
                (by,),
            ).fetchone()[0]
            if waiting >= _MOST:
                raise conflict(
                    f"{waiting} contests of this agent wait for an answer. It can file "
                    "the next one after that"
                )
            now, contest = self._now(), f"contest-{uuid.uuid4()}"
            due = self._terms and now + self._terms["answer_days"] * _DAY
            db.execute(
                """INSERT INTO contests (contest_id, agent_id, about, name, reason,
                                         filed_at, due_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (contest, by, about, name, body["reason"], now, due),
            )
            (found,) = self._read(db, contest=contest)
            more = {"due_at": found["due_at"]}
            self._record(db, "contest_filed", found, body["reason"], now, **more)
        return found

    def answer(self, body, *, by):
        """Take what the operator ``by`` says to a contest."""
        with checked():
            check_object(body, "the answer", "contest_id", "upheld", "reason")
            for name in ("contest_id", "reason"):
                check_text(body[name], WORDS, name)
        upheld, reason = body["upheld"], body["reason"]
        if type(upheld) is not bool:
            raise bad("upheld: can be true or false")
        with self._store.write() as db:
            found = self._read(db, contest=body["contest_id"])
            if not found:
                raise unknown("contest")
            (contest,) = found
            if contest["answered_at"] is not None:
                raise conflict("This contest was answered already")
            breach = contest[_BREACH]
            if upheld and breach in self._breaches_of(db, contest["agent_id"]):
                raise conflict("If the agent is right, withdraw the breach first")
            now = self._now()
            (due,) = db.execute(
                """UPDATE contests SET answered_at = ?, upheld = ?, answer = ?
                   WHERE contest_id = ? RETURNING due_at""",
                (now, upheld, reason, body["contest_id"]),
            ).fetchone()
            late = due is not None and now > due
            more = {"by": by, "upheld": upheld, "late": late}
            self._record(db, "contest_answered", contest, reason, now, **more)

    def _breaches_of(self, db, agent):
        """Return the breaches of this agent by their names. One of the rules is not
        its own, although it can have the name of an agent."""
        return {
            each["breach_id"]: each
            for each in self._breaches.all(db)
            if each["agent_id"] == agent and not each["rule"]
        }

    def _record(self, db, event, contest, reason, at, **more):
        about = {name: contest[name] for name in ("contest_id", _BREACH, _DECISION)}
        record = new_record(
            "system_event",
            at=at,
            agent_id=contest["agent_id"],
            reason=reason,
            content={"event": event, **about, **more},
        )
        self._put(db, record)

    def _read(self, db, *, contest=None, agent=None):
        """Return this contest, those of an agent, or all of them, the oldest first."""
        rows = self._rows(db, contest=contest, agent=agent)
        return [self._shown(row) for row in rows]

    @staticmethod
    def _rows(db, *, contest=None, agent=None, after=0, most=-1):
        rows = db.execute(
            """SELECT * FROM contests
               WHERE (?1 IS NULL OR contest_id = ?1) AND (?2 IS NULL OR agent_id = ?2)
                     AND number > ?3
               ORDER BY number LIMIT ?4""",
            (contest, agent, after, most),
        )
        names = [name for name, *_ in rows.description]
        return [dict(zip(names, row, strict=True)) for row in rows]

    def _shown(self, row):
        about, name, upheld = row["about"], row["name"], row["upheld"]
        times = {
            each: row[each] and write_time(row[each])
            for each in ("filed_at", "due_at", "answered_at")
        }
        return {
            "contest_id": row["contest_id"],
            "agent_id": row["agent_id"],
            **{each: name if each == about else None for each in (_BREACH, _DECISION)},
            "reason": row["reason"],
            **times,
            "escalation": self._terms and self._terms["escalation"],
            "upheld": None if upheld is None else bool(upheld),
            "answer": row["answer"],
        }

    def listed(self):
        with self._store.read() as db:
            return self._read(db)

    def page(self, after):
        """Return the next contests after the one with this number. ``next`` is what to
        ask for then, or None after the last one."""
        with self._store.read() as db:
            rows = self._rows(db, after=after, most=_PART + 1)
        found, more = rows[:_PART], rows[_PART:]
        return {
            "contests": [self._shown(row) for row in found],
            "next": found[-1]["number"] if more else None,
        }

    def shown(self, agent):
        """Return what an agent can contest, and what it has contested. It does not hear
        who was harmed."""
        names = ("breach_id", "entry_class", "breached_at", "entered_at", "reason")
        with self._store.read() as db:
            breaches = self._breaches_of(db, agent).values()
            return {
                "agent_id": agent,
                "breaches": [{name: each[name] for name in names} for each in breaches],
                "contests": self._read(db, agent=agent),
            }

    def warnings(self):
        waiting = [each for each in self.listed() if each["answered_at"] is None]
        if not waiting:
            return []
        if len(waiting) == 1:
            said = "1 contest of an agent waits for an answer"
        else:
            said = f"{len(waiting)} contests of agents wait for an answer"
        dated = [each for each in waiting if each["due_at"] is not None]
        if not dated:
            return [f"{said}. Declare in contests until when there has to be one"]
        first = min(dated, key=lambda each: each["due_at"])
        which = "" if len(waiting) == 1 else "the first one "
        said += f", {which}until {first['due_at']}"
        if first["due_at"] < write_time(self._now()):
            said += f": {first['contest_id']} is late"
        return [said]

    def forget(self):
        """Remove what was answered long ago."""
        if not self._clock.read().healthy or self._calendar.pause() is not None:
            return
        self._calendar.remember()
        until = (self._now() - self._kept,)
        with self._store.read() as db:
            query = "SELECT 1 FROM contests WHERE answered_at < ? LIMIT 1"
            if db.execute(query, until).fetchone() is None:
                return
        with self._store.write() as db:
            db.execute("DELETE FROM contests WHERE answered_at < ?", until)
        self._store.untidy = True
