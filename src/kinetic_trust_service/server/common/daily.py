"""How much one agent can have recorded in a day.

What an agent asks for leaves records, and nobody deletes those before their time. So one
that asks without end could fill the disk, and a full disk stops the zone. After as many
requests as the operator has declared, the rest of the day leaves two records: that the
limit was reached, and how many requests came after that.
"""

from .records import new_record, write_time
from .refusal import too_much

__all__ = ["DAILY_TABLES", "Daily", "day_of"]

DAILY_TABLES = (
    """CREATE TABLE daily (
        day INTEGER NOT NULL,
        agent_id TEXT NOT NULL,
        recorded INTEGER NOT NULL,
        refused INTEGER NOT NULL,
        PRIMARY KEY (day, agent_id)
    ) WITHOUT ROWID""",
)

_DAY = 24 * 60 * 60 * 1000


def day_of(at):
    """Return the date of a moment, in UTC."""
    return write_time(at)[:10]


class Daily:
    """``most`` requests of each agent are recorded in a day of UTC.

    ``put`` stores a record with a change.
    """

    def __init__(self, store, most, *, put, clock):
        self._store = store
        self._most = most
        self._put = put
        self._clock = clock

    def admit(self, agent):
        """Raise Refusal if enough of an agent is recorded today."""
        now = self._clock.milliseconds()
        day = now // _DAY
        # Most requests are not refused, and those do not wait for a change.
        if not self._is_used_up(day, agent):
            return
        with self._store.write() as db:
            found = db.execute(
                """UPDATE daily SET refused = refused + 1
                   WHERE day = ? AND agent_id = ? RETURNING refused""",
                (day, agent),
            ).fetchone()
            if found is None:
                # The day has just ended.
                return
            if found == (1,):
                self._say(db, "daily_limit_reached", day, agent)
        raise too_much(
            "This agent had all its requests for today",
            wait=-(-((day + 1) * _DAY - now) // 1000),
        )

    def _is_used_up(self, day, agent):
        with self._store.read() as db:
            found = db.execute(
                "SELECT recorded FROM daily WHERE day = ? AND agent_id = ?",
                (day, agent),
            ).fetchone()
        return found is not None and found[0] >= self._most

    def count(self, db, agent):
        """Count a request in the transaction that stores its record."""
        db.execute(
            """INSERT INTO daily VALUES (?, ?, 1, 0)
               ON CONFLICT DO UPDATE SET recorded = recorded + 1""",
            (self._clock.milliseconds() // _DAY, agent),
        )

    def close(self):
        """Record what was refused on any other day, and forget that day.

        One in the future goes too. The clock was wrong then, and the agent has to find
        that day unused when it comes. While nobody trusts the clock, no day ends.
        """
        reading = self._clock.read()
        if not reading.healthy:
            return
        today = (reading.time * 1000 // _DAY,)
        with self._store.write() as db:
            rows = db.execute(
                """SELECT day, agent_id, refused FROM daily
                   WHERE day <> ? AND refused > 0 ORDER BY day, agent_id""",
                today,
            )
            for day, agent, refused in rows.fetchall():
                self._say(db, "requests_not_recorded", day, agent, refused=refused)
            db.execute("DELETE FROM daily WHERE day <> ?", today)

    def _say(self, db, event, day, agent, **more):
        content = {
            "event": event,
            "day": day_of(day * _DAY),
            "limit": self._most,
            **more,
        }
        record = new_record(
            "system_event",
            at=self._clock.milliseconds(),
            agent_id=agent,
            content=content,
        )
        self._put(db, record)

    def warnings(self):
        """Say which agents get no answer any more today."""
        with self._store.read() as db:
            rows = db.execute(
                """SELECT agent_id, refused FROM daily
                   WHERE day = ? AND refused > 0 ORDER BY agent_id""",
                (self._clock.milliseconds() // _DAY,),
            ).fetchall()
        return [
            f"{agent} had its {self._most} requests for today. "
            f"{refused} more were refused"
            for agent, refused in rows
        ]
