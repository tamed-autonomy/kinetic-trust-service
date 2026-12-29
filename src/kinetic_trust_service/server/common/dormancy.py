"""What a zone remembers about an agent from one reading to the next.

KTP-ENFORCE lets an agent leave Hibernation only after a sustained recovery, so one
reading is never enough. KTP-CORE's trust velocity needs the agent's last score.

Actions of one agent may overlap, so a reading can be stored after a later one. The
readings themselves are therefore kept for a while, and the agent's state is what
they say in order of time.

The Oracle uses this in its own database, and the simulation in ``v3`` in the one for
used requests. It needs Library and nothing else.
"""

from kinetic_trust_library import (
    AuthenticatedHibernationState,
    AuthenticatedTrustMeasurement,
    HibernationState,
    advance_hibernation,
)

__all__ = ["DORMANCY_TABLES", "Dormancy", "Reading", "is_behind"]

# How far an action may be behind the agent's last reading. Its own evaluation lasts
# no longer. A score that arrives later still counts, but only against the agent.
_OVERLAP_SECONDS = 6
# How long single readings are kept, which must exceed the minute of a recovery. A low
# score that is older than all of them counts as if it came just before them.
_KEPT_SECONDS = 120

# What one reading says, strictest first, and a score that says the same to Library.
_LOW, _SETBACK, _GOOD = range(3)
_SCORES = {_LOW: 0, _SETBACK: None, _GOOD: 100}

DORMANCY_TABLES = (
    # The state before the readings that are kept.
    """
    CREATE TABLE IF NOT EXISTS {schema}.agent_dormancy (
        agent TEXT NOT NULL,
        zone TEXT NOT NULL,
        hibernating INTEGER NOT NULL,
        recovering_since INTEGER,
        read_at INTEGER NOT NULL,
        PRIMARY KEY (agent, zone)
    )
    """,
    # One row for each second in which the agent was read.
    """
    CREATE TABLE IF NOT EXISTS {schema}.agent_reading (
        agent TEXT NOT NULL,
        zone TEXT NOT NULL,
        read_at INTEGER NOT NULL,
        kind INTEGER NOT NULL,
        PRIMARY KEY (agent, zone, read_at)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS {schema}.agent_score (
        agent TEXT NOT NULL,
        zone TEXT NOT NULL,
        deployment_digest TEXT NOT NULL,
        effective_trust TEXT NOT NULL,
        measured_at INTEGER NOT NULL,
        PRIMARY KEY (agent, zone, deployment_digest)
    )
    """,
)


def _kind(reading, now):
    """Classify a reading by what Library does with it, so its limits stay there."""
    if advance_hibernation(HibernationState(False, None, now), **reading).hibernating:
        return _LOW
    asleep = HibernationState(True, None, now)
    recovers = advance_hibernation(asleep, **reading).recovering_since is not None
    return _GOOD if recovers else _SETBACK


def _after(state, now, kind):
    return advance_hibernation(
        state, effective_trust=_SCORES[kind], soul_clear=True, now=now
    )


def is_behind(now, state):
    """Tell whether ``now`` is too far behind the last reading for an action."""
    return state.read_at > now + _OVERLAP_SECONDS


def _as_of(state, now):
    """Return the state for a reading at ``now``, which a later one may precede.

    Library refuses the state if it is too far ahead.
    """
    if state.read_at <= now or is_behind(now, state):
        return state
    since = state.recovering_since
    return HibernationState(
        state.hibernating, None if since is None or since > now else since, now
    )


class Reading(tuple):
    """One reading of an agent, as short as the zone remembers it.

    With ``start``, the first reading is the agent's first moment in this zone.
    Otherwise only a score that puts it into Hibernation is.
    """

    __slots__ = ()

    def __new__(cls, *, effective_trust, soul_clear, now, start=False):
        said = dict(effective_trust=effective_trust, soul_clear=soul_clear, now=now)
        return super().__new__(cls, (now, _kind(said, now), start))

    @property
    def good(self):
        """Tell whether this helps the agent to leave Hibernation."""
        return self[1] == _GOOD


class Dormancy:
    """One agent in one zone, in the transaction ``db`` of the caller."""

    def __init__(self, db, agent, zone, *, schema="main"):
        self._db = db
        self._key = (agent, zone)
        self._schema = schema

    def add(self, reading):
        """Put one reading in its place among the others."""
        now, kind, start = reading
        db = self._db
        before = self._before()
        if before is None:
            if not start and kind != _LOW:
                return
            # Readings can outlive the rest of a damaged history. They still count.
            left = [read_at for read_at, _ in self._readings()]
            before = HibernationState(False, None, min([now, *left]))
            self._set_before(before)
        table = f"{self._schema}.agent_reading"
        ((newest,),) = db.execute(
            f"SELECT max(read_at) FROM {table} WHERE agent=? AND zone=?", self._key
        )
        newest = now if newest is None else max(now, newest)
        if kind == _GOOD and now < max(before.read_at, newest - _OVERLAP_SECONDS):
            return
        if now < before.read_at:
            self._set_before(_after(before, before.read_at, kind))
            return
        db.execute(
            f"""INSERT INTO {table} VALUES (?, ?, ?, ?)
                ON CONFLICT DO UPDATE SET kind=min(kind, excluded.kind)""",
            (*self._key, now, kind),
        )
        old = (*self._key, newest - _KEPT_SECONDS)
        for reading in self._readings(until=old[-1]):
            before = _after(before, *reading)
        self._set_before(before)
        db.execute(f"DELETE FROM {table} WHERE agent=? AND zone=? AND read_at<?", old)

    def _before(self):
        row = self._db.execute(
            f"""SELECT hibernating, recovering_since, read_at
                FROM {self._schema}.agent_dormancy WHERE agent=? AND zone=?""",
            self._key,
        ).fetchone()
        return None if row is None else HibernationState(bool(row[0]), *row[1:])

    def _set_before(self, state):
        self._db.execute(
            f"""INSERT OR REPLACE INTO {self._schema}.agent_dormancy
                VALUES (?, ?, ?, ?, ?)""",
            (*self._key, state.hibernating, state.recovering_since, state.read_at),
        )

    def _readings(self, *, until=None):
        rows = self._db.execute(
            f"""SELECT read_at, kind FROM {self._schema}.agent_reading
                WHERE agent=? AND zone=? ORDER BY read_at""",
            self._key,
        )
        return [row for row in rows if until is None or row[0] < until]

    def state(self, now=None):
        """Return the state after every reading, or None for an unknown agent.

        With ``now``, it is the state for a reading at that time.
        """
        state = self._before()
        if state is not None:
            for reading in self._readings():
                state = _after(state, *reading)
            if now is not None:
                state = _as_of(state, now)
        return state

    def authenticated(self, evaluated_at):
        """Return the state as Library asks for it, or None for an unknown agent."""
        state = self.state(evaluated_at)
        if state is None:
            return None
        return AuthenticatedHibernationState(*self._key, evaluated_at, state)

    def restart(self, now):
        """Forget every reading. The agent sleeps until good ones follow."""
        for table in ("agent_reading", "agent_score"):
            self._db.execute(
                f"DELETE FROM {self._schema}.{table} WHERE agent=? AND zone=?",
                self._key,
            )
        self._set_before(HibernationState(True, None, now))

    def last_score(self, deployment_digest, *, now):
        """Return the score in this agent's last proof under this declaration.

        A proof that was issued after ``now`` is not an earlier one.
        """
        row = self._db.execute(
            f"""SELECT effective_trust, measured_at FROM {self._schema}.agent_score
                WHERE agent=? AND zone=? AND deployment_digest=?""",
            (*self._key, deployment_digest),
        ).fetchone()
        if row is None or row[1] > now:
            return None
        return AuthenticatedTrustMeasurement(*self._key, deployment_digest, *row)

    def keep_score(self, deployment_digest, effective_trust, *, now):
        self._db.execute(
            f"""INSERT INTO {self._schema}.agent_score VALUES (?, ?, ?, ?, ?)
                ON CONFLICT DO UPDATE SET
                    effective_trust=excluded.effective_trust,
                    measured_at=excluded.measured_at
                WHERE excluded.measured_at >= measured_at""",
            (*self._key, deployment_digest, str(effective_trust), now),
        )
