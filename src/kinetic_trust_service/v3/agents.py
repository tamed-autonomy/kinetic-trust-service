"""What the zone remembers about each agent from one reading to the next.

The replay database holds it, because every receiver shares that file. KTP-ENFORCE
lets an agent leave Hibernation only after a sustained recovery, so one reading is
never enough. KTP-CORE's trust velocity needs the agent's last score.

Actions of one agent may overlap, so a reading can be stored after a later one. The
readings themselves are therefore kept for a while, and the agent's state is what
they say in order of time.
"""

import sqlite3
from contextlib import closing, contextmanager
from threading import local as thread_local

from kinetic_trust_library import (
    AuthenticatedHibernationState,
    AuthenticatedTrustMeasurement,
    HibernationState,
    advance_hibernation,
)

from .flight_recorder import WAIT, ledger_file

__all__ = ["AgentMemory", "is_behind"]

# How far an action may be behind the agent's last reading. Its own evaluation lasts
# no longer. A score that arrives later still counts, but only against the agent.
_OVERLAP_SECONDS = 6
# How long single readings are kept, which must exceed the minute of a recovery. A low
# score that is older than all of them counts as if it came just before them.
_KEPT_SECONDS = 120

# What one reading says, strictest first, and a score that says the same to Library.
_LOW, _SETBACK, _GOOD = range(3)
_SCORES = {_LOW: 0, _SETBACK: None, _GOOD: 100}

_TABLES = (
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


class AgentMemory:
    """One agent in one zone, as the replay database ``database`` remembers it."""

    def __init__(self, database, *, agent, zone):
        self._database = database
        self._key = (agent, zone)
        self._joined = thread_local()
        # Readings that no committed transaction holds yet. Storing one twice does
        # not matter, but none may be lost.
        self._unsaved = {}

    @contextmanager
    def within(self, connection):
        """Use the caller's transaction, which has the database attached and locked.

        The caller commits before this ends. If that fails, ``save`` stores what was
        read in the meantime.
        """
        self._joined.connection, self._joined.saved = connection, []
        try:
            with self._transaction():
                pass
            yield
            self._forget(self._joined.saved)
        finally:
            self._joined.connection = None

    @contextmanager
    def _transaction(self, *, create=False):
        """Lock the database, and store the unsaved readings first."""
        joined = getattr(self._joined, "connection", None)
        if joined is not None:
            self._joined.saved += self._store_unsaved(joined, "anchor")
            yield joined, "anchor"
            return
        uri = f"{ledger_file(self._database).as_uri()}?mode={'rwc' if create else 'rw'}"
        with closing(sqlite3.connect(uri, uri=True, timeout=WAIT)) as db:
            with db:
                db.execute("BEGIN IMMEDIATE")
                saved = self._store_unsaved(db, "main")
                yield db, "main"
            self._forget(saved)

    def _store_unsaved(self, db, schema):
        for table in _TABLES:
            db.execute(table.format(schema=schema))
        unsaved = tuple(self._unsaved)
        for reading in unsaved:
            self._add(db, schema, *reading)
        return unsaved

    def _forget(self, saved):
        for reading in saved:
            self._unsaved.pop(reading, None)

    def _add(self, db, schema, now, kind, start):
        """Put one reading in its place among the others."""
        before = self._before(db, schema)
        if before is None:
            if not start and kind != _LOW:
                return
            # Readings can outlive the rest of a damaged history. They still count.
            left = [read_at for read_at, _ in self._readings(db, schema)]
            before = HibernationState(False, None, min([now, *left]))
            self._set_before(db, schema, before)
        table = f"{schema}.agent_reading"
        ((newest,),) = db.execute(
            f"SELECT max(read_at) FROM {table} WHERE agent=? AND zone=?", self._key
        )
        newest = now if newest is None else max(now, newest)
        if kind == _GOOD and now < max(before.read_at, newest - _OVERLAP_SECONDS):
            return
        if now < before.read_at:
            self._set_before(db, schema, _after(before, before.read_at, kind))
            return
        db.execute(
            f"""INSERT INTO {table} VALUES (?, ?, ?, ?)
                ON CONFLICT DO UPDATE SET kind=min(kind, excluded.kind)""",
            (*self._key, now, kind),
        )
        old = (*self._key, newest - _KEPT_SECONDS)
        for reading in self._readings(db, schema, until=old[-1]):
            before = _after(before, *reading)
        self._set_before(db, schema, before)
        db.execute(f"DELETE FROM {table} WHERE agent=? AND zone=? AND read_at<?", old)

    def _before(self, db, schema):
        row = db.execute(
            f"""SELECT hibernating, recovering_since, read_at
                FROM {schema}.agent_dormancy WHERE agent=? AND zone=?""",
            self._key,
        ).fetchone()
        return None if row is None else HibernationState(bool(row[0]), *row[1:])

    def _set_before(self, db, schema, state):
        db.execute(
            f"INSERT OR REPLACE INTO {schema}.agent_dormancy VALUES (?, ?, ?, ?, ?)",
            (*self._key, state.hibernating, state.recovering_since, state.read_at),
        )

    def _readings(self, db, schema, *, until=None):
        rows = db.execute(
            f"""SELECT read_at, kind FROM {schema}.agent_reading
                WHERE agent=? AND zone=? ORDER BY read_at""",
            self._key,
        )
        return [row for row in rows if until is None or row[0] < until]

    def _state(self, db, schema):
        """Return the state after every reading, or None for an unknown agent."""
        state = self._before(db, schema)
        if state is not None:
            for reading in self._readings(db, schema):
                state = _after(state, *reading)
        return state

    def keep(self, *, effective_trust, soul_clear, now, accepted=True, start=False):
        """Count one reading. Return the agent's state, or None if nobody knows it.

        A good score counts only if the reading was ``accepted``. Anything else counts
        always, however late it comes. With ``start``, the first reading is the
        agent's first moment in this zone. Otherwise only a score that puts it into
        Hibernation is.

        If this raises, the reading is not lost. The next transaction stores it.
        """
        reading = dict(effective_trust=effective_trust, soul_clear=soul_clear, now=now)
        kind = _kind(reading, now)
        if accepted or kind != _GOOD:
            self._unsaved[now, kind, start] = None
        with self._transaction(create=start) as (db, schema):
            return self._state(db, schema)

    def save(self):
        """Store the readings that an earlier transaction could not store."""
        if self._unsaved:
            with self._transaction():
                pass

    def dormancy(self, *, actor, zone, evaluated_at):
        """Answer Library, or give no answer about an agent that nobody remembers."""
        if (actor, zone) != self._key:
            return None
        with self._transaction() as (db, schema):
            state = self._state(db, schema)
        if state is None:
            return None
        seen = _as_of(state, evaluated_at)
        return AuthenticatedHibernationState(actor, zone, evaluated_at, seen)

    def last_score(self, deployment_digest, *, now):
        """Return the score in this agent's last proof under this declaration.

        A proof that was issued after ``now`` is not an earlier one.
        """
        with self._transaction(create=True) as (db, schema):
            row = db.execute(
                f"""SELECT effective_trust, measured_at FROM {schema}.agent_score
                    WHERE agent=? AND zone=? AND deployment_digest=?""",
                (*self._key, deployment_digest),
            ).fetchone()
        if row is None or row[1] > now:
            return None
        return AuthenticatedTrustMeasurement(*self._key, deployment_digest, *row)

    def keep_score(self, deployment_digest, effective_trust, *, now):
        with self._transaction(create=True) as (db, schema):
            db.execute(
                f"""INSERT INTO {schema}.agent_score VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT DO UPDATE SET
                        effective_trust=excluded.effective_trust,
                        measured_at=excluded.measured_at
                    WHERE excluded.measured_at >= measured_at""",
                (*self._key, deployment_digest, str(effective_trust), now),
            )
