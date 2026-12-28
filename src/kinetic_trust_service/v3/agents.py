"""What the zone remembers about each agent from one reading to the next.

The replay database holds it, because every receiver shares that file. KTP-ENFORCE
lets an agent leave Hibernation only after a sustained recovery, so one reading is
never enough. KTP-CORE's trust velocity needs the agent's last score.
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

__all__ = ["AgentMemory"]

# Actions of one agent may overlap, so a reading can be stored after a later one.
# It is no later than this, because no evaluation lasts longer.
_OVERLAP_SECONDS = 6

_TABLES = (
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


def _stricter(one, other):
    """Combine two readings that did not know of each other."""
    if not (one.hibernating or other.hibernating):
        return HibernationState(False, None, max(one.read_at, other.read_at))
    recovering = (one.recovering_since, other.recovering_since)
    return HibernationState(
        True,
        None if None in recovering else max(recovering),
        max(one.read_at, other.read_at),
    )


def _as_of(state, now):
    """Return the state for a reading at ``now``, which a later one may precede."""
    if not now < state.read_at <= now + _OVERLAP_SECONDS:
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

    @contextmanager
    def within(self, connection):
        """Use the caller's transaction, which has the database attached and locked."""
        self._joined.connection = connection
        try:
            yield
        finally:
            self._joined.connection = None

    @contextmanager
    def _transaction(self, *, create=False):
        joined = getattr(self._joined, "connection", None)
        if joined is not None:
            yield joined, "anchor"
            return
        uri = f"{ledger_file(self._database).as_uri()}?mode={'rwc' if create else 'rw'}"
        with closing(sqlite3.connect(uri, uri=True, timeout=WAIT)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if create:
                for table in _TABLES:
                    db.execute(table.format(schema="main"))
            yield db, "main"

    def _stored(self, db, schema):
        row = db.execute(
            f"""SELECT hibernating, recovering_since, read_at
                FROM {schema}.agent_dormancy WHERE agent=? AND zone=?""",
            self._key,
        ).fetchone()
        return None if row is None else HibernationState(bool(row[0]), *row[1:])

    def _store(self, db, schema, state):
        db.execute(
            f"INSERT OR REPLACE INTO {schema}.agent_dormancy VALUES (?, ?, ?, ?, ?)",
            (*self._key, state.hibernating, state.recovering_since, state.read_at),
        )

    def advance(self, *, effective_trust, soul_clear, now):
        """Count a reading that was made to issue a proof.

        The first one is the agent's first moment in this zone. Raise Library's
        ``ValidationError`` if ``now`` is too far behind the last reading.
        """
        with self._transaction(create=True) as (db, schema):
            stored = self._stored(db, schema) or HibernationState(False, None, now)
            state = advance_hibernation(
                _as_of(stored, now),
                effective_trust=effective_trust,
                soul_clear=soul_clear,
                now=now,
            )
            if stored.read_at > now:
                state = _stricter(stored, state)
            self._store(db, schema, state)

    def reading(self):
        """Return the source of one evaluation, which also keeps its outcome."""
        return _Reading(self)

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


class _Reading:
    def __init__(self, memory):
        self._memory = memory
        self._before = None

    def source(self, *, actor, zone, evaluated_at):
        """Answer Library, or give no answer about an agent that nobody remembers."""
        if (actor, zone) != self._memory._key:
            return None
        with self._memory._transaction() as (db, schema):
            self._before = self._memory._stored(db, schema)
        if self._before is None:
            return None
        seen = _as_of(self._before, evaluated_at)
        return AuthenticatedHibernationState(actor, zone, evaluated_at, seen)

    def keep(self, state):
        """Store what the evaluation left behind. ``None`` means it read nothing."""
        if state is None:
            return
        with self._memory._transaction() as (db, schema):
            stored = self._memory._stored(db, schema)
            if stored is not None and (
                stored != self._before or stored.read_at > state.read_at
            ):
                # Another action of this agent was read in the meantime.
                state = _stricter(stored, state)
            self._memory._store(db, schema, state)
