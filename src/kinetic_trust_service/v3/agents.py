"""What the zone remembers about each agent from one reading to the next.

The replay database holds it, because every receiver shares that file. The rules are
in ``server.common.dormancy``, which the Oracle uses as well.
"""

import sqlite3
from contextlib import closing, contextmanager
from threading import local as thread_local

from kinetic_trust_service.server.common.dormancy import (
    DORMANCY_TABLES,
    Dormancy,
    Reading,
    is_behind,
)

from .flight_recorder import WAIT, ledger_file

__all__ = ["AgentMemory", "is_behind"]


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
            memory = Dormancy(joined, *self._key, schema="anchor")
            self._joined.saved += self._store_unsaved(joined, memory, "anchor")
            yield memory
            return
        uri = f"{ledger_file(self._database).as_uri()}?mode={'rwc' if create else 'rw'}"
        with closing(sqlite3.connect(uri, uri=True, timeout=WAIT)) as db:
            with db:
                db.execute("BEGIN IMMEDIATE")
                memory = Dormancy(db, *self._key)
                saved = self._store_unsaved(db, memory, "main")
                yield memory
            self._forget(saved)

    def _store_unsaved(self, db, memory, schema):
        for table in DORMANCY_TABLES:
            db.execute(table.format(schema=schema))
        unsaved = tuple(self._unsaved)
        for reading in unsaved:
            memory.add(reading)
        return unsaved

    def _forget(self, saved):
        for reading in saved:
            self._unsaved.pop(reading, None)

    def keep(self, *, effective_trust, soul_clear, now, accepted=True, start=False):
        """Count one reading. Return the agent's state, or None if nobody knows it.

        A good score counts only if the reading was ``accepted``. Anything else counts
        always, however late it comes. With ``start``, the first reading is the
        agent's first moment in this zone. Otherwise only a score that puts it into
        Hibernation is.

        If this raises, the reading is not lost. The next transaction stores it.
        """
        reading = Reading(
            effective_trust=effective_trust, soul_clear=soul_clear, now=now, start=start
        )
        if accepted or not reading.good:
            self._unsaved[reading] = None
        with self._transaction(create=start) as memory:
            return memory.state()

    def save(self):
        """Store the readings that an earlier transaction could not store."""
        if self._unsaved:
            with self._transaction():
                pass

    def dormancy(self, *, actor, zone, evaluated_at):
        """Answer Library, or give no answer about an agent that nobody remembers."""
        if (actor, zone) != self._key:
            return None
        with self._transaction() as memory:
            return memory.authenticated(evaluated_at)

    def last_score(self, deployment_digest, *, now):
        """Return the score in this agent's last proof under this declaration.

        A proof that was issued after ``now`` is not an earlier one.
        """
        with self._transaction(create=True) as memory:
            return memory.last_score(deployment_digest, now=now)

    def keep_score(self, deployment_digest, effective_trust, *, now):
        with self._transaction(create=True) as memory:
            memory.keep_score(deployment_digest, effective_trust, now=now)
