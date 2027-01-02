"""What the Oracle has not heard yet of what the agents have done.

Only a report that this program has seen again in the protected data is told, and only
once the Flight Recorder has the record of that. The Oracle knows what it means for the
trust in the agent.
"""

import asyncio
import logging

from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.client import CallFailed
from ..common.records import read_time, write_time

__all__ = ["ACT_TABLES", "Acts"]

_LOG = logging.getLogger("kinetic_trust_service.server")

ACT_TABLES = (
    # ``observation`` is the name of the record that says that it was done, and
    # ``record_hash`` the place of that record in the chain.
    """CREATE TABLE untold_acts (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        decision_id TEXT NOT NULL UNIQUE,
        agent_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        decided_at INTEGER NOT NULL,
        facts_taken_at INTEGER NOT NULL,
        observation TEXT UNIQUE,
        record_hash TEXT
    )""",
    "CREATE INDEX acts_to_tell ON untold_acts (number) WHERE record_hash IS NOT NULL",
)

_PAGE = "/v1/acts"
_PAUSE = 5
# The Oracle takes no more at once, neither acts nor bytes.
_AT_ONCE = 100
_BYTES_AT_ONCE = 2**15


class Acts:
    def __init__(self, store):
        self._store = store
        # Why the Oracle has not taken the last ones, or None.
        self._failure = None

    def warnings(self):
        """Say it if the Oracle does not count what is done."""
        if (why := self._failure) is None:
            return []
        query = "SELECT count(*) FROM untold_acts WHERE record_hash IS NOT NULL"
        with self._store.read() as db:
            (count,) = db.execute(query).fetchone()
        return [f"the Oracle has not counted {count} acts of the agents: {why}"]

    def decided(self, db, record):
        """Note a permitted decision, in the transaction that does what it permits."""
        content = record["content"]
        db.execute(
            """INSERT INTO untold_acts (decision_id, agent_id, request_id, decided_at,
                                        facts_taken_at) VALUES (?, ?, ?, ?, ?)""",
            (
                *(record["record_id"], record["agent_id"], content["request_id"]),
                *(read_time(record["timestamp"]), read_time(content["facts_taken_at"])),
            ),
        )

    def seen(self, db, decision, observation):
        """Note the name of the record that says that it was done."""
        db.execute(
            "UPDATE untold_acts SET observation = ? WHERE decision_id = ?",
            (observation, decision),
        )

    def lost(self, db, decision):
        """The protected data does not show it any more, so nobody can say it."""
        db.execute("DELETE FROM untold_acts WHERE decision_id = ?", (decision,))

    def confirmed(self, db, name, record_hash):
        """Hear that a record is in the chain."""
        db.execute(
            "UPDATE untold_acts SET record_hash = ? WHERE observation = ?",
            (record_hash, name),
        )

    async def tell(self, ask):
        """Tell the Oracle again and again. ``ask`` sends it one question."""
        while True:
            if not await self.tell_once(ask):
                await asyncio.sleep(_PAUSE)

    async def tell_once(self, ask):
        """Tell the oldest ones, and return whether there can be more."""
        acts, more = await asyncio.to_thread(self._untold)
        if not acts:
            self._failure = None
            return False
        try:
            # The Oracle knows one that it hears twice.
            reply = await ask("POST", _PAGE, {"acts": acts}, again=True)
            if reply.status != 204:
                raise CallFailed(f"it answers {reply.status}")
        except CallFailed as error:
            _LOG.warning("the Oracle has not counted what was done: %s", error)
            self._failure = str(error)
            return False
        await asyncio.to_thread(self._heard, acts)
        self._failure = None
        return more

    def _untold(self):
        """Return the oldest ones, and whether there can be more."""
        names = "decision_id", "agent_id", "request_id", "record_hash"
        found, size = [], 0
        with self._store.read() as db:
            rows = db.execute(
                f"""SELECT decided_at, facts_taken_at, {", ".join(names)}
                    FROM untold_acts WHERE record_hash IS NOT NULL
                    ORDER BY number LIMIT ?""",
                (_AT_ONCE,),
            )
            for decided_at, taken_at, *plain in rows:
                act = {
                    **dict(zip(names, plain, strict=True)),
                    "decided_at": write_time(decided_at),
                    "facts_taken_at": write_time(taken_at),
                }
                size += len(canonical_json(act))
                if found and size > _BYTES_AT_ONCE:
                    return found, True
                found.append(act)
        return found, len(found) == _AT_ONCE

    def _heard(self, acts):
        with self._store.write() as db:
            db.executemany(
                "DELETE FROM untold_acts WHERE decision_id = ?",
                [(act["decision_id"],) for act in acts],
            )
