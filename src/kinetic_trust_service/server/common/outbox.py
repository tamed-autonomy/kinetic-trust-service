"""Records that wait with their sender until the Flight Recorder confirms them.

A program puts a record into its own database in the transaction that does the work.
So whatever happened is recorded, even if the program or the recorder ends just then.
"""

import asyncio
import json
import logging
import re

from .client import CallFailed
from .records import new_record, pack_record
from .store import NotShared

__all__ = ["OUTBOX_TABLES", "Outbox"]

_LOG = logging.getLogger("kinetic_trust_service.server")

OUTBOX_TABLES = (
    """CREATE TABLE outbox (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        at INTEGER NOT NULL,
        raw BLOB NOT NULL
    )""",
    # The newest receipt of each recorder that this program has ever used.
    """CREATE TABLE receipts (
        recorder TEXT PRIMARY KEY,
        position INTEGER NOT NULL,
        record_hash TEXT NOT NULL
    ) WITHOUT ROWID""",
)

_PATH = "/v1/flight-recorder/records"
_HASH = re.compile("sha256:[0-9a-f]{64}")
_PAUSE = 0.1
# This package's choice: how long the recorder may be silent.
_LONGEST_SILENCE = 60
# Waiting does not help here. One of the two files is not the right one.
_FINAL = ("RECORD_CONFLICT", "RECORDER_IS_BEHIND", "SENDER_IS_BEHIND")


class Outbox:
    """The records of one program that ``recorder`` does not have yet.

    ``connect`` makes a client for the recorder, ``now`` gives milliseconds since
    1970, and ``again`` is the pause after a failure in seconds. ``watchers`` are
    functions that hear of each receipt, in the transaction that stores it. They get
    this transaction, the name of the record, and its hash in the chain.
    """

    def __init__(self, store, *, recorder, connect, now, again=1):
        self._store = store
        self._recorder = recorder
        self._connect = connect
        self._now = now
        self._again = again
        self.watchers = []
        # Tells, in a transaction, whether nothing may be sent yet, because somebody has to
        # hear of the receipts and is not there.
        self.holds = None
        # Hears of each new record, with its number, in the transaction that puts it.
        self.named = None
        self._start = None
        self._started = False
        self._failure = None
        self._final = None

    def put(self, db, record):
        """Add a record in the transaction ``db``, or raise ValueError."""
        _, raw = pack_record(record)
        query = "INSERT INTO outbox (at, raw) VALUES (?, ?)"
        number = db.execute(query, (self._now(), raw)).lastrowid
        if self.named is not None:
            self.named(db, number, record)

    def announce(self, content):
        """Record the start of the program, if this has not happened yet."""
        if self._start is None:
            record = new_record("system_event", at=self._now(), content=content)
            try:
                with self._store.write() as db:
                    self.put(db, record)
                    # The recorder can confirm it as soon as it is stored.
                    self._start = record["record_id"]
            except BaseException:
                self._start = None
                raise

    def problem(self):
        """Say why nothing more may happen in this program, or return None."""
        if self._final is not None:
            return f"the Flight Recorder refuses a record: {self._final}"
        with self._store.read() as db:
            found = db.execute("SELECT at FROM outbox ORDER BY number LIMIT 1")
            oldest = found.fetchone()
        if oldest and self._now() - oldest[0] > _LONGEST_SILENCE * 1000:
            why = self._failure or "it was not asked yet"
            return f"no word from the Flight Recorder for 60 seconds: {why}"
        if not self._started:
            return "the Flight Recorder has not confirmed the start yet"
        return None

    async def deliver(self):
        """Send each record until it is confirmed, one after the other, for ever."""
        client = self._connect()
        try:
            while True:
                found = await asyncio.to_thread(self._next)
                if found is None:
                    await asyncio.sleep(_PAUSE)
                elif not await self._send(client, *found):
                    await asyncio.sleep(self._again)
        finally:
            await client.close()

    def _next(self):
        """Return the oldest record with its number, and the newest receipt."""
        with self._store.read() as db:
            if self.holds is not None and self.holds(db):
                return None
            found = db.execute(
                "SELECT number, raw FROM outbox ORDER BY number LIMIT 1"
            ).fetchone()
            if found is None:
                return None
            receipt = db.execute(
                "SELECT position, record_hash FROM receipts WHERE recorder = ?",
                (self._recorder,),
            ).fetchone()
        number, raw = found
        return number, json.loads(raw), receipt

    async def _send(self, client, number, record, receipt):
        """Return whether the recorder has this record now."""
        headers = {}
        if receipt is not None:
            headers["X-KTP-Last-Receipt"] = "{} {}".format(*receipt)
        try:
            # The recorder knows a record that comes twice.
            reply = await client.ask("POST", _PATH, record, headers=headers, again=True)
            code = None if reply.status == 202 else reply.code()
            answer = reply.json()
        except CallFailed as error:
            return self._failed(str(error))
        if code is not None:
            if code in _FINAL:
                self._final = code
            return self._failed(code)
        position, record_hash = answer.get("chain_position"), answer.get("record_hash")
        if (
            answer.get("record_id") != record["record_id"]
            or type(position) is not int
            or position < 1
            or type(record_hash) is not str
            or not _HASH.fullmatch(record_hash)
        ):
            return self._failed("its receipt cannot be read")
        receipt = position, record_hash
        name = record["record_id"]
        try:
            await asyncio.to_thread(self._confirm, number, name, *receipt)
        except NotShared:
            return self._failed("its receipt cannot be stored now")
        self._failure = self._final = None
        if record["record_id"] == self._start:
            self._started = True
        return True

    def _failed(self, why):
        if why != self._failure:
            _LOG.error("the Flight Recorder does not confirm a record: %s", why)
        self._failure = why
        return False

    def _confirm(self, number, name, position, record_hash):
        with self._store.write() as db:
            for watcher in self.watchers:
                watcher(db, name, record_hash)
            db.execute("DELETE FROM outbox WHERE number = ?", (number,))
            # A record that comes there twice gets the receipt from then again.
            db.execute(
                """INSERT INTO receipts VALUES (?, ?, ?)
                   ON CONFLICT (recorder) DO UPDATE
                   SET position = excluded.position, record_hash = excluded.record_hash
                   WHERE excluded.position > position""",
                (self._recorder, position, record_hash),
            )
        self._store.untidy = True
