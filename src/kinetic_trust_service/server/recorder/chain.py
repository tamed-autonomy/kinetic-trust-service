"""The records, each bound to the one before it.

The hash of a record covers the hash of its content, and not the content. The hash of
the content also covers a random value. So a content can be deleted later: the chain
still holds, and nobody can find out from a hash what the content was.

A chain shows every change except one: that its newest records were removed. For that,
each sender keeps the receipt of its newest record and shows it with the next one.
"""

import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from threading import Lock

import rfc8785

from ..common.records import check_record, new_record, write_time

__all__ = [
    "CHAIN_TABLES",
    "Chain",
    "Page",
    "Receipt",
    "RecordRefused",
    "Report",
    "Search",
]

_LOG = logging.getLogger("kinetic_trust_service.server")

CHAIN_TABLES = (
    """CREATE TABLE chain (
        position INTEGER PRIMARY KEY,
        record_id TEXT NOT NULL UNIQUE,
        record_type TEXT NOT NULL,
        sender TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        previous_hash TEXT,
        content_hash TEXT NOT NULL,
        record_hash TEXT NOT NULL
    )""",
    "CREATE INDEX by_sender ON chain (sender, position)",
    # What a search needs stands beside the content, so that it goes with it.
    """CREATE TABLE contents (
        position INTEGER PRIMARY KEY REFERENCES chain (position),
        at INTEGER NOT NULL,
        agent_id TEXT,
        supervision TEXT,
        reason TEXT,
        salt BLOB NOT NULL,
        raw BLOB NOT NULL
    )""",
    "CREATE INDEX by_time ON contents (at)",
    "CREATE INDEX by_agent ON contents (agent_id, at)",
)

_FORMAT = "ktp-flight-recorder-chain-v1"
_CHAIN = """position, record_id, record_type, sender, received_at, previous_hash,
            content_hash, record_hash"""
_CURSOR = re.compile(r"([0-9]{1,15})-([0-9]{1,15})")
# KTP-AUDIT recommends to check the chain every hour.
_CHECK_EVERY = 3600
_LONGEST_PART = 10_000
_LONGEST_PAGE = 100
_LARGEST_PAGE = 2**19


class RecordRefused(Exception):
    """This cannot be stored or found. ``code`` is for the caller."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Receipt:
    record_id: str
    position: int
    record_hash: str


@dataclass(frozen=True)
class Report:
    """How many records were right, and what is wrong with the next one."""

    checked: int
    problem: str | None


@dataclass(frozen=True)
class Search:
    """What to look for. Times are in milliseconds, and ``end`` is not included."""

    start: int | None = None
    end: int | None = None
    agent_id: str | None = None
    record_type: str | None = None
    result: str | None = None  # "allowed" or "denied"
    reason: str | None = None
    limit: int = _LONGEST_PAGE
    cursor: str | None = None

    def shown(self):
        """Return the filters that are in use, as a caller writes them."""
        return {
            name: write_time(value) if name in ("start", "end") else value
            for name in ("start", "end", "agent_id", "record_type", "result", "reason")
            if (value := getattr(self, name)) is not None
        }


@dataclass(frozen=True)
class Page:
    total: int
    records: list
    cursor: str | None


def _hash(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _record_hash(entry):
    position, record_id, record_type, sender, received_at, previous, content = entry
    return _hash(
        rfc8785.dumps(
            {
                "format": _FORMAT,
                "sequence_number": position,
                "previous_hash": previous,
                "record_id": record_id,
                "record_type": record_type,
                "sender": sender,
                "received_at": write_time(received_at),
                "content_hash": content,
            }
        )
    )


def _index(record):
    """Return what a search looks at."""
    return (
        check_record(record),
        record["agent_id"],
        record["supervision"],
        record["reason"],
    )


def _flaw(number, previous, row):
    """Compute the hashes of one record again. Return what is wrong, or None."""
    *entry, record_hash = row[:8]
    salt, raw, *index = row[8:]
    position, _, _, _, _, stated, content_hash = entry
    if position != number:
        return f"record {number} is missing"
    if stated != previous:
        return f"record {number} does not follow the one before"
    if _record_hash(entry) != record_hash:
        return f"record {number} was changed"
    if raw is None:
        return f"the content of record {number} is missing"
    if _hash(salt + raw) != content_hash:
        return f"the content of record {number} was changed"
    if _index(json.loads(raw)) != tuple(index):
        return f"the search index of record {number} was changed"
    return None


def _conditions(search):
    """Return the parts of a search as SQL, and their values."""
    denied = "silent_veto"
    found = [
        ("at >= ?", search.start),
        ("at < ?", search.end),
        ("agent_id = ?", search.agent_id),
        ("record_type = ?", search.record_type),
        ("reason = ?", search.reason),
        ("supervision = ?", denied if search.result == "denied" else None),
        ("supervision != ?", denied if search.result == "allowed" else None),
    ]
    return [(text, value) for text, value in found if value is not None]


class Chain:
    """The records of the recorder ``owner``.

    ``now`` gives milliseconds since 1970, and ``steady`` seconds that never jump.
    """

    def __init__(self, store, *, owner, now, steady=time.monotonic):
        self._store = store
        self._owner = owner
        self._now = now
        self._steady = steady
        self._checking = Lock()
        self._broken = None
        self._behind = None
        self._check()

    def problem(self):
        """Say why these records cannot be relied on, or return None."""
        return self._broken or self._behind

    def look(self):
        """Check the whole chain, if that was an hour ago."""
        if self._steady() >= self._next_check:
            self._check()

    def _check(self):
        with self._checking:
            self._next_check = self._steady() + _CHECK_EVERY
            report = self.verify()
            if report.problem is None:
                _LOG.info("the chain holds: %d records", report.checked)
            else:
                # A broken chain stays broken until somebody has looked at it.
                self._broken = f"the chain is broken: {report.problem}"
                _LOG.error("%s", self._broken)

    def append(self, record, *, sender, after=None):
        """Store a record for good, and return its receipt.

        ``after`` is the position and the hash of the sender's newest receipt.
        """
        try:
            at, agent_id, supervision, reason = _index(record)
            raw = rfc8785.dumps(record)
        except ValueError as error:
            raise RecordRefused("BAD_REQUEST", str(error)) from None
        name = record["record_id"]
        with self._store.write() as db:
            known = db.execute(
                """SELECT position, record_hash, sender, raw
                   FROM chain LEFT JOIN contents USING (position)
                   WHERE record_id = ?""",
                (name,),
            ).fetchone()
            if known is not None:
                position, record_hash, *content = known
                if content != [sender, raw]:
                    raise RecordRefused(
                        "RECORD_CONFLICT", "Another record has this record_id"
                    )
                return Receipt(name, position, record_hash)
            if sender != self._owner:
                self._compare(db, sender, after)
            newest = db.execute(
                "SELECT position, record_hash FROM chain ORDER BY position DESC LIMIT 1"
            ).fetchone()
            last, previous = newest or (0, None)
            position, salt = last + 1, os.urandom(32)
            entry = (
                position,
                name,
                record["record_type"],
                sender,
                self._now(),
                previous,
                _hash(salt + raw),
            )
            record_hash = _record_hash(entry)
            db.execute(
                f"INSERT INTO chain ({_CHAIN}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (*entry, record_hash),
            )
            db.execute(
                """INSERT INTO contents
                   (position, at, agent_id, supervision, reason, salt, raw)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (position, at, agent_id, supervision, reason, salt, raw),
            )
        return Receipt(name, position, record_hash)

    def _compare(self, db, sender, after):
        """Refuse a record if one side has forgotten what the other one knows."""
        newest = db.execute(
            """SELECT position, record_hash FROM chain WHERE sender = ?
               ORDER BY position DESC LIMIT 1""",
            (sender,),
        ).fetchone()
        if newest == after:
            return
        known = (
            after is None
            or db.execute(
                """SELECT 1 FROM chain
               WHERE position = ? AND record_hash = ? AND sender = ?""",
                (*after, sender),
            ).fetchone()
        )
        if known:
            _LOG.error("%s has forgotten its newest records", sender)
            raise RecordRefused(
                "SENDER_IS_BEHIND", "The recorder has newer records of this sender"
            )
        self._behind = f"{sender} has a receipt for record {after[0]}, which is missing"
        _LOG.error("%s", self._behind)
        raise RecordRefused(
            "RECORDER_IS_BEHIND",
            "The recorder does not have the record of this receipt",
        )

    def verify(self, first=None, last=None, *, most=_LONGEST_PART):
        """Check the whole chain, or the part between two records."""
        with self._store.read() as db:
            if first is None:
                return self._examine(db, 1, None)
            start, end = (self._position(db, name) for name in (first, last))
            if not 0 <= end - start < most:
                raise RecordRefused(
                    "BAD_REQUEST", f"Ask for 1 to {most} records, the oldest first"
                )
            return self._examine(db, start, end)

    @staticmethod
    def _position(db, name):
        found = db.execute(
            "SELECT position FROM chain WHERE record_id = ?", (name,)
        ).fetchone()
        if found is None:
            raise RecordRefused("NOT_FOUND", "There is no such record")
        return found[0]

    @staticmethod
    def _examine(db, first, last):
        """Compute every hash again, from the oldest record to the newest."""
        (previous,) = db.execute(
            "SELECT max(record_hash) FROM chain WHERE position = ?", (first - 1,)
        ).fetchone()
        number = first - 1
        rows = db.execute(
            f"""SELECT {_CHAIN}, salt, raw, at, agent_id, supervision, reason
                FROM chain LEFT JOIN contents USING (position)
                WHERE position BETWEEN ? AND ? ORDER BY position""",
            (first, last or 2**62),
        )
        for number, row in enumerate(rows, first):
            try:
                flaw = _flaw(number, previous, row)
            except (ArithmeticError, LookupError, TypeError, ValueError):
                flaw = f"record {number} cannot be read"
            if flaw is not None:
                return Report(number - first, flaw)
            previous = row[7]
        return Report(number - first + 1, None)

    def search(self, search, *, by):
        """Return one page, the oldest first, and record who has seen it."""
        conditions = _conditions(search)
        where = " AND ".join(text for text, _ in conditions) or "1"
        values = [value for _, value in conditions]
        with self._store.read() as db:
            if search.cursor is None:
                (newest,) = db.execute("SELECT max(position) FROM chain").fetchone()
                newest, last = newest or 0, 0
            elif found := _CURSOR.fullmatch(search.cursor):
                # Whoever changes a cursor only sees other pages of its own search.
                newest, last = int(found[1]), int(found[2])
            else:
                raise RecordRefused("BAD_REQUEST", "The cursor is not a cursor")
            (total,) = db.execute(
                f"""SELECT count(*) FROM contents JOIN chain USING (position)
                    WHERE position <= ? AND {where}""",
                (newest, *values),
            ).fetchone()
            rows = db.execute(
                f"""SELECT {_CHAIN}, salt, raw
                    FROM contents JOIN chain USING (position)
                    WHERE position > ? AND position <= ? AND {where}
                    ORDER BY position""",
                (last, newest, *values),
            )
            records, size, more = [], 0, False
            for *entry, record_hash, salt, raw in rows:
                size += len(raw)
                if records and (len(records) == search.limit or size > _LARGEST_PAGE):
                    more = True
                    break
                records.append(self._shown(entry, record_hash, salt, raw))
        positions = [record["sequence_number"] for record in records]
        # KTP-AUDIT, Record Confidentiality: before the result leaves.
        self.note(
            {
                "event": "records_searched",
                "by": by,
                "query": search.shown(),
                "returned": positions,
            }
        )
        cursor = f"{newest}-{positions[-1]}" if more else None
        return Page(total, records, cursor)

    @staticmethod
    def _shown(entry, record_hash, salt, raw):
        position, _, _, sender, received_at, previous, content_hash = entry
        return {
            "sequence_number": position,
            "previous_hash": previous,
            "record_hash": record_hash,
            "sender": sender,
            "received_at": write_time(received_at),
            "content_hash": content_hash,
            "salt": salt.hex(),
            "record": json.loads(raw),
        }

    def note(self, content):
        """Record what the recorder itself did."""
        record = new_record("system_event", at=self._now(), content=content)
        self.append(record, sender=self._owner)
