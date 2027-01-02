"""The records, each bound to the one before it.

The hash of a record covers the hash of its content, and not the content. The hash of
the content also covers a random value. So a content can be deleted later: the chain
still holds, and nobody can find out from a hash what the content was. A record of the
recorder names every content that it deleted. All other ones that are gone are a loss.

A chain shows every change except one: that its newest records were removed. For that,
each sender keeps the receipt of its newest record and shows it with the next one.
"""

import hashlib
import json
import logging
import os
import re
import sqlite3
import time
from bisect import bisect_right
from dataclasses import dataclass, replace

from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.records import (
    check_record,
    new_record,
    pack_record,
    write_time,
)
from .signatures import SignatureReport, Signatures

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
        record_hash TEXT NOT NULL,
        deleted_by INTEGER
    )""",
    "CREATE INDEX by_sender ON chain (sender, position)",
    """CREATE INDEX by_program ON chain (sender, position)
       WHERE record_type = 'system_event'""",
    "CREATE INDEX by_deletion ON chain (deleted_by) WHERE deleted_by IS NOT NULL",
    # What a search needs stands beside the content, so that it goes with it.
    """CREATE TABLE contents (
        position INTEGER PRIMARY KEY REFERENCES chain (position),
        at INTEGER NOT NULL,
        kept_from INTEGER NOT NULL,
        agent_id TEXT,
        supervision TEXT,
        reason TEXT,
        salt BLOB NOT NULL,
        raw BLOB NOT NULL
    )""",
    "CREATE INDEX by_time ON contents (at)",
    "CREATE INDEX by_agent ON contents (agent_id, at)",
    "CREATE INDEX by_age ON contents (kept_from)",
    # The last record that was cut off, and the record that says so.
    """CREATE TABLE shortened (
        position INTEGER NOT NULL,
        record_hash TEXT NOT NULL,
        by INTEGER NOT NULL
    )""",
)

_FORMAT = "ktp-flight-recorder-chain-v1"
_CHAIN = """position, record_id, record_type, sender, received_at, previous_hash,
            content_hash, record_hash"""
_INDEX = "at, kept_from, agent_id, supervision, reason"
_CURSOR = re.compile(r"([0-9]{1,15})-([0-9]{1,15})")
# KTP-AUDIT recommends to check the chain every hour.
_CHECK_EVERY = 3600
# How many records are checked at once. That takes a second or two.
_PART = 100_000
_LONGEST_PART = 10_000
_LONGEST_PAGE = 100
_LARGEST_PAGE = 2**19
# One page of the chain without its contents.
_LONGEST_LIST = 1000
# Nobody can send a record while so many contents, or so many lines, are deleted.
_LONGEST_DELETION = 1000
_LONGEST_CUT = 50_000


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
    """How many records were right, and what is wrong with the next one.

    Of the ``deleted`` ones among them, only the place in the chain could be checked.
    ``signatures`` is None if nobody asked for them.
    """

    checked: int
    problem: str | None
    deleted: int = 0
    signatures: SignatureReport | None = None


@dataclass(frozen=True)
class Search:
    """What to look for. Times are in milliseconds, and ``end`` is not included. Only the
    records that follow the one with the number ``after`` in the chain are found."""

    after: int | None = None
    start: int | None = None
    end: int | None = None
    record_id: str | None = None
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
            for name in self.__dataclass_fields__
            if name not in ("limit", "cursor")
            and (value := getattr(self, name)) is not None
        }


@dataclass(frozen=True)
class Page:
    """``deleted`` has for each sender how many records of this type and time have lost
    their content. Nobody knows which of them belong here, too."""

    total: int
    records: list
    cursor: str | None
    deleted: dict


def _is_kin(one, other):
    """Tell whether two programs are of one kind, so that one can follow the other."""
    return one.partition(":")[0] == other.partition(":")[0]


def _hash(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _record_hash(entry):
    position, record_id, record_type, sender, received_at, previous, content = entry
    return _hash(
        canonical_json(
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


def _index(record, at, received_at):
    """Return what a search and a deletion look at."""
    return (
        at,
        min(at, received_at),
        record["agent_id"],
        record["supervision"],
        record["reason"],
    )


def _flaw(number, previous, row):
    """Compute the hashes of one record again. Return what is wrong, or None."""
    *entry, record_hash = row[:8]
    deleted_by, salt, raw, *index = row[8:]
    position, _, _, _, received_at, stated, content_hash = entry
    if position != number:
        return f"record {number} is missing"
    if stated != previous:
        return f"record {number} does not follow the one before"
    if _record_hash(entry) != record_hash:
        return f"record {number} was changed"
    if raw is None:
        if deleted_by is None:
            return f"the content of record {number} is missing"
        return None
    if deleted_by is not None:
        return f"the content of record {number} was deleted and is still here"
    if _hash(salt + raw) != content_hash:
        return f"the content of record {number} was changed"
    record = json.loads(raw)
    if _index(record, check_record(record), received_at) != tuple(index):
        return f"the search index of record {number} was changed"
    return None


def _ranges(positions):
    """Write a sorted list of numbers as pairs: the first and the last of each run."""
    found = []
    for position in positions:
        if found and found[-1][1] == position - 1:
            found[-1][1] = position
        else:
            found.append([position, position])
    return found


def _within(position, ranges):
    at = bisect_right(ranges, position, key=lambda pair: pair[0])
    return at > 0 and position <= ranges[at - 1][1]


def _conditions(search):
    """Return the parts of a search as SQL, and their values."""
    denied = "silent_veto"
    found = [
        ("position > ?", search.after),
        ("at >= ?", search.start),
        ("at < ?", search.end),
        ("record_id = ?", search.record_id),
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
    ``authority`` is the certificate of whoever issues them in the zone.

    A restored recorder goes on with the chain of its ``formers``, which had other names.
    ``gap`` is the last record in the copy, and nobody has a receipt of this recorder for
    it or an older one. ``describe_gap`` returns what the next record says of the gap.
    """

    def __init__(
        self,
        store,
        *,
        owner,
        now,
        authority=None,
        formers=(),
        gap=0,
        describe_gap=None,
        steady=time.monotonic,
    ):
        self._store = store
        self.owner = owner
        self._names = (owner, *formers)
        self._describe_gap = describe_gap
        self._now = now
        self._authority = authority
        self._steady = steady
        self._gap = gap
        self._broken = None
        self._behind = None
        # Hears of each record of the recorder itself, with its position, in the
        # transaction that stores it.
        self.named = None
        # The last record that this round has checked, or None between two rounds.
        self._reached = None
        with store.read() as db:
            cut, _, _ = self._cut(db)
            (newest,) = db.execute("SELECT max(position) FROM chain").fetchone()
        # The newest records first: nobody has checked them since the program ended.
        # If there are more, a round begins at once, while the program already works.
        unseen = max(cut, (newest or 0) - _PART)
        self._check(unseen + 1)
        self._next_round = steady() + (_CHECK_EVERY if unseen == cut else 0)

    def problem(self):
        """Say why these records cannot be relied on, or return None."""
        return self._broken or self._behind

    def look(self):
        """Check the next part of the chain. A new round begins every hour."""
        if self._reached is None:
            if self._steady() < self._next_round:
                return
            self._next_round = self._steady() + _CHECK_EVERY
            self._reached = 0
        report, last = self._check(self._reached + 1)
        self._reached = last if report.checked == _PART else None

    def _check(self, first):
        """Check the records from ``first`` on. Return the report and the last one."""
        with self._store.read() as db:
            # The chain can have become shorter since the last part.
            first = max(first, self._cut(db)[0] + 1)
            report = self._examine(db, first, first + _PART - 1)
        if report.problem is not None:
            # A broken chain stays broken until somebody has looked at it.
            self._broken = f"the chain is broken: {report.problem}"
            _LOG.error("%s", self._broken)
        return report, first + report.checked - 1

    def append(self, record, *, sender, after=None):
        """Store a record for good, and return its receipt.

        ``after`` is the position and the hash of the sender's newest receipt.
        """
        try:
            with self._store.write() as db:
                return self._append(db, record, sender, after)
        except RecordRefused as error:
            if error.code == "RECORDER_IS_BEHIND" and self._behind is None:
                self._behind = (
                    f"{sender} has a receipt for record {after[0]}, which is missing"
                )
                _LOG.error("%s", self._behind)
                self.note(
                    {
                        "event": "receipt_unknown",
                        "sender": sender,
                        "chain_position": after[0],
                        "record_hash": after[1],
                    }
                )
            raise

    def add(self, db, content):
        """Record what the recorder itself does in the transaction ``db``."""
        record = new_record("system_event", at=self._now(), content=content)
        receipt = self._append(db, record, self.owner, None)
        if self.named is not None:
            self.named(db, receipt.position, record)
        return receipt

    def note(self, content):
        with self._store.write() as db:
            self.add(db, content)

    def _append(self, db, record, sender, after):
        received_at = self._now()
        try:
            at, raw = pack_record(record)
        except ValueError as error:
            raise RecordRefused("BAD_REQUEST", str(error)) from None
        name = record["record_id"]
        known = db.execute(
            """SELECT position, record_hash, sender, raw
               FROM chain LEFT JOIN contents USING (position)
               WHERE record_id = ?""",
            (name,),
        ).fetchone()
        if known is not None:
            position, record_hash, its_sender, its_raw = known
            # A restored program does not know what the former one has sent. A content that
            # was deleted cannot be compared any more.
            if not _is_kin(its_sender, sender) or its_raw not in (raw, None):
                raise RecordRefused(
                    "RECORD_CONFLICT", "Another record has this record_id"
                )
            return Receipt(name, position, record_hash)
        if sender != self.owner:
            self._compare(db, sender, after)
        if self._describe_gap is not None and self._is_at_gap(db):
            # Whoever reads the chain has to see this before anything that comes after.
            gap = new_record(
                "system_event", at=received_at, content=self._describe_gap()
            )
            self._store_next(db, gap, self.owner, received_at, *pack_record(gap))
        return self._store_next(db, record, sender, received_at, at, raw)

    def _is_at_gap(self, db):
        """Whether nothing was stored since the gap."""
        (newest,) = db.execute("SELECT max(position) FROM chain").fetchone()
        return (newest or 0) == self._gap

    @staticmethod
    def _store_next(db, record, sender, received_at, at, raw):
        name = record["record_id"]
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
            received_at,
            previous,
            _hash(salt + raw),
        )
        record_hash = _record_hash(entry)
        db.execute(
            f"INSERT INTO chain ({_CHAIN}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (*entry, record_hash),
        )
        db.execute(
            f"""INSERT INTO contents (position, salt, raw, {_INDEX})
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (position, salt, raw, *_index(record, at, received_at)),
        )
        return Receipt(name, position, record_hash)

    def _compare(self, db, sender, after):
        """Refuse a record if one side has forgotten what the other one knows."""
        newest = db.execute(
            """SELECT position, record_hash FROM chain
               WHERE sender = ? AND position > ? ORDER BY position DESC LIMIT 1""",
            (sender, self._gap),
        ).fetchone()
        if newest == after:
            return
        cut, _, _ = self._cut(db)
        if newest is None and after[0] <= cut:
            # All of its records are so old that they were cut off.
            return
        known = after is None or after[0] <= cut
        if not known:
            (its_sender,) = db.execute(
                "SELECT sender FROM chain WHERE position = ? AND record_hash = ?", after
            ).fetchone() or (None,)
            if its_sender not in (None, sender) and _is_kin(its_sender, sender):
                # It has just sent a record again that the former program had sent.
                return
            known = its_sender == sender
        if known and newest is None:
            # It is from before the gap. The former recorder ended before it could answer,
            # so the sender has sent its record again, and has this receipt from here.
            return
        if known:
            _LOG.error("%s has forgotten its newest records", sender)
            raise RecordRefused(
                "SENDER_IS_BEHIND", "The recorder has newer records of this sender"
            )
        raise RecordRefused(
            "RECORDER_IS_BEHIND",
            "The recorder does not have the record of this receipt",
        )

    def verify(self, first=None, last=None, *, signatures=False, most=_LONGEST_PART):
        """Check the whole chain, or the part between two records.

        With ``signatures``, this also checks those of the records that are right.
        """
        with self._store.read() as db:
            found = Signatures(db, self._authority) if signatures else None
            report = self._examine(db, *self._part(db, first, last, most), found)
        return replace(report, signatures=found and found.report)

    def _part(self, db, first, last, most):
        """Return the numbers of the first and the last record of a part."""
        if first is None:
            return None, None
        start, end = (self._position(db, name) for name in (first, last))
        if not 0 <= end - start < most:
            raise RecordRefused(
                "BAD_REQUEST", f"Ask for 1 to {most} records, the oldest first"
            )
        return start, end

    @staticmethod
    def _position(db, name):
        found = db.execute(
            "SELECT position FROM chain WHERE record_id = ?", (name,)
        ).fetchone()
        if found is None:
            raise RecordRefused("NOT_FOUND", "There is no such record")
        return found[0]

    @staticmethod
    def _cut(db):
        """Return the position, the hash and the record of the last shortening."""
        return db.execute("SELECT * FROM shortened").fetchone() or (0, None, None)

    def _examine(self, db, first, last, signatures=None):
        """Compute every hash again, from the oldest record to the newest."""
        cut, previous, by = self._cut(db)
        if first is None:
            first = cut + 1
        if first > cut + 1:
            (previous,) = db.execute(
                "SELECT max(record_hash) FROM chain WHERE position = ?", (first - 1,)
            ).fetchone()
        elif cut:
            said = self._own(db, by, "chain_shortened")
            if (said.get("up_to"), said.get("record_hash")) != (cut, previous):
                return Report(0, f"record {by} does not name the end of record {cut}")
        number = first - 1
        rows = db.execute(
            f"""SELECT {_CHAIN}, deleted_by, salt, raw, {_INDEX}
                FROM chain LEFT JOIN contents USING (position)
                WHERE position BETWEEN ? AND ? ORDER BY position""",
            (first, last or 2**62),
        )
        deletions, deleted = {}, 0
        try:
            for number, row in enumerate(rows, first):
                flaw = _flaw(number, previous, row)
                by = row[8]
                if flaw is None and by is not None:
                    if by not in deletions:
                        deletions[by] = self._own(db, by, "contents_deleted")
                    if not _within(number, deletions[by].get("positions", [])):
                        flaw = f"record {by} does not name the deleted record {number}"
                if flaw is not None:
                    return Report(number - first, flaw, deleted)
                previous = row[7]
                deleted += by is not None
                if signatures is not None:
                    raw = row[10] if by is None else None
                    signatures.look(number, row[3], row[4], raw)
        except sqlite3.Error:
            # The row that comes after the last good one, for example no UTF-8.
            number += 1
        except (ArithmeticError, LookupError, TypeError, ValueError):
            pass
        else:
            return Report(number - first + 1, None, deleted)
        return Report(number - first, f"record {number} cannot be read", deleted)

    def _own(self, db, position, event):
        """Return what the recorder's own record says about this event, if it does."""
        try:
            found = db.execute(
                """SELECT content_hash, salt, raw
                   FROM chain JOIN contents USING (position)
                   WHERE position = ? AND record_type = 'system_event'
                   AND sender IN (SELECT value FROM json_each(?))""",
                (position, json.dumps(self._names)),
            ).fetchone()
        except sqlite3.Error:
            return {}
        if found is None:
            return {}
        content_hash, salt, raw = found
        if _hash(salt + raw) != content_hash:
            return {}
        try:
            content = json.loads(raw)["content"]
            return content if content["event"] == event else {}
        except (LookupError, TypeError, ValueError):
            return {}

    def delete(self, due, values, **reason):
        """Delete the contents that the query ``due`` finds, and record it.

        The record of a deletion stays as long as the chain has a record that it
        explains. Return how many there were. There may be more of them.
        """
        with self._store.write() as db:
            found = db.execute(
                f"""SELECT position FROM ({due}) AS due
                    WHERE NOT EXISTS (
                        SELECT 1 FROM chain WHERE deleted_by = due.position
                    ) AND position NOT IN (SELECT by FROM shortened)
                    LIMIT {_LONGEST_DELETION}""",
                values,
            )
            positions = sorted(position for (position,) in found)
            if positions:
                content = {
                    "event": "contents_deleted",
                    **reason,
                    "count": len(positions),
                    "positions": _ranges(positions),
                }
                by = self.add(db, content).position
                for position in positions:
                    db.execute("DELETE FROM contents WHERE position = ?", (position,))
                    db.execute(
                        "UPDATE chain SET deleted_by = ? WHERE position = ?",
                        (by, position),
                    )
        return len(positions)

    def shorten(self, before, **reason):
        """Cut off the oldest records that came ``before`` and have no content left."""
        while self._shorten(before, reason):
            pass

    def _shorten(self, before, reason):
        """Cut off one part. Return whether there was one."""
        with self._store.write() as db:
            cut, _, _ = self._cut(db)
            (first,) = db.execute(
                """SELECT min(position) FROM (
                       SELECT min(position) AS position FROM contents
                       UNION ALL SELECT * FROM (
                           SELECT position FROM chain WHERE received_at >= ?
                           ORDER BY position LIMIT 1
                       )
                   )""",
                (before,),
            ).fetchone()
            last = db.execute(
                "SELECT position, record_hash FROM chain WHERE position = ?",
                (min((first or 0) - 1, cut + _LONGEST_CUT),),
            ).fetchone()
            if last is None:
                return False
            position, record_hash = last
            content = {
                "event": "chain_shortened",
                **reason,
                "up_to": position,
                "record_hash": record_hash,
            }
            by = self.add(db, content).position
            db.execute("DELETE FROM chain WHERE position <= ?", (position,))
            db.execute("DELETE FROM shortened")
            db.execute("INSERT INTO shortened VALUES (?, ?, ?)", (*last, by))
        return True

    def lines(self, cursor, *, by):
        """Return one page of the chain without the contents, and record who read it.

        It begins after the record with the number ``cursor``. Only with these
        lines can somebody else check a chain in which contents were deleted.
        """
        names = [name.strip() for name in _CHAIN.split(",")]
        with self._store.read() as db:
            cut, cut_hash, _ = self._cut(db)
            rows = db.execute(
                f"""SELECT {_CHAIN}, deleted_by FROM chain WHERE position > ?
                    ORDER BY position LIMIT ?""",
                (cursor, _LONGEST_LIST + 1),
            ).fetchall()
        lines = []
        for row in rows[:_LONGEST_LIST]:
            line = dict(zip((*names, "deleted_by"), row, strict=True))
            position = line.pop("position")
            line["received_at"] = write_time(line["received_at"])
            lines.append({"sequence_number": position, **line})
        if lines:
            first, last = (lines[at]["sequence_number"] for at in (0, -1))
            self.note({"event": "chain_read", "by": by, "first": first, "last": last})
        return {
            "begins_after": {"chain_position": cut, "record_hash": cut_hash},
            "lines": lines,
            "cursor": str(last) if len(rows) > _LONGEST_LIST else None,
        }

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
            deleted = self._deleted(db, search, newest)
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
        return Page(total, records, cursor, deleted)

    @staticmethod
    def _deleted(db, search, newest):
        """Count the records without a content that a search could have found."""
        conditions = [
            ("position <= ?", newest),
            ("position > ?", search.after),
            ("record_type = ?", search.record_type),
            # It came after it was written.
            ("received_at >= ?", search.start),
        ]
        conditions = [each for each in conditions if each[1] is not None]
        return dict(
            db.execute(
                f"""SELECT sender, count(*) FROM chain
                    WHERE deleted_by IS NOT NULL
                    AND {" AND ".join(text for text, _ in conditions)}
                    GROUP BY sender""",
                [value for _, value in conditions],
            )
        )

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
