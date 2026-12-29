"""How long records are kept: the declared time of each kind, and holds.

KTP-AUDIT asks for a policy for each purpose. The operator's signed declaration has it.
A hold keeps records longer. It says for whom, why, until when, and who reviews it.
"""

import json
import logging
import re
import sqlite3
import time
import uuid

from ..common.records import RECORD_TYPES, read_time, write_time
from .signatures import still_needed

__all__ = ["HOLD_TABLES", "HoldRefused", "Retention"]

_LOG = logging.getLogger("kinetic_trust_service.server")

HOLD_TABLES = (
    # Only those that count now. What they were stands in the chain.
    """CREATE TABLE holds (
        hold_id TEXT PRIMARY KEY,
        agent_id TEXT,
        record_type TEXT,
        "start" INTEGER,
        "end" INTEGER,
        authority TEXT NOT NULL,
        reason TEXT NOT NULL,
        reviewer TEXT NOT NULL,
        review_at INTEGER NOT NULL,
        ends_at INTEGER NOT NULL,
        by TEXT NOT NULL
    ) WITHOUT ROWID""",
)

_SCOPE = ("agent_id", "record_type", "start", "end")
_REASONS = ("authority", "reason", "reviewer")
_TIMES = ("start", "end", "review_at", "ends_at")
_MEMBERS = (*_SCOPE, *_REASONS, "review_at", "ends_at")
_DAY = 24 * 60 * 60 * 1000
# This package's choice. KTP-AUDIT asks only that a hold has an end.
_LONGEST_HOLD = 366
# After so many days without a look, the date could as well be wrong.
_LONGEST_PAUSE = 31
_LOOK_EVERY = 3600
# This writes the whole file, so not every hour.
_REWRITE_EVERY = 24 * 3600
_TEXT = re.compile(r"\S(.{0,998}\S)?")

# Which contents a hold covers: those that a search with the same filters finds.
_COVERED = """(h.agent_id IS NULL OR h.agent_id = c.agent_id)
    AND (h.record_type IS NULL OR h.record_type = chain.record_type)
    AND (h."start" IS NULL OR c.at >= h."start")
    AND (h."end" IS NULL OR c.at < h."end")"""
_CONTENTS = "contents AS c JOIN chain USING (position)"


class HoldRefused(Exception):
    """What the operator asks for is not complete, or not right."""


def _read(name, value):
    if value is None and name in _SCOPE:
        return None
    if type(value) is not str or not _TEXT.fullmatch(value):
        raise HoldRefused(f"{name}: needs a text")
    if name == "record_type" and value not in RECORD_TYPES:
        raise HoldRefused(f"record_type: use one of {', '.join(RECORD_TYPES)}")
    if name in _TIMES:
        try:
            return read_time(value)
        except ValueError as error:
            raise HoldRefused(f"{name}: {error}") from None
    return value


def _shown(row):
    """Return a hold as its record and the operator's list show it."""
    found = dict(zip(("hold_id", *_MEMBERS, "by"), row, strict=True))
    for name in _TIMES:
        if found[name] is not None:
            found[name] = write_time(found[name])
    return found


class Retention:
    """Deletes from ``chain`` what is over, and keeps what a hold covers.

    ``days`` says for each kind of record how long it is kept, and for "chain" how
    long the fingerprints are. ``sure`` tells if somebody else confirms the clock.

    A clock that is a year ahead when the program starts would delete everything of a
    whole year. So after a long pause nothing is deleted until time servers agree with
    the clock, or until an operator says what date it is.
    """

    def __init__(
        self, store, chain, *, days, declaration, now, sure, steady=time.monotonic
    ):
        self._store = store
        self._chain = chain
        self._days = days
        self._declaration = declaration
        self._now = now
        self._sure = sure
        self._steady = steady
        self._next = steady()
        # The last program may have ended before the file was written anew.
        self._unclean = True
        self._next_rewrite = steady()
        self._failure = None

    def look(self):
        """Delete everything that is due, if the last time was an hour ago."""
        if self._steady() < self._next or self._pause() is not None:
            return
        self._next = self._steady() + _LOOK_EVERY
        self._end_holds()
        now = self._now()
        kinds = " OR ".join(["(record_type = ? AND kept_from < ?)"] * len(RECORD_TYPES))
        due = f"""SELECT position FROM {_CONTENTS}
            WHERE ({kinds}) AND NOT EXISTS (SELECT 1 FROM holds AS h WHERE {_COVERED})
            AND position NOT IN (SELECT value FROM json_each(?))"""
        with self._store.read() as db:
            needed = still_needed(db, now // 1000)
        values = [
            value
            for name in RECORD_TYPES
            for value in (name, now - self._days[name] * _DAY)
        ]
        values.append(json.dumps(needed))
        said = {
            "reason": "The declared time is over",
            "declaration": self._declaration,
        }
        count = 0
        while found := self._chain.delete(due, values, **said):
            count += found
        self._chain.shorten(now - self._days["chain"] * _DAY, **said)
        if count:
            _LOG.info("deleted the contents of %d records", count)
            self._store.shred()
            self._unclean = True
        self._remember(now)
        if self._unclean and self._steady() >= self._next_rewrite:
            self._rewrite()

    def _rewrite(self):
        """Let nothing of the deleted contents stay between the others."""
        try:
            self._store.rewrite()
        except sqlite3.Error as error:
            # Most likely there is no room. The next look tries it again.
            self._failure = f"deleted content is still in the file: {error}"
            _LOG.error("%s", self._failure)
            return
        self._unclean, self._failure = False, None
        self._next_rewrite = self._steady() + _REWRITE_EVERY

    def _remember(self, now):
        # In seconds, as the clock's own floor. The operator can set back both.
        self._store.raise_floor("retention", now // 1000)

    def _pause(self):
        """Return the last time that counted, if it is too long ago to go on."""
        known = self._store.floor("retention")[0] * 1000
        long_ago = 0 < known < self._now() - _LONGEST_PAUSE * _DAY
        return known if long_ago and not self._sure() else None

    def confirm(self, date, *, by):
        """Go on after a long pause: ``by`` says what date it is."""
        now = self._now()
        # The operator's calendar can be a day ahead of UTC, or behind it.
        near = {write_time(now + days * _DAY)[:10] for days in (-1, 0, 1)}
        if date not in near:
            raise HoldRefused(f"date: here it is {write_time(now)[:10]}")
        known = self._store.floor("retention")[0] * 1000
        content = {"event": "date_confirmed", "date": date}
        self._chain.note({**content, "before": write_time(known), "by": by})
        self._remember(now)

    def _end_holds(self):
        # In one transaction, because an operator could end one of them meanwhile.
        with self._store.write() as db:
            over = db.execute(
                "SELECT hold_id FROM holds WHERE ends_at <= ?", (self._now(),)
            ).fetchall()
            for (name,) in over:
                self._end(db, name, "Its last day has passed", self._chain.owner)

    def place(self, given, *, by):
        """Keep what a search with this scope finds. Return the hold."""
        if set(given) != set(_MEMBERS):
            raise HoldRefused(f"a hold has exactly: {', '.join(_MEMBERS)}")
        found = {name: _read(name, given[name]) for name in _MEMBERS}
        start, end = found["start"], found["end"]
        if all(found[name] is None for name in _SCOPE):
            raise HoldRefused(f"the scope needs at least one of {', '.join(_SCOPE)}")
        if None not in (start, end) and start >= end:
            raise HoldRefused("start: needs to be before end")
        now, last = self._now(), found["ends_at"]
        if last > now + _LONGEST_HOLD * _DAY:
            raise HoldRefused(f"ends_at: at most {_LONGEST_HOLD} days from now")
        if not now < found["review_at"] <= last:
            raise HoldRefused("review_at: needs to be in the future, up to ends_at")
        row = (f"hold-{uuid.uuid4()}", *found.values(), by)
        with self._store.write() as db:
            db.execute(f"INSERT INTO holds VALUES ({', '.join('?' * len(row))})", row)
            (records,) = db.execute(
                f"""SELECT count(*) FROM {_CONTENTS}, holds AS h
                    WHERE hold_id = ? AND {_COVERED}""",
                row[:1],
            ).fetchone()
            hold = _shown(row)
            hold["records"] = records
            receipt = self._chain.add(db, {"event": "hold_placed", **hold})
        return {
            **hold,
            "receipt": {
                "record_id": receipt.record_id,
                "record_hash": receipt.record_hash,
                "chain_position": receipt.position,
            },
        }

    def end(self, name, reason, *, by):
        """Stop keeping what only this hold keeps."""
        reason = _read("reason", reason)
        with self._store.write() as db:
            self._end(db, name, reason, by)

    def _end(self, db, name, reason, by):
        found = db.execute("DELETE FROM holds WHERE hold_id = ?", (name,))
        if not found.rowcount:
            raise HoldRefused(f"{name}: there is no such hold")
        content = {"event": "hold_ended", "hold_id": name, "reason": reason}
        self._chain.add(db, {**content, "by": by})

    def holds(self):
        """Return the holds that count now."""
        with self._store.read() as db:
            rows = db.execute("SELECT * FROM holds ORDER BY ends_at").fetchall()
        return [_shown(row) for row in rows]

    def warnings(self):
        """Say what somebody should look at."""
        found = [] if self._failure is None else [self._failure]
        now = write_time(self._now())
        if (known := self._pause()) is not None:
            found.append(
                f"nothing is deleted now, because the last known date is "
                f"{write_time(known)[:10]}: confirm that it is {now[:10]}"
            )
        for hold in self.holds():
            if hold["review_at"] <= now:
                name, reviewer = hold["hold_id"], hold["reviewer"]
                found.append(f"{name} is due for its review by: {reviewer}")
        return found
