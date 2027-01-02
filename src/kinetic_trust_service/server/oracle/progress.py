"""How far the memory of this Oracle has come.

Whatever takes something away has a record, and the numbers of the records only grow. So
an Oracle whose number is smaller than before has lost something, because somebody has
put an old database back. The enforcement point remembers the newest number that it has
heard, and notices that.

The numbers of an old copy grow as well, and get as high again. So the database also has
the name of each run of this Oracle, and how far it had come when the next one began. The
enforcement point asks about the run that it knows. An old copy does not know that run, or
says less of it, however often somebody has started it since then.

A standby is a run as well, although nobody hears its name. It also has records, and they
must not look like those of the run before.

A loss of power can take away what nobody has waited for. So only those records count
that the disk has for certain.
"""

import sqlite3
import uuid
from contextlib import suppress
from itertools import pairwise

from ..common.store import StoreRefused
from ..common.witness import NEWEST_RECORD

__all__ = ["RUN_TABLES", "Progress"]

RUN_TABLES = (
    # In their order, each with the number of its first record. ``silent`` are those that
    # ended before they told anybody their name. If the enforcement point knows an older
    # one than these, and none of them, it takes the database for an old copy.
    """CREATE TABLE runs (
        number INTEGER PRIMARY KEY,
        run TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        silent INTEGER NOT NULL DEFAULT 0,
        -- The number of the next record, as far as the disk has it for certain.
        sure INTEGER NOT NULL DEFAULT 0
    )""",
)
_MOST = 10_000


def _next(db):
    found = db.execute(NEWEST_RECORD).fetchone()
    return 1 if found is None else found[0] + 1


def _note_next(db):
    """Return the number of the next record. If it is new, this is a change of its own, so
    the disk gets everything up to there with it."""
    number = _next(db)
    db.execute(
        "UPDATE runs SET sure = ? WHERE number = (SELECT max(number) FROM runs)",
        (number,),
    )
    return number


class Progress:
    """Make it before this run has recorded anything."""

    def __init__(self, store):
        self._store = store
        self._run = f"run-{uuid.uuid4()}"
        self._silent = True
        store.watch(_note_next)
        with store.write() as db:
            self._number = db.execute(
                "INSERT INTO runs (run, epoch) VALUES (?, ?)", (self._run, _next(db))
            ).lastrowid
            oldest = self._number - _MOST
            db.execute("DELETE FROM runs WHERE number <= ?", (oldest,))
            runs = db.execute("SELECT run, epoch FROM runs ORDER BY number").fetchall()
        # At least the last number of the former run, unless something is lost.
        self._epoch = runs[-1][1]
        self._ends = {run: end for (run, _), (_, end) in pairwise(runs)}

    def now(self, former=None):
        """Return the name of this run, the number with which it began, and that of
        this moment. If somebody asks about a ``former`` run, say how far that one had
        come, or None if this database does not know it."""
        self._silent = False
        about = former not in (None, self._run)
        return {
            "run": self._run,
            "epoch": self._epoch,
            "revision": self._store.sure,
            "former": {"run": former, "revision": self._ends.get(former)}
            if about
            else None,
        }

    def leave(self):
        """Keep only the first of several silent runs, one after the other. It says how
        far the one before had come.

        A program that cannot start can try that every few seconds, for days.
        """
        if not self._silent:
            return
        # Without this, there is only one more of them.
        with suppress(StoreRefused, sqlite3.Error), self._store.write() as db:
            before = db.execute(
                "SELECT silent FROM runs WHERE number < ? ORDER BY number DESC LIMIT 1",
                (self._number,),
            ).fetchone()
            if before == (1,):
                query = "DELETE FROM runs WHERE number = ?"
            else:
                query = "UPDATE runs SET silent = 1 WHERE number = ?"
            db.execute(query, (self._number,))
