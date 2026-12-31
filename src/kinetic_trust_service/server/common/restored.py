"""What a program that was restored from a copy knows about that.

KTP-RECOVERY: a restored program must not bring back what was taken away in the
meantime, and if nobody can show the present state, the action stays unavailable. So a
restored program is another one, with a new name, a new certificate and new signing keys.
It does no work until an operator has said that everything is entered again that was taken
away since the copy.
"""

import json
from dataclasses import dataclass

from .records import write_time
from .refusal import Refusal
from .store import StoreRefused

__all__ = ["RESTORED_TABLES", "RestoreRefused", "Restored", "add_copy"]

# So many changes are in one answer. Each has at most a few kilobytes.
_PAGE = 100

RESTORED_TABLES = (
    # One row for each time that this program or one of its former ones came back.
    # ``receipts`` are the newest ones in the copy, and ``waiting`` the names of the
    # records for which it had none. ``missing`` are the changes that the witness of the
    # former program names, and ``lost`` is how many records it had more, or NULL if there
    # was no witness. With ``at_most``, it can have been fewer. If the witness has
    # ``forgotten`` older changes, those can be missing, too.
    """CREATE TABLE restored (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        was TEXT NOT NULL,
        copied_at INTEGER NOT NULL,
        newest INTEGER NOT NULL,
        digest TEXT NOT NULL,
        replay_domain INTEGER NOT NULL,
        receipts TEXT NOT NULL,
        waiting TEXT NOT NULL,
        lost INTEGER,
        at_most INTEGER NOT NULL,
        missing TEXT NOT NULL,
        forgotten INTEGER NOT NULL,
        confirmed_at INTEGER
    )""",
)


class RestoreRefused(StoreRefused):
    """This copy cannot become a program of this zone."""


@dataclass(frozen=True)
class _Copy:
    """One row."""

    was: str
    copied_at: int
    newest: int
    digest: str
    replay_domain: int
    receipts: list
    waiting: list
    lost: int | None
    at_most: bool
    missing: list
    forgotten: bool
    confirmed_at: int | None

    def event(self):
        """Return what the Flight Recorder keeps about it."""
        return {
            "from": self.was,
            "copied_at": write_time(self.copied_at),
            "newest_record": self.newest,
            "copy": self.digest,
            "records_lost": self.lost,
            "changes_missing": None if self.lost is None else len(self.missing),
            # So many records of this program are those of the former one.
            "handed_over": len(self.waiting),
        }

    def shown(self):
        """Return what an operator needs to find everything that it does not have."""
        return {
            "from": self.was,
            "copied_at": write_time(self.copied_at),
            "newest_record": self.newest,
            "copy": self.digest,
            "receipts": [
                {"chain_position": position, "record_hash": record_hash}
                for position, record_hash in self.receipts
            ],
            "records_lost": self.lost,
            "or_fewer": self.at_most,
            "forgotten": self.forgotten,
        }


_JSON = "receipts", "waiting", "missing"
_COLUMNS = list(_Copy.__dataclass_fields__)


def add_copy(db, **known):
    """Note a way back, in the transaction ``db`` that makes the new program."""
    known = {"confirmed_at": None, **known}
    values = (
        json.dumps(known[name]) if name in _JSON else known[name] for name in _COLUMNS
    )
    marks = ", ".join("?" * len(_COLUMNS))
    db.execute(
        f"INSERT INTO restored ({', '.join(_COLUMNS)}) VALUES ({marks})", (*values,)
    )


def _read_copies(db):
    """Return them, the oldest first."""
    query = f"SELECT {', '.join(_COLUMNS)} FROM restored ORDER BY number"
    found = []
    for values in db.execute(query):
        row = dict(zip(_COLUMNS, values, strict=True))
        row |= {name: json.loads(row[name]) for name in _JSON}
        row |= {name: bool(row[name]) for name in ("at_most", "forgotten")}
        found.append(_Copy(**row))
    return found


class Restored:
    """What a running program knows about its own way back.

    ``record`` stores a record of what happened here in a transaction.
    """

    def __init__(self, store, *, now, record):
        self._store = store
        self._now = now
        self._record = record
        self.read()

    def read(self):
        """Look again, because a standby gets this from the program in charge."""
        with self._store.read() as db:
            self._copies = _read_copies(db)

    @property
    def _last(self):
        return self._copies[-1] if self._copies else None

    def _group(self):
        """Return the copies that one word of the operator is for. A program can be lost
        again before anybody has entered what was missing the first time."""
        return [
            copy
            for copy in self._copies
            if copy.confirmed_at == self._last.confirmed_at
        ]

    @property
    def is_open(self):
        """Whether nobody has confirmed yet that everything is entered again."""
        return self._last is not None and self._last.confirmed_at is None

    @property
    def newest(self):
        """Return the number of the newest record in the last copy, or None."""
        return self._last and self._last.newest

    @property
    def formers(self):
        """Return the names that this program had before, the oldest first."""
        return tuple(copy.was for copy in self._copies)

    def check_replay_domain(self, number):
        """Nobody knows which requests were used since the copy. In a new domain they do
        not matter."""
        if self._last is not None and number <= self._last.replay_domain:
            raise RestoreRefused(
                f"replay_domain: has to be higher than {self._last.replay_domain}, "
                "because this program was restored, and does not know which requests "
                "were used"
            )

    def problem(self):
        if not self.is_open:
            return None
        since = min(copy.copied_at for copy in self._group())
        return (
            f"this was restored from a copy of {write_time(since)}. Enter again "
            "what was taken away since then, and confirm it"
        )

    def event(self):
        """Return what the Flight Recorder keeps about it, or None."""
        return [copy.event() for copy in self._group()] if self.is_open else None

    def gap(self):
        """Return what is known of the gap after the newest record, or None. A copy can be
        from before the first record after an earlier gap. Then both are one."""
        if self._last is None:
            return None
        both = [copy for copy in self._copies if copy.newest == self.newest]
        lost = [copy.lost for copy in both]
        return {
            "from": both[0].was,
            "copied_at": write_time(both[0].copied_at),
            "records_lost": None if None in lost else sum(lost),
        }

    def shown(self, after=0):
        """Return everything for the operator, with the changes that a witness names. The
        first ``after`` of them are left out."""
        if self._last is None:
            return None
        group, confirmed_at = self._group(), self._last.confirmed_at
        missing = [line for copy in group for line in copy.missing]
        return {
            # Each copy has what the other ones of these did, so that is not missing.
            "names": [*self.formers, self._store.owner],
            "copies": [copy.shown() for copy in group],
            "handed_over": sorted({name for copy in group for name in copy.waiting}),
            "missing": missing[after : after + _PAGE],
            "more": len(missing) > after + _PAGE,
            "confirmed_at": None if confirmed_at is None else write_time(confirmed_at),
        }

    def confirm(self, reason, *, by):
        """Take the word of an operator that nothing is missing any more."""
        now = self._now()
        with self._store.write() as db:
            query = "UPDATE restored SET confirmed_at = ? WHERE confirmed_at IS NULL"
            if db.execute(query, (now,)).rowcount == 0:
                raise Refusal(409, "CONFLICT", "There is nothing to confirm")
            content = {"event": "restore_confirmed", "by": by, "reason": reason}
            self._record(db, {**content, "copies": self.event()})
        self.read()
