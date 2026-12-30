"""A second place that knows how far a database had come.

If the disk of a program is set back to an old copy, everything in the copy fits
together, and nothing in it says that something is missing. So each program writes the
number of its newest record to a second place that the operator names, and compares both
at its next start. It also writes down all changes that could take something away from
somebody. An operator has to enter those again.

If the witness is set back as well, nothing notices.
"""

import asyncio
import json
import logging
import os
import re
import sqlite3
import threading
import time
import uuid
from contextlib import suppress
from dataclasses import dataclass, replace
from itertools import pairwise
from pathlib import Path

import rfc8785

from .documents import read_object
from .files import FileRefused, check_place, read_private, write_private
from .records import read_time, write_time
from .store import Store, StoreRefused

__all__ = [
    "NEWEST_RECORD",
    "ROUTINE_TYPES",
    "WITNESS_TABLES",
    "Unwitnessed",
    "Witness",
    "WitnessRefused",
    "describe_change",
    "name_change",
    "note_change",
    "read_since",
]

_LOG = logging.getLogger("kinetic_trust_service.server")

WITNESS_TABLES = (
    # ``state`` is new while the files may not be there yet, used, or lost if the
    # operator has said that nobody finds them any more. ``start`` is what the Flight
    # Recorder still has to hear about that, or NULL. Each run of a program has a name:
    # ``run`` wrote the files last, and ``next`` is about to. ``number`` is the highest
    # one that this database has ever given to them, and ``dropped`` that of the newest
    # change whose name it has forgotten without that.
    """CREATE TABLE witness (
        id TEXT NOT NULL,
        state TEXT NOT NULL,
        start TEXT,
        run TEXT,
        next TEXT,
        number INTEGER NOT NULL,
        dropped INTEGER NOT NULL
    )""",
    # The changes that the files have to name and do not have yet.
    "CREATE TABLE unnamed (number INTEGER PRIMARY KEY, line TEXT NOT NULL)",
)
# The number of the newest record of a program with an outbox.
NEWEST_RECORD = "SELECT seq FROM sqlite_sequence WHERE name = 'outbox'"

_UNNAMED = "SELECT line FROM unnamed ORDER BY number"

_SET_BACK = "this database was set back while the program ran"
_NEWEST, _CHANGES = "newest.json", "changes.json"
_FORMAT = "ktp-witness-v1"
_ID = re.compile("[0-9a-f]{32}")
_PAUSE = 1
_DAY = 24 * 60 * 60 * 1000
# This package's choices. A place that is gone, or that another copy uses, has to be
# noticed also in a quiet zone, and one that can only be read, too.
_LOOK_EVERY = 10
_AT_LEAST_EVERY = 60
_LONG_SILENCE = 60
# So long a program that ends waits for the place.
_LONGEST_END = 5
_LONGEST_FAILURE = 3600
_TIDY_EVERY = 86_400
# So much is kept of one change, and of all of them.
_LONGEST_CONTENT = 2**12
_LARGEST = 2**24
# So many changes are named in an error, with so much of what their records say.
_SHOWN = 20
_SHOWN_CONTENT = 300
_AFTER_A_LOSS = "The guide says how to go on, under “After a loss”."
_SAID = "action", "resource", "reason", "content"
_steady = time.monotonic

# These take nothing away, or a program makes them again by itself. All others are named,
# also those that nobody has thought of here.
ROUTINE_TYPES = frozenset(
    {
        "authorization_decision",
        "trust_score_change",
        "attestation",
        "soul_veto",
    }
)
_ROUTINE_EVENTS = frozenset(
    {
        "act_attested",
        "chain_gap",
        "action_refused",
        "chain_read",
        "chain_shortened",
        "contents_deleted",
        "copy_made",
        # Nobody can enter it again. At midnight it is over.
        "daily_limit_reached",
        "date_confirmed",
        "execution_observed",
        "key_created",
        "key_handed_over",
        "program_started",
        "receipt_unknown",
        "records_searched",
        "requests_not_recorded",
        "restore_confirmed",
        "stop_unconfirmed",
        "supervision_unused",
        "tier_changed",
        "trust_proof_issued",
        "trust_proof_refused",
        # A proof lasts for seconds.
        "trust_proof_revoked",
    }
)


class WitnessRefused(StoreRefused):
    """The database and its witness do not fit together. ``more`` are further lines for
    the operator, and ``missing`` the changes that the witness names and the database
    does not have."""

    def __init__(self, text, more=(), missing=()):
        super().__init__(text)
        self.more, self.missing = more, missing


def _is_routine(record):
    kind, content = record["record_type"], record["content"]
    if kind == "tier_transition":
        # The next measurement finds each of them again, but this one lasts longer.
        return content["transition"]["to_tier"] != "hibernation"
    return kind in ROUTINE_TYPES or content.get("event") in _ROUTINE_EVENTS


def disk_of(path):
    return os.stat(path).st_dev


async def _apart(work):
    """Do ``work`` in a thread of its own. A disk can take for ever to answer, and then
    nobody else has to wait for it, also not the end of the program."""
    loop = asyncio.get_running_loop()
    answer = loop.create_future()

    def tell(set_it, found):
        if not answer.done():
            set_it(found)

    def run():
        try:
            found = answer.set_result, work()
        except BaseException as error:
            found = answer.set_exception, error
        # The program can be over by now.
        with suppress(RuntimeError):
            loop.call_soon_threadsafe(tell, *found)

    threading.Thread(target=run, name="witness", daemon=True).start()
    return await answer


def _can_repeat(said):
    """Tell whether a file can hold this, so that ``read_object`` takes it again."""
    size = sum(len(rfc8785.dumps(each)) for each in said.values() if each is not None)
    if size > _LONGEST_CONTENT:
        return False
    try:
        read_object(rfc8785.dumps({"changes": [said]}))
    except ValueError:
        return False
    return True


def name_change(number, record):
    """Return what the witness has to know of a record, or None."""
    if _is_routine(record):
        return None
    content = record["content"]
    # Whoever enters it again has to know what it was about.
    said = {name: record[name] for name in _SAID}
    if not _can_repeat(said):
        said = dict.fromkeys(_SAID)
    return {
        "number": number,
        "at": record["timestamp"],
        "record_id": record["record_id"],
        "record_type": record["record_type"],
        "event": content.get("event") or record["record_type"],
        "agent_id": record["agent_id"],
        **said,
    }


def note_change(db, number, record):
    """Note what a witness has to name, in the transaction ``db`` that records it. This
    also counts while the witness is not declared for some time."""
    if (line := name_change(number, record)) is not None:
        db.execute(
            "INSERT INTO unnamed SELECT ?, ? WHERE EXISTS (SELECT 1 FROM witness)",
            (number, rfc8785.dumps(line).decode()),
        )


def _divide(lines, days, now):
    """Return the lines that can stay, and the highest number of the others or 0. A name
    goes when the Flight Recorder can forget its record, too."""
    longest, kept, dropped = max(days.values()), [], 0
    for line in lines:
        left = days.get(line["record_type"], longest) * _DAY
        if now - read_time(line["at"]) <= left:
            kept.append(line)
        else:
            dropped = max(dropped, line["number"])
    return kept, dropped


class _Tidying:
    """Whether names can be deleted now. A wrong date would delete all. One that is wrong
    by less than the ``calendar`` can see has the same effect as in the Flight Recorder.
    """

    def __init__(self, clock, calendar):
        self._clock, self._calendar = clock, calendar
        self._done = None

    def is_due(self, now):
        if self._done is not None and now - self._done < _TIDY_EVERY:
            return False
        return self._clock.read().healthy and self._calendar.pause() is None

    def done(self, now):
        self._done = now


class Unwitnessed:
    """The names in a program that has declared no witness now. It can have had one
    before, and notes them for the next time."""

    def __init__(self, store, *, days, clock, calendar):
        self._store = store
        self._days = days
        self._clock, self._calendar = clock, calendar
        self._tidying = _Tidying(clock, calendar)

    def forget(self):
        """Delete the names that nobody may keep any longer, once a day."""
        if not self._tidying.is_due(now := _steady()):
            return
        with self._store.read() as db:
            had_one = db.execute("SELECT 1 FROM witness").fetchone() is not None
            lines = [json.loads(line) for (line,) in db.execute(_UNNAMED)]
        self._tidying.done(now)
        if not had_one:
            return
        kept, dropped = _divide(lines, self._days, self._clock.milliseconds())
        if dropped:
            stay = {line["number"] for line in kept}
            gone = [(line["number"],) for line in lines if line["number"] not in stay]
            with self._store.write() as db:
                db.executemany("DELETE FROM unnamed WHERE number = ?", gone)
                db.execute("UPDATE witness SET dropped = max(dropped, ?)", (dropped,))
        self._calendar.remember()


def _count(number, what):
    return f"{number} {what} is" if number == 1 else f"{number} {what}s are"


def describe_change(line):
    """Return a change in one line."""
    words = [line["at"], line["event"], line["agent_id"]]
    if line["content"] is None:
        words.append("too long to repeat")
    else:
        more = {name: line[name] for name in _SAID[:-1] if line[name] is not None}
        more |= {k: v for k, v in line["content"].items() if k != "event"}
        # A long text must not hide a short word that decides.
        more = sorted(more.items(), key=lambda member: len(json.dumps(member[1])))
        text = json.dumps(dict(more)) if more else ""
        is_long = len(text) > _SHOWN_CONTENT
        words.append(text[:_SHOWN_CONTENT] + " …" * is_long)
    return "  ".join(["", *filter(None, words), f"({line['record_id']})"])


def _list(lines, *, more=False):
    """Return the lines that name some changes. ``more`` says that there can be others."""
    found = [describe_change(line) for line in lines[:_SHOWN]]
    if len(lines) > _SHOWN:
        found.append(f"  and {len(lines) - _SHOWN} more in {_CHANGES}")
    if more:
        found.append("  and maybe older ones, which the witness has forgotten")
    return found


def _is_line(line):
    match line:
        case {
            "number": int(number),
            "at": str(at),
            "record_id": str(),
            "record_type": str(),
            "event": str(),
            "agent_id": str() | None,
            "action": str() | None,
            "resource": str() | None,
            "reason": str() | None,
            "content": dict() | None,
        } if type(number) is int:
            read_time(at)
            return True
    return False


@dataclass(frozen=True)
class _Changes:
    """The changes that a witness names. ``named`` is how many there ever were, and
    ``last`` the number of the newest one. ``dropped`` is the highest number of those
    that it does not name any more, or 0."""

    database: str
    named: int
    last: int
    dropped: int
    lines: list


# In the second file, this stands between what it says of itself and the names.
_BETWEEN = b',\n"changes":['


def _is_id(text):
    return type(text) is str and _ID.fullmatch(text) is not None


def _is_number(value):
    return type(value) is int and value >= 0


def _read_file(place, name, owner, *numbers, brief=False):
    """Return one of the two files, or None if it is not there. In ``brief``, that is
    only what stands before the names."""
    path = place / name
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    raw = read_private(path, limit=2 * _LARGEST)
    if brief:
        before, _, names = raw.partition(_BETWEEN)
        raw = before + b"}" * bool(names)
    try:
        found = read_object(raw)
    except ValueError:
        found = {}
    if (
        found.get("format") == _FORMAT
        and _is_id(found.get("id"))
        and found.get("owner") == owner
        and all(_is_number(found.get(number)) for number in numbers)
    ):
        return found
    raise WitnessRefused(
        f"{path}: this cannot be read as a witness of {owner}",
        ["If another program has used this directory, put its files away."],
    )


def _read_floors(db):
    rows = db.execute("SELECT name, value, digest FROM floors")
    return {name: [value, digest] for name, value, digest in rows}


def _are_floors(found):
    return type(found) is dict and all(
        type(each) is list and list(map(type, each)) == [int, str]
        for each in found.values()
    )


def _without_time(floors):
    """The time goes on always. That alone is no reason to write."""
    return {k: v for k, v in floors.items() if k not in ("clock", "retention")}


def _read_head(place, owner):
    """Return how far a witness has come, or None."""
    head = _read_file(place, _NEWEST, owner, "number", "named")
    if head is None:
        return None
    # The first version did not write any. The next change adds them.
    head.setdefault("floors", {})
    if not (_is_id(head.get("run")) and _are_floors(head["floors"])):
        raise WitnessRefused(f"{place / _NEWEST}: this file is damaged")
    return head


def _read_count(place, owner):
    """Return what the second file says of itself, or None: whose changes these are, how
    many there ever were, and the number of the newest one."""
    found = _read_file(place, _CHANGES, owner, "named", "last", brief=True)
    return found and (found["id"], found["named"], found["last"])


def _is_list(lines, last):
    """Tell whether these are the names of changes, the oldest number first."""
    if type(lines) is not list or not all(map(_is_line, lines)):
        return False
    numbers = [0, *(line["number"] for line in lines)]
    return numbers[-1] <= last and all(a < b for a, b in pairwise(numbers))


def _read_changes(place, owner):
    """Return what a witness names, or None."""
    found = _read_file(place, _CHANGES, owner, "named", "last", "dropped")
    if found is None:
        return None
    lines = found.get("changes")
    try:
        whole = _is_list(lines, found["last"])
    except ValueError:
        whole = False
    if not whole:
        raise WitnessRefused(f"{place / _CHANGES}: this file is damaged")
    numbers = (found[name] for name in ("named", "last", "dropped"))
    return _Changes(found["id"], *numbers, lines)


def _read_both(place, owner):
    """Return what both files say, or raise WitnessRefused if they do not belong
    together. A power cut can only leave more names than the first one knows of."""
    head, changes = _read_head(place, owner), _read_changes(place, owner)
    if head is not None:
        if changes is None:
            raise WitnessRefused(f"{place / _CHANGES}: somebody has deleted this file")
        if changes.database != head["id"] or changes.named < head["named"]:
            raise WitnessRefused(
                f"{place / _CHANGES}: this file is older than {_NEWEST}, or it is from "
                "another database"
            )
    return head, changes


@dataclass(frozen=True)
class Since:
    """What a witness knows and an old copy does not: how many records are ``lost``, which
    changes are ``missing``, whether the witness has ``forgotten`` older ones that could
    be missing, too, and the ``floors`` below which nothing counts any more. With
    ``at_most``, fewer records can be lost."""

    lost: int
    missing: list
    forgotten: bool
    floors: dict
    at_most: bool = False


def _look_since(head, changes, number, own=()):
    """Compare the files with a database that has told them the numbers up to ``number``.

    ``own`` has changes that it could not name yet. If the place was gone when a copy was
    made, the files can name them by now.
    """
    there = {line["record_id"] for line in own}
    missing = [
        line
        for line in changes.lines
        if line["number"] > number and line["record_id"] not in there
    ]
    lost = max(0, max(head["number"] if head else 0, changes.last) - number)
    floors = head["floors"] if head else {}
    return Since(lost, missing, changes.dropped > number, floors)


def read_since(place, *, name, owner, number, newest, own=()):
    """Compare the witness of a database with a copy of that. ``name``, ``number`` and
    ``own`` are what the copy knows of its witness, as in ``_look_since``, and ``newest``
    is the number of its newest record."""
    place = Path(place)
    check_place(place)
    head, changes = _read_both(place, owner)
    if head is None:
        raise WitnessRefused(f"{place}: there is no witness")
    if head["id"] == name:
        since = _look_since(head, changes, number, own)
        # The copy can have records of which it had not told the witness.
        return replace(since, at_most=since.lost > 0 and newest > number)
    # It was declared or renewed after the copy, or else before. The numbers go on.
    since = _look_since(head, changes, newest)
    if not since.lost:
        raise WitnessRefused(
            f"{place}: this witness is not the one of the copy, and knows of nothing "
            "after the copy. Restore it without a witness"
        )
    # It cannot name anything from before its own beginning.
    return replace(since, forgotten=True)


class Witness:
    """The files of one program in ``place``, a directory that only its user can open.

    ``newest`` is a query for the number of its newest record. ``start`` says how the
    witness was found: first, same or renewed. ``days`` has for each type of record how
    long the names of changes are kept, and ``calendar`` tells whether the date is right.
    ``home`` is the directory of the database, which should be on another disk.

    This only compares. ``take`` begins to write. From then on, only ``begin``, ``keep``
    and ``end`` touch the place, in a thread of their own.
    """

    def __init__(self, store, place, *, newest, clock, calendar, days, home):
        self._store = store
        self._place, self._home = Path(place), home
        self._query = newest
        self._clock = clock
        self._calendar = calendar
        self._days = days
        self._lock = threading.Lock()
        # Only one run of one copy can use a witness at a time.
        self._run = uuid.uuid4().hex
        self._taken = self._told = self._is_beside = False
        self._failure = self._final = None
        self._last = _steady()  # when all was well
        self._tidying = _Tidying(clock, calendar)
        self._written = None  # the last number, the floors, and when that was
        # What the first file can say if nobody else has written it, and what the second
        # one can say of itself.
        self._heads = self._counts = ()
        self._noted = 0
        self._id, self.start = self._compare()

    def _number(self, db):
        found = db.execute(self._query).fetchone()
        return found and found[0] or 0

    def _compare(self):
        """Return the name of this database and how the witness was found, or raise
        WitnessRefused."""
        check_place(self._place)
        with self._store.read() as db:
            known = db.execute(
                "SELECT id, state, start, run, next, number FROM witness"
            ).fetchone()
            number = self._number(db)
            own = [json.loads(line) for (line,) in db.execute(_UNNAMED)]
        head, changes = _read_both(self._place, self._store.owner)
        name, state, start, *runs, noted = known or (None, None, None, 0)
        if state in (None, "lost"):
            if changes is not None:
                raise self._foreign(changes, number)
            name, start = uuid.uuid4().hex, "first" if state is None else "renewed"
            noted = 0
            with self._store.write() as db:
                db.execute("DELETE FROM witness")
                query = "INSERT INTO witness VALUES (?, 'new', ?, NULL, NULL, 0, 0)"
                db.execute(query, (name, start))
        elif changes is not None and changes.database != name:
            raise self._foreign(changes, number)
        elif changes is not None:
            self._check(head, changes, runs, noted, number=number, own=own)
        if head is None and state not in (None, "lost", "new"):
            raise WitnessRefused(
                f"{self._place}: the witness is gone",
                [
                    "Is its disk there? If nobody can find it any more, and if this "
                    "database is the newest one, use: ktp-admin witness renew"
                ],
            )
        self._heads, self._noted = (head,), noted
        self._counts = (changes and (name, changes.named, changes.last),)
        return name, start or "same"

    def _check(self, head, changes, runs, noted, *, number, own):
        """Compare the files with what this database remembers of them.

        It notes each number before the files get it. So they are never ahead of it,
        unless it is an old copy. That stays so, however many records it adds later.
        ``own`` has the changes that it could not name yet.
        """
        since = _look_since(head, changes, noted, own)
        if since.lost:
            text = (
                f"the database is older than its witness in {self._place}: "
                f"{'up to ' if number > noted else ''}{_count(since.lost, 'record')} "
                "missing"
            )
            if since.missing or since.forgotten:
                more = ["These have to be entered again:"]
                more += _list(since.missing, more=since.forgotten)
            else:
                more = ["Nothing in them has to be entered again."]
            raise WitnessRefused(text, [*more, _AFTER_A_LOSS], since.missing)
        if head and head["run"] not in runs:
            more = [
                "Go on with the other copy. This one does not have what the other one "
                "has recorded since then, and nobody can add that."
            ]
            if newest := changes.lines[-_SHOWN:]:
                more += ["The newest changes that the witness names:", *_list(newest)]
            raise WitnessRefused(
                f"another copy of this database has used the witness in {self._place}",
                [*more, _AFTER_A_LOSS],
            )

    def _foreign(self, changes, number):
        """Refuse files that this database does not know. So nobody can tell which of
        their changes it has, unless it never had so many records."""
        more = [
            f"If this is an old copy, compare it with {self._place / _CHANGES}: it can "
            "lack each change there, and some that the witness never heard of."
        ]
        if newer := [line for line in changes.lines if line["number"] > number]:
            more += ["Then these are missing in any case:", *_list(newer)]
        return WitnessRefused(
            f"{self._place}: this witness belongs to another database, or to this one "
            "after the copy that is here now",
            [
                *more,
                f"If this database is the right one, put {_NEWEST} and {_CHANGES} away, "
                "and start again.",
            ],
        )

    def announced(self):
        """The Flight Recorder will hear how this start found the witness. After a power
        cut it can hear it once more."""
        if self.start != "same" and not self._told:
            with self._store.write() as db:
                db.execute("UPDATE witness SET start = NULL")
            self._told = True

    def shown(self):
        """Return what the status page says."""
        number = self._written and self._written[0]
        return {"start": self.start, "number": number}

    def take(self):
        """Use the files from now on. If another run has used them until now, it ends.

        So a program does this only when it can serve, and does not work before.
        """
        with self._lock:
            head = _read_head(self._place, self._store.owner)
            if head not in self._heads:
                raise WitnessRefused(f"another program uses {self._place} now")
            for left in self._place.glob(".new-*"):
                # From a run that was killed while it wrote.
                left.unlink(missing_ok=True)
            with self._store.write() as db:
                # The run that the files name can have ended before it noted that.
                db.execute(
                    "UPDATE witness SET run = coalesce(?, run), next = ?",
                    (head and head["run"], self._run),
                )
            self._write(_steady())
            if self._final is not None:
                raise WitnessRefused(self._final)
            self._taken = True

    async def begin(self):
        await _apart(self.take)

    async def end(self):
        """Write what is new since the last turn, unless the place does not answer."""
        try:
            async with asyncio.timeout(_LONGEST_END):
                await _apart(self.write)
        except TimeoutError:
            _LOG.error(
                "the witness in %s did not answer. The next start brings it up to date",
                self._place,
            )

    def write(self):
        """Bring the witness up to date, if there is something new or it is time."""
        with self._lock:
            if self._final is not None or not self._taken:
                return
            try:
                self._write(_steady())
            except (OSError, FileRefused, WitnessRefused, sqlite3.Error) as error:
                why = getattr(error, "strerror", None) or str(error)
                if why != self._failure:
                    _LOG.error(
                        "the witness in %s was not written: %s", self._place, why
                    )
                self._failure = why
            else:
                self._failure = None

    def _write(self, now):
        with self._store.read() as db:
            number, floors = self._number(db), _read_floors(db)
            rows = db.execute(_UNNAMED).fetchall()
            query = "SELECT run, next, number, dropped FROM witness"
            *runs, noted, dropped = db.execute(query).fetchone() or (None, None, -1, 0)
        if self._run not in runs or min(number, noted) < self._noted:
            self._stop(_SET_BACK)
            return
        first, tidy = self._written is None, self._tidying.is_due(now)
        names = first or tidy or bool(rows)
        is_due = (
            names
            or self._written[:2] != (number, _without_time(floors))
            or now - self._written[2] >= _AT_LEAST_EVERY
        )
        if not is_due and now - self._last < _LOOK_EVERY:
            return
        if not self._is_ours():
            return
        self._is_beside = disk_of(self._place) == disk_of(self._home)
        if is_due:
            new = [json.loads(line) for (line,) in rows] if names else None
            if not self._update(number, floors, new, tidy, dropped):
                return
            self._written = number, _without_time(floors), now
            if tidy:
                self._tidying.done(now)
        self._last = now

    def _is_ours(self):
        """Look whether the files are as this run has left them. If somebody else has
        written them, that is the end."""
        check_place(self._place)
        owner = self._store.owner
        head, count = _read_head(self._place, owner), _read_count(self._place, owner)
        if head in self._heads and count in self._counts:
            self._heads, self._counts = (head,), (count,)
            return True
        if head in (None, *self._heads) and count in (None, *self._counts):
            raise WitnessRefused("somebody has deleted it")
        if head and head not in self._heads and head["run"] == self._run:
            self._stop("this computer was set back while the program ran")
        else:
            self._stop("another copy of this database uses the witness, too")
        return False

    def _stop(self, why):
        """Do no more work, for good."""
        self._final = why
        _LOG.error("%s", why)

    def _update(self, number, floors, new, tidy, dropped):
        """Write both files, or only the first one if ``new`` is None. The names come
        first, so that they are never behind. Return whether nobody else has come
        between. Nothing can notice somebody in the moment of a replacement itself."""
        owner = self._store.owner
        with self._store.write() as db:
            # What was read before can be from another file.
            query = """UPDATE witness SET number = ?1
                       WHERE number = ?2 AND ?3 IN (run, next)"""
            values = number, self._noted, self._run
            if db.execute(query, values).rowcount == 0:
                self._stop(_SET_BACK)
                return False
        self._noted = number
        both = {"format": _FORMAT, "id": self._id, "owner": owner}
        if new is not None:
            _, changes = _read_both(self._place, owner)
            changes = changes or _Changes(self._id, 0, 0, 0, [])
            # They can be there already, if the database could not say so.
            new = [line for line in new if line["number"] > changes.last]
            texts, gone = self._keep([*changes.lines, *new], tidy)
            named = changes.named + len(new)
            last = new[-1]["number"] if new else changes.last
            head = {**both, "named": named, "last": last}
            head["dropped"] = max(changes.dropped, dropped, gone)
            raw = b"%s%s\n%s\n]}\n" % (
                *(rfc8785.dumps(head)[:-1], _BETWEEN, b",\n".join(texts)),
            )
            if not self._is_ours():
                return False
            # If this fails, it can be there or not.
            self._counts = (*self._counts, (self._id, named, last))
            write_private(self._place / _CHANGES, raw, replace=True)
            self._named = named
        head = {**both, "run": self._run, "number": number, "named": self._named}
        head |= {"floors": floors, "at": write_time(self._clock.milliseconds())}
        raw = rfc8785.dumps(head)
        if not self._is_ours():
            return False
        self._heads = (*self._heads, head)
        write_private(self._place / _NEWEST, raw, replace=True)
        if new is not None:
            with self._store.write() as db:
                db.execute("DELETE FROM unnamed WHERE number <= ?", (number,))
                query = "UPDATE witness SET state = 'used', run = ?, next = NULL"
                db.execute(query, (self._run,))
        return True

    def _keep(self, lines, tidy):
        """Return the lines to write, and the highest number of those that go. If there
        are too many, that is the oldest ones."""
        gone = 0
        if tidy:
            lines, gone = _divide(lines, self._days, self._clock.milliseconds())
            self._calendar.remember()
        found, size = [], 0
        for line in reversed(lines):
            text = rfc8785.dumps(line)
            size += len(text)
            if size > _LARGEST:
                gone = max(gone, line["number"])
                break
            found.append(text)
        return found[::-1], gone

    async def keep(self):
        """Write again and again, for ever."""
        while True:
            await _apart(self.write)
            await asyncio.sleep(_PAUSE)

    def warnings(self):
        """Return what an operator should look at. This does not wait for the place."""
        if self._failure is not None:
            return [f"the witness was not written: {self._failure}"]
        if _steady() - self._last > _LONG_SILENCE:
            return ["the witness was not written for a minute"]
        return []

    def warn_of_one_disk(self):
        """Whoever loses the disk, or sets it back, does that with both of them."""
        if self._is_beside:
            return ["the witness is on the same disk as the database"]
        return []

    def problem(self):
        """Say why nothing more may happen in this program, or return None."""
        if self._final is not None:
            return self._final
        if not self._taken:
            return "the witness is not in use yet"
        if _steady() - self._last > _LONGEST_FAILURE:
            return "the witness was not written for an hour"
        return None

    @staticmethod
    def renew(path):
        """Forget a witness that nobody finds any more. The next start makes a new one.

        No program does this by itself.
        """
        with Store.alone(path) as db:
            query = "SELECT 1 FROM sqlite_master WHERE name = 'witness'"
            if (
                db.execute(query).fetchone() is None
                or db.execute("UPDATE witness SET state = 'lost'").rowcount == 0
            ):
                raise WitnessRefused(f"{path}: this database has no witness")
