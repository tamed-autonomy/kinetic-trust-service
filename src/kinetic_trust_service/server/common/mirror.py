"""Keep the same rows in the databases of two programs.

KTP-CORE wants an Oracle to have a standby, and names no way for that. This one is this
package's choice. Two programs cannot share one file, because each has a name, keys and
receipts of its own. So a table belongs either to both or to one of them, and what goes
from one to the other is what each row has become. A statement would do something else
there, if it reads a table that is not the same.

A change is ``[table, key, row]``. The row is None if there is none any more, and the key
is None for a table without one, which then has a single row.
"""

import base64
import hashlib
import json
import sqlite3
import uuid
from contextlib import suppress

from .refusal import Refusal

__all__ = [
    "MIRROR_TABLES",
    "UP_TO_DATE",
    "Following",
    "MirrorRefused",
    "Rows",
    "apply",
    "are_lines",
    "clear",
    "count_missing",
    "digest_of_change",
    "digest_of_parts",
    "everything",
    "go_on",
    "lead",
    "leave",
    "lines_of",
    "note_up_to_date",
    "pack",
    "position",
    "unpack",
]

MIRROR_TABLES = (
    # ``place`` is none until this program has another one at its side, then first if it
    # is in charge, or second. ``number`` rises with each change of a ``history``, and
    # ``digest`` stands for all of them, also for those before this history. ``sure``
    # counts only the changes that no loss of power can take away. ``version`` is that of
    # the tables. A history is what one program did, one change after the other, from its
    # start on or since the other one has missed something. So two databases with the same
    # history can differ only in how far they are.
    """CREATE TABLE mirror (
        place TEXT NOT NULL,
        history TEXT NOT NULL,
        number INTEGER NOT NULL,
        sure INTEGER NOT NULL,
        digest TEXT NOT NULL,
        version INTEGER NOT NULL
    )""",
    "INSERT INTO mirror VALUES ('none', '', 0, 0, '', 0)",
    # Everything that the other one has, in parts, until the last one has come.
    "CREATE TABLE filling (part INTEGER PRIMARY KEY, changes TEXT NOT NULL)",
    # The histories before the one of now, and how many sure changes of each are here.
    """CREATE TABLE former_mirrors (
        place INTEGER PRIMARY KEY,
        history TEXT NOT NULL,
        sure INTEGER NOT NULL
    )""",
    # The latest time, in seconds, until which this program had everything for sure.
    "CREATE TABLE up_to_date (at INTEGER NOT NULL)",
    # The records of the other program that the Flight Recorder had not confirmed.
    """CREATE TABLE waiting (
        number INTEGER PRIMARY KEY,
        at INTEGER NOT NULL,
        raw BLOB NOT NULL
    )""",
)

# So a program begins that has nobody at its side. The records that the other one could not
# send are still there in the copy of a standby.
_LEAVE = (
    "INSERT INTO outbox (at, raw) SELECT at, raw FROM waiting ORDER BY number",
    "DELETE FROM waiting",
    "DELETE FROM filling",
    "DELETE FROM former_mirrors",
    "DELETE FROM up_to_date",
    "DELETE FROM mirror",
    "INSERT INTO mirror VALUES ('none', '', 0, 0, '', 0)",
)


def leave(db, at):
    """Let a program go on alone, in the transaction ``db``, for example from a copy that
    shows it as it was ``at`` this time, in milliseconds. Return whether another one could
    have been in charge when the copy was made."""
    place = position(db)["place"]
    known, _ = db.execute(UP_TO_DATE).fetchone()
    for statement in _LEAVE:
        db.execute(statement)
    return place == "second" or known is not None and at < known * 1000


_ITS_OWN = frozenset({"mirror", "former_mirrors", "up_to_date", "filling", "waiting"})
# The digest of a history whose changes nobody counts, because there is no standby.
_UNCOUNTED = "uncounted"
# Until when this program had everything, in seconds, or 0 if it never had. NULL means that
# it misses nothing, because no other one could be in charge. Beside that is for how long
# this shows that it still has everything: after the referee has heard the one in charge, it
# lets nobody else take over for 30 seconds.
UP_TO_DATE = f"""SELECT CASE
        WHEN place = 'first' AND digest = '{_UNCOUNTED}' THEN NULL
        WHEN place = 'first' THEN nullif(at, 0)
        WHEN place = 'second' THEN coalesce(at, 0)
        ELSE at END,
        iif(place = 'first', 30, 0)
    FROM mirror LEFT JOIN up_to_date"""
# So exactly this is stored, in seconds.
_NOTE_EVERY = 10
# A standby has records of its own to send, so it keeps these apart.
_OTHER_NAMES = {"outbox": "waiting"}
_SEQUENCE = "sqlite_sequence"
# So many former histories are kept. Another one begins at the first change after a start,
# and that needs the standby or the referee, who then know of the one before it.
_FORMER = 100
# As far as anybody can know, it has a lot of them.
_MANY = 2**52


class MirrorRefused(Exception):
    """These changes cannot be those of the same tables."""


def _tables(db, own):
    """Return the columns and the key of each table that both have. Those with a trigger
    come first: what it does is a change, too, and the last word."""
    triggers = "SELECT tbl_name FROM sqlite_master WHERE type = 'trigger'"
    first = {name for (name,) in db.execute(triggers)}
    query = "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
    names = [name for (name,) in db.execute(query).fetchall()]
    found = {}
    for name in sorted(names, key=lambda name: name not in first):
        if name in own or name in _ITS_OWN or name.startswith("sqlite_"):
            continue
        rows = db.execute(f"PRAGMA table_info({name})").fetchall()
        keys = sorted((place, column) for _, column, *_, place in rows if place)
        found[name] = [row[1] for row in rows], [column for _, column in keys]
    return found


def _where(key):
    return " AND ".join(f"{column} = ?" for column in key) or "true"


class Rows:
    """Take what each transaction of the connection ``db`` changes.

    Triggers tell of it. They exist only in this connection, and not in the file.
    """

    def __init__(self, db, own):
        self._db = db
        self._tables = _tables(db, own)
        self._changed = {}
        # Otherwise nobody hears of a row whose place another one takes.
        db.execute("PRAGMA recursive_triggers = ON")
        db.create_function("ktp_changed", -1, self._note)
        for name, (_, key) in self._tables.items():
            for verb, sides in (
                ("INSERT", ("NEW",)),
                ("UPDATE", ("OLD", "NEW")),
                ("DELETE", ("OLD",)),
            ):
                calls = "".join(
                    f"SELECT ktp_changed({', '.join(what)});"
                    for side in sides
                    for what in [[f"'{name}'", *(f"{side}.{each}" for each in key)]]
                )
                db.execute(
                    f"CREATE TEMP TRIGGER ktp_{name}_{verb} AFTER {verb} ON main.{name} "
                    f"BEGIN {calls} END"
                )

    def _note(self, table, *key):
        self._changed[table, key] = None

    def forget(self):
        """Begin again, because the last transaction may not have happened."""
        self._changed.clear()

    def take(self):
        """Return what the rows have become, before the transaction ends."""
        changed, self._changed = self._changed, {}
        changes = []
        for table, key in changed:
            _, names = self._tables[table]
            query = f"SELECT * FROM {table} WHERE {_where(names)}"
            rows = self._db.execute(query, key).fetchall()
            if len(rows) > 1:
                raise MirrorRefused(f"{table}: without a key, it can have only one row")
            row = list(rows[0]) if rows else None
            changes.append([table, list(key) if names else None, row])
        # A number that was used once is used, also if nobody ever saw the row.
        return changes + _sequences(self._db, {table for table, _ in changed})


def _sequences(db, tables):
    with suppress(sqlite3.OperationalError):
        rows = db.execute(f"SELECT name, seq FROM {_SEQUENCE}").fetchall()
        return [
            [_SEQUENCE, [name], [name, number]]
            for name, number in rows
            if name in tables and name not in _OTHER_NAMES
        ]
    # No table counts.
    return []


def everything(db, own, *, size):
    """Return all rows that both have, in lists of about ``size`` bytes."""
    changes, length = [], 0
    tables = _tables(db, own)
    for table, (columns, key) in tables.items():
        places = [columns.index(each) for each in key]
        for row in db.execute(f"SELECT * FROM {table}"):
            change = [table, [row[each] for each in places] if key else None, list(row)]
            changes.append(change)
            length += len(pack(change))
            if length >= size:
                yield changes
                changes, length = [], 0
    if changes := changes + _sequences(db, tables):
        yield changes


def clear(db, own):
    """Forget all rows that both have, in a transaction where nothing follows from it."""
    tables = _tables(db, own)
    for table in tables:
        db.execute(f"DELETE FROM {_OTHER_NAMES.get(table, table)}")
    for _, (name,), _ in _sequences(db, tables):
        db.execute(f"DELETE FROM {_SEQUENCE} WHERE name = ?", (name,))


def _check(change, tables):
    match change:
        case [str(table), key, row] if table in tables:
            columns, names = tables[table]
        case _:
            raise MirrorRefused("this is no change of a table that both have")
    if names:
        whole = type(key) is list and len(key) == len(names)
    else:
        whole = key is None
    if whole and row is not None:
        whole = type(row) is list and len(row) == len(columns)
        if whole and names:
            whole = [row[columns.index(name)] for name in names] == key
    if not whole:
        raise MirrorRefused(f"{table}: this is no row of it")
    return table, key, row


def _check_sequence(change, tables):
    match change:
        case [_, [str(name)], [str(same), int(number)]] if (
            name == same and name in tables and name not in _OTHER_NAMES
        ):
            return name, number
    raise MirrorRefused("this is no number of a table that both have")


def apply(db, own, changes):
    """Write ``changes`` in the transaction ``db``, where nothing follows from them: a
    row that goes with another one is a change of its own."""
    tables = _tables(db, own)
    rows, numbers = [], []
    for change in changes:
        if type(change) is list and change[:1] == [_SEQUENCE]:
            numbers.append(_check_sequence(change, tables))
        else:
            rows.append(_check(change, tables))
    order = {table: place for place, table in enumerate(tables)}
    # Rows can exchange what only one of them can have. So all of them go first.
    rows.sort(key=lambda row: order[row[0]])
    try:
        for table, key, _ in rows:
            name = _OTHER_NAMES.get(table, table)
            query = f"DELETE FROM {name} WHERE {_where(tables[table][1])}"
            db.execute(query, key or ())
        for table, _, row in rows:
            if row is not None:
                marks = ", ".join("?" for _ in row)
                name = _OTHER_NAMES.get(table, table)
                db.execute(f"INSERT INTO {name} VALUES ({marks})", row)
        for name, number in numbers:
            db.execute(f"DELETE FROM {_SEQUENCE} WHERE name = ?", (name,))
            db.execute(f"INSERT INTO {_SEQUENCE} VALUES (?, ?)", (name, number))
    except (sqlite3.Error, OverflowError) as error:
        raise MirrorRefused(f"the changes do not fit: {error}") from None


def _version(db):
    return db.execute("PRAGMA user_version").fetchone()[0]


def note_up_to_date(store, at):
    """Remember that this program had everything ``at`` that time, in seconds, or with 0
    that it never had. Nobody has to wait for that, because an older time is as right."""
    with store.read() as db:
        (known,) = db.execute("SELECT max(at) FROM up_to_date").fetchone()
    if known is None or abs(at - known) >= _NOTE_EVERY:
        with store.write(wait=False) as db:
            db.execute("DELETE FROM up_to_date")
            db.execute("INSERT INTO up_to_date VALUES (?)", (at,))


def position(db):
    """Return what the database ``db`` is, and how far it is."""
    names = "place", "history", "number", "sure", "digest", "version"
    row = db.execute(f"SELECT {', '.join(names)} FROM mirror").fetchone()
    query = "SELECT history, sure FROM former_mirrors ORDER BY place"
    former = [list(each) for each in db.execute(query)]
    return {**dict(zip(names, row, strict=True)), "former": former}


def lines_of(found):
    """Return the histories of a position, its own one last, each with the number of its
    sure changes. A loss of power can take away one that has none, so nobody hears of it."""
    own = [[found["history"], found["sure"]]] if found["sure"] else []
    return [*found["former"], *own]


def are_lines(found):
    """Tell whether this list could be the histories of a database."""
    return all(
        type(each) is list
        and [type(part) for part in each] == [str, int]
        and each[1] >= 0
        for each in found
    )


def count_missing(lines, others):
    """Return how many sure changes a database with the histories ``others`` has that one
    with these ``lines`` misses, or None if they have nothing in common."""
    known, missing = dict(lines), 0
    for history, sure in reversed(others):
        if history in known:
            return missing + max(0, sure - known[history])
        missing += sure
    return None if others else 0


def _place(db, *row):
    db.execute("DELETE FROM mirror")
    db.execute("INSERT INTO mirror VALUES (?, ?, ?, ?, ?, ?)", (*row, _version(db)))


def _store_former(db, lines):
    db.execute("DELETE FROM former_mirrors")
    query = "INSERT INTO former_mirrors (history, sure) VALUES (?, ?)"
    db.executemany(query, lines[-_FORMER:])


def _keep_former(db, now):
    """Note the history of this position, because another one begins."""
    _store_former(db, lines_of(now))


def go_on(db, change):
    """Note in the transaction ``db`` that the database has this ``change`` now, which can
    begin another history. Return what stands for all that it has then."""
    now = position(db)
    if change["history"] != now["history"]:
        _keep_former(db, now)
        now["sure"] = 0
    digest = digest_of_change(change)
    db.execute(
        "UPDATE mirror SET history = ?, number = ?, sure = ?, digest = ?",
        (change["history"], change["number"], now["sure"] + change["wait"], digest),
    )
    return digest


def digest_of_change(change):
    """Return what stands for this change and all before it."""
    names = "history", "number", "before", "wait", "changes"
    lines = "\n".join(str(change[name]) for name in names)
    return "sha256:" + hashlib.sha256(lines.encode()).hexdigest()


def digest_of_parts(parts):
    """Return what stands for everything, in these ``parts`` and in this order."""
    whole = hashlib.sha256()
    for text in parts:
        whole.update(hashlib.sha256(text.encode()).digest())
    return "sha256:" + whole.hexdigest()


class Following:
    """What a standby stores. ``own`` are the tables that only one program has.

    It always has one moment of the other program, also while it gets a newer one.
    """

    def __init__(self, store, own):
        self._store = store
        self._own = own
        # Whether it is just taking everything. Nobody has to send that again.
        self.busy = False

    def state(self):
        """Return how far this one is, and which version its tables have now."""
        with self._store.read() as db:
            return {**position(db), "version": _version(db), "busy": self.busy}

    def begin(self):
        """Follow somebody else from now on. What this one has stays until it has got
        everything, and it says how far that is."""
        with self._store.write() as db:
            db.execute("UPDATE mirror SET place = 'second' WHERE place <> 'second'")

    def take(self, change):
        """Store one change, or say again that it is stored."""
        changes = unpack(change["changes"])
        with self._store.write(wait=change["wait"], follow=False) as db:
            now = position(db)
            if (now["place"], now["version"]) != ("second", _version(db)):
                raise _not_in_step()
            if now["digest"] == digest_of_change(change):
                return
            same = now["history"] == change["history"]
            place = change["before"], change["number"]
            if place != (now["digest"], now["number"] + 1 if same else 1):
                raise _not_in_step()
            apply(db, self._own, changes)
            go_on(db, change)
        # What is deleted there must not stay here.
        self._store.untidy = True

    def fill(self, part, text):
        """Keep one part of everything. The first one ends what was not completed."""
        unpack(text)
        with self._store.write() as db:
            if part == 0:
                db.execute("DELETE FROM filling")
            db.execute("INSERT OR REPLACE INTO filling VALUES (?, ?)", (part, text))

    def filled(self, *, content, instead_of, former, history, number, sure, digest):
        """Take the place of whatever this one had, if all parts are there.

        ``content`` stands for them, and ``instead_of`` for all that this one had when the
        other one began to send. So a message from before never sets it back.
        """
        self.busy = True
        try:
            with self._store.write(follow=False) as db:
                now = position(db)
                if (now["place"], now["digest"]) != ("second", instead_of) or (
                    digest_of_parts(_parts(db)) != content
                ):
                    raise _not_in_step()
                clear(db, self._own)
                for text in _parts(db):
                    apply(db, self._own, unpack(text))
                db.execute("DELETE FROM filling")
                _store_former(db, former)
                _place(db, "second", history, number, sure, digest)
        finally:
            self.busy = False
        self._store.untidy = True


def _parts(db):
    """Return them one by one, because all of them can be a lot."""
    for (text,) in db.execute("SELECT changes FROM filling ORDER BY part"):
        yield text


def _not_in_step():
    return Refusal(409, "NOT_IN_STEP", "This standby misses something before that")


def lead(db, *, history, note, counts=True):
    """Make this the database of the program in charge, in the transaction ``db``.

    The records of the other one that were waiting are sent. The Flight Recorder knows
    those that it has already. ``note`` hears of each, as if this one had made it.
    If this one has nothing of the ``history`` that the referee names, whatever it has is
    right. So it begins that one, and goes on from no other. ``counts`` tells whether
    somebody counts the changes from now on, which nobody does without a standby.
    """
    now = position(db)
    again = history not in dict(lines_of(now))
    same = (now["place"], now["version"]) == ("first", _version(db))
    if same and (now["digest"] != _UNCOUNTED) == counts and not again:
        return
    # Some can be from this one, if it was in charge before.
    db.execute("DELETE FROM waiting WHERE raw IN (SELECT raw FROM outbox)")
    for at, raw in db.execute("SELECT at, raw FROM waiting ORDER BY number").fetchall():
        query = "INSERT INTO outbox (at, raw) VALUES (?, ?)"
        number = db.execute(query, (at, raw)).lastrowid
        note(db, number, json.loads(raw))
    db.execute("DELETE FROM waiting")
    db.execute("DELETE FROM filling")
    if again:
        db.execute("DELETE FROM former_mirrors")
    else:
        _keep_former(db, now)
        history = uuid.uuid4().hex
    # Nobody else has these tables as they are now, so the standby has to get everything.
    # But it misses nothing that somebody was told of. The referee hears only of a history
    # with a sure change, so to have begun the one that it has named counts as one.
    sure, digest = (int(again), uuid.uuid4().hex) if counts else (_MANY, _UNCOUNTED)
    _place(db, "first", history, 0, sure, digest)


def _pack_value(value):
    return {"base64": base64.b64encode(value).decode()}


def pack(changes):
    """Write changes as text. Every number stays exactly what it is."""
    return json.dumps(changes, default=_pack_value, separators=(",", ":"))


def _unpack_value(found):
    if found.keys() != {"base64"}:
        raise ValueError("this is no value")
    return base64.b64decode(found["base64"], validate=True)


def unpack(text):
    """Return the changes that somebody has packed."""
    try:
        found = json.loads(text, object_hook=_unpack_value)
    except (TypeError, ValueError, RecursionError):
        raise MirrorRefused("the changes cannot be read") from None
    if type(found) is not list:
        raise MirrorRefused("the changes are no list")
    return found
