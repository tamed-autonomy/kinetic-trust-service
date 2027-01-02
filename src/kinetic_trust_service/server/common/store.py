"""The database of one program: one SQLite file that nobody else opens."""

import fcntl
import logging
import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from threading import Lock

from .files import check_private, write_private
from .refusal import Refusal

__all__ = ["NotShared", "Store", "StoreClosed", "StoreRefused"]

_LOG = logging.getLogger("kinetic_trust_service.server")
# How long to wait for a reader. Meanwhile nobody can write.
_SHRED_MILLISECONDS = 100
# The log, and what programs share about it. SQLite finds them by these names.
_BESIDE = "-wal", "-shm"
# How many connections for reading stay open while nobody reads.
_MOST_SPARE = 8

_BASE = (
    "CREATE TABLE owner (ktp_id TEXT NOT NULL)",
    """CREATE TABLE floors (
        name TEXT PRIMARY KEY,
        value INTEGER NOT NULL,
        digest TEXT NOT NULL
    ) WITHOUT ROWID""",
)
_SETTINGS = (
    "PRAGMA foreign_keys = ON",
    # What is deleted is also overwritten.
    "PRAGMA secure_delete = ON",
    # A commit returns only when the disk has it, apart from ``write(wait=False)``.
    # macOS needs both settings.
    "PRAGMA synchronous = FULL",
    "PRAGMA fullfsync = ON",
)


class StoreRefused(Exception):
    """The database is damaged, in use, or not the one this program needs."""


class StoreClosed(sqlite3.ProgrammingError):
    """The program ends."""


class NotShared(Refusal):
    """A change is not done, because it would be in one place only and nobody knows."""

    def __init__(self):
        super().__init__(503, "UNAVAILABLE", "This cannot be stored now")


def _run(db, statements):
    for statement in statements:
        if callable(statement):
            statement(db)
        else:
            db.execute(statement)


def _form(db, tables):
    """Return how these tables are made, with everything that belongs to them.

    A trigger of any other table can change them as well, if it names them.
    """
    rows = db.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
    )
    return [
        (kind, name, table, sql and _words(sql, tables))
        for kind, name, table, sql in rows
        if table in tables
        or (kind == "trigger" and any(each in sql.lower() for each in tables))
    ]


def _words(sql, tables):
    """SQLite writes the name of a table in quotes if somebody has renamed it."""
    for table in tables:
        sql = sql.replace(f'"{table}"', table)
    return sql.split()


def _is_as_new(db):
    """Let a connection forget what it has read, and say whether that was possible.

    A query that was not read to its end would hold the next reader in its moment.
    """
    db.interrupt()
    try:
        # Only refused while there is such a query.
        db.execute("PRAGMA shrink_memory")
    except sqlite3.OperationalError:
        return False
    return True


@contextmanager
def _transaction(db, begin):
    db.execute(begin)
    try:
        yield db
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def _connect(path, mode, *, look=lambda: None):
    """Open the database. ``look`` is called before anything is read, also of its log."""
    db = sqlite3.connect(
        f"{path.absolute().as_uri()}?mode={mode}",
        uri=True,
        isolation_level=None,
        check_same_thread=False,
    )
    try:
        look()
        for setting in _SETTINGS:
            db.execute(setting)
    except BaseException:
        db.close()
        raise
    return db


def _file(path):
    """Say which file this is, or return None if there is none."""
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        return None
    return found.st_dev, found.st_ino


def _is(path, known):
    return _file(path) == known


def _changed(path):
    """Say when somebody has last changed this file, or return None if there is none."""
    try:
        return os.lstat(path).st_ctime_ns
    except FileNotFoundError:
        return None


def _make(path):
    """Make an empty file where there was none, and say which one it is."""
    try:
        handle = os.open(path, os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise StoreRefused(f"{path}: somebody has just put this there") from None
    try:
        found = os.fstat(handle)
    finally:
        os.close(handle)
    return found.st_dev, found.st_ino


def _check_beside(path):
    """Refuse what is beside the database if that is not this user's alone.

    SQLite would follow a link there. What a killed program has left is part of its
    database, and SQLite takes it in. Nothing in these files says to which database they
    belong, so whoever exchanges that has to move them away.
    """
    for end in _BESIDE:
        if os.path.lexists(beside := f"{path}{end}"):
            check_private(beside)


def _files(path):
    """Say which files these are: the database, and what SQLite writes beside it."""
    return [_file(f"{path}{end}") for end in ("", *_BESIDE)]


def _hold(path):
    """Keep every other program out until the returned handle is closed."""
    handle = os.open(path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(handle)
        raise StoreRefused(f"{path}: the program runs already") from None
    return handle


class Store:
    """Open the file of ``owner`` and bring its tables up to date.

    Each upgrade is a tuple of SQL statements, or of functions that take the
    connection. The file remembers how many it has, so an upgrade never changes once a
    program has used it.
    """

    def __init__(self, path, *, owner, upgrades):
        self.owner = owner
        self._path = Path(path)
        self._upgrades = upgrades
        # How tables are made in a new file, by their names.
        self._forms = {}
        self._lock = Lock()
        # Connections that nobody reads from now, each with the last change of the file
        # when somebody began to read from it, and how many of them may be kept.
        self._spare, self._most, self._sparing = [], _MOST_SPARE, Lock()
        # Before anything else, or whatever takes its place now would count as this one.
        known = _files(self._path)
        check_private(self._path)
        self._held = _hold(self._path)
        self._db = self._files = None
        self._follower = None
        # See ``watch``.
        self._look = self.sure = None
        # The last program may have ended before it could overwrite everything.
        self.untidy = True
        try:
            _check_beside(self._path)
            # SQLite takes an empty file for none, and uses it. If it made them itself,
            # nobody would know later which ones it has open.
            self._files = known
            for number, end in enumerate(_BESIDE, 1):
                if known[number] is None:
                    known[number] = _make(f"{self._path}{end}")
            self._db = _connect(self._path, "rw", look=self.check)
            self._check(owner, len(upgrades))
            self.check()
            self._upgrade(upgrades)
            # Readers then never wait for a writer, nor a writer for them.
            if self._value("PRAGMA journal_mode = WAL") != "wal":
                raise StoreRefused(f"{self._path}: SQLite keeps no log beside it")
            # Only a query opens the files for that. They stay until this is closed.
            self._value("SELECT count(*) FROM owner")
            self.check()
        except BaseException as error:
            self.close()
            if isinstance(error, sqlite3.Error):
                raise StoreRefused(f"{self._path}: {error}") from None
            raise

    @classmethod
    def create(cls, path, *, owner, upgrades):
        """Make a new file. A program never does this by itself.

        A program that lost its file must not start with an empty one: it would
        forget every request that was used and every agent that may not act.
        """
        path = Path(path)
        write_private(path, b"")
        with closing(_connect(path, "rw")) as db, _transaction(db, "BEGIN IMMEDIATE"):
            _run(db, _BASE)
            db.execute("INSERT INTO owner VALUES (?)", (owner,))
        cls(path, owner=owner, upgrades=upgrades).close()

    @staticmethod
    @contextmanager
    def alone(path):
        """Lend a connection for one change to a file whose program does not run."""
        path = Path(path)
        known = _file(path)
        check_private(path)
        held = _hold(path)

        def look():
            if not _is(path, known):
                raise StoreRefused(f"{path}: something else has just taken its place")

        try:
            _check_beside(path)
            with closing(_connect(path, "rw", look=look)) as db:
                with _transaction(db, "BEGIN IMMEDIATE"):
                    yield db
                    look()
        except sqlite3.Error as error:
            raise StoreRefused(f"{path}: {error}") from None
        finally:
            os.close(held)

    @staticmethod
    def lower_floor(path, name, value, **others):
        """Set a number back, and return what it was. No program does this itself.

        Those of the ``others`` that are above their value are set back with it.
        """
        with Store.alone(path) as db:
            query = "SELECT value FROM floors WHERE name = ?"
            before = (db.execute(query, (name,)).fetchone() or (0,))[0]
            if before <= value:
                raise StoreRefused(f"{path}: {name} is not ahead")
            query = "UPDATE floors SET value = ?2 WHERE name = ?1 AND value > ?2"
            db.executemany(query, [(name, value), *others.items()])
        return before

    def _value(self, query):
        return self._db.execute(query).fetchone()[0]

    def _check(self, owner, known):
        if self._value("PRAGMA quick_check") != "ok":
            raise StoreRefused(f"{self._path}: the database is damaged")
        found = self._value("SELECT ktp_id FROM owner")
        if found != owner:
            raise StoreRefused(f"{self._path}: this belongs to {found}")
        if self._value("PRAGMA user_version") > known:
            raise StoreRefused(f"{self._path}: a newer program wrote this")

    def _upgrade(self, upgrades):
        done = self._value("PRAGMA user_version")
        for number, statements in enumerate(upgrades[done:], done + 1):
            with _transaction(self._db, "BEGIN IMMEDIATE"):
                _run(self._db, statements)
                self._db.execute(f"PRAGMA user_version = {number}")

    def check(self):
        """Refuse everything once another file has taken the place of the database.

        What is open goes on with the old one, which nobody finds any more.
        """
        if self._held is None:
            raise StoreClosed(f"{self._path} is closed")
        try:
            found = _files(self._path)
        except OSError:
            found = None
        if found != self._files:
            raise StoreRefused(
                f"{self._path}: something else has taken its place, or that of a file "
                "beside it, while the program ran"
            )

    def is_altered(self, db, *tables):
        """Say whether somebody else has changed how one of these tables is made.

        What the rows hold is another question.
        """
        if tables not in self._forms:
            with closing(sqlite3.connect(":memory:", isolation_level=None)) as new:
                for statements in (_BASE, *self._upgrades):
                    _run(new, statements)
                self._forms[tables] = _form(new, tables)
        return _form(db, tables) != self._forms[tables]

    @contextmanager
    def write(self, *, wait=True, follow=True):
        """Lend the only connection that can write. All of it counts, or nothing.

        Without ``wait``, this returns before the disk has it. Every reader sees it,
        and it survives the end of the program. If the power fails before the next
        change that waits, it can be gone.

        Without ``follow``, no row goes because another one does, and none is refused
        because it needs another one. Whoever does that brings all of them.
        """
        unusual = []
        if not wait:
            unusual.append(("synchronous", "NORMAL", "FULL"))
        if not follow:
            unusual.append(("foreign_keys", "OFF", "ON"))
        with self._lock:
            self.check()
            for name, value, _ in unusual:
                self._db.execute(f"PRAGMA {name} = {value}")
            try:
                sure = self.sure
                with _transaction(self._db, "BEGIN IMMEDIATE") as db:
                    before = db.total_changes
                    if self._follower is not None:
                        self._follower.begin()
                    yield db
                    # Before anybody hears that it is done.
                    self.check()
                    if self._follower is not None:
                        self._follower.end(db, wait=wait)
                    # Without a change, nothing goes to the disk.
                    if wait and self._look and db.total_changes > before:
                        sure = self._look(db)
                self.sure = sure
            finally:
                for name, _, value in unusual:
                    self._db.execute(f"PRAGMA {name} = {value}")

    def watch(self, look):
        """Keep in ``sure`` what ``look(db)`` finds in the newest transaction that the
        disk has for certain. That begins with the next one that waits for it.

        If ``look`` finds something new, it has to write that into a row. SQLite leaves
        the disk alone for a change that leaves each row as it was.
        """
        self._look = look

    def share(self, follower):
        """Let somebody hear of each change from now on, before it counts.

        ``attach`` gets the connection that writes. ``begin`` is called in each
        transaction, and ``end`` when everything is written. If that raises, nothing of
        the transaction counts.
        """
        with self._lock:
            follower.attach(self._db)
            self._follower = follower

    @contextmanager
    def read(self):
        """Lend a connection that shows one moment and cannot write.

        It is kept for the next reader, because to open one takes longer than to read.
        """
        db, changed = self._reader()
        try:
            with _transaction(db, "BEGIN"):
                yield db
        except BaseException:
            db.close()
            raise
        kept = _is_as_new(db)
        with self._sparing:
            kept = kept and len(self._spare) < self._most
            if kept:
                self._spare.append((db, changed))
        if not kept:
            db.close()

    def _reader(self):
        # Before anything is opened, because SQLite makes a missing file beside it anew.
        self.check()
        changed = _changed(self._path)
        while (spare := self._take_spare()) is not None:
            if spare[1] == changed:
                return spare
            # It remembers how the tables were made. If that was not SQLite, but somebody
            # who has written into the file, they can be others now.
            spare[0].close()
        db = _connect(self._path, "ro")
        try:
            # It can already belong to another file.
            self.check()
        except BaseException:
            db.close()
            raise
        return db, changed

    def _take_spare(self):
        with self._sparing:
            return self._spare.pop() if self._spare else None

    @staticmethod
    @contextmanager
    def look(path):
        """Do the same with a file whose program can run or not."""
        with closing(_connect(path, "ro")) as db, _transaction(db, "BEGIN"):
            yield db

    def floor(self, name):
        """Return the highest number that this program has seen, and its digest."""
        with self.read() as db:
            found = db.execute(
                "SELECT value, digest FROM floors WHERE name = ?", (name,)
            ).fetchone()
        return found or (0, "")

    def raise_floor(self, name, value, digest=""):
        """Remember a number, unless a higher one is known."""
        with self.write() as db:
            self.raise_in(db, name, value, digest)

    @staticmethod
    def raise_in(db, name, value, digest=""):
        """Do this in the transaction ``db``."""
        db.execute(
            """INSERT INTO floors VALUES (?, ?, ?)
               ON CONFLICT (name) DO UPDATE
               SET value = excluded.value, digest = excluded.digest
               WHERE excluded.value > value""",
            (name, value, digest),
        )

    def shred(self):
        """Overwrite deleted content in the log beside the file as well.

        That fails while somebody reads what was there before. ``tidy`` tries again.
        """
        self.untidy = True
        self.tidy()
        if self.untidy:
            _LOG.warning("%s: deleted content is not overwritten yet", self._path)

    def rewrite(self):
        """Write the whole file anew, without anything that was deleted.

        SQLite overwrites what it deletes. But when it moves rows to other pages, it
        leaves copies behind that it does not know any more. Nobody can write
        meanwhile. This needs as much room again, and fails without it.
        """
        with self._lock:
            self.check()
            self._db.execute("VACUUM")
        self.shred()

    def tidy(self):
        """Do what ``shred`` does, but only if ``untidy`` says that it is needed.

        Set ``untidy`` after deleting something that may stay a few seconds longer.
        """
        with self._lock:
            if not self.untidy:
                return
            self.check()
            before = self._value("PRAGMA busy_timeout")
            self._db.execute(f"PRAGMA busy_timeout = {_SHRED_MILLISECONDS}")
            try:
                busy = self._value("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                self._db.execute(f"PRAGMA busy_timeout = {before}")
            self.untidy = bool(busy)

    def close(self):
        """Write no more, and let another program open the file."""
        with self._sparing:
            spare, self._spare, self._most = self._spare, [], 0
        for db, _ in spare:
            db.close()
        with self._lock:
            # Nobody looks for files any more that SQLite deletes now.
            held, self._held = self._held, None
            knows = self._files is not None and held is not None
            try:
                try:
                    if knows:
                        self._set_others_aside()
                finally:
                    if self._db is not None:
                        self._db.close()
                if knows:
                    self._remove_unused()
                    self._set_log_aside()
            finally:
                if held is not None:
                    os.close(held)

    def _beside(self, *, ours):
        """Return the ends of the files beside the database, either those that this
        program has opened or the others."""
        return [
            end
            for end, file in zip(_BESIDE, self._files[1:], strict=True)
            if os.path.lexists(path := f"{self._path}{end}") and _is(path, file) is ours
        ]

    def _rename(self, ends, word):
        """Give these files a name that nobody uses, and return it without the end."""
        number, every = 1, ("", *_BESIDE)
        while any(os.path.lexists(f"{self._path}.{word}-{number}{e}") for e in every):
            number += 1
        name = f"{self._path}.{word}-{number}"
        for end in ends:
            os.rename(f"{self._path}{end}", f"{name}{end}")
        return name

    def _set_others_aside(self):
        """Keep what somebody else has put beside the database.

        SQLite would delete that in place of its own files, which have no name any more.
        """
        ends = self._beside(ours=False)
        if not ends or not _is(self._path, self._files[0]):
            return
        name = self._rename(ends, "other")
        _LOG.error(
            "%s: this program did not write what was beside it at the end. It is in %s now",
            *(self._path, " and ".join(f"{name}{end}" for end in ends)),
        )

    def _remove_unused(self):
        """Take away what SQLite has never opened, because the program did not start.

        It writes something into the second file as soon as it opens both.
        """
        ours = {end: f"{self._path}{end}" for end in self._beside(ours=True)}
        empty = [end for end, path in ours.items() if not os.path.getsize(path)]
        if _BESIDE[1] in empty:
            for end in empty:
                os.unlink(ours[end])

    def _set_log_aside(self):
        """Move the log away if it belongs to a database that is not here any more.

        SQLite leaves it there then, and would mix it into the other one at the next
        start. It can have changes that are nowhere else, so it is not deleted.
        """
        ends = self._beside(ours=True)
        if not ends or _is(self._path, self._files[0]):
            return
        name = self._rename(ends, "former")
        _LOG.error(
            "%s: this is not the database any more that the program had. What it has "
            "written last can be in %s only. If you still have that database, call it "
            "%s, and SQLite finds both",
            *(self._path, f"{name}{_BESIDE[0]}", name),
        )
