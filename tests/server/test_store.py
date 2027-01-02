"""The database file of one program."""

import itertools
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from kinetic_trust_service.server.common import store as stores
from kinetic_trust_service.server.common.files import FileRefused, write_private
from kinetic_trust_service.server.common.store import Store, StoreClosed, StoreRefused

OWNER = "oracle:zone:test:oracle-1"
FIRST = ("CREATE TABLE note (text TEXT NOT NULL)", "INSERT INTO note VALUES ('one')")
SECOND = ("ALTER TABLE note ADD COLUMN size INTEGER", "UPDATE note SET size = 3")


class StoreCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "state.db"

    def create(self, upgrades=(FIRST,), owner=OWNER):
        Store.create(self.path, owner=owner, upgrades=upgrades)

    def open(self, upgrades=(FIRST,), owner=OWNER):
        store = Store(self.path, owner=owner, upgrades=upgrades)
        self.addCleanup(store.close)
        return store

    def rows(self, store, query="SELECT * FROM note"):
        with store.read() as db:
            return db.execute(query).fetchall()

    def change_later(self):
        """Some disks give two changes the same time if one follows soon."""
        before = stores._changed(self.path)
        while stores._changed(self.path) == before:
            self.path.touch()

    def raw(self, *statements):
        """Change the file without the program."""
        with closing(sqlite3.connect(self.path)) as db, db:
            for statement in statements:
                db.execute(statement)


class Opening(StoreCase):
    def test_nobody_else_can_read_what_is_beside_it(self):
        self.create()
        before = os.umask(0)
        self.addCleanup(os.umask, before)
        self.open()
        for end in ("-wal", "-shm"):
            with self.subTest(end):
                found = os.stat(f"{self.path}{end}")
                self.assertEqual(found.st_mode & 0o777, 0o600)

    def test_a_disk_on_which_sqlite_keeps_no_log(self):
        self.create()
        value = Store._value

        def without(store, query):
            return "delete" if "journal_mode" in query else value(store, query)

        with patch.object(Store, "_value", without):
            with self.assertRaisesRegex(StoreRefused, "keeps no log"):
                self.open()

    def test_a_new_file_has_its_tables(self):
        self.create()
        self.assertEqual(self.rows(self.open()), [("one",)])

    def test_a_missing_file_is_never_made_silently(self):
        """An empty file would forget every used request."""
        with self.assertRaises(FileRefused):
            self.open()
        self.assertFalse(self.path.exists())
        self.create()
        with self.assertRaises(FileRefused):
            self.create()

    def test_only_its_own_user_can_open_it(self):
        self.create()
        store = self.open()
        with store.write() as db:
            db.execute("INSERT INTO note VALUES ('two')")
        for path in self.path.parent.iterdir():
            with self.subTest(path=path.name):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        store.close()
        self.path.chmod(0o640)
        with self.assertRaises(FileRefused):
            self.open()
        self.path.chmod(0o600)
        moved = self.path.with_name("moved")
        self.path.rename(moved)
        self.path.symlink_to(moved)
        with self.assertRaises(FileRefused):
            self.open()

    def test_only_its_own_user_can_open_what_is_beside_it(self):
        """SQLite would follow a link, and mix what is there into the database."""
        self.create()
        elsewhere = self.path.with_name("elsewhere")
        for end, word in (("-wal", "-shm"), ("-shm", "-wal")):
            beside, second = (Path(f"{self.path}{each}") for each in (end, word))
            for change, why in (
                (lambda: beside.symlink_to(elsewhere), "symbolic"),
                (lambda: os.mkfifo(beside, 0o600), "not a plain file"),
                (lambda: (beside.touch(), beside.chmod(0o644)), "access"),
            ):
                elsewhere.write_bytes(b"of somebody else")
                elsewhere.chmod(0o600)
                change()
                with self.subTest(end, why=why):
                    with self.assertRaisesRegex(FileRefused, why):
                        self.open()
                    with self.assertRaisesRegex(FileRefused, why):
                        with Store.alone(self.path):
                            self.fail("it was lent")
                    self.assertEqual(elsewhere.read_bytes(), b"of somebody else")
                    # Nothing new is beside it.
                    self.assertFalse(second.exists())
                beside.unlink()
        self.assertEqual(self.rows(self.open()), [("one",)])

    def test_a_directory_that_others_can_write_is_refused(self):
        self.create()
        self.path.parent.chmod(0o770)
        self.addCleanup(self.path.parent.chmod, 0o700)
        with self.assertRaises(FileRefused):
            self.open()

    def test_the_file_of_another_program_is_refused(self):
        self.create()
        for owner in ("pep:zone:test:pep-1", "oracle:zone:other:oracle-1"):
            with self.subTest(owner=owner), self.assertRaises(StoreRefused):
                self.open(owner=owner)

    def test_a_damaged_or_foreign_file_is_refused(self):
        self.path.write_bytes(b"no database" * 1000)
        self.path.chmod(0o600)
        with self.assertRaises(StoreRefused):
            self.open()
        self.path.write_bytes(b"")
        with self.assertRaises(StoreRefused):
            self.open()
        self.path.unlink()
        self.raw("CREATE TABLE note (text TEXT)")
        self.path.chmod(0o600)
        with self.assertRaises(StoreRefused):
            self.open()

    def test_a_damaged_page_is_noticed_at_the_start(self):
        self.create()
        store = self.open()
        with store.write() as db:
            db.executemany("INSERT INTO note VALUES (?)", [("x" * 500,)] * 500)
        store.close()
        with open(self.path, "r+b") as stream:
            stream.seek(20 * 4096)
            stream.write(b"\xff" * 4096)
        with self.assertRaises(StoreRefused):
            self.open()

    def test_two_programs_never_share_a_file(self):
        self.create()
        store = self.open()
        with self.assertRaisesRegex(StoreRefused, "runs already"):
            self.open()
        store.close()
        self.open()

    def test_the_lock_ends_with_the_program(self):
        self.create()
        script = (
            "import os, sys\n"
            "from kinetic_trust_service.server.common.store import Store\n"
            "store = Store(sys.argv[1], owner=sys.argv[2], upgrades=(('SELECT 1',),))\n"
            "with store.write() as db:\n"
            "    db.execute(\"INSERT INTO note VALUES ('lost')\")\n"
            "    os._exit(9)\n"
        )
        done = subprocess.run([sys.executable, "-c", script, self.path, OWNER])
        self.assertEqual(done.returncode, 9)
        self.assertEqual(self.rows(self.open()), [("one",)])


class Upgrades(StoreCase):
    def test_an_older_file_is_upgraded_once(self):
        self.create()
        for _ in range(2):
            store = self.open((FIRST, SECOND))
            self.assertEqual(self.rows(store), [("one", 3)])
            store.close()

    def test_an_upgrade_that_fails_changes_nothing(self):
        self.create()
        broken = (*SECOND, "INSERT INTO nowhere VALUES (1)")
        with self.assertRaises(StoreRefused):
            self.open((FIRST, broken))
        self.assertEqual(self.rows(self.open()), [("one",)])

    def test_a_program_that_is_killed_during_an_upgrade_changes_nothing(self):
        self.create()
        script = (
            "import os, sys, sqlite3\n"
            "from kinetic_trust_service.server.common import store\n"
            "real = sqlite3.connect\n"
            "def connect(*args, **more):\n"
            "    db = real(*args, **more)\n"
            "    db.create_function('die', 0, lambda: os._exit(9))\n"
            "    return db\n"
            "sqlite3.connect = connect\n"
            "store.Store(sys.argv[1], owner=sys.argv[2], upgrades=(('SELECT 1',),\n"
            "    ('ALTER TABLE note ADD COLUMN size INTEGER', 'SELECT die()')))\n"
        )
        done = subprocess.run([sys.executable, "-c", script, self.path, OWNER])
        self.assertEqual(done.returncode, 9)
        self.assertEqual(self.rows(self.open()), [("one",)])

    def test_the_form_of_a_table(self):
        """How somebody has laid out the statement is not a part of it."""
        spaced = ("CREATE TABLE note\n    (text  TEXT NOT\nNULL)", *FIRST[1:])
        self.create((spaced, SECOND))
        store = self.open((FIRST, SECOND))
        trigger = "CREATE TRIGGER t AFTER INSERT ON owner BEGIN {}; END"
        for changed, statement in (
            (False, "INSERT INTO note VALUES ('two', 1)"),
            (True, "CREATE INDEX texts ON note (text)"),
            (False, "DROP INDEX texts"),
            (True, "ALTER TABLE note RENAME TO other"),
            # SQLite writes the name in quotes from then on.
            (False, "ALTER TABLE other RENAME TO note"),
            (True, trigger.format("DELETE FROM Note")),
            (False, "DROP TRIGGER t"),
            (False, trigger.format("SELECT 1")),
            (False, "DROP TRIGGER t"),
            (True, "ALTER TABLE note ADD COLUMN more TEXT"),
        ):
            with self.subTest(statement):
                self.raw(statement)
                with store.read() as db:
                    self.assertEqual(store.is_altered(db, "note"), changed)

    def test_a_file_of_a_newer_program_is_refused(self):
        self.create((FIRST, SECOND))
        with self.assertRaisesRegex(StoreRefused, "newer"):
            self.open()


class Transactions(StoreCase):
    def setUp(self):
        super().setUp()
        self.create()
        self.store = self.open()

    def test_a_write_is_complete_or_not_there(self):
        with self.assertRaises(ZeroDivisionError), self.store.write() as db:
            db.execute("INSERT INTO note VALUES ('two')")
            raise ZeroDivisionError
        self.assertEqual(self.rows(self.store), [("one",)])
        with self.store.write() as db:
            db.execute("INSERT INTO note VALUES ('three')")
        self.assertEqual(self.rows(self.store), [("one",), ("three",)])

    def test_only_one_thread_writes_at_a_time(self):
        inside, go = threading.Event(), threading.Event()
        order = []

        def first():
            with self.store.write() as db:
                inside.set()
                go.wait(5)
                db.execute("INSERT INTO note VALUES ('two')")
                order.append("first")

        def second():
            with self.store.write() as db:
                order.append(db.execute("SELECT count(*) FROM note").fetchone()[0])

        threads = [threading.Thread(target=first), threading.Thread(target=second)]
        threads[0].start()
        inside.wait(5)
        threads[1].start()
        threads[1].join(0.1)
        # A reader need not wait, and sees nothing unfinished.
        self.assertEqual(self.rows(self.store), [("one",)])
        go.set()
        for thread in threads:
            thread.join(5)
        self.assertEqual(order, ["first", 2])

    def test_a_reader_cannot_write(self):
        with self.assertRaises(sqlite3.Error), self.store.read() as db:
            db.execute("INSERT INTO note VALUES ('two')")

    def test_a_reader_sees_one_moment(self):
        with self.store.read() as db:
            before = db.execute("SELECT count(*) FROM note").fetchone()
            with self.store.write() as other:
                other.execute("INSERT INTO note VALUES ('two')")
            self.assertEqual(db.execute("SELECT count(*) FROM note").fetchone(), before)

    def test_every_write_reaches_the_disk(self):
        with self.store.write() as db:
            self.assertEqual(db.execute("PRAGMA synchronous").fetchone(), (2,))
            self.assertEqual(db.execute("PRAGMA fullfsync").fetchone(), (1,))
            self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone(), (1,))
            self.assertEqual(db.execute("PRAGMA secure_delete").fetchone(), (1,))

    def test_a_write_that_does_not_wait_for_the_disk(self):
        """Only this one. The next write waits again, whatever happened."""
        for error in (None, ValueError):
            with self.subTest(error=error):
                try:
                    with self.store.write(wait=False) as db:
                        found = db.execute("PRAGMA synchronous").fetchone()
                        db.execute("INSERT INTO note VALUES ('quick')")
                        if error:
                            raise error
                except ValueError:
                    pass
                self.assertEqual(found, (1,))
                self.test_every_write_reaches_the_disk()
        with self.store.read() as db:
            count = "SELECT count(*) FROM note WHERE text = 'quick'"
            self.assertEqual(db.execute(count).fetchone(), (1,))

    def test_no_other_write_has_the_setting_of_one_that_does_not_wait(self):
        """Whoever has the lock next, or still has it, waits for the disk."""
        real, found = self.store._lock, []

        def note():
            query = "PRAGMA synchronous"
            found.append(self.store._db.execute(query).fetchone()[0])

        class Watched:
            def __enter__(self):
                note()
                return real.__enter__()

            def __exit__(self, *error):
                note()
                return real.__exit__(*error)

        with patch.object(self.store, "_lock", Watched()):
            with self.store.write(wait=False) as db:
                db.execute("INSERT INTO note VALUES ('quick')")
        self.assertEqual(found, [2, 2])

    def test_deleted_content_leaves_the_disk(self):
        """The log beside the file would keep it until somebody writes much more."""
        secret = "deleted content " * 20
        with self.store.write() as db:
            db.execute("INSERT INTO note VALUES (?)", (secret,))
        with self.store.write() as db:
            db.execute("DELETE FROM note")
        log = self.path.with_name("state.db-wal")
        self.assertIn(secret.encode(), log.read_bytes())
        self.store.shred()
        self.assertEqual(log.stat().st_size, 0)
        self.assertNotIn(secret.encode(), self.path.read_bytes())

    def test_a_reader_delays_that_only_until_it_has_finished(self):
        secret = "deleted content " * 20
        with self.store.write() as db:
            db.execute("INSERT INTO note VALUES (?)", (secret,))
        files = [self.path, self.path.with_name("state.db-wal")]
        with self.store.read() as reader:
            reader.execute("SELECT * FROM note").fetchall()
            with self.store.write() as db:
                db.execute("DELETE FROM note")
            started = time.monotonic()
            with self.assertLogs("kinetic_trust_service.server", "WARNING"):
                self.store.shred()
            # Writing itself may wait longer, and nobody could write in the meantime.
            with self.store.write() as db:
                waits = db.execute("PRAGMA busy_timeout").fetchone()
            self.assertEqual(waits, (5000,))
            # Waiting for the reader would take five.
            self.assertLess(time.monotonic() - started, 4)
            self.assertTrue(any(secret.encode() in f.read_bytes() for f in files))
        self.store.tidy()
        self.assertFalse(any(secret.encode() in f.read_bytes() for f in files))

    def test_there_is_nothing_to_tidy_without_a_deletion(self):
        log = self.path.with_name("state.db-wal")
        for left in (False, True):
            with self.store.write() as db:
                db.execute("INSERT INTO note VALUES ('one')")
            self.store.tidy()
            # Only the first look has a reason: how the last program ended.
            self.assertEqual(log.stat().st_size > 0, left)

    def test_a_closed_store_writes_nothing(self):
        self.store.close()
        self.store.close()
        for use in (self.store.write, self.store.read):
            with self.subTest(use.__name__), self.assertRaises(sqlite3.Error), use():
                pass


class Readers(StoreCase):
    """A reader leaves its connection to the next one."""

    def setUp(self):
        super().setUp()
        self.create()
        self.store = self.open()
        self.made, connect = [], stores._connect

        def note(path, mode):
            self.made.append(connect(path, mode))
            return self.made[-1]

        self.enterContext(patch.object(stores, "_connect", note))

    def is_closed(self, db):
        try:
            db.execute("SELECT 1")
        except sqlite3.ProgrammingError:
            return True
        return False

    def add(self, text):
        with self.store.write() as db:
            db.execute("INSERT INTO note VALUES (?)", (text,))

    def count(self):
        return self.rows(self.store, "SELECT count(*) FROM note")[0][0]

    def test_one_after_the_other_needs_one_connection(self):
        for number in range(1, 10):
            self.assertEqual(self.count(), number)
            self.add("more")
        self.raw("INSERT INTO note VALUES ('from outside')")
        self.assertEqual(self.count(), 11)
        self.assertEqual(len(self.made), 1)

    def test_at_the_same_time_each_has_its_own(self):
        """A few of them are kept. The others are closed."""
        many = stores._MOST_SPARE + 3
        with ExitStack() as readers:
            found = {id(readers.enter_context(self.store.read())) for _ in range(many)}
        self.assertEqual(len(found), many)
        closed = [self.is_closed(db) for db in self.made]
        self.assertEqual(closed.count(False), stores._MOST_SPARE)
        self.assertEqual(self.count(), 1)
        self.assertEqual(len(self.made), many)

    def test_an_error_ends_the_connection(self):
        for error in (ZeroDivisionError, KeyboardInterrupt):
            with self.subTest(error.__name__):
                with self.assertRaises(error), self.store.read():
                    raise error
                self.assertTrue(self.is_closed(self.made[-1]))
        self.assertEqual(self.count(), 1)

    def test_nobody_reads_what_somebody_else_saw(self):
        """A query that was not read to its end keeps its moment."""
        self.add("two")
        with self.store.read() as db:
            left = db.execute("SELECT text FROM note")
            self.assertEqual(next(left), ("one",))
        self.add("three")
        self.assertEqual(self.count(), 3)
        with self.assertRaises(sqlite3.ProgrammingError):
            next(left)

    def test_a_connection_keeps_nothing_that_it_has_read(self):
        """Whoever changes the file itself would not be seen, and what was deleted would
        stay in the memory."""
        self.add("before")
        self.store.shred()
        self.assertEqual(self.rows(self.store), [("one",), ("before",)])
        raw = self.path.read_bytes()
        self.assertEqual(raw.count(b"before"), 1)
        with open(self.path, "r+b") as stream:
            stream.seek(raw.index(b"before"))
            stream.write(b"behind")
        # Not only the first time that somebody has it again, and also if nothing says
        # that the file has changed.
        with patch.object(stores, "_changed", lambda path: 1):
            for text in (b"behind", b"beyond", b"before"):
                with open(self.path, "r+b") as stream:
                    stream.seek(raw.index(b"before"))
                    stream.write(text)
                self.assertEqual(self.rows(self.store), [("one",), (text.decode(),)])
        self.assertEqual(len(self.made), 2)

    def test_a_connection_is_not_older_than_the_file(self):
        """It knows how the tables were made."""
        self.add("more")
        for number in (1, 2, 3):
            self.assertEqual(self.count(), 2)
            self.assertEqual(self.count(), 2)
            self.assertEqual(len(self.made), number)
            closed = [self.is_closed(db) for db in self.made]
            self.assertEqual(closed, [True] * (number - 1) + [False])
            self.change_later()

    def test_a_store_that_is_being_closed_says_so(self):
        """Its two files go first, and nothing else has taken their place."""
        said, database = [], self.store._db

        def close():
            database.close()
            try:
                self.count()
            except StoreClosed as error:
                said.append(str(error))

        self.store._db = SimpleNamespace(close=close)
        self.store.close()
        self.assertEqual(said, [f"{self.path} is closed"])

    def test_a_closed_store_keeps_none(self):
        with self.store.read():
            self.count()
            self.assertEqual(len(self.made), 2)
            self.store.close()
            # One of them is still in use.
            self.assertEqual([self.is_closed(db) for db in self.made], [False, True])
        self.assertTrue(self.is_closed(self.made[0]))


class Replaced(StoreCase):
    """Another file takes the place of the database while its program runs.

    The program would go on writing into the old one, which nobody finds any more.
    """

    FILES = ("state.db", "state.db-wal", "state.db-shm")

    def setUp(self):
        super().setUp()
        self.create()
        self.store = self.open()
        self.assertEqual(self.rows(self.store), [("one",)])

    def refused(self):
        with self.assertRaisesRegex(StoreRefused, "state.db: .* its place"):
            self.store.check()
        for use in (self.store.read, self.store.write):
            with self.subTest(use.__name__):
                with self.assertRaisesRegex(StoreRefused, "its place"), use():
                    self.fail("it was lent")

    def test_by_a_copy(self):
        for name in self.FILES:
            with self.subTest(name):
                path = self.path.with_name(name)
                kept, copy = path.with_name("kept"), path.with_name("copy")
                copy.write_bytes(path.read_bytes())
                copy.chmod(0o600)
                os.link(path, kept)
                copy.replace(path)
                self.refused()
                # The same file again is no other one.
                kept.replace(path)
                self.store.check()
                self.assertEqual(self.rows(self.store), [("one",)])

    def test_by_nothing(self):
        for name in self.FILES:
            with self.subTest(name):
                path, away = self.path.with_name(name), self.path.with_name("away")
                path.rename(away)
                self.refused()
                # Nobody has made a new one.
                self.assertFalse(path.exists())
                # SQLite would look for the other two beside the file itself.
                path.symlink_to(away)
                self.refused()
                away.replace(path)
                self.store.check()

    def test_by_one_that_this_program_has_open_as_well(self):
        """Somebody else here can look at the other file at the same time."""
        self.store.close()
        other, real = self.path.with_name("other"), Store._check
        Store.create(other, owner=OWNER, upgrades=(FIRST,))
        before = other.read_bytes()
        reader = other.open("rb")
        self.addCleanup(reader.close)

        def late(store, *arguments):
            real(store, *arguments)
            other.replace(self.path)

        with patch.object(Store, "_check", late):
            with self.assertRaisesRegex(StoreRefused, "its place"):
                self.open()
        # It has changed nothing there.
        self.assertEqual(self.path.read_bytes(), before)

    def test_by_what_somebody_writes_into_it(self):
        """That is not noticed, but everybody sees the same. Nobody finds a value under
        the name of another one."""
        other = self.path.with_name("other")
        tables = [
            f"CREATE TABLE pair ({c})" for c in ("a TEXT, b TEXT", "b TEXT, a TEXT")
        ]
        add = "INSERT INTO pair VALUES ('first', 'second')"
        self.store.close()
        self.raw(tables[0], add)
        store = self.open()
        query = "SELECT a FROM pair"
        self.assertEqual(self.rows(store, query), [("first",)])
        Store.create(other, owner=OWNER, upgrades=(FIRST,))
        with closing(sqlite3.connect(other)) as db:
            db.execute(tables[1])
            db.execute(add)
            db.commit()
            versions = [db.execute("PRAGMA schema_version").fetchone()]
        versions.append(self.rows(store, "PRAGMA schema_version")[0])
        self.assertEqual(*versions)
        self.path.write_bytes(other.read_bytes())
        self.change_later()
        self.assertEqual(self.rows(store, query), [("second",)])

    def test_while_somebody_writes(self):
        """Nobody would find that, so nobody hears that it is done."""
        told = []
        follower = SimpleNamespace(
            attach=lambda db: None,
            begin=lambda: None,
            end=lambda db, wait: told.append(wait),
        )
        self.store.share(follower)
        kept, copy = self.path.with_name("kept"), self.path.with_name("copy")
        copy.write_bytes(self.path.read_bytes())
        copy.chmod(0o600)
        os.link(self.path, kept)
        with self.assertRaisesRegex(StoreRefused, "its place"):
            with self.store.write() as db:
                db.execute("INSERT INTO note VALUES ('two')")
                copy.replace(self.path)
        self.assertEqual(told, [])
        kept.replace(self.path)
        self.assertEqual(self.rows(self.store), [("one",)])
        with self.store.write() as db:
            db.execute("INSERT INTO note VALUES ('three')")
        self.assertEqual(told, [True])

    def test_while_a_connection_is_made(self):
        """It can already belong to the other file."""
        connect, other, made = stores._connect, self.path.with_name("other"), []
        Store.create(other, owner=OWNER, upgrades=(FIRST,))

        def late(path, mode):
            other.replace(self.path)
            made.append(connect(path, mode))
            self.addCleanup(made[0].close)
            return made[0]

        with self.store.read(), patch.object(stores, "_connect", late):
            with self.assertRaisesRegex(StoreRefused, "its place"):
                with self.store.read():
                    self.fail("it was lent")
        with self.assertRaisesRegex(sqlite3.ProgrammingError, "closed"):
            made[0].execute("SELECT 1")

    def test_while_the_program_starts(self):
        """It must not take the other file for the one that it has opened."""
        self.store.close()
        check, other = Store._check, self.path.with_name("other")
        Store.create(other, owner=OWNER, upgrades=(("CREATE TABLE note (text)",),))

        def late(*arguments):
            check(*arguments)
            other.replace(self.path)

        with patch.object(Store, "_check", late):
            with self.assertLogs("kinetic_trust_service.server", "ERROR"):
                with self.assertRaisesRegex(StoreRefused, "its place"):
                    self.open(upgrades=(FIRST, SECOND))
        self.assertEqual(
            self.beside(), ["state.db.former-1-shm", "state.db.former-1-wal"]
        )
        # Somebody can still have the former one, and it is as it was.
        log = self.path.with_name("state.db.former-1-wal")
        self.assertEqual(log.read_bytes(), b"")
        self.assertEqual(self.rows(self.open()), [])

    def test_what_a_refused_program_has_made_itself(self):
        """That is taken away again, and nobody has to look at it."""
        self.store.close()
        for owner, upgrades in (("pep:zone:test:pep-2", (FIRST,)), (OWNER, ())):
            with self.subTest(owner):
                with self.assertNoLogs("kinetic_trust_service.server"):
                    with self.assertRaisesRegex(StoreRefused, "belongs|newer"):
                        self.open(upgrades=upgrades, owner=owner)
                self.assertEqual(self.beside(), [])
        with self.subTest("before SQLite has made anything"):
            self.path.write_bytes(b"no database at all, but long enough" * 99)
            with self.assertNoLogs("kinetic_trust_service.server"):
                with self.assertRaisesRegex(StoreRefused, "not a database"):
                    self.open()
            self.assertEqual(self.beside(), [])

    def test_nobody_upgrades_the_other_file(self):
        """It could belong to an older program, which cannot read it any more then."""
        self.store.close()
        connect, other = sqlite3.connect, self.path.with_name("other")
        log, its_log = (self.path.with_name(f"{n}-wal") for n in ("state.db", "other"))

        def replace():
            other.replace(self.path)
            its_log.replace(log)

        def before(*arguments, **more):
            replace()
            return connect(*arguments, **more)

        def after(*arguments, **more):
            db = connect(*arguments, **more)
            replace()
            return db

        for late in (before, after):
            with self.subTest(late.__name__):
                Store.create(other, owner=OWNER, upgrades=(FIRST,))
                content = other.read_bytes()
                its_log.write_bytes(b"its log")
                with patch.object(sqlite3, "connect", late):
                    with self.assertRaisesRegex(StoreRefused, "its place"):
                        self.open(upgrades=(FIRST, SECOND))
                self.assertEqual(self.path.read_bytes(), content)
                self.assertEqual(log.read_bytes(), b"its log")
                self.assertEqual(self.beside(), ["state.db-wal"])
                log.unlink()

    def test_before_the_program_opens_anything(self):
        """It must not take the other file for its own one, whatever it does first."""
        self.store.close()
        other, log = self.path.with_name("other"), self.path.with_name("state.db-wal")
        for step in ("check_private", "_hold", "_check_beside", "_make"):
            for has_log in (False, True):
                Store.create(other, owner=OWNER, upgrades=(FIRST,))
                content, real = other.read_bytes(), getattr(stores, step)

                def late(*arguments, real=real, has_log=has_log):
                    if other.exists():
                        other.replace(self.path)
                        if has_log:
                            write_private(log, b"its log")
                    return real(*arguments)

                with self.subTest(step, has_log=has_log):
                    with patch.object(stores, step, late):
                        with self.assertRaisesRegex(StoreRefused, "its place|put this"):
                            self.open(upgrades=(FIRST, SECOND))
                    self.assertEqual(self.path.read_bytes(), content)
                    self.assertEqual(self.beside(), ["state.db-wal"] * has_log)
                    if has_log:
                        self.assertEqual(log.read_bytes(), b"its log")
                        log.unlink()

    def test_a_change_from_outside(self):
        """That is for a program that does not run."""
        self.store.close()
        connect, other = stores._connect, self.path.with_name("other")
        kept = self.path.with_name("kept")
        for when in ("before", "during"):
            Store.create(other, owner=OWNER, upgrades=(FIRST,))
            os.link(self.path, kept)

            def late(*arguments, when=when, **more):
                if when == "before":
                    other.replace(self.path)
                return connect(*arguments, **more)

            with self.subTest(when):
                with (
                    patch.object(stores, "_connect", late),
                    self.assertRaisesRegex(StoreRefused, "its place"),
                    Store.alone(self.path) as db,
                ):
                    self.assertEqual(when, "during")
                    db.execute("DELETE FROM note")
                    other.replace(self.path)
                kept.replace(self.path)
                for end in ("-wal", "-shm"):
                    Path(f"{self.path}{end}").unlink(missing_ok=True)
                with closing(self.open()) as store:
                    self.assertEqual(self.rows(store), [("one",)])

    def test_the_log_of_a_killed_program_gets_into_no_other_file(self):
        self.store.close()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("INSERT INTO note VALUES ('two')")
            db.commit()
            log = Path(f"{self.path}-wal").read_bytes()
        write_private(f"{self.path}-wal", log)
        connect, other = sqlite3.connect, self.path.with_name("other")
        Store.create(other, owner=OWNER, upgrades=(FIRST,))
        content = other.read_bytes()

        def late(*arguments, **more):
            other.replace(self.path)
            return connect(*arguments, **more)

        with patch.object(sqlite3, "connect", late):
            with self.assertLogs("kinetic_trust_service.server", "ERROR"):
                with self.assertRaisesRegex(StoreRefused, "its place"):
                    self.open()
        self.assertEqual(self.path.read_bytes(), content)
        former = self.path.with_name("state.db.former-1-wal")
        self.assertEqual(former.read_bytes(), log)

    def test_a_log_that_is_new(self):
        self.store.close()
        check, other = Store._check, self.path.with_name("other")
        # This program can have that one open for another reason, since before or not.
        ways = itertools.product((None, "before", "after"), ("-wal", "-shm"))
        for number, (is_read, end) in enumerate(ways, 1):
            with self.subTest(end, is_read=is_read):
                other.write_bytes(b"of somebody else")

                def read(when):
                    if when == is_read:
                        reader = other.open("rb")
                        self.addCleanup(reader.close)

                def late(*arguments):
                    check(*arguments)
                    read("after")
                    other.replace(f"{self.path}{end}")

                read("before")
                with patch.object(Store, "_check", late):
                    with self.assertLogs("kinetic_trust_service.server", "ERROR"):
                        with self.assertRaisesRegex(StoreRefused, "its place"):
                            self.open()
                kept = self.path.with_name(f"state.db.other-{number}{end}")
                self.assertEqual(kept.read_bytes(), b"of somebody else")
                store = self.open()
                self.assertEqual(self.rows(store), [("one",)])
                store.close()

    def test_a_log_of_somebody_else_beside_what_is_refused(self):
        """SQLite would delete that one, although this program does not even start."""
        self.store.close()
        value, other = Store._value, self.path.with_name("other")
        for number, end in enumerate(("-wal", "-shm"), 1):
            other.write_bytes(b"of somebody else")

            def late(store, query):
                found = value(store, query)
                if "ktp_id" in query:
                    other.replace(f"{self.path}{end}")
                return found

            with self.subTest(end), patch.object(Store, "_value", late):
                with self.assertLogs("kinetic_trust_service.server", "ERROR"):
                    with self.assertRaisesRegex(StoreRefused, "belongs to"):
                        self.open(owner="pep:zone:test:pep-2")
            kept = self.path.with_name(f"state.db.other-{number}{end}")
            self.assertEqual(kept.read_bytes(), b"of somebody else")

    def test_a_log_that_is_gone_while_the_program_starts(self):
        """Without one, nobody would notice later that it is missing."""
        self.store.close()
        for name in ("_check", "_upgrade"):
            real = getattr(Store, name)
            for end in ("-wal", "-shm"):
                with self.subTest(name, end=end):

                    def late(*arguments):
                        real(*arguments)
                        os.unlink(f"{self.path}{end}")

                    with patch.object(Store, name, late):
                        with self.assertRaisesRegex(StoreRefused, "its place|no log"):
                            self.open()
                    store = self.open()
                    self.assertEqual(self.rows(store), [("one",)])
                    store.close()

    def test_only_the_log_while_the_program_starts(self):
        """One that was killed has left it there."""
        kept = {}
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("INSERT INTO note VALUES ('two')")
            db.commit()
            for end in ("-wal", "-shm"):
                kept[end] = Path(f"{self.path}{end}").read_bytes()
            self.store.close()
        for end, content in kept.items():
            with self.subTest(end):
                for each, raw in kept.items():
                    write_private(f"{self.path}{each}", raw, replace=True)
                other = self.path.with_name("other")
                other.write_bytes(content)
                connect = stores._connect

                def late(path, mode, **more):
                    db = connect(path, mode, **more)
                    db.execute("SELECT * FROM note").fetchall()
                    other.replace(f"{path}{end}")
                    return db

                with patch.object(stores, "_connect", late):
                    with self.assertLogs("kinetic_trust_service.server", "ERROR"):
                        with self.assertRaisesRegex(StoreRefused, "its place"):
                            self.open()

    def test_nobody_tidies_the_former_one(self):
        self.store.untidy = True
        self.path.replace(self.path.with_name("former"))
        for use in (self.store.tidy, self.store.shred, self.store.rewrite):
            with self.subTest(use.__name__):
                with self.assertRaisesRegex(StoreRefused, "its place"):
                    use()

    def test_the_end_does_not_touch_the_other_file(self):
        """It can have a log of its own, with changes that are nowhere else."""
        with self.store.write() as db:
            db.execute("INSERT INTO note VALUES ('two')")
        other = self.path.with_name("other")
        Store.create(other, owner=OWNER, upgrades=(FIRST,))
        with closing(sqlite3.connect(other)) as db:
            db.execute("INSERT INTO note VALUES ('other')")
            db.commit()
            for end in ("", "-wal", "-shm"):
                other.with_name(f"other{end}").replace(f"{self.path}{end}")
            self.store.close()
            self.assertGreater(self.path.with_name("state.db-wal").stat().st_size, 0)
        self.raw("PRAGMA wal_checkpoint")
        self.assertEqual(self.rows(self.open()), [("one",), ("other",)])

    def test_its_log_is_not_mixed_into_the_other_file(self):
        """SQLite would do that at the next start, and call the result undamaged."""
        other, former = self.path.with_name("other"), self.path.with_name("former")
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("VACUUM INTO ?", (str(other),))
        other.chmod(0o600)
        os.link(self.path, former)
        with self.store.write() as db:
            db.execute("CREATE TABLE later (text TEXT)")
            db.execute("INSERT INTO later VALUES ('only in the log')")
        other.replace(self.path)
        with self.assertLogs("kinetic_trust_service.server", "ERROR") as logs:
            self.store.close()
        self.assertIn(f"{self.path}.former-1-wal", logs.output[0])
        self.assertEqual(
            self.beside(), ["state.db.former-1-shm", "state.db.former-1-wal"]
        )
        query = "SELECT name FROM sqlite_master WHERE name = 'later'"
        self.assertEqual(self.rows(self.open(), query), [])
        # Nothing is lost. The former file can still have its log.
        former.replace(self.path.with_name("state.db.former-1"))
        with closing(sqlite3.connect(f"{self.path}.former-1")) as db:
            found = db.execute("SELECT * FROM later").fetchall()
        self.assertEqual(found, [("only in the log",)])

    def beside(self):
        """Return what is left of a log, whatever name it has."""
        found = (path.name for path in self.path.parent.iterdir())
        return sorted(name for name in found if name.endswith(("-wal", "-shm")))

    def test_its_log_is_set_aside_again(self):
        for number in (1, 2):
            with self.store.write() as db:
                db.execute("INSERT INTO note VALUES ('two')")
            # Somebody makes room for the other one first.
            self.path.unlink()
            with self.assertLogs("kinetic_trust_service.server", "ERROR"):
                self.store.close()
            ends = ("shm", "wal")
            names = [
                f"state.db.former-{n}-{e}" for n in range(1, number + 1) for e in ends
            ]
            self.assertEqual(self.beside(), names)
            self.create()
            self.store = self.open()
            self.assertEqual(self.rows(self.store), [("one",)])

    def test_the_name_of_a_file_that_somebody_has_found_again(self):
        """SQLite would mix the log into that one, too."""
        found = self.path.with_name("state.db.former-1")
        Store.create(found, owner=OWNER, upgrades=(FIRST,))
        with self.store.write() as db:
            db.execute("INSERT INTO note VALUES ('two')")
        self.path.unlink()
        with self.assertLogs("kinetic_trust_service.server", "ERROR"):
            self.store.close()
        names = ["state.db.former-2-shm", "state.db.former-2-wal"]
        self.assertEqual(self.beside(), names)

    def test_a_log_of_somebody_else_beside_it(self):
        """SQLite would delete that one in place of its own."""
        with self.store.write() as db:
            db.execute("INSERT INTO note VALUES ('two')")
        for end in ("wal", "shm"):
            other = self.path.with_name("other")
            other.write_text(f"another {end}")
            other.replace(f"{self.path}-{end}")
        with self.assertLogs("kinetic_trust_service.server", "ERROR") as logs:
            self.store.close()
        self.assertIn(f"{self.path}.other-1-wal", logs.output[0])
        for end in ("wal", "shm"):
            kept = self.path.with_name(f"state.db.other-1-{end}")
            self.assertEqual(kept.read_text(), f"another {end}")
        self.assertEqual(
            self.beside(), [f"state.db.other-1-{e}" for e in ("shm", "wal")]
        )
        self.assertEqual(self.rows(self.open()), [("one",), ("two",)])

    def test_its_own_log_stays_beside_it(self):
        """SQLite leaves that there as well while somebody else still reads."""
        with self.store.write() as db:
            db.execute("INSERT INTO note VALUES ('two')")
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("SELECT * FROM note").fetchone()
            self.store.close()
            self.assertEqual(self.beside(), ["state.db-shm", "state.db-wal"])
            self.assertEqual(self.rows(self.open()), [("one",), ("two",)])

    def test_by_one_on_another_disk(self):
        """A file there can have the same number."""
        look = os.lstat

        def elsewhere(path):
            found = look(path)
            return SimpleNamespace(st_dev=found.st_dev + 1, st_ino=found.st_ino)

        with patch.object(stores.os, "lstat", elsewhere):
            self.refused()
        self.store.check()


class Floors(StoreCase):
    """What a program saw last. Nothing older counts afterwards."""

    def setUp(self):
        super().setUp()
        self.create()

    def test_a_floor_only_rises(self):
        store = self.open()
        self.assertEqual(store.floor("clock"), (0, ""))
        for value, digest in ((3, "c"), (5, "a"), (5, "b"), (4, "b")):
            store.raise_floor("clock", value, digest)
        self.assertEqual(store.floor("clock"), (5, "a"))
        self.assertEqual(store.floor("other"), (0, ""))
        store.close()
        self.assertEqual(self.open().floor("clock"), (5, "a"))


if __name__ == "__main__":
    unittest.main()
