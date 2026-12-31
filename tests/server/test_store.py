"""The database file of one program."""

import sqlite3
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_service.server.common.files import FileRefused
from kinetic_trust_service.server.common.store import Store, StoreRefused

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

    def raw(self, *statements):
        """Change the file without the program."""
        with closing(sqlite3.connect(self.path)) as db, db:
            for statement in statements:
                db.execute(statement)


class Opening(StoreCase):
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
        with self.assertRaises(sqlite3.Error), self.store.write():
            pass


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
