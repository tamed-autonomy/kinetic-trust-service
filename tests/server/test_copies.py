"""An encrypted copy of a program's database, which only the recovery key opens."""

import base64
import os
import shutil
import sqlite3
import threading
import time
import unittest
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from kinetic_trust_service.server.common import copies
from kinetic_trust_service.server.common.certificates import CertificateRefused
from kinetic_trust_service.server.common.copies import (
    CopyRefused,
    create_recovery_key,
    make_copy,
    open_copy,
    read_copy,
    read_recovery_key,
)
from kinetic_trust_service.server.common.files import (
    LEAST_ROOM,
    FileRefused,
    read_private,
    write_private,
)
from kinetic_trust_service.server.common.restored import RESTORED_TABLES
from kinetic_trust_service.server.common.sealed import SealRefused, seal, unseal
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.common.supervisors import sign_statement
from kinetic_trust_service.server.common.witness import (
    NEWEST_RECORD,
    WITNESS_TABLES,
)

import rfc8785

from .test_program import SIGNING_TABLES
from .zone import PASSPHRASE, SECRET, Zone

NOTES = (
    *SIGNING_TABLES,
    ("CREATE TABLE notes (number INTEGER, text TEXT)",),
    WITNESS_TABLES,
    RESTORED_TABLES,
)
OWNER = "oracle:zone:test:oracle-1"
SMALL = 4096


class CopyCase(unittest.TestCase):
    def setUp(self):
        self.zone = Zone(self)
        self.zone.declare()
        self.program = self.zone.program("oracle", upgrades=NOTES)
        self.place = self.zone.home / "copies"
        self.place.mkdir(mode=0o700)
        self.key = self.zone.home / "recovery.key"
        self.public = self.zone.home / "recovery.pub"
        create_recovery_key(self.key, self.public, PASSPHRASE)
        self.private = read_recovery_key(self.key, PASSPHRASE)
        self.now = int(time.time() * 1000)
        small = patch.object(copies, "_PART", SMALL)
        small.start()
        self.addCleanup(small.stop)

    def another(self, **more):
        """Return another program. Its certificate can begin a second later."""
        program = self.zone.program("oracle", upgrades=NOTES, **more)
        self.now = max(self.now, int(time.time() * 1000))
        return program

    def later(self):
        """Let everything that was made until now count, also on a slow computer."""
        self.now = max(self.now, int(time.time() * 1000)) + 1000

    def identity(self, program=None):
        return self.zone.identity_of(program or self.program)

    def change(self, statement, *values, program=None):
        path = (program or self.program) / "state.db"
        with closing(sqlite3.connect(path, isolation_level=None)) as db:
            return db.execute(statement, values).fetchall()

    def another_key(self):
        path = self.zone.home / "another.key"
        create_recovery_key(path, path.with_suffix(".pub"), PASSPHRASE)
        return read_recovery_key(path, PASSPHRASE)

    def damage(self, table):
        """Lose the first page below the root of a table, as a bad disk does."""
        path = self.program / "state.db"
        with closing(sqlite3.connect(path)) as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            (size,) = db.execute("PRAGMA page_size").fetchone()
            query = "SELECT rootpage FROM sqlite_master WHERE name = ?"
            (root,) = db.execute(query, (table,)).fetchone()
        raw = bytearray(path.read_bytes())
        at = (root - 1) * size
        cell = at + int.from_bytes(raw[at + 12 : at + 14])
        leaf = int.from_bytes(raw[cell : cell + 4])
        raw[(leaf - 1) * size : leaf * size] = bytes(size)
        path.write_bytes(raw)

    def note(self, *texts):
        for number, text in enumerate(texts):
            self.change("INSERT INTO notes VALUES (?, ?)", number, text)

    def make(self, program=None, **more):
        program = program or self.program
        usual = {
            "key": self.public,
            "identity": self.identity(program),
            "newest": NEWEST_RECORD,
            "waiting": "SELECT count(*) FROM outbox",
            "now": lambda: self.now,
        }
        return make_copy(program, self.place, **{**usual, **more})

    def read(self, path, **more):
        directory = self.zone.directory
        usual = {
            "zone": self.zone.zone,
            "authority": self.zone.authority.certificate,
            "revoked": directory / "revoked.pem",
        }
        return read_copy(path, **{**usual, **more})

    def open(self, copy, private=None):
        target = self.zone.home / f"opened-{time.monotonic_ns()}.db"
        open_copy(copy, private or self.private, target)
        return target

    def notes(self, path):
        with closing(sqlite3.connect(path)) as db:
            return [text for (text,) in db.execute("SELECT text FROM notes")]


class Making(CopyCase):
    def test_a_copy_and_the_way_back(self):
        self.note("The first secret", "The second secret")
        self.change("INSERT INTO sqlite_sequence VALUES ('outbox', 17)")
        made = self.make()
        self.assertEqual(made.path.parent, self.place)
        self.assertEqual(made.path.stat().st_mode & 0o777, 0o600)
        copy = self.read(made.path)
        self.assertEqual(copy, made)
        self.assertEqual((copy.program, copy.at, copy.number), (OWNER, self.now, 17))
        self.assertGreater(copy.size, SMALL)
        opened = self.open(copy)
        self.assertEqual(opened.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.notes(opened), ["The first secret", "The second secret"])
        Store(opened, owner=OWNER, upgrades=NOTES).close()

    def test_nobody_can_read_it_without_the_key(self):
        self.note("The first secret")
        raw = self.make().path.read_bytes()
        for part in (b"The first secret", b"SQLite format", b"CREATE TABLE"):
            self.assertNotIn(part, raw)
        # The same content looks different each time.
        self.now += 1000
        self.assertNotEqual(self.make().path.read_bytes()[-200:-100], raw[-200:-100])

    def test_the_last_part_can_be_whole_or_not(self):
        """The size of a database is a multiple of its pages, and here of a part."""
        for part in (SMALL, SMALL * 3, SMALL - 1, 2**22):
            self.now += 1000
            with self.subTest(part=part), patch.object(copies, "_PART", part):
                copy = self.make()
                self.assertEqual(
                    self.open(self.read(copy.path)).stat().st_size, copy.size
                )

    def test_what_changes_meanwhile_does_not_matter(self):
        """The copy shows one moment, and the program never waits for it."""
        self.note(*("x" * 1000 for _ in range(500)))
        store = Store(self.program / "state.db", owner=OWNER, upgrades=NOTES)
        self.addCleanup(store.close)
        done, slowest = threading.Event(), [0]

        def write():
            while not done.is_set():
                before = time.monotonic()
                with store.write() as db:
                    db.execute("INSERT INTO notes VALUES (1, 'later')")
                    db.execute("INSERT INTO notes VALUES (2, 'later')")
                slowest[0] = max(slowest[0], time.monotonic() - before)

        thread = threading.Thread(target=write)
        thread.start()
        try:
            for _ in range(5):
                self.now += 1000
                found = self.notes(self.open(self.make()))
                self.assertEqual(found[:500], ["x" * 1000] * 500)
                self.assertEqual(found.count("later") % 2, 0)
        finally:
            done.set()
            thread.join()
        self.assertGreater(self.notes(self.program / "state.db").count("later"), 0)

    def test_it_waits_until_the_flight_recorder_has_everything(self):
        """Otherwise nobody would know later what the recorder has."""

        def confirm():
            self.change("INSERT INTO notes VALUES (1, 'confirmed')")
            self.change("DELETE FROM outbox")

        self.change("INSERT INTO outbox (at, raw) VALUES (0, '{}')")
        timer = threading.Timer(0.3, confirm)
        timer.start()
        self.addCleanup(timer.join)
        made = self.make()
        self.assertEqual(made.number, 1)
        self.assertEqual(self.notes(self.open(made)), ["confirmed"])

    def test_it_does_not_wait_for_ever(self):
        """The program can have ended for good, with records that nobody sends any more.
        Without a copy of it, they would be lost."""
        self.change("INSERT INTO outbox (at, raw) VALUES (0, '{}')")
        with patch.object(copies, "_LONGEST_WAIT", 0.2):
            opened = self.open(self.make())
        with closing(sqlite3.connect(opened)) as db:
            self.assertEqual(db.execute("SELECT raw FROM outbox").fetchone(), ("{}",))

    def test_only_the_program_itself_can_be_copied(self):
        other = self.another(name="oracle-2")
        with self.assertRaisesRegex(
            CopyRefused, "belongs to oracle:zone:test:oracle-1"
        ):
            self.make(identity=self.identity(other))

    def test_an_old_database_makes_an_old_copy(self):
        """Somebody has set it back, and a copy is made every hour. With the time of
        today, nobody would look for what is missing, and the good copies would go."""
        self.now += 3_600_000
        with closing(
            Store(self.program / "state.db", owner=OWNER, upgrades=NOTES)
        ) as s:
            s.raise_floor("clock", self.now // 1000 - 61)
        old = self.now // 1000 * 1000 - 61_000
        copy = self.make(days=1)
        self.assertEqual((copy.at, self.read(copy.path).at), (old, old))
        # Once there is one, nothing is new.
        self.now += 100 * 86_400_000
        with self.assertRaisesRegex(FileRefused, "exists already"):
            self.make(days=1)
        self.assertEqual(list(self.place.iterdir()), [copy.path])

    def test_a_program_that_misses_something(self):
        """A standby can be behind for a while, although it runs."""
        self.change("CREATE TABLE behind (at INTEGER)")
        more = {"up_to_date": "SELECT max(at), 0 FROM behind"}
        self.now += 3_600_000
        now = self.now = self.now // 1000 * 1000
        self.assertEqual(self.make(**more).at, now)
        self.change("INSERT INTO behind VALUES (?)", now // 1000 - 5)
        self.assertEqual(self.make(**more).at, now - 5_000)
        # Its clock was wrong, or the one of this computer is now.
        self.change("INSERT INTO behind VALUES (?)", now // 1000 + 5)
        self.now += 1_000
        self.assertEqual(self.make(**more).at, now + 1_000)

    def test_a_program_that_was_in_charge(self):
        """For a while nobody else can be, and after that nobody knows."""
        now = self.now = (self.now // 1000 + 3_600) * 1000
        for ago, expected in (
            (0, 0),
            (29, 0),
            (30, -30_001),
            (90, -90_001),
            (-5, 5_000),
        ):
            with self.subTest(ago=ago):
                query = f"SELECT {now // 1000 - ago}, 30"
                self.assertEqual(self.make(up_to_date=query).at, now + expected)
                self.place = self.zone.home / f"{ago}"
                self.place.mkdir(mode=0o700)

    def test_a_program_that_never_had_everything(self):
        with self.assertRaisesRegex(
            CopyRefused, "never had everything.*Copy the one that is in charge"
        ):
            self.make(up_to_date="SELECT 0, 0")
        self.assertEqual(list(self.place.iterdir()), [])

    def test_a_database_that_is_older_than_the_certificate(self):
        """Nobody could check that copy, so there is none."""
        with closing(
            Store(self.program / "state.db", owner=OWNER, upgrades=NOTES)
        ) as s:
            s.raise_floor("clock", self.now // 1000 - 9 * 86_400)
        with self.assertRaisesRegex(CopyRefused, "could check a copy.* not begun"):
            self.make()
        self.assertEqual(list(self.place.iterdir()), [])

    def test_the_program_runs(self):
        """It notes the time every few seconds."""
        with closing(
            Store(self.program / "state.db", owner=OWNER, upgrades=NOTES)
        ) as s:
            s.raise_floor("clock", self.now // 1000 - 58)
        self.assertEqual(self.make().at, self.now)

    def test_a_disk_without_links(self):
        """Many disks that people carry around have none."""
        with patch.object(os, "link", side_effect=OSError(45, "not supported")):
            copy = self.make()
        self.assertEqual(self.read(copy.path).digest, copy.digest)
        self.assertEqual(list(self.place.iterdir()), [copy.path])

    def test_a_file_that_is_no_copy_has_the_name(self):
        """Somebody needs a good one, whatever that is."""
        first = self.make()
        first.path.write_bytes(b"nothing of it is left")
        second = self.make()
        self.assertEqual(self.read(second.path).at, first.at)
        self.assertEqual(first.path.read_bytes(), b"nothing of it is left")
        with self.assertRaisesRegex(FileRefused, "exists already"):
            self.make()

    def test_a_file_that_is_there_is_never_replaced(self):
        """A stopped program knows no newer time than before. It can have more records
        all the same, for example from while its clock was not trusted."""
        made = []
        for number in range(3):
            self.change(
                "INSERT INTO outbox (number, at, raw) VALUES (?, 0, '')", number + 1
            )
            made.append(self.make(waiting=None))
            before = made[-1].path.read_bytes()
            # The scheduler calls again every hour, although nothing has happened.
            with self.assertRaisesRegex(FileRefused, "exists already, and nothing was"):
                self.make(waiting=None)
            self.assertEqual(made[-1].path.read_bytes(), before)
        self.assertEqual(len({copy.path for copy in made}), 3)
        self.assertEqual({copy.at for copy in made}, {self.now})
        for number, copy in enumerate(made, 1):
            self.assertEqual(self.read(copy.path).number, number)
        self.assertCountEqual(self.place.iterdir(), [copy.path for copy in made])
        # The newest of the old ones is the one with the most records.
        self.now += 10 * 86_400_000
        last = self.make(days=1)
        self.assertCountEqual(self.place.iterdir(), [made[-1].path, last.path])

    def test_a_program_that_needs_the_room_itself(self):
        """Without it, the program would stop its work for as long as this takes."""
        size = (self.program / "state.db").stat().st_size
        other = self.zone.home / "copies"
        for free, there, refused in (
            (size + LEAST_ROOM, 0, False),
            (size + LEAST_ROOM - 1, 0, True),
            # The place is on the same disk, so both files are on it for a moment.
            (2 * size + LEAST_ROOM, 1, False),
            (2 * size + LEAST_ROOM - 1, 1, True),
        ):
            with (
                self.subTest(free=free, there=there),
                patch.object(copies, "_is_beside", lambda *_, t=there: bool(t)),
                patch.object(
                    copies, "disk_usage", lambda path, f=free: SimpleNamespace(free=f)
                ),
            ):
                self.now += 1000
                if refused:
                    with self.assertRaisesRegex(CopyRefused, "MiB more room"):
                        self.make()
                    self.assertFalse((self.program / "copying.db").exists())
                else:
                    self.make()
        self.assertTrue(copies._is_beside(self.program, other))

    def test_the_place_is_not_there(self):
        self.place.rmdir()
        with self.assertRaisesRegex(FileRefused, "no such directory"):
            self.make()

    def test_a_database_that_others_can_read(self):
        (self.program / "state.db").chmod(0o644)
        with self.assertRaisesRegex(FileRefused, "state.db"):
            self.make()

    def test_two_at_the_same_time(self):
        with copies._alone(self.program):
            with self.assertRaisesRegex(CopyRefused, "is being made"):
                self.make()
        self.make()


class Ending(CopyCase):
    """Whatever happens in between, there is a whole copy or none."""

    def interrupt(self, name):
        class Killed(BaseException):
            pass

        with patch.object(copies, name, side_effect=Killed):
            with self.assertRaises(Killed):
                self.make()

    def test_a_copy_that_is_not_finished_has_no_name(self):
        for name in ("_encrypt", "sign_statement", "sync", "_check_again"):
            with self.subTest(at=name):
                self.interrupt(name)
                self.assertEqual(list(self.place.glob("*.ktp-copy")), [])
        self.make()
        self.assertEqual(len(list(self.place.iterdir())), 1)

    def test_nothing_is_left_of_the_plain_database(self):
        plain = self.program / "copying.db"
        self.interrupt("_encrypt")
        self.assertFalse(plain.exists())
        # The program can also be killed.
        plain.write_bytes(b"left behind")
        self.make()
        self.assertFalse(plain.exists())

    def test_what_was_written_is_read_again(self):
        """A disk can lose something without a word."""
        write = copies._encrypt

        def damaged(source, target, *others):
            write(source, target, *others)
            target.seek(-10, os.SEEK_CUR)
            target.write(b"0123456789")

        with patch.object(copies, "_encrypt", damaged):
            with self.assertRaisesRegex(CopyRefused, "was not written as it should be"):
                self.make()
        self.assertEqual(list(self.place.glob("*.ktp-copy")), [])

    def test_damage_that_the_program_does_not_notice(self):
        """It looks at its pages when it starts, and then goes on. Nobody would miss the
        copies from before until they are needed."""
        self.note(*("z" * 1000 for _ in range(100)))
        good = self.make(days=1).path
        self.damage("notes")
        self.now += 9 * 86_400_000
        with self.assertRaisesRegex(CopyRefused, "state.db: the database is damaged"):
            self.make(days=1)
        self.assertEqual(list(self.place.iterdir()), [good])
        self.assertEqual([p.name for p in self.program.glob("copying.db*")], [])


class Forgetting(CopyCase):
    def later(self, after, *program, **more):
        """Make a copy ``after`` so many days."""
        at = self.now + int(after * 86_400_000)
        return self.make(*program, now=lambda: at, **more).path

    def left(self):
        return sorted(self.place.iterdir())

    def test_old_ones_go(self):
        made = [self.later(days, days=30) for days in (0, 1, 2, 30, 31)]
        self.assertEqual(self.left(), made)
        made.append(self.later(33, days=30))
        # The newest of those that are too old is still there.
        self.assertEqual(self.left(), made[2:])
        made.append(self.later(70, days=30))
        self.assertEqual(self.left(), made[-2:])

    def test_a_clock_that_is_ahead(self):
        """Each hour there is a new copy, and all are of today, by that clock. The last
        one from before is the best that anybody has."""
        made = [self.later(days, days=30) for days in (0, 1)]
        for hours in range(3):
            self.later(300 + hours / 24, days=30)
        self.assertIn(made[1], self.left())
        self.assertNotIn(made[0], self.left())

    def test_only_its_own(self):
        other = self.another(name="oracle-1-2")
        others = [self.later(days, other) for days in (0, 1)]
        mine = [self.later(days) for days in (0, 1)]
        stranger = self.place / mine[0].name.replace("Z.", "Z.notes.")
        stranger.write_text("not a copy")
        mine.append(self.later(300, days=1))
        self.assertEqual(self.left(), sorted([*others, *mine[1:], stranger]))

    def test_another_zone_uses_the_same_place(self):
        """Its programs can have the same names, and be copied in the same moment."""
        zone, program = self.zone, self.program
        self.zone = Zone(self, zone="zone:other")
        self.zone.declare()
        other = self.another()
        others = [self.later(days, other) for days in (0, 1)]
        self.zone, self.program = zone, program
        mine = [self.later(days) for days in (0, 1)]
        # Whatever a file is called, its header says whose copy it is.
        renamed = self.place / mine[0].name.replace("Z.", "Z.other.")
        shutil.copy(others[0], renamed)
        mine.append(self.later(300, days=1))
        self.assertEqual(self.left(), sorted([*others, *mine[1:], renamed]))

    def test_a_number_of_days_that_makes_no_sense(self):
        """With 0 days, a copy would delete itself."""
        for days in (0, -1):
            with self.subTest(days):
                with self.assertRaisesRegex(CopyRefused, "at least one day"):
                    self.make(days=days)
        self.assertEqual(self.left(), [])

    def test_without_a_number_of_days_all_stay(self):
        for days in (0, 300):
            self.make(now=lambda: self.now + days * 86_400_000)
        self.assertEqual(len(list(self.place.iterdir())), 2)


class Reading(CopyCase):
    def setUp(self):
        super().setUp()
        self.note(*("y" * 100 for _ in range(50)))
        self.copy = self.make()
        self.raw = self.copy.path.read_bytes()

    def changed(self, raw):
        path = self.zone.home / "changed.ktp-copy"
        path.write_bytes(raw)
        path.chmod(0o600)
        return path

    def test_no_byte_can_change(self):
        line = self.raw.index(b"\n")
        places = {0, 5, line // 2, line - 1, line, line + 1, len(self.raw) // 2}
        for place in sorted(places | {len(self.raw) - 700, len(self.raw) - 1}):
            raw = bytearray(self.raw)
            raw[place] ^= 1
            with self.subTest(place=place), self.assertRaises(CopyRefused):
                self.read(self.changed(bytes(raw)))

    def test_nothing_can_be_missing_or_more(self):
        line = self.raw.index(b"\n") + 1
        part = SMALL + 16
        first, second = self.raw[line : line + part], self.raw[line + part :][:part]
        for name, raw in (
            ("empty", b""),
            ("cut", self.raw[:-1]),
            ("half", self.raw[: len(self.raw) // 2]),
            ("header", self.raw[:line]),
            ("longer", self.raw + b"x"),
            ("without a part", self.raw[:line] + self.raw[line + part :]),
            ("exchanged", self.raw.replace(first + second, second + first)),
            ("twice", self.raw.replace(second, first)),
        ):
            self.assertNotEqual(raw, self.raw)
            with self.subTest(name), self.assertRaises(CopyRefused):
                self.read(self.changed(raw))

    def test_two_copies_cannot_be_mixed(self):
        self.now += 1000
        other = self.make().path.read_bytes()
        line, end = self.raw.index(b"\n") + 1, other.index(b"\n") + 1
        with self.assertRaises(CopyRefused):
            self.read(self.changed(self.raw[:line] + other[end:]))

    def test_another_key(self):
        another = self.another_key()
        with self.assertRaisesRegex(CopyRefused, "another recovery key"):
            self.open(self.copy, another)
        self.assertEqual(list(self.zone.home.glob("opened-*")), [])

    def test_who_has_made_it(self):
        """Whoever has the public key can encrypt something. Only a program signs."""
        for kind, name, text in (
            ("oracle", "oracle-2", "another program"),
            ("operator", "oracle-1", "another program"),
        ):
            other = self.zone.issue(kind, name)

            def sign(body, identity, **more):
                return sign_statement(body, other, **more)

            self.later()
            with patch.object(copies, "sign_statement", sign):
                made = self.make()
            with self.subTest(kind=kind, name=name):
                with self.assertRaisesRegex(CopyRefused, text):
                    self.read(made.path)

    def test_only_a_program_has_copies(self):
        """An operator can sign as well, and in their own name."""
        operator = self.zone.issue("operator", "robin")
        self.later()
        with patch.object(copies, "_check_owner"):
            made = self.make(identity=operator)
        self.assertEqual(made.program, "operator:zone:test:robin")
        with self.assertRaisesRegex(CopyRefused, "another program"):
            self.read(made.path)

    def test_the_header_has_one_form(self):
        """Its program has signed it. A newer one can write something else."""
        raw = self.raw[: self.raw.index(b"\n") + 1]
        header = copies.read_object(raw.strip())
        copies._read_header(raw)

        def written(**changes):
            return rfc8785.dumps({**header, **changes}) + b"\n"

        self.assertEqual(written(), raw)
        for wrong in (
            written(more=1),
            written(format="ktp-copy-v2"),
            written(number=-1),
            written(number=True),
            written(size=-1),
            written(size=True),
            written(size="1"),
            written(at="today"),
            written(key="?"),
            raw.replace(b"{", b"{ ", 1),
            raw.strip(),
            raw + b"\n",
            b"\n",
        ):
            with self.subTest(wrong[:60]), self.assertRaises(ValueError):
                copies._read_header(wrong)

    def test_another_zone(self):
        other = Zone(self, zone="zone:other")
        with self.assertRaisesRegex(CopyRefused, "did not issue"):
            self.read(self.copy.path, authority=other.authority.certificate)
        with self.assertRaisesRegex(CopyRefused, "another zone"):
            self.read(self.copy.path, zone="zone:other")

    def test_a_certificate_that_was_revoked(self):
        """After a loss the operator revokes it. Copies from before that still count."""
        later = datetime.fromtimestamp(self.now / 1000, UTC) + timedelta(seconds=10)
        self.zone.authority.revoke((self.program / "tls.pem").read_bytes(), now=later)
        self.assertEqual(self.read(self.copy.path), self.copy)
        # Somebody can still have the key, and sign another one.
        for _ in range(2):
            self.now += 10_000
            with patch.object(copies, "read_statement"):
                made = self.make()
            with self.assertRaisesRegex(CopyRefused, "is revoked"):
                self.read(made.path)

    def test_no_copy_with_a_certificate_that_was_revoked(self):
        """Nobody could restore it, and the operator has to hear that now."""
        self.zone.authority.revoke((self.program / "tls.pem").read_bytes())
        self.later()
        with self.assertRaisesRegex(CopyRefused, "nobody could check .* is revoked"):
            self.make()
        self.assertEqual(list(self.place.iterdir()), [self.copy.path])
        # If the list itself has ended, somebody can still renew that.
        ended = CertificateRefused("the list of revoked certificates has ended")
        with patch.object(copies, "revoked_at", side_effect=ended):
            self.make()

    def test_a_certificate_that_did_not_count_then(self):
        for days, text in ((-2, "has not begun"), (400, "has ended")):
            wrong = {"now": lambda days=days: self.now + days * 86_400_000}
            with self.subTest(text):
                with self.assertRaisesRegex(CopyRefused, text):
                    self.make(**wrong)
                # Somebody else can have written it nevertheless.
                with patch.object(copies, "read_statement"):
                    made = self.make(**wrong)
                with self.assertRaisesRegex(CopyRefused, text):
                    self.read(made.path)

    def test_it_can_be_renamed(self):
        path = self.place / "any name"
        shutil.move(self.copy.path, path)
        self.assertEqual(self.read(path).digest, self.copy.digest)

    def test_the_target_exists(self):
        path = self.zone.home / "there"
        path.write_bytes(b"something else")
        with self.assertRaises(FileRefused):
            open_copy(self.copy, self.private, path)
        self.assertEqual(path.read_bytes(), b"something else")

    def test_it_changes_after_it_was_read(self):
        """Nothing is left then."""
        raw = bytearray(self.raw)
        raw[len(raw) // 2] ^= 1
        self.copy.path.write_bytes(bytes(raw))
        with self.assertRaises(CopyRefused):
            self.open(self.copy)
        self.copy.path.write_bytes(b"{}\n")
        with self.assertRaisesRegex(CopyRefused, "does not open"):
            self.open(self.copy)
        self.now += 1000
        self.make().path.rename(self.copy.path)
        with self.assertRaisesRegex(CopyRefused, "since it was checked"):
            self.open(self.copy)
        self.assertEqual(list(self.zone.home.glob("opened-*")), [])

    def test_its_key_is_for_somebody_else(self):
        """A program can write the name of any key into a copy."""
        self.another_key()
        self.now += 1000
        other = self.make(key=self.zone.home / "another.pub")
        with self.assertRaisesRegex(CopyRefused, "this does not open"):
            self.open(replace(other, recovery_key=self.private.name))

    def test_the_disk_is_full(self):
        """That is no mistake in the copy."""
        full = OSError(28, "No space left on device")
        with patch.object(copies, "sync", side_effect=full):
            with self.assertRaises(OSError) as raised:
                self.open(self.copy)
        self.assertIs(raised.exception, full)
        self.assertEqual(list(self.zone.home.glob("opened-*")), [])


class Keys(CopyCase):
    def test_only_the_passphrase_opens_it(self):
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(SealRefused):
            read_recovery_key(self.key, "another passphrase")

    def test_a_key_of_another_form(self):
        raw = unseal(read_private(self.key), PASSPHRASE, purpose="recovery-key")
        self.assertEqual(len(raw), 96)
        for wrong in (raw[:-1], raw + b"x", b""):
            sealed = seal(wrong, PASSPHRASE, purpose="recovery-key")
            write_private(self.key, sealed, replace=True)
            with self.subTest(len(wrong)):
                with self.assertRaisesRegex(SealRefused, "not a recovery key"):
                    read_recovery_key(self.key, PASSPHRASE)

    def test_the_public_file_shows_nothing(self):
        self.assertLess(self.public.stat().st_size, 2000)
        self.assertNotIn(SECRET, self.public.read_bytes())

    def test_a_public_key_that_cannot_be_read(self):
        good = self.public.read_text()
        for text in (
            "",
            "[]",
            "{}",
            good.replace("ktp-recovery", "ktp-other"),
            good.replace("{", '{"more":1,', 1),
            good.replace(good[-60:-3], base64.b64encode(b"short").decode()),
            good[:-9],
        ):
            self.public.chmod(0o600)
            self.public.write_text(text)
            with self.subTest(text[:20]):
                with self.assertRaisesRegex(CopyRefused, "no public recovery key"):
                    self.make()

    def test_neither_file_is_replaced(self):
        for path in (self.key, self.public):
            new = self.zone.home / "new"
            pair = (path, new) if path == self.key else (new, path)
            with self.assertRaises(FileRefused):
                create_recovery_key(*pair, PASSPHRASE)
            self.assertFalse(new.exists())


if __name__ == "__main__":
    unittest.main()
