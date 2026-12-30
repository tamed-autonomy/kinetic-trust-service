"""The commands for copies, and what is left if one of them is killed."""

import argparse
import io
import json
import shutil
import sqlite3
import subprocess
import sys
import time
import unittest
from contextlib import closing, redirect_stdout
from functools import partial
from unittest.mock import patch

from kinetic_trust_service.server import backup
from kinetic_trust_service.server.common import copies
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.sealed import SealRefused, load_secret
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.enforcement.app import UPGRADES
from kinetic_trust_service.server.oracle import app as oracle
from kinetic_trust_service.server.recorder import app as recorder

from .killing import KILLED
from .test_admin import Commands
from .test_copies import SMALL
from .zone import PASSPHRASE, Zone

DAY = 86_400
ORACLE = "oracle:zone:test:oracle-1"


class BackupCase(Commands, unittest.TestCase):
    def setUp(self):
        self.zone = Zone(self)
        self.zone.declare()
        self.program = self.zone.program("pep", upgrades=UPGRADES)
        desk = self.zone.home / "desk"
        self.place, self.new = desk / "copies", desk / "new"
        for each in (desk, self.place):
            each.mkdir(mode=0o700)
        self.key, self.public = desk / "recovery.key", desk / "recovery.pub"
        small = patch.object(copies, "_PART", SMALL)
        small.start()
        self.addCleanup(small.stop)

    def make_key(self):
        return self.do("backup", "key", self.key, self.public)

    def words(self, command, *more, **changes):
        zone = "--zone", self.zone.directory
        if command == "make":
            more = (self.program, *more, "--key", self.public, "--to", self.place)
        if command == "restore":
            given = {"copy": self.copies()[0], "key": self.key, "name": "pep-2"}
            given |= changes
            more = (
                given["copy"],
                "--key",
                given["key"],
                "--name",
                given["name"],
                *more,
            )
            more += "--to", self.new
        return "backup", command, *zone, *more

    def make(self, *more):
        return self.do(*self.words("make", *more))

    def copies(self):
        return sorted(self.place.glob("*.ktp-copy"))

    def restore(self, *more, **changes):
        words = self.words("restore", *more, **changes)
        return self.do(*words, answers=(PASSPHRASE,))

    def assertNotRestored(self, text, *more, answers=(PASSPHRASE,), **changes):
        """The command says why, and leaves nothing."""
        before = sorted(self.new.parent.iterdir())
        printed = self.refused(
            text, *self.words("restore", *more, **changes), answers=answers
        )
        self.assertEqual(sorted(self.new.parent.iterdir()), before)
        return printed


class Making(BackupCase):
    def test_the_key(self):
        printed = self.make_key()
        self.assertIn(f"Created {self.key} and {self.public}.", printed)
        self.assertIn("neither on this computer nor beside the copies", printed)
        self.assertNotIn(PASSPHRASE, printed)
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(PASSPHRASE.encode(), self.key.read_bytes())
        before = self.key.read_bytes()
        self.refused("exists already", "backup", "key", self.key, self.public)
        self.assertEqual(self.key.read_bytes(), before)

    def test_two_passphrases_that_do_not_agree(self):
        words = "backup", "key", self.key, self.public
        self.refused("do not agree", *words, answers=(PASSPHRASE, "another one"))
        self.assertFalse(self.key.exists() or self.public.exists())

    def test_a_copy(self):
        self.make_key()
        printed = self.make()
        (copy,) = self.copies()
        self.assertEqual(
            printed,
            f"Created {copy} with {self.size()} bytes.\n"
            f"It shows pep:zone:test:pep-1 as it was at {self.time_of(copy)}.\n",
        )
        found = self.do(*self.words("check", copy))
        self.assertRegex(
            found,
            r"\Apep:zone:test:pep-1 made this copy at 20\S+Z\. Nothing in it has\n"
            r"changed since\. Its newest record has the number 0\.\n"
            r"It is 0 days old\.\nOnly the recovery key can open it\.\n\Z",
        )

    @staticmethod
    def time_of(copy):
        day, rest = copy.name.split(".", 4)[4].removesuffix(".ktp-copy").split("T")
        return f"{day[:4]}-{day[4:6]}-{day[6:]}T{rest[:2]}:{rest[2:4]}:{rest[4:]}"

    def size(self):
        with closing(sqlite3.connect(self.program / "state.db")) as db:
            (pages,) = db.execute("PRAGMA page_count").fetchone()
            (size,) = db.execute("PRAGMA page_size").fetchone()
        return pages * size

    def test_a_copy_that_somebody_changed(self):
        self.make_key()
        self.make()
        (copy,) = self.copies()
        raw = bytearray(copy.read_bytes())
        raw[len(raw) // 2] ^= 1
        copy.write_bytes(raw)
        self.refused(str(copy), *self.words("check", copy))
        self.assertNotRestored(str(copy))
        copy.write_bytes(b"")
        self.refused("this is no copy", *self.words("check", copy))
        self.refused(
            "No such file", *self.words("check", self.place / "another.ktp-copy")
        )

    def test_a_program_with_a_broken_database(self):
        self.make_key()
        path = self.program / "state.db"
        raw = path.read_bytes()
        for name, broken in (
            ("nothing of it is left", b"This is no database. " * 500),
            ("a part is lost", raw[:5000] + bytes(len(raw) - 5000)),
        ):
            with self.subTest(name):
                path.write_bytes(broken)
                self.refused("the database: ", *self.words("make"))
                self.assertEqual(self.copies(), [])

    def test_old_copies_go(self):
        self.make_key()
        self.make()
        now = time.time_ns
        with patch("time.time_ns", lambda: now() + 3 * DAY * 10**9):
            self.make()
        first, second = self.copies()
        with patch("time.time_ns", lambda: now() + 8 * DAY * 10**9):
            self.assertIn("It is 8 days old", self.do(*self.words("check", first)))
            self.make()
            self.assertEqual(self.copies()[:2], [first, second])
            self.refused("at least one day", *self.words("make", "--days", 0))
            self.make("--days", 4)
        self.assertEqual(self.copies()[0], second)
        self.assertEqual(len(self.copies()), 3)

    def test_a_copy_from_the_future(self):
        """Nobody can say what is missing in it by looking at its time."""
        self.make_key()
        now = time.time_ns
        with patch("time.time_ns", lambda: now() + 3 * DAY * 10**9):
            self.make()
        (copy,) = self.copies()
        printed = self.do(*self.words("check", copy))
        self.assertIn("is later than now. The clock was wrong then, or it is", printed)
        self.assertNotIn("days old", printed)
        self.assertIn("is later than now", self.restore())


class Restoring(BackupCase):
    def setUp(self):
        super().setUp()
        self.make_key()
        self.make()

    def test_it_says_what_to_do_now(self):
        printed = self.restore()
        self.assertNotIn(PASSPHRASE, printed)
        self.assertIn("Created pep:zone:test:pep-2 from pep:zone:test:pep-1", printed)
        left = printed
        for text in (
            f"ktp-admin certificate revoke {self.zone.directory} {self.new}/former.pem",
            f"Give {self.new}/tls.csr to the operator",
            f"The certificate belongs into {self.new}/tls.pem",
            "Declare the name pep-2 and a higher replay_domain",
            f"ktp-admin restored show {self.zone.directory} --as YOUR-DIRECTORY pep",
            "ktp-admin restored confirm",
        ):
            self.assertIn(text, left)
            left = left[left.index(text) :]
        self.assertNotIn("key rotate", printed)
        self.do("certificate", "revoke", self.zone.directory, self.new / "former.pem")

    def test_one_of_two_oracles(self):
        """An empty one gets everything from the other one, and a copy knows less."""
        programs = self.zone.declare(version=2)["programs"]
        there = {**programs["oracle"], "name": "oracle-2", "port": 9444}
        programs["oracle"]["standby"] = there
        self.zone.declare(version=3, programs=programs)
        self.assertNotIn("two Oracles", self.restore())
        shutil.rmtree(self.new)
        self.program = self.zone.program("oracle", upgrades=oracle.UPGRADES)
        (first,) = self.copies()
        first.unlink()
        self.make()
        printed = " ".join(self.restore(name="oracle-3").split())
        self.assertIn(
            "the zone declares two Oracles. If the other one is in charge, it has "
            "everything. Then make an empty one instead of this, with ktp-oracle "
            "create, because this one knows less and cannot follow.",
            printed,
        )

    def test_a_standby_that_misses_something(self):
        """It says itself until when it had everything."""
        self.program = self.zone.program("oracle", upgrades=oracle.UPGRADES)
        (first,) = self.copies()
        first.unlink()

        def change(statement, *values):
            path = self.program / "state.db"
            with closing(sqlite3.connect(path, isolation_level=None)) as db:
                db.execute(statement, values)

        change("UPDATE mirror SET place = 'second'")
        self.refused("never had everything", *self.words("make"))
        self.assertEqual(self.copies(), [])
        now = int(time.time())
        with closing(
            Store(self.program / "state.db", owner=ORACLE, upgrades=oracle.UPGRADES)
        ) as store:
            store.raise_floor("clock", now + 30)
        change("INSERT INTO up_to_date VALUES (?)", now + 10)
        until = write_time((now + 10) * 1000)
        later = partial(backup.make_copy, now=lambda: (now + 20) * 1000)
        with patch.object(backup, "make_copy", later):
            self.assertIn(f" as it was at {until}.\n", self.make())

    def test_only_the_enforcement_point_needs_a_new_domain(self):
        self.program = self.zone.program("oracle", upgrades=oracle.UPGRADES)
        (first,) = self.copies()
        first.unlink()
        self.make()
        printed = self.restore(name="oracle-2")
        self.assertIn("Declare the name oracle-2, and start every", printed)
        self.assertNotIn("two Oracles", printed)

    def test_what_is_wrong(self):
        self.assertNotRestored("passphrase", answers=("another one",))
        self.assertNotRestored("use another name than pep-1", name="pep-1")
        # That one was restored before, and then lost as well.
        body = self.zone.declare(version=2)
        body["programs"]["pep"]["name"] = "pep-7"
        self.zone.declare(
            **{**{k: v for k, v in body.items() if k != "zone"}, "version": 3}
        )
        self.assertNotRestored("use another name than pep-7", name="pep-7")
        self.assertNotRestored("name", name="Not a name")
        self.assertNotRestored("No such file", key=self.key.with_name("missing"))
        self.assertNotRestored("recovery.pub", key=self.public)
        self.assertNotRestored("there is no witness", "--witness", self.place)
        self.zone.home.joinpath("desk", "other.key").write_bytes(b"")
        self.new.mkdir()
        self.assertNotRestored("new")
        self.assertEqual(list(self.new.iterdir()), [])

    def test_a_program_with_a_passphrase(self):
        """The former one had one, or the operator wants one from now on."""
        self.assertIn("without a passphrase", self.restore())
        self.assertEqual(len((self.new / "secret").read_bytes()), 32)
        shutil.rmtree(self.new)
        words = self.words("restore", "--with-passphrase")
        new = "another passphrase"
        printed = self.do(*words, answers=(PASSPHRASE, new, new))
        self.assertNotIn("without a passphrase", printed)
        with self.assertRaises(SealRefused):
            load_secret(self.new / "secret", lambda: PASSPHRASE)
        load_secret(self.new / "secret", lambda: new)
        shutil.rmtree(self.new)
        self.refused("do not agree", *words, answers=(PASSPHRASE, new, "two"))
        self.assertFalse(self.new.exists())

    def test_a_directory_with_a_space_in_its_name(self):
        """Whoever copies a command that was printed has to get the right one."""
        self.new = self.zone.home / "my disk" / "pep-2"
        self.new.parent.mkdir(mode=0o700)
        found = f"revoke {self.zone.directory} '{self.new}/former.pem'"
        self.assertIn(found, self.restore())

    def test_a_flight_recorder(self):
        self.program = self.zone.program("recorder", upgrades=recorder.UPGRADES)
        (first,) = self.copies()
        first.unlink()
        self.make()
        printed = self.restore(name="recorder-2")
        self.assertIn("Replace the signing keys of the Oracle and of the", printed)
        self.assertIn("The chain can have lost the record that shows", printed)
        # Nothing is signed before that with a key that the chain does not know.
        self.assertLess(
            printed.index("key rotate"), printed.index("ktp-admin restored confirm")
        )
        self.assertIn(
            f"ktp-admin key rotate {self.zone.directory} --as YOUR-DIRECTORY pep "
            "decision-geometry",
            printed,
        )

    def test_with_another_key(self):
        other = self.key.with_name("other.key")
        self.do("backup", "key", other, other.with_suffix(".pub"))
        self.assertNotRestored("another recovery key", key=other)

    def test_without_a_declaration(self):
        (self.zone.directory / "declaration.json").unlink()
        self.assertNotRestored("the zone has no declaration yet")


class Killed(BackupCase):
    """The power can fail between any two steps. Each of them is one in turn."""

    def setUp(self):
        super().setUp()
        self.killing = subprocess.Popen(
            [sys.executable, "-m", "tests.server.killing", str(self.zone.home)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(self.killing.wait, 20)
        self.addCleanup(self.killing.stdout.close)
        self.addCleanup(self.killing.stdin.close)

    def run_until(self, step, *words, answers=()):
        """Do this in another process, which ends just before a step. Return whether it
        came to its end."""
        line = json.dumps([step, answers, [str(word) for word in words]])
        print(line, file=self.killing.stdin, flush=True)
        code = int(self.killing.stdout.readline())
        self.assertIn(code, (0, KILLED))
        return code == 0

    def test_while_a_copy_is_made(self):
        """No copy counts that is not whole, and the next one is made as always."""
        self.make_key()
        step, count = 1, 0
        while not self.run_until(step, *self.words("make")):
            for copy in self.copies():
                self.do(*self.words("check", copy))
            count = len(self.copies())
            self.make()
            self.assertEqual(len(self.copies()), count + 1)
            self.assertEqual(
                {path.suffix for path in self.place.iterdir()}, {".ktp-copy"}
            )
            self.assertFalse((self.program / "copying.db").exists())
            for copy in self.copies():
                copy.unlink()
            step += 1
        self.assertGreater(step, 10)
        # The last steps come after the copy has its name.
        self.assertEqual(count, 1)

    def test_while_a_program_is_restored(self):
        """What is not whole does not start, and can be made again."""
        self.make_key()
        self.make()
        words = self.words("restore")
        step, whole = 1, 0
        while not self.run_until(step, *words, answers=(PASSPHRASE,)):
            if (self.new / "state.db").exists():
                whole += 1
                self.check_restored()
            if self.new.exists():
                self.assertNotRestored(str(self.new))
                shutil.rmtree(self.new)
            step += 1
        self.assertGreater(step, 10)
        self.assertGreater(whole, 0)
        self.check_restored()

    def check_restored(self):
        with closing(sqlite3.connect(self.new / "state.db")) as db:
            self.assertEqual(
                db.execute("SELECT ktp_id FROM owner").fetchall(),
                [("pep:zone:test:pep-2",)],
            )
            query = "SELECT was, confirmed_at FROM restored"
            self.assertEqual(
                db.execute(query).fetchall(), [("pep:zone:test:pep-1", None)]
            )
        self.assertEqual(
            {path.name for path in self.new.iterdir()},
            {"former.pem", "secret", "state.db", "tls.csr", "tls.key"},
        )


class Knowing(unittest.TestCase):
    """Whoever got what is in a copy has all that came after that, too."""

    def look(self, *records, program="one", later=()):
        """Ask a Flight Recorder that has two records on each page. Each record has the
        time of its place, or another one."""
        times = [f"T{number:02}" for number in range(len(records))]
        records = [(*each, at)[:3] for each, at in zip(records, times, strict=True)]

        def ask(recorder, method, path):
            place = int(path.partition("&cursor=")[2] or 0)
            more = place + 2 < len(records)
            page = [
                {
                    "sequence_number": number,
                    "sender": sender,
                    "record": {"timestamp": at, "content": content},
                }
                for number, (sender, content, at) in enumerate(records)
                if place <= number < place + 2
            ]
            return {"records": page, "cursor": str(place + 2) if more else None}

        with patch.object(backup, "ask_program", ask):
            return backup._look_who_has_it(None, "", "sha256:a", program, later)

    @staticmethod
    def start(*digests):
        restored = [{"copy": digest} for digest in digests]
        return {"event": "program_started", "restored": restored or None}

    @staticmethod
    def charge(name, **more):
        about = {"in_charge": name, "former": "another", "why": "silence"}
        return {"event": "oracle_in_charge", **about, **more}

    def test_each_one_after_the_other(self):
        start, charge = self.start, self.charge
        found = self.look(
            # That was before anybody had the copy.
            ("pep", charge("two")),
            ("one", {"event": "program_started"}),
            ("one", start()),
            ("one", start("sha256:b")),
            ("one", {"event": "something", "restored": [{"copy": "sha256:a"}]}),
            ("one", start("sha256:b", "sha256:a")),
            ("pep", charge("two")),
            ("one", start("sha256:a")),
            ("pep", charge("one")),
            ("two", start("sha256:a")),
            ("pep", charge("two", loses=False)),
        )
        self.assertEqual(found, {"one": "", "two": "T06"})
        # One that nobody has heard of has at least what it did itself.
        self.assertEqual(self.look(("pep", charge("two"))), {"one": ""})
        self.assertEqual(self.look(program="three"), {"three": ""})

    def test_the_same_copy_comes_back_twice(self):
        """What the first one did after that is in no copy."""
        records = ("one", self.start("sha256:a")), ("two", self.start("sha256:a"))
        self.assertEqual(self.look(*records, program="two"), {"two": ""})
        # Whoever asks the first one, which somebody has kept, hears about that one.
        self.assertEqual(self.look(*records), {"one": ""})

    def test_what_a_newer_copy_says(self):
        records = ("one", self.start("sha256:a")), ("pep", self.charge("two"))
        self.assertEqual(self.look(*records), {"one": "", "two": "T01"})
        self.assertEqual(self.look(*records, later={1}), {"one": ""})

    def test_a_loss_that_the_operator_has_accepted(self):
        """Nobody knows what the one in charge had by then, also of its own changes."""
        start, charge = self.start("sha256:a"), self.charge
        first, second = ("one", start), ("pep", charge("two"))
        loses = ("pep", charge("one", loses=True))
        self.assertEqual(self.look(first, second, loses), {"one": "T02"})
        self.assertEqual(
            self.look(first, second, loses, second), {"one": "T02", "two": "T03"}
        )
        # The other one was never in charge before that.
        records = first, ("pep", charge("two", loses=True)), ("two", start)
        self.assertEqual(self.look(*records, program="two"), {"two": "T01"})
        # The former one gets what the new one has, and loses what it did itself.
        self.assertEqual(
            self.look(first, ("pep", charge("two", loses=True))), {"two": "T01"}
        )
        # Before anybody had the copy, it says nothing.
        self.assertEqual(self.look(loses, first), {"one": ""})

    def test_nobody_was_in_charge(self):
        """The enforcement point does not know who had what before. The new one can even be
        another one from the same copy."""
        start, charge = self.start("sha256:a"), self.charge
        records = (
            ("one", start),
            ("pep", charge("two")),
            ("pep", charge("three", former=None, why="first")),
            ("three", start),
        )
        self.assertEqual(self.look(*records, program="three"), {"three": "T02"})
        # But one that was alone has all that it did.
        records = ("one", start), ("pep", charge("one", former=None, why="first"))
        self.assertEqual(self.look(*records), {"one": ""})

    def test_the_operator_says_who_was_in_charge(self):
        """The enforcement point has compared it with the other one, if that was there."""
        both = ("one", self.start("sha256:a")), ("pep", self.charge("two"))
        for compared, expected in (
            (["one"], {"one": "", "two": "T01"}),
            (["three"], {"two": "T01"}),
            ([], {"two": "T01"}),
        ):
            with self.subTest(compared=compared):
                given = self.charge("two", former=None, compared_with=compared)
                found = self.look(*both, ("pep", given), program="two")
                self.assertEqual(found, expected)

    def test_a_start_that_comes_too_late(self):
        """One that does not know yet that the operator has given the charge away starts
        again, and says that it came from the copy."""
        start, charge = self.start("sha256:a"), self.charge
        records = [
            ("one", start),
            ("pep", charge("two")),
            ("two", start),
            ("pep", charge("one", loses=True)),
            ("two", start),
        ]
        self.assertEqual(self.look(*records), {"one": "T03"})
        records.append(("pep", charge("two")))
        found = self.look(*records, program="two")
        self.assertEqual(found, {"one": "T03", "two": "T05"})

    def test_records_that_come_later_than_others(self):
        """Each program sends its own ones, so only their times say what was first."""
        records = (
            ("one", self.start("sha256:a"), "T1"),
            ("two", self.start("sha256:a"), "T3"),
            ("pep", self.charge("two"), "T2"),
        )
        found = self.look(*records, program="two")
        self.assertEqual(found, {"one": "", "two": "T2"})

    ORACLES = [f"oracle:zone:test:oracle-{number}" for number in range(1, 6)]

    def find_missing(self, names, copies, *records, deleted=()):
        """Return the numbers of the records that name something that is missing. Each one
        is a change, or the event that is given."""
        base = dict.fromkeys(("agent_id", "action", "reason", "resource"))
        at = "2026-12-30T10:{:02}:00.000Z".format
        rows = [
            {
                "sequence_number": number,
                "sender": sender,
                "record": {
                    **base,
                    "record_id": number,
                    "record_type": "system_event",
                    "timestamp": at(number),
                    "content": content[0] if content else {"event": "agent_removed"},
                },
            }
            for number, (sender, *content) in enumerate(records)
        ]

        def ask(recorder, method, path):
            begin = path.partition("&start=")[2]
            here = "record_type=system_event&" in path
            found = [
                row for row in rows if here and row["record"]["timestamp"] >= begin
            ]
            answer = {"restored": None, "records": found, "cursor": None}
            return {**answer, "deleted_records": dict(deleted) if here else {}}

        copies = [
            {"copy": digest, "copied_at": at(minute), "from": former, "receipts": []}
            for digest, minute, former in copies
        ]
        printed = io.StringIO()
        with (
            patch.object(backup, "_EARLIER", 0),
            patch.object(backup, "ask_program", ask),
            redirect_stdout(printed),
        ):
            options = argparse.Namespace(program="oracle")
            found = backup._look_further(options, {"names": names, "copies": copies})
        self.printed = printed.getvalue()
        return sorted({each["record_id"] for each in found})

    def test_what_it_did_before_that_is_missing(self):
        """The other one of the two was still there when a copy of the lost one came back.
        What it had done alone is not in that copy."""
        one, two, three, *_ = self.ORACLES
        pep = "pep:zone:test:pep-1"
        found = self.find_missing(
            [one, three],
            [("sha256:a", 0, one)],
            (two,),
            (pep, self.charge(two)),
            (three, self.start("sha256:a")),
            (three,),
            (pep, self.charge(two)),
            (two, self.start("sha256:a")),
            (two,),
            (one,),
            (pep,),
        )
        self.assertEqual(found, [0, 7])

    def test_a_copy_of_one_that_came_from_a_copy(self):
        """What the first one of them did after its copy is in the second copy, and also
        what another one has done that was in charge in the meantime."""
        one, two, three, four, _ = self.ORACLES
        pep = "pep:zone:test:pep-1"
        records = [
            (one,),
            (two, self.start("sha256:a")),
            (two,),
            (pep, self.charge(three)),
            (three,),
            # Here the second copy is made.
            (three,),
            (two,),
            (four, self.start("sha256:a", "sha256:b")),
            (four,),
        ]
        copies = [("sha256:a", 0, one), ("sha256:b", 5, two)]
        found = self.find_missing([one, two, four], copies, *records)
        self.assertEqual(found, [0, 5, 6])

    def test_what_was_deleted(self):
        """Its own changes are in no doubt then."""
        one, two, three, *_ = self.ORACLES
        about = [one, three], [("sha256:a", 0, one)], (three, self.start("sha256:a"))
        self.find_missing(*about, deleted=[(three, 5), ("pep:zone:test:pep-1", 5)])
        self.assertNotIn("has deleted", self.printed)
        self.find_missing(*about, deleted=[(one, 1), (two, 3), (three, 5)])
        self.assertIn("has deleted 4 records", self.printed)


if __name__ == "__main__":
    unittest.main()
