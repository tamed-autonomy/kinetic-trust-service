"""The commands for copies, and what is left if one of them is killed."""

import json
import shutil
import sqlite3
import subprocess
import sys
import time
import unittest
from contextlib import closing
from unittest.mock import patch

from kinetic_trust_service.server.common import copies
from kinetic_trust_service.server.enforcement.app import UPGRADES
from kinetic_trust_service.server.common.sealed import SealRefused, load_secret
from kinetic_trust_service.server.oracle import app as oracle
from kinetic_trust_service.server.recorder import app as recorder

from .killing import KILLED
from .test_admin import Commands
from .test_copies import SMALL
from .zone import PASSPHRASE, Zone

DAY = 86_400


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

    def test_only_the_enforcement_point_needs_a_new_domain(self):
        self.program = self.zone.program("oracle", upgrades=oracle.UPGRADES)
        (first,) = self.copies()
        first.unlink()
        self.make()
        printed = self.restore(name="oracle-2")
        self.assertIn("Declare the name oracle-2, and start every", printed)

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


if __name__ == "__main__":
    unittest.main()
