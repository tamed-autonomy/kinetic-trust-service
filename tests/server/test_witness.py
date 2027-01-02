"""A second place knows how far a database had come, so an old copy is noticed."""

import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from unittest.mock import patch

import rfc8785

from kinetic_trust_service.server.common import witness as witnesses
from kinetic_trust_service.server.common.calendar import Calendar
from kinetic_trust_service.server.common.files import FileRefused, write_private
from kinetic_trust_service.server.common.outbox import OUTBOX_TABLES, Outbox
from kinetic_trust_service.server.common.records import new_record, write_time
from kinetic_trust_service.server.common.store import Store, StoreRefused
from kinetic_trust_service.server.common.witness import (
    NEWEST_RECORD,
    WITNESS_TABLES,
    Unwitnessed,
    Witness,
    WitnessRefused,
    describe_change,
    name_change,
    note_change,
)

from .oracle import Clock
from .test_records import NOW, decision

DAY = 24 * 60 * 60 * 1000
OWNER = "oracle:zone:test:oracle-1"
MISSING = object()
UPGRADES = (OUTBOX_TABLES, WITNESS_TABLES)
HOUR = 3600
DAYS = {"system_event": 30, "reconciliation": 10, "chain": 90}
LOG = "kinetic_trust_service.server"


def event(name, days=0, **content):
    at = NOW + days * DAY
    return new_record("system_event", at=at, content={"event": name, **content})


class WitnessCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.path = self.home / "state.db"
        self.place = self.home / "witness"
        self.place.mkdir(mode=0o700)
        self.now, self.steady = NOW, 1000.0
        self.clock = Clock(self)
        clock = patch.object(witnesses, "_steady", lambda: self.steady)
        clock.start()
        self.addCleanup(clock.stop)
        Store.create(self.path, owner=OWNER, upgrades=UPGRADES)
        self.opened = None
        self.open()

    def open(self, *, declared=True):
        """Start the program again, as far as this is about its witness."""
        self.close()
        self.opened = Store(self.path, owner=OWNER, upgrades=UPGRADES)
        self.addCleanup(self.close)
        self.witness = None
        try:
            if declared:
                self.witness = self.witness_of(self.opened)
                self.witness.take()
        except BaseException:
            self.close()
            raise
        self.outbox = Outbox(
            self.opened, recorder="recorder", connect=None, now=lambda: self.now
        )
        self.outbox.named = note_change

    def witness_of(self, store):
        return Witness(
            *(store, self.place),
            newest=NEWEST_RECORD,
            clock=self.clock,
            calendar=Calendar(
                store, now=lambda: self.now, sure=lambda: self.clock.sure
            ),
            days=DAYS,
            home=self.home,
        )

    def close(self):
        if self.opened is not None:
            self.opened.close()
            self.opened = None

    def put(self, *records):
        """Record something, and let the Flight Recorder confirm it at once."""
        with self.opened.write() as db:
            for record in records:
                self.outbox.put(db, record)
            db.execute("DELETE FROM outbox")

    def write(self, *records):
        self.put(*records)
        self.witness.write()

    def copy(self, name="old.db"):
        """Copy the database while the program is stopped."""
        self.close()
        shutil.copy(self.path, self.home / name)
        self.open()

    def put_back(self, name="old.db"):
        self.close()
        for each in self.home.glob("state.db-*"):
            each.unlink()
        shutil.copy(self.home / name, self.path)

    def read(self, name):
        return json.loads((self.place / name).read_bytes())

    def head(self):
        return self.read("newest.json")

    def lines(self):
        return self.read("changes.json")["changes"]

    def names(self):
        return [line["event"] for line in self.lines()]

    def rewrite(self, name, **changes):
        found = {**self.read(name), **changes}
        text = json.dumps({k: v for k, v in found.items() if v is not MISSING}).encode()
        write_private(self.place / name, text, replace=True)

    def clear(self):
        for path in self.place.iterdir():
            path.unlink()

    def refused(self, text, *more):
        """Start, and return what the operator hears."""
        with self.assertRaisesRegex(WitnessRefused, text) as caught:
            self.open()
        said = "\n".join(caught.exception.more)
        for each in more:
            self.assertIn(each, said)
        return caught.exception

    def raw(self):
        return sqlite3.connect(self.path, isolation_level=None)

    def failing(self, error=OSError(5, "Input/output error"), name=None):
        """Let every file fail, or only the one with this name."""
        write = witnesses.write_private

        def broken(path, *arguments, **more):
            if name in (None, path.name):
                raise error
            write(path, *arguments, **more)

        return patch.object(witnesses, "write_private", broken)


class Writing(WitnessCase):
    def test_the_first_time(self):
        head = self.head()
        self.assertEqual((head["owner"], head["number"]), (OWNER, 0))
        self.assertEqual(self.witness.start, "first")
        self.assertEqual(self.witness.shown(), {"start": "first", "number": 0})
        self.assertEqual(self.lines(), [])
        for path in self.place.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.open()
        # Nobody has told the Flight Recorder yet.
        self.assertEqual(self.witness.start, "first")
        self.witness.announced()
        self.open()
        self.assertEqual(self.witness.start, "same")
        self.assertEqual(self.head()["id"], head["id"])

    def test_a_disk_without_links(self):
        """Many disks that people carry around have none."""
        self.close()
        self.clear()
        self.path.unlink()
        Store.create(self.path, owner=OWNER, upgrades=UPGRADES)
        with patch.object(os, "link", side_effect=OSError(45, "not supported")):
            self.open()
            self.write(event("agent_removed"))
        self.assertEqual(
            (self.witness.warnings(), self.names()), ([], ["agent_removed"])
        )

    def test_how_far_it_has_come(self):
        self.put(decision(), decision())
        self.assertEqual(self.head()["number"], 0)
        self.witness.write()
        self.assertEqual(self.head()["number"], 2)
        # Nobody has to know the names of these.
        self.assertEqual(self.lines(), [])

    def test_what_takes_something_away_is_named(self):
        removed = new_record(
            "system_event",
            at=NOW,
            agent_id="agent:somebody",
            content={"event": "agent_removed", "by": "operator:zone:test:ops"},
        )
        self.write(decision(), removed, event("program_started"))
        self.assertEqual(
            self.lines(),
            [
                {
                    "number": 2,
                    "at": removed["timestamp"],
                    "record_id": removed["record_id"],
                    "record_type": "system_event",
                    "event": "agent_removed",
                    "agent_id": "agent:somebody",
                    "action": None,
                    "resource": None,
                    "reason": None,
                    "content": removed["content"],
                }
            ],
        )
        self.witness.write()
        self.write(event("soul_answered"))
        self.assertEqual([line["number"] for line in self.lines()], [2, 4])

    def test_everything_that_an_operator_has_to_enter_again(self):
        """Of the events that there are, these need somebody."""
        names = [
            *("agent_changed", "agent_registered", "agent_removed", "act_corrected"),
            *("attestation_ended", "breach_entered", "breach_withdrawn"),
            *("breach_reconciled", "bypass_closed", "bypass_found", "hold_ended"),
            *("hold_placed", "key_retired", "key_revoked", "protected_tables_altered"),
            *("rules_amended", "rules_broken", "soul_answered"),
            # Nobody has thought of this one. It could take something away.
            "something_new",
        ]
        self.write(*map(event, names))
        self.assertEqual(self.names(), names)

    def test_what_a_program_does_again_by_itself(self):
        """Otherwise, these would soon take the place of all the others."""
        self.write(*map(event, ("key_created", "key_handed_over", "program_started")))
        self.assertEqual(self.names(), [])

    def test_a_record_of_another_type_is_named_by_it(self):
        self.write(new_record("reconciliation", at=NOW, content={"level": "zone"}))
        self.assertEqual(self.names(), ["reconciliation"])

    def test_an_agent_that_has_to_sleep(self):
        """That can last for hours. The next measurement does not find it again."""
        for tier in ("observer", "hibernation", "analyst"):
            content = {"transition": {"from_tier": "operator", "to_tier": tier}}
            self.write(new_record("tier_transition", at=NOW, content=content))
        (line,) = self.lines()
        self.assertEqual(line["content"]["transition"]["to_tier"], "hibernation")

    def test_what_decides_comes_first(self):
        """A long reason must not hide what was said."""
        change = new_record(
            "system_event",
            at=NOW,
            action="urn:example:write",
            reason="The council met on the third day of the month. " * 9,
            content={"event": "soul_answered", "state": "veto", "until": "2027-01-01"},
        )
        found = describe_change(name_change(1, change))
        self.assertRegex(
            found,
            r'soul_answered  {"state": "veto", "until": "2027-01-01", '
            r'"action": "urn:example:write", "reason": "The council.* …  \(fr-',
        )
        self.assertLess(len(found), 450)

    def test_a_record_that_is_too_long_to_repeat(self):
        rest = len(rfc8785.dumps({"event": "rules_amended", "text": ""}))
        for length, whole in ((4096, True), (4097, False)):
            with self.subTest(length=length):
                self.write(event("rules_amended", text="a" * (length - rest)))
                self.assertEqual(self.lines()[-1]["content"] is not None, whole)
        # What nobody could read again would make the whole file useless.
        deep = {}
        for _ in range(60):
            deep = {"a": deep}
        self.write(event("rules_amended", deep=deep))
        self.assertIsNone(self.lines()[-1]["content"])
        self.open()
        self.write({**event("breach_entered"), "reason": "a" * 5000, "action": "b"})
        line = self.lines()[-1]
        names = "action", "reason", "content"
        self.assertEqual([line[name] for name in names], [None] * 3)

    def test_what_is_undone_is_not_named(self):
        with self.assertRaises(ZeroDivisionError):
            with self.opened.write() as db:
                self.outbox.put(db, event("breach_entered"))
                raise ZeroDivisionError
        self.witness.write()
        self.assertEqual((self.lines(), self.head()["number"]), ([], 0))

    def test_it_writes_only_when_it_has_to(self):
        self.write(event("agent_removed"))
        with patch.object(witnesses, "write_private") as write:
            self.witness.write()
            for _ in range(5):
                self.steady += 10
                self.witness.write()
            write.assert_not_called()
            # It looked just now, so this is no failure either.
            self.steady += HOUR
            self.assertIsNone(self.witness.problem())
            self.steady += 10 - HOUR
            self.witness.write()
            write.assert_called_once()

    def test_what_a_killed_run_has_left(self):
        for name in (".new-abc", "mine"):
            write_private(self.place / name, b"")
        self.open()
        self.assertEqual(
            {path.name for path in self.place.iterdir()},
            {"newest.json", "changes.json", "mine"},
        )

    def test_the_flight_recorder_hears_how_it_began(self):
        self.witness.announced()
        with patch.object(self.opened, "write", side_effect=ZeroDivisionError):
            self.witness.announced()
        self.open()
        with patch.object(self.opened, "write", side_effect=ZeroDivisionError):
            self.witness.announced()

    def test_two_threads_write_at_once(self):
        """The program ends while the last turn is not over yet."""
        write, first = witnesses.write_private, threading.Event()

        def slow(*arguments, **more):
            if not first.is_set():
                first.set()
                time.sleep(0.3)
            write(*arguments, **more)

        self.put(event("agent_removed"))
        with patch.object(witnesses, "write_private", slow):
            other = threading.Thread(target=self.witness.write)
            other.start()
            self.assertTrue(first.wait(5))
            self.write(event("breach_entered"))
            other.join()
        self.assertEqual(self.names(), ["agent_removed", "breach_entered"])
        self.assertEqual((self.head()["number"], self.witness.problem()), (2, None))


class Forgetting(WitnessCase):
    """The names go when the Flight Recorder can forget the records, too."""

    def pass_days(self, days):
        self.now += days * DAY
        self.steady += days * 86_400
        self.witness.write()

    def test_old_names(self):
        """Also if nothing else happens, and if the program never stops."""
        self.write(
            new_record("reconciliation", at=NOW, content={"level": "zone"}),
            event("agent_removed"),
            event("breach_entered", days=5),
        )
        for days, left in ((10, 3), (1, 2), (19, 2), (1, 1), (4, 1), (1, 0)):
            with self.subTest(days=days, left=left):
                self.pass_days(days)
                self.assertEqual(len(self.lines()), left)
        self.open()
        self.write(event("agent_removed", days=36))
        self.assertEqual(self.read("changes.json")["named"], 4)

    def test_once_a_day_is_enough(self):
        self.write(event("agent_removed"))
        self.pass_days(30)
        self.now += 1
        self.steady += 86_399
        self.witness.write()
        self.assertEqual(len(self.lines()), 1)
        self.steady += 1
        self.witness.write()
        self.assertEqual(len(self.lines()), 0)

    def test_a_date_that_nobody_trusts(self):
        """It would delete all of them."""
        self.write(event("agent_removed"))
        self.clock.distrust()
        self.pass_days(400)
        self.assertEqual(self.names(), ["agent_removed"])
        # The clock says that it is right, but the program stood still for a year.
        self.clock._last, self.clock.sure = None, False
        self.pass_days(1)
        self.assertEqual(self.names(), ["agent_removed"])
        self.clock.sure = True
        self.witness.write()
        self.assertEqual(self.names(), [])

    def test_a_record_with_a_wrong_date(self):
        """It says nothing about the others."""
        self.write(event("agent_removed"), event("key_revoked", days=1000))
        self.pass_days(1)
        self.assertEqual(self.names(), ["agent_removed", "key_revoked"])

    def test_there_are_too_many(self):
        """The oldest ones go. Whoever has an old copy hears that."""
        self.copy()
        text = "a" * 3000
        with patch.object(witnesses, "_LARGEST", 10_000):
            self.write(*[event("agent_removed", text=text) for _ in range(5)])
        changes = self.read("changes.json")
        self.assertEqual((changes["named"], changes["last"]), (5, 5))
        self.assertEqual([line["number"] for line in changes["changes"]], [3, 4, 5])
        self.put_back()
        self.refused("5 records are missing", "older ones, which the witness has")

    def test_an_older_one_is_still_there(self):
        """The names go by the days of their type and by their own date. So the oldest
        number is no sign that nothing is forgotten."""
        self.write(event("agent_registered"))
        self.copy()
        self.write(
            new_record("reconciliation", at=NOW, content={"level": "zone"}),
            event("key_revoked", days=-1000),
        )
        self.pass_days(11)
        self.assertEqual(self.names(), ["agent_registered"])
        self.put_back()
        self.refused("2 records are missing", "older ones, which the witness has")

    def test_while_nobody_has_declared_a_witness(self):
        """The database does not keep the names for longer than the witness would."""
        self.write(event("agent_registered"))
        self.copy()
        self.open(declared=False)
        self.put(
            event("agent_removed"),
            new_record("reconciliation", at=NOW, content={"level": "zone"}),
        )

        def names():
            with self.opened.read() as db:
                rows = db.execute("SELECT line FROM unnamed ORDER BY number")
                return [json.loads(line)["event"] for (line,) in rows]

        calendar = Calendar(self.opened, now=lambda: self.now, sure=lambda: True)
        forget = Unwitnessed(
            self.opened, days=DAYS, clock=self.clock, calendar=calendar
        ).forget
        self.now += 10 * DAY
        forget()
        self.assertEqual(names(), ["agent_removed", "reconciliation"])
        self.now += 1
        self.steady += 86_399
        forget()
        self.assertEqual(len(names()), 2)
        self.steady += 1
        self.clock.distrust()
        forget()
        self.assertEqual(len(names()), 2)
        self.clock._last = None
        forget()
        self.assertEqual(names(), ["agent_removed"])
        # Whoever has an old copy hears of it when the witness is declared again.
        self.open()
        self.assertEqual(self.names(), ["agent_registered", "agent_removed"])
        self.put_back()
        self.refused("2 records are missing", "agent_removed", "which the witness has")

    def test_a_clock_that_is_ahead_for_years(self):
        """After a long pause, somebody else has to confirm the date."""
        self.write(event("agent_registered"))
        self.open(declared=False)
        self.put(event("agent_removed"))
        calendar = Calendar(self.opened, now=lambda: self.now, sure=lambda: False)

        def left():
            """Return how many names a program leaves that starts now."""
            Unwitnessed(
                self.opened, days=DAYS, clock=self.clock, calendar=calendar
            ).forget()
            with self.opened.read() as db:
                return db.execute("SELECT count(*) FROM unnamed").fetchone()[0]

        self.now += 1000 * DAY
        self.assertEqual(left(), 1)
        self.now -= 1000 * DAY
        # It counts that somebody has looked, also if there was nothing to delete.
        for days in (20, 10):
            self.now += days * DAY
            self.assertEqual(left(), 1)
        self.now += 25 * DAY
        self.assertEqual(left(), 0)

    def test_all_are_forgotten(self):
        self.copy()
        self.write(event("agent_removed"))
        self.pass_days(31)
        self.put_back()
        self.refused("1 record is missing", "older ones, which the witness has")


class Comparing(WitnessCase):
    def test_an_old_copy(self):
        self.write(decision())
        self.copy()
        self.write(decision())
        self.put_back()
        self.refused("older than its witness", "After a loss")

    def test_it_says_what_is_missing(self):
        self.write(event("agent_registered"))
        self.copy()
        placed = event("hold_placed", hold_id="hold-1", scope={"agent_id": "a\nb"})
        answered = {**event("soul_answered"), "agent_id": "agent:somebody"}
        long = event("rules_amended", text="a" * 5000)
        cut = event("rules_broken", text="b" * 400)
        why = {"action": "urn:a", "resource": "b", "reason": "It\nlied"}
        breach = {**event("breach_entered"), **why}
        self.write(placed, decision(), answered, long, cut, breach)
        self.put_back()
        error, at = self.refused("older"), write_time(NOW)
        self.assertEqual(
            str(error),
            f"the database is older than its witness in {self.place}: "
            "6 records are missing",
        )
        self.assertEqual(
            error.more,
            [
                "These have to be entered again:",
                f'  {at}  hold_placed  {{"hold_id": "hold-1", '
                f'"scope": {{"agent_id": "a\\nb"}}}}  ({placed["record_id"]})',
                f"  {at}  soul_answered  agent:somebody  ({answered['record_id']})",
                f"  {at}  rules_amended  too long to repeat  ({long['record_id']})",
                f'  {at}  rules_broken  {{"text": "{"b" * 290} …  ({cut["record_id"]})',
                f'  {at}  breach_entered  {{"resource": "b", "action": "urn:a", '
                f'"reason": "It\\nlied"}}  ({breach["record_id"]})',
                "The guide says how to go on, under “After a loss”.",
            ],
        )
        self.assertEqual([line["number"] for line in error.missing], [2, 4, 5, 6, 7])

    def test_nothing_was_taken_away_since(self):
        self.copy()
        self.write(decision())
        self.put_back()
        error = self.refused("1 record is missing", "Nothing in them has to be")
        self.assertEqual(error.missing, [])

    def test_it_has_some_of_them_itself(self):
        """The copy was made while the place was gone. Nobody enters a breach twice."""
        place = self.home / "elsewhere"
        self.place.rename(place)
        self.put(event("breach_entered"), decision())
        self.close()
        shutil.copy(self.path, self.home / "old.db")
        place.rename(self.place)
        self.open()
        self.write(decision())
        self.put_back()
        error = self.refused("up to 3 records are missing", "Nothing in them has to be")
        self.assertEqual(error.missing, [])
        self.copy_of_the_newest()

    def copy_of_the_newest(self):
        """The names in the witness are those of the database that has come farther."""
        self.assertEqual((self.names(), self.head()["number"]), (["breach_entered"], 3))

    def test_it_names_only_twenty(self):
        self.copy()
        self.write(event("breach_entered"))
        self.copy("later.db")
        self.write(*[event("breach_entered") for _ in range(20)])
        for name, more in (("later.db", False), ("old.db", True)):
            self.put_back(name)
            said = self.refused("older").more
            self.assertEqual("  and 1 more in changes.json" in said, more)
            self.assertEqual(len(said), 1 + 20 + more + 1)

    def test_an_old_copy_works_for_a_while_without_its_witness(self):
        """Nobody can go around this that way, however much is recorded then."""
        self.write(event("agent_registered"))
        self.copy()
        self.write(event("agent_removed"))
        self.put_back()
        self.open(declared=False)
        self.put(*[decision() for _ in range(9)])
        self.refused("1 record is missing", "agent_removed")

    def test_the_newest_database_works_for_a_while_without_its_witness(self):
        """What happens meanwhile is named later."""
        self.write(event("agent_registered"))
        self.open(declared=False)
        self.put(decision(), event("agent_removed"))
        self.copy()
        self.assertEqual(self.witness.start, "first")
        self.assertEqual(self.names(), ["agent_registered", "agent_removed"])

    def test_there_never_was_a_witness(self):
        """Then nothing is noted for one."""
        self.close()
        self.path.unlink()
        Store.create(self.path, owner=OWNER, upgrades=UPGRADES)
        self.open(declared=False)
        self.put(event("agent_removed"))
        with self.opened.read() as db:
            self.assertEqual(db.execute("SELECT * FROM unnamed").fetchall(), [])
        calendar = Calendar(self.opened, now=lambda: self.now, sure=lambda: True)
        Unwitnessed(
            self.opened, days=DAYS, clock=self.clock, calendar=calendar
        ).forget()
        self.assertEqual(self.opened.floor("retention"), (0, ""))

    def test_two_copies_went_apart(self):
        """The other one can have recorded less, so the numbers say nothing."""
        self.write(event("agent_registered"))
        self.copy("mine.db")
        self.write(event("agent_removed"))
        self.put_back("mine.db")
        self.open(declared=False)
        self.put(*[decision() for _ in range(5)])
        self.close()
        with closing(self.raw()) as db:
            db.execute("UPDATE witness SET number = 6")
        self.refused("another copy of this database has used", "agent_removed")

    def test_the_witness_of_another_database(self):
        """It can have the same name, if somebody made the program twice."""
        self.close()
        self.place.rename(self.home / "first")
        self.place.mkdir(mode=0o700)
        self.path.unlink()
        Store.create(self.path, owner=OWNER, upgrades=UPGRADES)
        self.open()
        self.close()
        shutil.rmtree(self.place)
        (self.home / "first").rename(self.place)
        self.refused("belongs to another database", "put newest.json and changes.json")

    def test_the_program_was_killed(self):
        """What the witness does not have yet is no reason to stop."""
        self.put(decision(), event("agent_removed"))
        self.open()
        self.assertEqual((self.head()["number"], self.names()), (2, ["agent_removed"]))

    def test_a_copy_from_before_there_was_a_witness(self):
        self.write(event("agent_registered"), event("agent_removed"))
        self.close()
        self.path.unlink()
        Store.create(self.path, owner=OWNER, upgrades=UPGRADES)
        self.open(declared=False)
        self.put(event("agent_registered"))
        error = self.refused(
            "belongs to another database",
            f"compare it with {self.place / 'changes.json'}",
            "and some that the witness never heard of",
        )
        lines = [line.split()[1] for line in error.more if line.startswith("  ")]
        self.assertEqual(lines, ["agent_removed"])

    def test_an_old_copy_from_before_that_went_on(self):
        """Its numbers say nothing then. It hears where to look all the same."""
        self.write(event("agent_registered"), event("agent_removed"))
        self.close()
        self.path.unlink()
        Store.create(self.path, owner=OWNER, upgrades=UPGRADES)
        self.open(declared=False)
        self.put(*[decision() for _ in range(9)])
        error = self.refused("belongs to another database", "compare it with")
        self.assertNotIn("agent_removed", "".join(error.more))

    def test_the_witness_is_gone(self):
        """Somebody could have set it back, too."""
        self.close()
        self.clear()
        self.refused("the witness is gone", "ktp-admin witness renew")
        self.place.rmdir()
        with self.assertRaisesRegex(FileRefused, str(self.place)):
            self.open()

    def test_other_users_can_open_it(self):
        self.close()
        self.place.chmod(0o750)
        with self.assertRaisesRegex(FileRefused, "other users have access"):
            self.open()


class BothFiles(WitnessCase):
    """Each of them says whether the other one is right."""

    def test_the_names_are_gone(self):
        self.write(event("agent_removed"))
        (self.place / "changes.json").unlink()
        self.steady += 10
        with self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.assertRegex(self.witness.warnings()[0], "somebody has deleted it")
        self.refused("changes.json: somebody has deleted this file")

    def test_the_names_are_ahead(self):
        """The computer was set back after another run had written only the first file."""
        self.copy()
        self.put(event("agent_removed"))
        with self.failing(name="newest.json"), self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.put_back()
        self.refused("1 record is missing", "agent_removed")
        # Also if the first start had not been noted when the copy was made.
        self.close()
        with closing(self.raw()) as db:
            db.execute("UPDATE witness SET state = 'new'")
        (self.place / "newest.json").unlink()
        self.refused("1 record is missing", "agent_removed")

    def test_somebody_else_writes_the_names(self):
        """It was about to write both files, and this program is faster."""
        self.write(event("agent_registered"))
        (line,) = self.lines()
        more = {**line, "number": 2}
        self.rewrite("changes.json", named=2, last=2, changes=[line, more])
        self.steady += 10
        with self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.assertRegex(self.witness.problem(), "another copy")
        self.write(event("agent_removed"))
        self.assertEqual([line["number"] for line in self.lines()], [1, 2])

    def test_the_names_of_another_database_while_this_one_runs(self):
        """They can say the same of themselves, also if the first file is not there."""
        for more in ((), ("newest.json",)):
            with self.subTest(gone=more):
                self.write(event("agent_registered"))
                self.rewrite("changes.json", id="0" * 32)
                for name in more:
                    (self.place / name).unlink()
                self.steady += 10
                with self.assertLogs(LOG, "ERROR"):
                    self.witness.write()
                self.assertRegex(self.witness.problem(), "another")
                self.assertEqual(self.read("changes.json")["id"], "0" * 32)
                self.close()
                self.clear()
                Witness.renew(self.path)
                self.open()

    def test_somebody_else_writes_them_between_the_look_and_the_start(self):
        self.write(event("agent_registered"))
        self.close()
        store = Store(self.path, owner=OWNER, upgrades=UPGRADES)
        self.addCleanup(store.close)
        late = self.witness_of(store)
        self.rewrite("changes.json", named=2, last=2)
        with self.assertRaisesRegex(WitnessRefused, "another"):
            late.take()
        self.assertEqual(self.read("changes.json")["named"], 2)

    def test_somebody_writes_right_before(self):
        """The files are looked at again before each of them is replaced."""
        for name in ("changes.json", "newest.json"):
            with self.subTest(name=name):
                self.write(event("agent_registered"))
                before = {each: self.read(each) for each in ("changes.json", name)}
                encode, seen = witnesses.canonical_json, []

                def other(value, name=name, encode=encode, seen=seen):
                    """Come between, while this program makes the text of a file."""
                    wanted = "last" if name == "changes.json" else "number"
                    if type(value) is dict and "format" in value and wanted in value:
                        if not seen:
                            seen.append(1)
                            self.rewrite("newest.json", run="0" * 32)
                    return encode(value)

                self.put(event("agent_removed"))
                with patch.object(witnesses, "canonical_json", other):
                    with self.assertLogs(LOG, "ERROR"):
                        self.witness.write()
                self.assertEqual(seen, [1])
                self.assertRegex(self.witness.problem(), "another copy")
                self.assertEqual(self.head()["run"], "0" * 32)
                if name == "changes.json":
                    self.assertEqual(self.read(name), before[name])
                self.close()
                self.clear()
                Witness.renew(self.path)
                self.open()

    def test_the_names_are_older(self):
        old = (self.place / "changes.json").read_bytes()
        self.write(event("agent_removed"))
        write_private(self.place / "changes.json", old, replace=True)
        self.refused("changes.json: this file is older")

    def test_the_names_of_another_database(self):
        """Somebody has put only one of the files away."""
        self.write(event("agent_removed"))
        self.rewrite("changes.json", id="0" * 32)
        self.refused("from another database")
        (self.place / "newest.json").unlink()
        self.refused("belongs to another database")
        self.close()
        self.path.unlink()
        Store.create(self.path, owner=OWNER, upgrades=UPGRADES)
        self.refused("belongs to another database")

    def test_a_witness_from_before_there_were_floors(self):
        """The version before this one wrote it. It is not damaged."""
        self.write(event("agent_removed"))
        self.close()
        self.rewrite("newest.json", floors=MISSING)
        self.open()
        self.assertIsNone(self.witness.problem())
        self.write(event("agent_removed"))
        self.assertIn("floors", self.head())

    def test_files_that_nobody_can_read(self):
        self.write(event("agent_removed"))
        self.close()
        (line,) = self.lines()
        both = (
            *({"format": "ktp-witness-v2"}, {"id": "another"}, {"id": 5}),
            *({"owner": "oracle:zone:test:oracle-2"}, {"named": "1"}, {"named": True}),
            {"named": -1},
        )
        for name, more in (
            (
                "newest.json",
                (
                    *({"number": "1"}, {"number": False}, {"number": None}),
                    *({"number": -5}, {"run": None}, {"run": "me"}, {"run": MISSING}),
                    *({"floors": None}, {"floors": []}),
                    *({"floors": {"clock": 1}}, {"floors": {"clock": ["1", ""]}}),
                    *({"floors": {"clock": [1]}}, {"floors": {"clock": [1, None]}}),
                ),
            ),
            (
                "changes.json",
                (
                    *({"last": "1"}, {"changes": {}}, {"changes": [1]}),
                    *({"last": 0}, {"last": -1}, {"dropped": None}, {"dropped": -1}),
                    {"changes": [line, line]},
                    {"changes": [{**line, "number": 0}]},
                    {"changes": [{**line, "number": 10**6}]},
                    {"changes": [{**line, "reason": 1}]},
                    {"changes": [{**line, "at": "yesterday"}]},
                    {"changes": [{**line, "number": True}]},
                    {"changes": [{**line, "content": "x"}]},
                    {"changes": [{**line, "agent_id": 1}]},
                    {"changes": [{k: v for k, v in line.items() if k != "event"}]},
                ),
            ),
        ):
            good = (self.place / name).read_bytes()
            for changes in (*both, *more):
                self.rewrite(name, **changes)
                with self.subTest(name=name, changes=changes):
                    self.refused("cannot be read|is damaged")
                write_private(self.place / name, good, replace=True)
            for raw in (b"", b"[]", good[:-5], b'{"a":' * 5000):
                write_private(self.place / name, raw, replace=True)
                with self.subTest(name=name, raw=raw[:20]):
                    self.refused("cannot be read")
                write_private(self.place / name, good, replace=True)
        self.open()

    def test_the_power_failed_between_the_two_files(self):
        """The names come first. So they can be ahead, but never the number alone."""
        self.copy()
        self.put(event("breach_entered"))
        with self.failing(name="newest.json"), self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.assertEqual((self.head()["number"], len(self.lines())), (0, 1))
        # The database is as far, so nothing is wrong. The name comes once.
        self.open()
        self.assertEqual((self.head()["number"], len(self.lines())), (1, 1))
        self.assertEqual(self.head()["named"], 1)
        self.put_back()
        self.refused("1 record is missing")

    def test_the_power_failed_after_the_number_was_noted(self):
        """Then only the database knows it."""
        self.put(event("breach_entered"))
        with self.failing(), self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.assertEqual((self.head()["number"], self.lines()), (0, []))
        self.open()
        self.assertEqual((self.head()["number"], len(self.lines())), (1, 1))

    def test_two_starts_were_interrupted(self):
        """The files name the first one, and the second one was about to follow."""
        full, write = sqlite3.OperationalError("killed"), Store.write
        self.put(event("breach_entered"))
        for number in (3, 1):
            with patch.object(Store, "write", autospec=True) as broken:
                broken.side_effect = self.fail_after(number, write, full)
                with self.assertRaises(sqlite3.Error):
                    self.open()
        self.open()
        self.assertEqual(self.witness.start, "first")

    def test_a_place_that_nobody_can_search(self):
        """The files are there. Whoever renews now would lose what they say."""
        self.close()
        self.place.chmod(0)
        self.addCleanup(self.place.chmod, 0o700)
        with self.assertRaises((FileRefused, OSError)) as caught:
            self.open()
        self.assertIn("Permission denied", str(caught.exception))
        self.assertNotIsInstance(caught.exception, WitnessRefused)

    def test_the_program_was_killed_after_the_files_were_written(self):
        """The database could not note who wrote them. It knows who was about to."""
        self.put(event("breach_entered"))
        full, write = sqlite3.OperationalError("killed"), Store.write
        with patch.object(Store, "write", autospec=True) as broken:
            # Who is about to, the number, the date, and then who it was.
            broken.side_effect = self.fail_after(3, write, full)
            with self.assertRaises(sqlite3.Error):
                self.open()
        self.assertEqual(self.head()["number"], 1)
        self.open()
        self.assertEqual(self.names(), ["breach_entered"])

    @staticmethod
    def fail_after(count, write, error):
        calls = []

        def broken(store, **more):
            calls.append(1)
            if len(calls) > count:
                raise error
            return write(store, **more)

        return broken

    def test_the_first_start_with_a_clock_that_nobody_trusts(self):
        """Both files are there, and nothing in them has to be deleted now."""
        self.close()
        self.clear()
        self.path.unlink()
        Store.create(self.path, owner=OWNER, upgrades=UPGRADES)
        self.clock.distrust()
        for _ in range(2):
            self.open()
            self.assertEqual(self.lines(), [])

    def test_the_first_start_was_interrupted(self):
        """Any of the files can be there, and the database does not know it yet."""
        for names in ((), ("newest.json",), ("newest.json", "changes.json")):
            self.close()
            self.path.unlink()
            for name in ("newest.json", "changes.json"):
                (self.place / name).unlink()
            Store.create(self.path, owner=OWNER, upgrades=UPGRADES)
            with self.subTest(names=names):
                for name in names[-1:]:
                    with self.failing(name=name), self.assertRaises(OSError):
                        self.open()
                if not names:
                    full = sqlite3.OperationalError("full")
                    with patch.object(Witness, "_update", side_effect=full):
                        with self.assertRaises(sqlite3.Error):
                            self.open()
                self.open()
                self.assertEqual(self.witness.start, "first")
                self.assertEqual((self.head()["number"], self.lines()), (0, []))


class Failing(WitnessCase):
    def lose(self):
        self.place.rename(self.home / "elsewhere")

    def find(self):
        (self.home / "elsewhere").rename(self.place)

    def test_the_place_is_gone_for_a_while(self):
        self.assertEqual((self.witness.warnings(), self.witness.problem()), ([], None))
        self.lose()
        self.put(event("breach_entered"))
        with self.assertLogs(LOG, "ERROR") as logged:
            self.witness.write()
            self.witness.write()
        self.assertEqual(len(logged.output), 1)
        self.assertRegex(self.witness.warnings()[0], "the witness was not written")
        self.assertIsNone(self.witness.problem())
        self.steady += HOUR
        self.witness.write()
        self.assertIsNone(self.witness.problem())
        self.steady += 1
        self.assertRegex(self.witness.problem(), "for an hour")
        self.find()
        self.witness.write()
        self.assertEqual((self.witness.warnings(), self.witness.problem()), ([], None))
        self.assertEqual(self.names(), ["breach_entered"])

    def test_a_disk_that_can_only_be_read(self):
        """Nothing new happens, and it is noticed all the same."""
        with self.failing(OSError(30, "Read-only file system")):
            with self.assertLogs(LOG, "ERROR"):
                for _ in range(6):
                    self.steady += 10
                    self.witness.write()
        self.assertRegex(self.witness.warnings()[0], "Read-only")

    def test_the_database_is_set_back_while_the_program_runs(self):
        """Somebody puts an old copy of this same run there, with its own number."""
        self.write(event("agent_registered"))
        self.write(event("agent_removed"), decision())
        newest = self.head()
        for change in (
            "UPDATE sqlite_sequence SET seq = 1 WHERE name = 'outbox'",
            "UPDATE witness SET number = 1",
            "UPDATE witness SET run = 'another', next = NULL",
            "DELETE FROM witness",
        ):
            (self.home / "other.db").unlink(missing_ok=True)
            with closing(sqlite3.connect(self.home / "other.db")) as new:
                with self.opened.read() as db:
                    db.backup(new)
                new.execute(change)
                new.commit()

            @contextmanager
            def read():
                with closing(sqlite3.connect(self.home / "other.db")) as db:
                    yield db

            state = dict(vars(self.witness))
            with self.subTest(change=change), patch.object(self.opened, "read", read):
                with self.assertLogs(LOG, "ERROR"):
                    self.witness.write()
                self.assertRegex(self.witness.problem(), "database was set back")
                self.assertEqual(self.head(), newest)
            vars(self.witness).update(state)
        self.assertIsNone(self.witness.problem())

    def test_it_is_set_back_at_the_last_moment(self):
        """The number only counts if the database still has the one from before."""
        newest = self.head()
        self.put(decision())
        look = Witness._is_ours

        def then(witness):
            found = look(witness)
            with closing(self.raw()) as db:
                db.execute("UPDATE witness SET number = 7")
            return found

        with patch.object(Witness, "_is_ours", then), self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.assertRegex(self.witness.problem(), "database was set back")
        self.assertEqual(self.head(), newest)

    def test_the_place_is_gone_and_nothing_happens(self):
        """That is noticed as well."""
        self.lose()
        self.steady += 9
        self.witness.write()
        self.assertEqual(self.witness.warnings(), [])
        self.steady += 1
        with self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.assertRegex(self.witness.warnings()[0], "No such file")

    def test_the_disk_does_not_work(self):
        self.put(decision())
        with self.failing(), self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.assertEqual(
            self.witness.warnings(),
            ["the witness was not written: Input/output error"],
        )

    def test_old_names_cannot_be_deleted(self):
        """The warning stays as long as that is so."""
        self.steady += 86_400
        with self.failing(name="changes.json"), self.assertLogs(LOG, "ERROR"):
            for _ in range(3):
                self.witness.write()
                self.assertEqual(len(self.witness.warnings()), 1)
                self.steady += 1

    def test_the_disk_does_not_answer(self):
        """A program that waits for ever has no error."""
        self.steady += 60
        self.assertEqual(self.witness.warnings(), [])
        self.steady += 1
        self.assertRegex(self.witness.warnings()[0], "for a minute")
        self.steady += 2 * HOUR
        self.assertRegex(self.witness.problem(), "for an hour")

    def test_another_copy_runs_at_the_same_time(self):
        """The first one ends, also if both have come equally far."""
        self.copy()
        self.close()
        other = Store(self.home / "old.db", owner=OWNER, upgrades=UPGRADES)
        self.addCleanup(other.close)
        self.open()
        mine = (self.place / "newest.json").read_bytes()
        with patch.object(Witness, "_check"):
            second = self.witness_of(other)
        self.assertRegex(second.problem(), "not in use yet")
        self.assertIsNone(second.shown()["number"])
        # That one could not serve, and does nothing.
        second.write()
        self.steady += 10
        self.witness.write()
        self.assertIsNone(self.witness.problem())
        second.take()
        self.assertIsNone(second.problem())
        self.steady += 10
        with self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.assertRegex(self.witness.problem(), "another copy")
        second.write()
        self.assertIsNone(second.problem())
        # Nothing makes that good again.
        write_private(self.place / "newest.json", mine, replace=True)
        self.write(event("agent_removed"))
        self.assertRegex(self.witness.problem(), "another copy")
        self.assertEqual((self.place / "newest.json").read_bytes(), mine)
        self.assertEqual(self.lines(), [])

    def test_another_one_was_faster(self):
        self.close()
        store = Store(self.path, owner=OWNER, upgrades=UPGRADES)
        self.addCleanup(store.close)
        late = self.witness_of(store)
        self.rewrite("newest.json", run="0" * 32)
        with self.assertRaisesRegex(WitnessRefused, "another program uses"):
            late.take()

    def test_the_computer_is_set_back_with_its_memory(self):
        """A virtual machine goes on as if nothing had happened since."""
        self.write(event("agent_registered"))
        before = {k: v for k, v in vars(self.witness).items()}
        with self.opened.read() as db:
            noted = db.execute("SELECT number FROM witness").fetchone()
        self.write(event("agent_removed"), decision(), decision())
        newest = self.head()
        vars(self.witness).update(before)
        with self.opened.write() as db:
            db.execute("UPDATE witness SET number = ?", noted)
            db.execute("UPDATE sqlite_sequence SET seq = 1 WHERE name = 'outbox'")
        self.put(decision())
        with self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.assertRegex(self.witness.problem(), "was set back")
        self.assertEqual(self.head(), newest)
        # Also if it goes on for a while and then starts again.
        self.write(*[decision() for _ in range(9)])
        self.refused("3 records are missing", "agent_removed")

    def test_the_database_failed_after_the_witness_was_written(self):
        """What is there now is from this program, and from no other one."""
        self.put(event("agent_removed"))
        full = sqlite3.OperationalError("disk is full")
        broken = BothFiles.fail_after(1, Store.write, full)
        with patch.object(Store, "write", broken), self.assertLogs(LOG, "ERROR"):
            self.witness.write()
        self.assertEqual(self.head()["number"], 1)
        self.assertRegex(self.witness.warnings()[0], "is full")
        self.write(decision())
        self.assertEqual((self.witness.warnings(), self.witness.problem()), ([], None))
        self.assertEqual((self.head()["number"], len(self.lines())), (2, 1))


class Renewing(WitnessCase):
    def test_after_the_second_disk_was_lost(self):
        self.write(event("agent_removed"))
        before = self.head()
        self.close()
        self.clear()
        Witness.renew(self.path)
        self.open()
        self.assertEqual(self.witness.start, "renewed")
        self.assertNotEqual(self.head()["id"], before["id"])
        self.assertEqual(self.head()["number"], 1)
        self.witness.announced()
        self.open()
        self.assertEqual(self.witness.start, "same")

    def test_the_old_one_is_still_there(self):
        """To renew it is no way to use an old copy without looking."""
        self.close()
        Witness.renew(self.path)
        self.refused("belongs to another database")

    def test_there_was_none(self):
        self.close()
        for upgrades in (UPGRADES, UPGRADES[:1]):
            self.path.unlink()
            Store.create(self.path, owner=OWNER, upgrades=upgrades)
            with self.subTest(upgrades=len(upgrades)):
                with self.assertRaisesRegex(StoreRefused, "has no witness"):
                    Witness.renew(self.path)


if __name__ == "__main__":
    unittest.main()
