"""Two Oracles and the enforcement point, without a network: what one of them has called
done is there afterwards, whatever gets lost on the way."""

import json
import random
import tempfile
import unittest
from contextlib import suppress
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_service.server.common import leading
from kinetic_trust_service.server.common.client import CallFailed
from kinetic_trust_service.server.common.leading import Leading, Side
from kinetic_trust_service.server.common.mirror import (
    MIRROR_TABLES,
    UP_TO_DATE,
    Following,
    leave,
    unpack,
)
from kinetic_trust_service.server.common.outbox import OUTBOX_TABLES
from kinetic_trust_service.server.common.records import pack_record
from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.store import NotShared, Store
from kinetic_trust_service.server.enforcement.charge import CHARGE_TABLES, Charge

OWN = frozenset({"owner", "floors", "receipts"})
UPGRADES = (
    OUTBOX_TABLES,
    (
        "CREATE TABLE notes (number INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT UNIQUE)",
    ),
    MIRROR_TABLES,
)
ONE, TWO = "oracle:zone:test:one", "oracle:zone:test:two"
OPERATOR = "operator:zone:test:operator-1"
PEP = (OUTBOX_TABLES, CHARGE_TABLES)


class Crash(BaseException):
    """The program ends in the middle of something."""


class Node:
    """One Oracle, with nothing but notes. ``role`` is None while it does not run."""

    def __init__(self, zone, name):
        self.zone, self.name = zone, name
        self.path = zone.home / f"{name[-3:]}.db"
        Store.create(self.path, owner=name, upgrades=UPGRADES)
        self.store = self.role = None
        self.well = True

    def start(self, reply=None):
        self.end()
        self.store = Store(self.path, owner=self.name, upgrades=UPGRADES)
        other = self.zone.other(self)
        shared = {
            "referee": lambda question: self.zone.pass_on(
                self, lambda: self.zone.hear(self.name, question)
            ),
            "name": self.name,
            "well": lambda: self.well,
            "steady": lambda: self.zone.steady,
        }
        if reply is None:
            filled = bool(self.notes())
            self.role = Side(self.store, OWN, filled=lambda: filled, **shared)
        else:
            self.role = Leading(
                *(self.store, OWN),
                standby=other and Standby(self, other),
                note=lambda *_: None,
                reply=reply,
                **shared,
            )

    def end(self):
        if self.store is not None:
            self.store.close()
        self.store = self.role = None

    def turn(self):
        """Do what the program does again and again."""
        if self.role is None:
            self.start()
        elif isinstance(self.role, Side):
            if (reply := self.role.turn()) is not None:
                self.start(reply)
        else:
            self.role.turn()
            if self.role.lost:
                self.start()

    def is_free(self):
        """Tell whether a change of another thread could happen now."""
        return isinstance(self.role, Leading) and not self.store._lock.locked()

    def write(self, text, **more):
        with self.store.write(**more) as db:
            db.execute("INSERT INTO notes (text) VALUES (?)", (text,))

    def notes(self):
        with Store.look(self.path) as db:
            return {text for (text,) in db.execute("SELECT text FROM notes")}

    def dump(self):
        with Store.look(self.path) as db:
            query = "SELECT * FROM notes ORDER BY number"
            sequence = "SELECT seq FROM sqlite_sequence WHERE name = 'notes'"
            return [db.execute(each).fetchall() for each in (query, sequence)]


class Standby:
    """What the Oracle in charge asks the other one."""

    def __init__(self, node, other):
        self.name = other.name
        self._node, self._other = node, other

    def _ask(self, name, *arguments, **more):
        def do():
            role = self._other.role
            if not isinstance(role, Side):
                raise CallFailed("it does not run")
            return getattr(role.following, name)(*arguments, **more)

        zone = self._node.zone
        zone.calls.append(name)
        return zone.pass_on(self._node, do)

    def state(self):
        return self._ask("state")

    def take(self, change):
        return self._ask("take", json.loads(json.dumps(change)))

    def fill(self, part, text):
        return self._ask("fill", part, text)

    def filled(self, **about):
        return self._ask("filled", **about)


class ZoneCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.steady, self.calls = 0, []
        self.log = self.enterContext(patch.object(leading, "_LOG"))
        Store.create(self.home / "pep.db", owner="pep", upgrades=PEP)
        self.pep = None
        self.declared = (ONE, TWO)
        self.open_pep()
        self.addCleanup(lambda: self.pep.close())
        self.nodes = {name: Node(self, name) for name in self.declared}
        self.one, self.two = self.nodes.values()
        for node in self.nodes.values():
            self.addCleanup(node.end)

    def other(self, node):
        return next((self.nodes[n] for n in self.declared if n != node.name), None)

    def open_pep(self):
        if self.pep is not None:
            self.pep.close()
        self.pep = Store(self.home / "pep.db", owner="pep", upgrades=PEP)
        self.charge = Charge(
            self.pep,
            declared=self.declared,
            put=lambda db, record: pack_record(record),
            now=lambda: 1_800_000_000_000,
            stop=lambda: None,
            steady=lambda: self.steady,
        )

    def hear(self, name, question):
        return self.charge.ask(name, **question)

    def pass_on(self, node, call):
        """Do what goes over the network."""
        return call()

    def turn(self, *nodes, seconds=1):
        self.steady += seconds
        for node in nodes or self.nodes.values():
            node.turn()

    def begin(self):
        """Go on until one of them is in charge and the other one is complete."""
        for _ in range(8):
            self.turn()
        self.assertEqual(self.charge.leader(), ONE)
        self.assertComplete()

    @staticmethod
    def fail_after(end):
        """Let the disk be full just when everything else is done."""

        def fail(db, *, wait):
            end(db, wait=wait)
            raise OSError("full")

        return fail

    def assertComplete(self, name=TWO):
        self.assertEqual(self.charge.shown()["complete"], name)

    def assertSame(self):
        self.assertEqual(self.one.dump(), self.two.dump())


class Together(ZoneCase):
    def test_both_have_a_change_before_it_counts(self):
        self.begin()
        seen = []

        def look(node, call):
            found = call()
            seen.append((self.one.notes(), self.two.notes()))
            return found

        with patch.object(self, "pass_on", look):
            self.one.write("a")
            self.one.write("b", wait=False)
        self.assertEqual(seen, [(set(), {"a"}), ({"a"}, {"a", "b"})])
        # Nobody keeps what both have.
        self.assertFalse(self.one.role._queue)
        self.assertSame()

    def test_what_belongs_to_one_goes_nowhere(self):
        self.begin()
        self.calls.clear()
        self.one.store.raise_floor("clock", 5)
        self.assertEqual(self.calls, [])

    def test_what_was_there_before(self):
        """A zone declares a standby later."""
        with Store.alone(self.one.path) as db:
            for number in range(50):
                db.execute("INSERT INTO notes (text) VALUES (?)", (f"n{number}",))
        self.begin()
        self.assertSame()

    def test_a_change_that_fails(self):
        self.begin()
        with self.assertRaises(ZeroDivisionError):
            with self.one.store.write() as db:
                db.execute("INSERT INTO notes (number, text) VALUES (9, 'a')")
                raise ZeroDivisionError
        following = self.two.role.following
        with patch.object(following, "take", wraps=following.take) as take:
            self.one.write("b")
        (change,) = take.call_args.args
        self.assertEqual(
            unpack(change["changes"]),
            [["notes", [1], [1, "b"]], ["sqlite_sequence", ["notes"], ["notes", 1]]],
        )
        self.assertEqual(self.two.notes(), {"b"})
        self.assertSame()
        self.assertComplete()

    def test_the_standby_is_away(self):
        """The enforcement point knows that before the change counts."""
        self.begin()
        self.two.end()
        known = []
        hear = self.hear

        def look(name, question):
            found = hear(name, question)
            known.append((question["wish"], found["complete"], self.one.notes()))
            return found

        with patch.object(self, "hear", look):
            self.one.write("a")
            self.one.write("b")
        self.assertEqual(known, [("alone", None, set())])
        self.assertEqual(self.one.notes(), {"a", "b"})
        # It comes back, and gets only what it misses.
        self.calls.clear()
        for _ in range(3):
            self.turn()
        self.assertComplete()
        self.assertSame()
        self.assertNotIn("fill", self.calls)

    def test_a_change_that_fails_while_the_standby_is_away(self):
        """It never happened, so the standby never hears of it."""
        self.begin()
        self.two.end()
        self.one.write("a")
        follower = self.one.store._follower
        with patch.object(follower, "end", self.fail_after(follower.end)):
            with self.assertRaises(OSError):
                self.one.write("b")
        self.one.write("c")
        self.calls.clear()
        for _ in range(3):
            self.turn()
        self.assertNotIn("fill", self.calls)
        self.assertEqual(self.two.notes(), {"a", "c"})
        self.assertComplete()

    def test_how_much_they_say(self):
        """The standby hears of each change once, and nothing more until it is time."""
        for _ in range(3):
            self.turn()
        wishes = []
        hear = self.hear

        def listen(name, question):
            wishes.append((name, question["wish"]))
            return hear(name, question)

        with patch.object(self, "hear", listen):
            self.turn(self.one)
            self.assertComplete()
            self.assertEqual(
                [wish for _, wish in wishes], ["look", "alone", "together"]
            )
            self.calls.clear()
            wishes.clear()
            for _ in range(9):
                self.turn(self.one)
            self.assertEqual((self.calls, wishes), ([], []))
            self.turn(self.one)
        self.assertEqual((self.calls, wishes), (["state"], [(ONE, "look")]))
        self.assertComplete()

    def test_what_is_written_down(self):
        self.begin()
        self.log.reset_mock()
        self.two.end()
        self.one.write("a")
        self.one.write("b")
        self.log.warning.assert_called_once()
        self.assertEqual(self.log.warning.call_args.args[1], "two")
        with patch.object(self, "hear", side_effect=CallFailed("away")):
            self.turn(self.one, seconds=10)
        self.assertIn("away", self.log.warning.call_args.args)

    def test_nobody_answers(self):
        """Then nothing can be done, and nobody is told that it was."""
        self.begin()
        self.two.end()
        with patch.object(self, "hear", side_effect=CallFailed("away")):
            with self.assertRaises(NotShared):
                self.one.write("a")
        self.assertEqual(self.one.notes(), set())
        self.two.start()
        self.one.write("b")
        self.assertSame()
        self.assertComplete()

    def test_the_enforcement_point_says_why_not(self):
        """The operator reads that, and not only the code of the error."""
        why = Refusal(503, "UNAVAILABLE", "The clock is not sure")
        self.one.start()
        with patch.object(self, "hear", side_effect=why):
            self.one.turn()
        self.assertEqual(
            self.one.role.problem(),
            "nobody says who is in charge: The clock is not sure",
        )

    def test_the_time_counts_from_before_the_question(self):
        """The enforcement point can have heard it long before its answer is here."""
        self.begin()

        def slow(node, call):
            self.steady += 4
            found = call()
            self.steady += 4
            return found

        self.steady += 10
        with patch.object(self, "pass_on", slow):
            self.one.role._ask("look")
        self.steady += 25 - 8
        self.assertIsNone(self.one.role.problem())
        self.steady += 1
        self.assertRegex(self.one.role.problem(), "not confirmed for 25 seconds")

    def test_nobody_waits_long_if_all_are_away(self):
        """One change waits for the others until that is sure. Those after it do not, or
        a program with many of them could not end."""
        self.begin()

        def never(node, call):
            self.steady += 2
            raise CallFailed("no answer in time")

        with patch.object(self, "pass_on", never):
            began = self.steady
            for _ in range(50):
                with self.assertRaises(NotShared):
                    self.one.write("a")
            self.assertEqual(self.steady - began, 4)
            self.steady += 1
            with self.assertRaises(NotShared):
                self.one.write("a")
            self.assertEqual(self.steady - began, 9)
        self.steady += 1
        self.one.write("a")
        self.assertComplete()
        self.assertSame()

    def test_a_dead_standby_in_a_quiet_zone(self):
        """No change shows that it is away. So somebody has to look."""
        self.begin()
        self.two.end()
        self.turn(self.one, seconds=10)
        self.assertComplete()
        (text,) = self.one.role.warnings()
        self.assertEqual(
            text, "nobody knows whether two could take over now: it does not run"
        )
        self.two.start()
        self.turn(self.one, seconds=10)
        self.assertEqual(self.one.role.warnings(), [])

    def test_a_standby_that_was_dead_has_everything_again(self):
        self.begin()
        self.two.end()
        self.turn(self.one, seconds=10)
        self.one.write("a")
        self.assertIsNone(self.charge.shown()["complete"])
        self.two.start()
        self.turn(self.two)
        # It has just given it everything, so nobody has to look again for that.
        self.turn(self.one)
        self.assertComplete()
        self.assertEqual(self.one.role.warnings(), [])

    def test_a_standby_that_is_too_slow(self):
        """The enforcement point does not use facts that come too late. So each action
        would be refused, only because of the standby."""
        self.begin()

        def slow(node, call):
            if self.calls[-1:] == ["take"]:
                self.steady += 0.06
            return call()

        with patch.object(self, "pass_on", slow):
            for number in range(2):
                self.one.write(f"a{number}")
            # Once in a while that is nothing.
            with patch.object(self, "pass_on", lambda node, call: call()):
                self.one.write("b")
            for number in range(3):
                self.assertComplete()
                self.one.write(f"c{number}")
            self.one.write("d")
            self.assertComplete(None)
            (text,) = self.one.role.warnings()
            self.assertRegex(text, "two misses changes.*too slow.* 60 milliseconds")
            for number in range(100):
                self.one.write(f"e{number}")
                self.turn()
        self.assertComplete(None)
        # Later it gets another chance.
        self.turn(self.one, seconds=300)
        self.assertComplete()
        self.assertSame()
        for number in range(3):
            self.one.write(f"f{number}")
        self.assertComplete()

    def test_only_the_enforcement_point_is_away(self):
        self.begin()
        with patch.object(self, "hear", side_effect=CallFailed("away")):
            self.one.write("a")
            self.assertIsNone(self.one.role.problem())
            self.steady = self.one.role._confirmed + 25
            self.assertIsNone(self.one.role.problem())
            self.steady += 1
            self.assertRegex(self.one.role.problem(), "not confirmed for 25 seconds")
        self.assertSame()
        self.turn(self.one)
        self.assertIsNone(self.one.role.problem())

    def test_a_standby_that_is_away_for_long(self):
        """What it misses is kept only up to a limit. After that it gets everything."""
        self.begin()
        self.two.end()
        with patch.object(leading, "_MOST_WAITING", 1000):
            for number in range(30):
                self.one.write(f"n{number}")
            self.assertLess(self.one.role._size, 1200)
        self.calls.clear()
        for _ in range(3):
            self.turn()
        self.assertIn("fill", self.calls)
        self.assertComplete()
        self.assertSame()

    def test_one_change_that_is_too_large(self):
        """It is not kept, and nothing before it is, while the standby catches up."""
        self.begin()
        self.two.end()
        self.one.write("a")
        self.two.turn()

        def write_more(node, call):
            found = call()
            if self.calls[-1:] == ["take"] and "x" * 2000 not in self.one.notes():
                self.one.write("x" * 2000)
            return found

        self.calls.clear()
        with (
            patch.object(leading, "_MOST_WAITING", 1000),
            patch.object(leading, "_LAST", 0),
        ):
            with patch.object(self, "pass_on", write_more):
                self.turn(self.one)
            self.assertComplete(None)
            self.assertRegex(self.one.role.warnings()[0], "is not kept any more")
            self.turn(self.one)
        self.assertComplete()
        self.assertSame()

    def test_a_change_that_no_message_can_hold(self):
        """The standby gets everything in parts instead, and nobody tries it before."""
        self.begin()
        self.calls.clear()
        with patch.object(leading, "_LARGEST", 1000):
            self.one.write("x" * 2000)
            self.assertEqual(self.calls, [])
            self.assertComplete(None)
            self.assertRegex(self.one.role.warnings()[0], "too large for one message")
            self.one.write("a")
            self.turn(self.one)
        self.assertIn("fill", self.calls)
        self.assertNotIn("take", self.calls)
        self.assertComplete()
        self.assertSame()

    def test_changes_before_one_that_no_message_can_hold(self):
        """They help nobody, because the next one is missing."""
        self.begin()
        self.two.end()
        with patch.object(leading, "_LARGEST", 1000):
            for text in ("a", "x" * 2000, "b"):
                self.one.write(text)
            self.two.turn()
            self.calls.clear()
            self.turn(self.one)
        self.assertNotIn("take", self.calls)
        self.assertComplete()
        self.assertSame()

    def test_everything_that_waits_goes_while_it_is_sent(self):
        self.begin()
        self.two.end()
        self.one.write("a")
        self.two.turn()

        def write_more(node, call):
            found = call()
            if self.calls[-1:] == ["take"] and "b" not in self.one.notes():
                self.one.write("x" * 2000)
                self.one.write("b")
            return found

        self.calls.clear()
        with (
            patch.object(leading, "_MOST_WAITING", 1000),
            patch.object(leading, "_LAST", 0),
        ):
            with patch.object(self, "pass_on", write_more):
                self.turn(self.one)
            self.assertComplete(None)
            self.turn(self.one)
        self.assertComplete()
        self.assertSame()

    def test_the_oldest_change_goes_while_it_is_sent(self):
        """The standby has it by then. So nothing is missing, and the next one follows."""
        self.begin()
        self.two.end()
        for name in "abc":
            self.one.write(name * 300)
        # This one shows that the last one counts.
        self.one.store.raise_floor("clock", 4)
        self.two.turn()
        self.calls.clear()

        def write_more(node, call):
            found = call()
            if self.calls == ["state", "take"] and "d" not in self.one.notes():
                self.one.write("d")
                self.one.store.raise_floor("clock", 5)
            return found

        size = self.one.role._size
        with (
            patch.object(leading, "_MOST_WAITING", size + 100),
            patch.object(leading, "_LAST", 0),
            patch.object(self, "pass_on", write_more),
        ):
            self.turn(self.one)
        self.assertEqual(self.calls, ["state", *["take"] * 4])
        self.assertComplete()
        self.assertSame()

    def test_a_zone_without_anything(self):
        """Something is left of another time, and nothing takes its place."""
        for _ in range(3):
            self.turn()
        self.two.role.following.fill(0, "[]")
        self.two.role.following.fill(1, "[]")
        self.turn()
        self.assertComplete()

    def test_changes_while_the_standby_gets_everything(self):
        self.one.start()
        self.turn(self.one, self.two)
        for number in range(40):
            self.one.write(f"n{number}")
        writing = iter(range(1000))

        def write_more(node, call):
            found = call()
            if self.calls[-1:] in (["fill"], ["take"]) and self.one.is_free():
                if (number := next(writing)) < 60:
                    self.one.write(f"m{number}")
            return found

        with (
            patch.object(self, "pass_on", write_more),
            patch.object(leading, "_PART", 9),
        ):
            for _ in range(8):
                self.turn()
        self.assertGreater(next(writing), 40)
        self.assertComplete()
        self.assertSame()

    def longest_silence(self, work):
        """Return how long the enforcement point hears nothing if everything is slow."""
        silent = []

        def slow(node, call):
            self.steady += 2
            silent.append(self.charge.shown()["silent_seconds"])
            return call()

        with patch.object(self, "pass_on", slow):
            work()
        return max(silent)

    def test_the_last_changes_need_too_long(self):
        """Nobody can store anything meanwhile, and nothing is reported."""
        self.begin()
        self.two.end()
        for number in range(leading._LAST):
            self.one.write(f"n{number}")
        self.two.turn()
        busy = []

        def slow(node, call):
            began = self.steady
            self.steady += 1.9
            if self.one.store._lock.locked():
                busy.append(self.steady - began)
            return call()

        with patch.object(self, "pass_on", slow):
            self.turn(self.one)
        self.assertLess(sum(busy), 6)
        self.assertComplete(None)
        self.assertRegex(self.one.role.warnings()[0], "too long")
        # What it has got does not come again.
        for _ in range(3):
            self.turn(self.one)
        self.assertComplete()
        self.assertSame()

    def test_a_change_that_is_lost_while_the_standby_catches_up(self):
        """It goes on from there, and does not get everything again."""
        self.begin()
        self.two.end()
        for name in "abc":
            self.one.write(name)
        self.two.turn()
        self.calls.clear()

        def lose(node, call):
            if self.calls == ["state", "take", "take"]:
                raise CallFailed("lost")
            return call()

        with patch.object(self, "pass_on", lose):
            self.turn(self.one)
        self.assertEqual(self.two.notes(), {"a"})
        self.assertComplete(None)
        self.turn(self.one)
        self.assertNotIn("fill", self.calls)
        self.assertComplete()
        self.assertSame()

    def test_it_reports_while_the_standby_gets_everything(self):
        """That can take longer than the enforcement point is patient."""
        for _ in range(3):
            self.turn(self.one, self.two)
        for number in range(40):
            self.one.write(f"n{number}")

        with patch.object(leading, "_PART", 9):
            self.assertLess(self.longest_silence(self.one.turn), 15)
        self.assertGreater(self.calls.count("fill"), 20)

    def test_it_reports_while_the_standby_catches_up(self):
        self.begin()
        self.two.end()
        for number in range(40):
            self.one.write(f"n{number}")
        self.two.turn()

        with patch.object(leading, "_LAST", 1):
            self.assertLess(self.longest_silence(self.one.turn), 15)
        self.assertEqual(self.calls.count("take"), 41)

    def test_a_large_database_takes_its_time(self):
        """The answer comes too late, but the standby is still at work."""
        self.begin()
        self.two.end()
        self.one.write("a")
        self.two.path.unlink()
        Store.create(self.two.path, owner=TWO, upgrades=UPGRADES)
        self.turn(self.two)
        self.turn(self.two)
        work = []

        def later(node, call):
            if self.calls and self.calls[-1] == "filled" and not work:
                self.two.role.following.busy = True
                work.append(call)
                raise CallFailed("no answer in time")
            return call()

        with patch.object(self, "pass_on", later):
            self.turn(self.one)
            self.assertTrue(work)
            self.one.write("b")
            self.calls.clear()
            self.turn(self.one)
            self.assertEqual(self.calls, ["state"])
            self.two.role.following.busy = False
            work[0]()
            self.calls.clear()
            self.turn(self.one)
        self.assertNotIn("fill", self.calls)
        self.assertComplete()
        self.assertSame()

    def test_another_database_under_the_same_name(self):
        """The one in charge looks, so nobody relies on an empty one for long."""
        self.begin()
        self.one.write("a")
        self.two.end()
        self.two.path.unlink()
        Store.create(self.two.path, owner=TWO, upgrades=UPGRADES)
        self.turn(self.two)
        self.turn(self.one, seconds=10)
        self.assertComplete(None)
        self.turn(self.two)
        self.turn(self.one)
        self.assertComplete()
        self.assertSame()

    def test_a_standby_with_other_tables(self):
        self.begin()
        with self.two.store.write() as db:
            db.execute("PRAGMA user_version = 99")
        self.one.write("a")
        self.calls.clear()
        self.turn(self.one)
        self.assertEqual(self.calls, ["state"])
        self.assertRegex(self.one.role.warnings()[0], "two .*other version")

    def test_a_zone_without_a_standby_any_more(self):
        self.begin()
        self.declared = (ONE,)
        self.open_pep()
        self.one.end()
        for _ in range(3):
            self.turn(self.one)
        self.one.write("a")
        self.one.write("b")
        self.assertEqual(self.one.role.warnings(), [])
        self.assertEqual(self.one.role._size, 0)
        self.assertComplete(None)
        self.assertEqual(
            self.one.role.shown(),
            {"in_charge": True, "standby": None, "complete": False},
        )
        # Nobody else could be in charge.
        self.steady += 1000
        self.assertIsNone(self.one.role.problem())

    def test_the_standby_is_declared_again(self):
        """It has more changes than the one in charge has made since then. But they are of
        another history, so that one is no old copy."""
        self.begin()
        for number in range(5):
            self.one.write(f"n{number}")
        self.one.end()
        self.declared = (ONE,)
        self.open_pep()
        for _ in range(3):
            self.turn(self.one)
        self.one.end()
        self.declared = (ONE, TWO)
        self.open_pep()
        for _ in range(5):
            self.turn()
            self.assertNotIn("old copy", str(self.one.role.problem()))
        self.assertIsNone(self.one.role.problem())
        self.assertComplete()
        self.assertSame()

    def test_what_the_operator_reads(self):
        self.begin()
        self.assertEqual(self.one.role.warnings(), [])
        self.assertEqual(
            self.one.role.shown(),
            {"in_charge": True, "standby": TWO, "complete": True},
        )
        self.turn(self.two)
        self.assertEqual(
            self.two.role.shown(),
            {"in_charge": False, "follows": ONE, "complete": True},
        )
        self.two.end()
        self.one.write("a")
        (found,) = self.one.role.warnings()
        expected = "two misses changes, and cannot take over: it does not run"
        self.assertEqual(found, expected)
        self.assertIs(self.one.role.shown()["complete"], False)
        self.two.start()
        nobody = {"in_charge": False, "follows": None, "complete": False}
        self.assertEqual(self.two.role.shown(), nobody)
        self.two.turn()
        self.assertEqual(self.two.role.shown(), {**nobody, "follows": ONE})
        with patch.object(self, "hear", side_effect=CallFailed("away")):
            self.two.turn()
        # Nobody knows by now.
        self.assertEqual(self.two.role.shown(), nobody)

    def test_an_enforcement_point_that_was_set_back(self):
        """Its numbers are lower than those that this one has used. So what is on its way
        can count, until it says a higher one."""
        self.begin()
        number = self.charge.shown()["number"]
        question = {"wish": "alone", "filled": False, "well": True}
        about = leading._describe(self.one.store)
        self.hear(ONE, {**question, "number": number, **about})
        self.assertComplete(None)
        self.one.role._number = 1000
        self.two.end()
        numbers, hear = [], self.hear

        def listen(name, question):
            found = hear(name, question)
            numbers.append((question["number"], found["number"]))
            return found

        with patch.object(self, "hear", listen):
            self.one.write("a")
        (_, before), (known, after) = numbers
        self.assertEqual(known, before)
        self.assertGreater(after, known)


class UpToDate(ZoneCase):
    """The copy of a standby shows what that had when it had everything the last time."""

    def tick(self, count):
        """Let the time go on, which each program stores every few seconds."""
        for _ in range(count):
            for node in self.nodes.values():
                if node.store is not None:
                    node.store.raise_floor("clock", 1_000 + self.steady)
            self.turn()

    def known(self, node):
        with Store.look(node.path) as db:
            at, _ = db.execute(UP_TO_DATE).fetchone()
        return at if at is None else at - 1_000

    def test_it_has_everything(self):
        self.tick(8)
        self.assertComplete()
        for _ in range(3):
            self.tick(12)
            self.assertIn(self.steady - self.known(self.two), range(1, 13))
            # Nobody can take over while this is so new.
            self.assertGreater(self.known(self.one) + 25, self.steady)

    def test_it_never_had_everything(self):
        """Nobody may take its copy for that of an Oracle that has nothing yet."""
        with patch.object(self, "hear", side_effect=CallFailed("away")):
            self.tick(5)
        self.assertEqual(self.known(self.two), -1_000)
        with patch.object(Following, "filled", side_effect=CallFailed("full")):
            self.tick(20)
        self.assertEqual(self.charge.leader(), ONE)
        self.assertEqual(self.known(self.two), -1_000)

    def test_it_was_alone_until_now(self):
        """The zone declares another one, and nobody can say yet who is in charge."""
        self.tick(8)
        self.one.write("a")
        with self.one.store.write(wait=False) as db:
            leave(db, 0)
        self.one.start()
        with patch.object(self, "hear", side_effect=CallFailed("away")):
            self.tick(5)
        self.assertIsNone(self.known(self.one))

    def test_it_misses_something(self):
        self.tick(30)
        with patch.object(self.two.role.following, "take", side_effect=CallFailed("")):
            self.one.write("a")
        since = self.known(self.two)
        with patch.object(self.one.role, "_catch_up"):
            self.tick(40)
            self.assertEqual(self.known(self.two), since)
        self.tick(15)
        self.assertComplete()
        self.assertGreater(self.known(self.two), since + 40)

    def test_nobody_says_that_it_has_everything(self):
        self.tick(30)
        since = self.known(self.two)
        with patch.object(self, "hear", side_effect=CallFailed("away")):
            self.tick(20)
        self.assertEqual(self.known(self.two), since)

    def test_it_was_in_charge_before(self):
        """It has everything from that time, but nothing from after it."""
        self.tick(30)
        self.one.end()
        until = self.steady
        self.two.turn()
        while self.charge.leader() == ONE:
            self.steady += 1
            self.two.turn()
        with patch.object(self.two.role, "_catch_up", create=True):
            self.two.turn()
        self.two.write("b")
        with patch.object(Leading, "_catch_up"):
            self.tick(20)
            self.assertIsInstance(self.one.role, Side)
            self.assertIn(until - self.known(self.one), range(13))

    def test_an_old_copy_has_not_everything(self):
        """The enforcement point may believe that for a while."""
        self.tick(30)
        files = {p: p.read_bytes() for p in self.home.glob("two.db*")}
        since = self.known(self.two)
        self.one.write("a")
        self.tick(30)
        self.two.end()
        for path in self.home.glob("two.db*"):
            path.unlink()
        for path, raw in files.items():
            path.write_bytes(raw)
            path.chmod(0o600)
        self.two.start()
        self.two.store.raise_floor("clock", 1_000 + self.steady)
        self.one.end()
        for _ in range(12):
            self.turn(self.two)
        self.assertComplete()
        self.assertEqual(self.known(self.two), since)
        self.assertIs(self.two.role.shown()["complete"], False)

    def noted(self, node):
        """Return what it would show if it was the standby."""
        with Store.look(node.path) as db:
            (at,) = db.execute("SELECT max(at) FROM up_to_date").fetchone()
        return at - 1_000

    def test_nobody_confirms_that_it_is_in_charge(self):
        """Another one could be in charge by now."""
        self.tick(30)
        since = self.noted(self.one)
        self.assertGreater(since, 0)
        with patch.object(self, "hear", side_effect=CallFailed("away")):
            self.tick(20)
        self.assertEqual(self.noted(self.one), since)

    def test_it_hears_late_that_another_one_is_in_charge(self):
        self.tick(30)
        since, hear = self.noted(self.one), self.hear

        def listen(name, question):
            if name == ONE:
                raise CallFailed("away")
            return hear(name, question)

        with patch.object(self, "hear", listen), patch.object(Leading, "_catch_up"):
            self.tick(45)
            self.assertEqual(self.charge.leader(), TWO)
            self.two.write("a")
        with patch.object(Leading, "_catch_up"):
            self.tick(15)
        self.assertIsInstance(self.one.role, Side)
        self.assertEqual(self.known(self.one), since)

    def test_it_never_hears_that_another_one_is_in_charge(self):
        """It says until when it had everything for sure, also after another start."""
        self.tick(30)
        hear, taken = self.hear, []

        def listen(name, question):
            if name == ONE:
                raise CallFailed("away")
            return hear(name, question)

        with patch.object(self, "hear", listen):
            for _ in range(60):
                if not taken and self.charge.leader() == TWO:
                    taken.append(self.steady)
                self.tick(1)
            self.two.write("a")
            self.assertLessEqual(self.known(self.one) + 30, *taken)
            self.one.end()
            self.tick(20)
            self.assertLessEqual(self.known(self.one) + 30, *taken)

    def test_an_old_copy_in_charge(self):
        """As soon as it knows that it misses something, no time counts any more."""
        self.tick(30)
        self.one.end()
        old = self.one.path.read_bytes()
        self.tick(3)
        for number in range(5):
            self.one.write(f"n{number}")
        self.one.end()
        self.one.path.write_bytes(old)
        self.open_pep()
        self.two.well = False
        self.two.end()
        with patch.object(self.two, "turn"):
            self.tick(15)
        self.assertIsInstance(self.one.role, Leading)
        self.tick(3)
        self.assertRegex(self.one.role.problem(), "one misses changes")
        since = self.noted(self.one)
        self.tick(30)
        self.assertRegex(self.charge.problem(), "one misses changes")
        self.assertEqual(self.noted(self.one), since)


class Uncertain(ZoneCase):
    """An answer is lost, or a message comes late."""

    def lose(self, name, *, late=None):
        """Let the answer to the next ``name`` get lost, or the message come late."""

        def lost(node, call):
            wish = name in ("alone", "together", "look")
            if not used and (self.wish if wish else self.calls[-1]) == name:
                used.append(name)
                if late is None:
                    call()
                else:
                    late.append(call)
                raise CallFailed("no answer in time")
            return call()

        used, referee = [], self.one.role._referee

        def ask(question):
            self.calls.append("referee")
            self.wish = question["wish"]
            return referee(question)

        self.wish = None
        self.enterContext(patch.object(self.one.role, "_referee", ask))
        self.enterContext(patch.object(self, "pass_on", lost))
        return used

    def test_the_standby_has_it_and_nobody_heard_that(self):
        self.begin()
        used = self.lose("take")
        self.one.write("a")
        self.assertTrue(used)
        self.assertSame()
        self.assertComplete(None)
        # It has everything already, so nothing has to come again.
        self.calls.clear()
        self.turn()
        self.assertNotIn("fill", self.calls)
        self.assertNotIn("take", self.calls)
        self.assertComplete()

    def test_the_change_comes_later(self):
        self.begin()
        late = []
        self.lose("take", late=late)
        self.one.write("a")
        self.one.write("b")
        late[0]()
        self.assertEqual(self.two.notes(), {"a"})
        self.turn()
        self.assertComplete()
        self.assertSame()

    def test_that_both_are_together_comes_late(self):
        """The one in charge did not hear that it was heard. So it goes on as if, and
        whatever it says after that counts more."""
        for _ in range(3):
            self.turn()
        late = []
        used = self.lose("together", late=late)
        for _ in range(3):
            if not used:
                self.turn()
        self.assertTrue(used)
        self.assertComplete(None)
        self.one.write("a")
        self.assertEqual(self.two.notes(), {"a"})
        self.two.end()
        self.one.write("b")
        late[0]()
        self.assertComplete(None)

    def test_that_both_are_together_was_heard(self):
        for _ in range(3):
            self.turn()
        used = self.lose("together")
        for _ in range(3):
            if not used:
                self.turn()
        self.assertComplete()
        # It asks again at once, and not only when the next report is due.
        self.assertFalse(self.one.role.shown()["complete"])
        self.turn(self.one)
        self.assertTrue(self.one.role.shown()["complete"])
        self.two.end()
        self.one.write("b")
        self.assertComplete(None)

    def test_that_it_is_alone_was_heard(self):
        self.begin()
        self.lose("alone")
        self.two.end()
        with self.assertRaises(NotShared):
            self.one.write("a")
        self.assertComplete(None)
        self.one.write("b")
        self.assertEqual(self.one.notes(), {"b"})

    def test_what_was_not_done_here_but_there(self):
        """The disk of the one in charge is full after the standby has it."""
        self.begin()
        follower = self.one.store._follower
        with patch.object(follower, "end", self.fail_after(follower.end)):
            with self.assertRaises(OSError):
                self.one.write("a")
        self.one.write("b")
        self.assertRegex(self.one.role.warnings()[0], "misses something before that")
        for _ in range(3):
            self.turn()
        self.assertEqual(self.two.notes(), {"b"})
        self.assertComplete()
        self.assertSame()

    def test_the_same_without_another_change(self):
        self.begin()
        follower = self.one.store._follower
        with patch.object(follower, "end", self.fail_after(follower.end)):
            with self.assertRaises(OSError):
                self.one.write("a")
        self.turn(self.one, seconds=10)
        self.turn(self.one)
        self.assertEqual(self.two.notes(), set())
        self.assertComplete()


class TakingOver(ZoneCase):
    def test_after_30_seconds(self):
        self.begin()
        self.one.write("a")
        self.turn(self.one, seconds=10)
        self.one.end()
        for _ in range(29):
            self.turn(self.two)
        self.assertEqual(self.charge.leader(), ONE)
        for _ in range(4):
            self.turn(self.two)
        self.assertEqual(self.charge.leader(), TWO)
        self.assertIsInstance(self.two.role, Leading)
        self.two.write("b")
        # The other one comes back, and follows now.
        for _ in range(4):
            self.turn()
        self.assertIsInstance(self.one.role, Side)
        self.assertComplete(ONE)
        self.assertEqual(self.one.notes(), {"a", "b"})

    def test_one_that_is_not_well(self):
        self.begin()
        self.one.well = False
        for _ in range(60):
            self.turn()
        self.assertEqual(self.charge.leader(), TWO)
        self.assertIsInstance(self.one.role, Side)

    def test_none_of_them_is_well(self):
        """Nobody takes over then, because nothing would be better."""
        self.begin()
        self.one.well = self.two.well = False
        for _ in range(60):
            self.turn()
        self.assertEqual(self.charge.leader(), ONE)

    def test_one_that_was_only_away_from_the_enforcement_point(self):
        """It does nothing more as soon as the other one has taken over."""
        self.begin()
        hear = self.hear

        def partly(name, question):
            if name == ONE:
                raise CallFailed("away")
            return hear(name, question)

        with patch.object(self, "hear", partly):
            for number in range(40):
                self.turn()
                if self.charge.leader() == ONE:
                    with suppress(NotShared):
                        self.one.write(f"n{number}")
                        done = number
            self.assertEqual(self.charge.leader(), TWO)
            self.assertGreater(done, 15)
            with self.assertRaises(NotShared):
                self.one.write("x")
        self.assertIn(f"n{done}", self.two.notes())
        self.assertNotIn("x", self.two.notes())
        with self.assertRaises(NotShared):
            self.one.write("y")
        # It has asked nobody for that.
        self.assertFalse(self.one.role.lost)
        self.one.role.turn()
        self.assertTrue(self.one.role.lost)
        self.assertIs(self.one.role.shown()["in_charge"], False)
        for _ in range(3):
            self.turn()
        self.assertIsInstance(self.one.role, Side)
        self.assertComplete(ONE)
        self.assertSame()

    def test_the_operator_gives_it_to_the_other_one(self):
        self.begin()
        self.one.write("a")
        self.turn()
        self.charge.give("two", "maintenance", loses=False, by=OPERATOR)
        self.turn(self.one)
        # The other one does not know it yet, and takes this.
        self.one.write("b")
        for _ in range(12):
            self.turn()
        self.assertEqual(self.charge.leader(), TWO)
        self.assertEqual(self.two.notes(), {"a", "b"})
        self.assertComplete(ONE)
        self.assertSame()

    def test_it_hears_only_at_a_change_that_another_one_is_in_charge(self):
        self.begin()
        self.charge.give("two", "maintenance", loses=False, by=OPERATOR)
        self.turn(self.two)
        self.turn(self.two)
        self.assertIsInstance(self.two.role, Leading)
        self.assertFalse(self.one.role.lost)
        with self.assertRaises(NotShared):
            self.one.write("a")
        self.assertTrue(self.one.role.lost)
        self.assertEqual(self.one.notes(), set())

    def test_the_operator_accepts_that_something_is_lost(self):
        """Then this one stores nothing more as soon as it knows."""
        self.begin()
        self.two.end()
        self.one.write("a")
        self.charge.give("two", "maintenance", loses=True, by=OPERATOR)
        self.calls.clear()
        self.steady += 10
        role = self.one.role
        role.turn()
        self.assertEqual(role.problem(), "another one is in charge")
        with self.assertRaises(NotShared):
            self.one.write("b")
        self.assertEqual(self.one.notes(), {"a"})
        # That stays, whatever comes later: others can have changed something.
        self.charge.give("one", "back again", loses=True, by=OPERATOR)
        role._ask("look")
        self.assertTrue(role.lost)
        self.steady += 10
        with patch.object(self, "hear") as hear:
            role.turn()
        hear.assert_not_called()
        self.assertEqual(self.calls, [])

    def test_an_enforcement_point_that_knows_nothing(self):
        self.begin()
        with self.pep.write() as db:
            db.execute("DELETE FROM charge")
        self.open_pep()
        for _ in range(12):
            self.turn()
        self.assertIsNone(self.charge.leader())
        self.one.end()
        self.two.end()
        self.turn()
        self.assertIsInstance(self.one.role, Side)
        self.charge.give("one", "It was", loses=True, by=OPERATOR)
        for _ in range(12):
            self.turn()
        self.assertComplete()

    def test_one_that_has_something_else(self):
        """Nobody overwrites what only the operator can judge."""
        self.turn(self.one, self.two)
        self.turn(self.one, self.two)
        self.two.end()
        self.two.path.unlink()
        Store.create(self.two.path, owner=TWO, upgrades=UPGRADES)
        with Store.alone(self.two.path) as db:
            db.execute("INSERT INTO notes (text) VALUES ('mine')")
        self.calls.clear()
        for _ in range(20):
            self.turn()
        self.assertNotIn("fill", self.calls)
        self.assertRegex(self.one.role.warnings()[0], "does not follow")
        self.assertEqual(self.two.notes(), {"mine"})
        self.assertRegex(self.two.role.problem(), "data of its own")
        self.assertComplete(None)


class AnOldCopy(ZoneCase):
    """Somebody has set back the database of the one in charge, and the enforcement point
    has started since then. So only the standby knows that something is missing."""

    def setUp(self):
        super().setUp()
        self.begin()
        self.one.write("before")
        self.one.end()
        self.old = self.one.path.read_bytes()
        self.turn()
        self.turn()
        for number in range(5):
            self.one.write(f"n{number}")
        self.assertSame()
        self.one.end()
        self.all = self.two.notes()
        self.newest = self.one.path.read_bytes()
        self.one.path.write_bytes(self.old)
        self.open_pep()

    def test_the_standby_takes_over(self):
        """Nobody waits for that, because it has everything."""
        for _ in range(3):
            self.turn()
            self.assertEqual(self.two.notes(), self.all)
        self.assertEqual(self.charge.leader(), TWO)
        for _ in range(5):
            self.turn()
        self.assertEqual(self.charge.leader(), TWO)
        self.assertComplete(ONE)
        self.assertSame()
        self.assertEqual(self.one.notes(), self.all)

    def test_the_enforcement_point_still_knows(self):
        """Then the old one does not even begin."""
        self.one.path.write_bytes(self.newest)
        for _ in range(12):
            self.turn()
        self.assertComplete()
        self.one.end()
        self.one.path.write_bytes(self.old)
        self.one.start()
        for _ in range(3):
            self.turn()
        self.assertIsInstance(self.one.role, Side)
        self.assertRegex(self.one.role.problem(), "one has lost changes")
        self.assertRegex(self.charge.problem(), "one has lost changes")
        for _ in range(40):
            self.turn()
        self.assertEqual(self.charge.leader(), TWO)
        self.assertIsNone(self.charge.problem())
        self.assertComplete(ONE)
        self.assertEqual(self.one.notes(), self.all)

    def test_the_operator_wants_the_old_one(self):
        """Then it begins anew, and the other one gets what this one has."""
        self.two.well = False
        for _ in range(15):
            self.turn()
        self.assertEqual(self.two.notes(), self.all)
        self.assertRegex(self.one.role.problem(), "one misses changes.*oracle give")
        self.charge.give("one", "It has to be this one", loses=True, by=OPERATOR)
        for _ in range(15):
            self.turn()
        self.assertIsNone(self.one.role.problem())
        self.assertEqual(self.charge.leader(), ONE)
        self.one.write("x")
        self.assertComplete()
        self.assertSame()
        self.assertEqual(self.two.notes(), {"before", "x"})

    def test_the_operator_wants_the_old_one_while_the_other_is_away(self):
        """What the other one has does not count when it is back."""
        self.two.end()
        for _ in range(3):
            self.turn(self.one)
        self.charge.give("one", "The other one burned", loses=True, by=OPERATOR)
        # It hears that with its next report.
        for _ in range(12):
            self.turn(self.one)
        self.one.write("x")
        for _ in range(15):
            self.turn()
        self.assertIsNone(self.one.role.problem())
        self.assertComplete()
        self.assertSame()
        self.assertEqual(self.two.notes(), {"before", "x"})


class ACopyFromLongAgo(ZoneCase):
    """Since then another history has begun, or none had begun yet. So the numbers alone
    say nothing. The enforcement point stores which history is the right one."""

    def put_back(self, content):
        """Let the one in charge end, and start with this instead."""
        self.one.end()
        for path in self.home.glob("one.db*"):
            path.unlink()
        if content is None:
            Store.create(self.one.path, owner=ONE, upgrades=UPGRADES)
        else:
            self.one.path.write_bytes(content)
            self.one.path.chmod(0o600)

    def write_some(self):
        for number in range(5):
            self.one.write(f"n{number}")
        for _ in range(12):
            self.turn()
        self.assertComplete()
        self.all = self.one.notes()

    def assertNothingIsLost(self):
        for _ in range(3):
            self.turn()
            self.assertEqual(self.two.notes(), self.all)
        self.assertRegex(self.charge.problem(), "one has lost changes.*oracle give")
        self.assertIsInstance(self.one.role, Side)
        for _ in range(50):
            self.turn()
        self.assertEqual(self.charge.leader(), TWO)
        self.assertIsNone(self.charge.problem())
        self.assertEqual(self.two.notes(), self.all)

    def look_twice(self, content, follows=True):
        """The enforcement point can have started since then."""
        for starts in (False, True):
            with self.subTest(starts=starts):
                self.doCleanups()
                self.setUp()
                content_then = content()
                self.write_some()
                self.put_back(content_then)
                if starts:
                    self.open_pep()
                self.assertNothingIsLost()
                if follows:
                    self.assertComplete(ONE)
                    self.assertSame()
                else:
                    self.assertRegex(self.one.role.problem(), "data of its own")

    def there_and_back(self):
        self.begin()
        self.one.write("before")
        self.one.end()
        old = self.one.path.read_bytes()
        for name in ("two", "one"):
            for _ in range(12):
                self.turn()
            self.charge.give(name, "maintenance", loses=False, by=OPERATOR)
        for _ in range(12):
            self.turn()
        return old

    def test_the_other_one_was_in_charge_since_then(self):
        self.look_twice(self.there_and_back)

    def test_there_was_no_standby_yet(self):
        def content():
            self.one.start()
            self.one.write("before")
            self.one.end()
            old = self.one.path.read_bytes()
            self.begin()
            return old

        # Nobody has ever said that what it has may be lost.
        self.look_twice(content, follows=False)

    def test_the_standby_was_away_for_some_time(self):
        """The one in charge worked without any."""

        def content():
            self.begin()
            self.one.end()
            old = self.one.path.read_bytes()
            for declared in ((ONE,), (ONE, TWO)):
                self.one.end()
                self.declared = declared
                self.open_pep()
                for _ in range(5):
                    self.turn(*(self.nodes[name] for name in declared))
            return old

        self.look_twice(content)

    def test_an_empty_one_with_the_same_name(self):
        def content():
            self.begin()

        self.look_twice(content)

    def test_the_tables_were_others(self):
        more = (*UPGRADES, ("CREATE TABLE more (a INTEGER PRIMARY KEY)",))

        def content():
            self.begin()
            self.one.end()
            self.two.end()
            old = self.one.path.read_bytes()
            self.enterContext(patch(f"{__name__}.UPGRADES", more))
            for _ in range(5):
                self.turn()
            return old

        self.look_twice(content)

    def test_the_operator_wants_the_old_copy(self):
        """Then it begins anew with what it has, and the other one gets that."""
        old = self.there_and_back()
        self.write_some()
        self.put_back(old)
        for _ in range(3):
            self.turn()
        self.charge.give("one", "It has to be this one", loses=True, by=OPERATOR)
        for _ in range(15):
            self.turn()
        self.assertEqual(self.charge.leader(), ONE)
        self.assertIsNone(self.charge.problem())
        self.assertIsNone(self.one.role.problem())
        self.one.write("after")
        self.assertComplete()
        self.assertSame()
        self.assertEqual(self.two.notes(), {"before", "after"})

    def test_starts_that_nobody_heard_of(self):
        """It begins another history each time, and the enforcement point knows none of
        them. But it can see that they go on from the one that it knows."""
        self.begin()
        self.one.write("a")
        self.two.end()
        more = UPGRADES
        reply = {**self.hear(ONE, self.question()), "asked": self.steady}
        for number in range(3):
            more = (*more, (f"CREATE TABLE more{number} (a INTEGER PRIMARY KEY)",))
            self.enterContext(patch(f"{__name__}.UPGRADES", more))
            with patch.object(self, "hear", side_effect=CallFailed("away")):
                self.one.start(reply)
            self.one.end()
        for _ in range(15):
            self.turn()
        self.assertEqual(self.charge.leader(), ONE)
        self.assertIsNone(self.charge.problem())
        self.assertComplete()
        self.assertSame()

    def test_it_had_begun_and_changed_nothing(self):
        """The other one misses nothing then, whether it is upgraded already or not."""
        more = (*UPGRADES, ("CREATE TABLE more (a INTEGER PRIMARY KEY)",))
        for upgraded in (False, True):
            with self.subTest(upgraded=upgraded):
                self.doCleanups()
                self.setUp()
                self.begin()
                self.one.write("a")
                self.turn()
                self.one.end()
                self.two.end()
                with patch(f"{__name__}.UPGRADES", more):
                    self.one.start()
                    for _ in range(15):
                        self.turn(self.one)
                    self.assertIsInstance(self.one.role, Leading)
                    self.one.end()
                    if upgraded:
                        self.two.start()
                if not upgraded:
                    self.two.start()
                self.assertComplete()
                for _ in range(35):
                    self.two.role.turn()
                    self.steady += 1
                self.assertEqual(self.charge.leader(), TWO)
                self.assertIsNone(self.charge.problem())
                self.assertEqual(self.two.notes(), {"a"})

    def question(self):
        number = self.charge.shown()["number"]
        about = {"wish": "look", "number": number, "filled": False, "well": True}
        return {**about, **leading._describe(self.one.store)}


class Apart(ZoneCase):
    """Both have gone on from the same place, or one of them was set back. The numbers of
    their changes alone would not show it."""

    def files(self, node):
        """Return what the disk has of it now."""
        names = f"{node.name[-3:]}.db", f"{node.name[-3:]}.db-wal"
        paths = [self.home / name for name in names]
        return {path: path.read_bytes() for path in paths if path.exists()}

    def put_back(self, node, files):
        node.end()
        for path in self.home.glob(f"{node.name[-3:]}.db*"):
            if not path.name.endswith(".lock"):
                path.unlink()
        for path, content in files.items():
            path.write_bytes(content)
            path.chmod(0o600)

    def turns(self, number, *nodes):
        for _ in range(number):
            self.turn(*nodes)

    def set_back(self, reported):
        """Stop everything, and put an old copy under the one in charge."""
        self.begin()
        self.one.write("before")
        self.one.end()
        old = self.files(self.one)
        self.turns(4)
        for number in range(5):
            self.one.write(f"n{number}")
        if reported:
            self.turn(self.one)
        self.all = self.two.notes()
        self.assertEqual(self.one.notes(), self.all)
        self.two.end()
        self.put_back(self.one, old)
        self.open_pep()

    def assertNothingIsLost(self):
        self.assertEqual(self.charge.leader(), TWO)
        self.assertLessEqual(self.all, self.two.notes())
        self.assertIsNone(self.charge.problem())
        self.assertComplete(ONE)
        self.assertSame()

    def test_an_old_copy_after_everything_has_started_again(self):
        """The enforcement point has stored how far the right one was."""
        for away in (0, 20):
            with self.subTest(away=away):
                self.doCleanups()
                self.setUp()
                self.set_back(True)
                self.turns(away, self.one)
                self.assertNotIsInstance(self.one.role, Leading)
                self.turns(50)
                self.assertNothingIsLost()

    def test_an_old_copy_that_the_enforcement_point_does_not_notice(self):
        """It has not heard of the last changes. So it asks the other one before."""
        self.set_back(False)
        self.turns(3, self.one)
        self.assertNotIsInstance(self.one.role, Leading)
        self.assertRegex(self.one.role.problem(), "two can know more")
        self.turns(5)
        self.assertNothingIsLost()

    def test_the_other_one_is_back_after_the_start(self):
        """The old one has begun, but has stored nothing yet. So the other one still has
        everything, and goes on."""
        for writes in (False, True):
            with self.subTest(writes=writes):
                self.doCleanups()
                self.setUp()
                self.set_back(False)
                self.turns(15, self.one)
                self.assertIsInstance(self.one.role, Leading)
                self.two.start()
                self.turn(self.two)
                if writes:
                    with self.assertRaises(NotShared):
                        self.one.write("x")
                    # It has said that at once.
                    self.assertEqual(self.charge.leader(), TWO)
                self.turns(15)
                self.assertNothingIsLost()

    def test_the_other_one_is_back_after_a_change(self):
        """The old one has begun and stored something since then."""
        self.set_back(False)
        self.turns(15, self.one)
        self.one.write("later")
        self.assertComplete(None)
        self.turns(20)
        self.assertEqual(self.two.notes(), self.all)
        self.assertRegex(self.one.role.problem(), "one misses changes")
        self.assertRegex(self.charge.problem(), "went on.*oracle give")

    def test_an_old_copy_goes_on_alone(self):
        """Nobody could know it. But as soon as the other one is back, somebody has to
        say which changes count, however often the old one starts again."""
        self.set_back(False)
        self.turns(15, self.one)
        self.assertIsInstance(self.one.role, Leading)
        for start in range(3):
            for number in range(4):
                self.one.write(f"later {start} {number}")
            self.one.end()
            self.turns(15, self.one)
        later = self.one.notes()
        for starts in range(3):
            self.turns(20)
            self.assertEqual(self.two.notes(), self.all)
            self.assertEqual(self.one.notes(), later)
            if isinstance(self.one.role, Leading):
                with self.assertRaises(NotShared):
                    self.one.write("x")
            expected = "one misses changes that two has.*went on.*oracle give"
            self.assertRegex(self.charge.problem(), expected)
            self.assertRegex(self.one.role.problem(), "one misses changes")
            self.one.end()
            if starts:
                self.open_pep()
        for name in ("one", "two"):
            with self.assertRaises(Refusal):
                self.charge.give(name, "why", loses=False, by=OPERATOR)
        self.charge.give("two", "It has the right ones", loses=True, by=OPERATOR)
        self.turns(15)
        self.assertNothingIsLost()
        self.assertEqual(self.one.notes(), self.all)

    def test_the_operator_wants_what_the_old_copy_has(self):
        self.set_back(False)
        self.turns(15, self.one)
        for number in range(4):
            self.one.write(f"later {number}")
        self.turns(15)
        self.charge.give("one", "It has the right ones", loses=True, by=OPERATOR)
        self.turns(15)
        self.assertEqual(self.charge.leader(), ONE)
        self.assertIsNone(self.charge.problem())
        self.assertComplete()
        self.assertSame()
        self.one.write("x")
        self.assertIn("later 3", self.two.notes())
        self.assertNotIn("n4", self.two.notes())

    def test_an_old_copy_of_the_standby(self):
        """It must not take over, also if nobody else is there any more."""
        self.begin()
        self.one.write("before")
        self.two.end()
        old = self.files(self.two)
        self.turns(12)
        for number in range(5):
            self.one.write(f"n{number}")
        self.turns(2)
        self.assertComplete()
        self.one.end()
        self.put_back(self.two, old)
        self.open_pep()
        self.turns(60, self.two)
        self.assertEqual(self.charge.leader(), ONE)
        self.assertRegex(self.charge.shown()["trouble"], "misses changes that one")
        with self.assertRaises(Refusal):
            self.charge.give("two", "why", loses=False, by=OPERATOR)
        self.turns(15)
        self.assertEqual(self.charge.leader(), ONE)
        self.assertIn("n4", self.one.notes())
        self.assertComplete()
        self.assertSame()

    def test_an_old_copy_of_the_standby_has_taken_over(self):
        """The enforcement point had not heard of the last changes, and nobody else was
        there. The other one still has them when it is back, and nobody overwrites it."""
        self.begin()
        self.one.write("before")
        self.two.end()
        old = self.files(self.two)
        self.turns(4)
        for number in range(5):
            self.one.write(f"n{number}")
        self.one.end()
        everything = self.one.notes()
        self.put_back(self.two, old)
        self.open_pep()
        self.turns(60, self.two)
        self.assertEqual(self.charge.leader(), TWO)
        self.turns(40)
        self.assertEqual(self.one.notes(), everything)
        self.assertRegex(self.charge.problem(), "two misses changes that one has")

    def test_nothing_is_stored_after_the_lease(self):
        """The one in charge can only hear nothing. Another one can be in charge by then,
        because the operator said so."""
        self.begin()
        self.two.end()
        self.one.write("a")
        hear = self.hear

        def partly(name, question):
            if name == ONE:
                raise CallFailed("it uses another declaration")
            return hear(name, question)

        with patch.object(self, "hear", partly):
            self.charge.give("two", "The other one hangs", loses=True, by=OPERATOR)
            confirmed = self.one.role._confirmed
            self.steady = confirmed + 25
            self.one.write("b")
            self.steady = confirmed + 26
            with self.assertRaises(NotShared):
                self.one.write("c")
            self.turns(5, self.two)
            self.two.write("d")
        self.turns(15)
        self.assertEqual(self.two.notes(), {"d"})
        self.assertComplete(ONE)
        self.assertSame()

    def lose_charge(self):
        """The enforcement point comes back from a copy, and knows nothing of this."""
        with self.pep.write() as db:
            db.execute("DELETE FROM charge")
        self.open_pep()
        self.steady += 10
        self.turns(3)

    def test_the_same_number_of_changes_is_not_the_same_changes(self):
        """The standby has one that never counted, and misses the one that did."""
        self.begin()
        self.one.write("before")
        follower = self.one.store._follower
        with patch.object(follower, "end", self.fail_after(follower.end)):
            with self.assertRaises(OSError):
                self.one.write("ghost")
        self.assertIn("ghost", self.two.notes())
        self.one.write("a")
        self.two.end()
        self.lose_charge()
        self.assertNotIn(TWO, self.charge.shown()["newest"])
        with self.assertRaises(Refusal):
            self.charge.give("two", "why", loses=False, by=OPERATOR)

    def test_a_crash_after_the_standby_has_it(self):
        """The other one goes on then, because it has more."""
        self.begin()
        self.one.write("before")
        follower = self.one.store._follower
        with patch.object(follower, "end", self.fail_after(follower.end)):
            with self.assertRaises(OSError):
                self.one.write("ghost")
        self.one.end()
        self.turns(10)
        self.assertEqual(self.charge.leader(), TWO)
        self.assertEqual(self.two.notes(), {"before", "ghost"})
        self.assertComplete(ONE)
        self.assertSame()

    def test_the_same_while_the_standby_is_away(self):
        """Nobody was ever told of that change. So this is no old copy."""
        self.begin()
        self.one.write("before")
        follower = self.one.store._follower
        with patch.object(follower, "end", self.fail_after(follower.end)):
            with self.assertRaises(OSError):
                self.one.write("ghost")
        self.one.end()
        self.two.end()
        self.turns(15, self.one)
        for number in range(3):
            self.one.write(f"n{number}")
        self.turns(10)
        self.assertEqual(self.charge.leader(), ONE)
        self.assertNotIn("ghost", self.two.notes())
        self.assertComplete()
        self.assertSame()

    def test_an_old_copy_with_more_changes_than_the_other_one(self):
        """The enforcement point has forgotten everything since then."""
        self.set_back(False)
        self.turns(15, self.one)
        for number in range(9):
            self.one.write(f"later {number}")
        self.lose_charge()
        self.assertEqual(self.charge.shown()["newest"], [])

    def lose_power(self, alone):
        """What did not wait for the disk is gone in one of them, and still in the
        other."""
        self.begin()
        self.one.write("waits")
        sure = self.files(self.one)
        for number in range(3):
            self.one.write(f"fact {number}", wait=False)
        if alone:
            self.two.end()
            self.one.write("fact 3", wait=False)
            self.assertComplete(None)
        self.two.end()
        self.put_back(self.one, sure)
        self.open_pep()

    def test_a_loss_of_power(self):
        for alone in (False, True):
            for first in (0, 15):
                with self.subTest(alone=alone, first=first):
                    self.doCleanups()
                    self.setUp()
                    self.lose_power(alone)
                    self.turns(first, self.one)
                    self.turns(10)
                    self.assertIsNone(self.charge.problem())
                    self.assertIsNone(self.one.role.problem())
                    self.assertEqual(self.charge.leader(), ONE)
                    self.assertIn("waits", self.one.notes())
                    self.assertComplete()
                    self.assertSame()

    def test_reports_that_come_late(self):
        """However many of them there are, the one in charge is still the right one."""
        self.begin()
        late = []

        def lose(node, call):
            late.append(call)
            raise CallFailed("no answer in time")

        for number in range(3):
            self.one.write(f"n{number}")
            with patch.object(self, "pass_on", lose):
                self.turn(self.one)
        self.one.write("the last one")
        self.turn(self.one)
        self.assertGreater(len(late), 2)
        for call in late:
            with self.assertRaises(Refusal):
                call()
        self.assertIsNone(self.charge.problem())

    def test_a_late_report_after_the_operator_has_decided(self):
        """The one in charge has started twice since then. What it has said after the first
        start counts for the second one, too."""
        for first_report in (True, False):
            with self.subTest(first_report=first_report):
                self.doCleanups()
                self.setUp()
                self.begin()
                self.one.write("a")
                self.two.end()
                self.lose_charge()
                self.charge.give("one", "It was", loses=True, by=OPERATOR)
                late = []

                def lose(node, call):
                    if isinstance(node.role, Leading):
                        late.append(call)
                        raise CallFailed("no answer in time")
                    return call()

                with patch.object(self, "pass_on", lose):
                    self.turns(5, self.one)
                self.assertTrue(late)
                self.one.end()
                self.turns(2, self.one)
                if first_report:
                    self.turns(2, self.one)
                self.assertIsInstance(self.one.role, Leading)
                for call in late:
                    with suppress(Refusal):
                        call()
                self.turns(12)
                self.assertIsNone(self.charge.problem())
                self.assertComplete()
                self.assertSame()

    def upgrade(self):
        """Only the one in charge has other tables now, and has reported since then."""
        self.begin()
        self.one.write("a")
        self.turns(2)
        self.one.end()
        more = (*UPGRADES, ("CREATE TABLE more (a INTEGER PRIMARY KEY)",))
        self.enterContext(patch(f"{__name__}.UPGRADES", more))
        self.turns(2, self.one)
        self.assertIsInstance(self.one.role, Leading)
        self.one.role._ask("look")
        self.assertComplete()

    def test_the_operator_gives_it_right_after_an_upgrade(self):
        """The standby has to get everything, but it misses nothing yet."""
        self.upgrade()
        self.charge.give("two", "why", loses=False, by=OPERATOR)
        with self.assertRaises(NotShared):
            self.one.write("b")
        self.turns(15)
        self.assertEqual(self.charge.leader(), TWO)
        self.assertComplete(ONE)
        self.assertEqual(self.two.notes(), {"a"})
        self.assertSame()

    def test_a_change_right_after_an_upgrade(self):
        """Now the standby misses it, and gets everything when it can."""
        self.upgrade()
        self.one.write("b")
        with self.assertRaises(Refusal):
            self.charge.give("two", "why", loses=False, by=OPERATOR)
        self.one.end()
        self.turns(60, self.two)
        self.assertEqual(self.charge.leader(), ONE)
        self.two.end()
        self.turns(15)
        self.assertComplete()
        self.assertSame()
        self.charge.give("two", "why", loses=False, by=OPERATOR)

    def test_a_normal_start(self):
        """The standby has everything, so it need not get everything again."""
        self.begin()
        for start in range(25):
            self.one.write(f"n{start}")
            self.one.end()
            self.calls.clear()
            self.turns(3)
            self.assertIsInstance(self.one.role, Leading)
            self.one.write(f"m{start}")
            self.assertComplete()
            self.assertSame()
            self.assertEqual(self.calls.count("fill"), 0)
        self.assertEqual(self.charge.leader(), ONE)


class AtRandom(ZoneCase):
    """Everything that can go wrong, at any place."""

    def setUp(self):
        super().setUp()
        self.faults, self.late, self.done, self.counter = 0.0, [], set(), 0

    def pass_on(self, node, call):
        luck, kind = self.luck, self.luck.random()
        if kind >= self.faults:
            self.write_meanwhile(node)
            return call()
        match luck.randrange(6):
            case 0:
                raise CallFailed("lost")
            case 1:
                self.quietly(call)
                raise CallFailed("the answer was lost")
            case 2:
                self.late.append(call)
                raise CallFailed("late")
            case 3:
                call()
                return call()
            case 4:
                raise Crash
            case _:
                self.quietly(call)
                raise Crash

    @staticmethod
    def quietly(call):
        try:
            call()
        except (CallFailed, Refusal):
            pass

    def write_meanwhile(self, node):
        if node.is_free() and self.luck.random() < 0.3:
            self.write(node)

    def write(self, node):
        self.counter += 1
        text = f"n{self.counter}"
        try:
            node.write(text, wait=self.luck.random() < 0.7)
        except NotShared:
            return
        self.done.add(text)

    def one_step(self):
        luck, node = self.luck, self.luck.choice([self.one, self.two])
        try:
            match luck.randrange(20):
                case 0:
                    self.open_pep()
                case 1:
                    node.end()
                case 2 | 3 if self.late:
                    self.quietly(self.late.pop(luck.randrange(len(self.late))))
                case 4:
                    self.steady += luck.choice([5, 15, 31])
                case 5 | 6 | 7 | 8 | 9 if isinstance(node.role, Leading):
                    self.write(node)
                case _:
                    self.steady += 1
                    node.turn()
                    node.well = luck.random() < 0.9
        except (Crash, NotShared):
            node.end()

    def check(self):
        """Whoever is in charge has everything that was called done."""
        name = self.charge.leader()
        if name is not None:
            self.assertLessEqual(self.done, self.nodes[name].notes())
            complete = self.charge.shown()["complete"]
            if complete is not None:
                self.assertLessEqual(self.done, self.nodes[complete].notes())

    def play(self, seed, steps=250):
        self.luck = random.Random(seed)
        with patch.object(leading, "_PART", 40), patch.object(leading, "_LAST", 3):
            for _ in range(steps):
                self.faults = self.luck.choice([0, 0.05, 0.3])
                self.one_step()
                self.check()
            # Then nothing goes wrong any more.
            self.faults = 0
            self.one.well = self.two.well = True
            while self.late:
                self.quietly(self.late.pop())
            for _ in range(120):
                self.turn()
        self.check()
        self.assertIsNotNone(self.charge.shown()["complete"])
        self.assertSame()
        self.assertTrue(self.done)

    def test_what_was_called_done_is_there(self):
        for seed in range(12):
            with self.subTest(seed=seed):
                self.doCleanups()
                self.setUp()
                self.play(seed)


if __name__ == "__main__":
    unittest.main()
