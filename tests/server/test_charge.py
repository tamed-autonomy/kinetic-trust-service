"""The enforcement point decides which of two Oracles is in charge."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from kinetic_trust_service.server.common.outbox import OUTBOX_TABLES
from kinetic_trust_service.server.common.records import pack_record
from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.enforcement import charge
from kinetic_trust_service.server.enforcement.charge import CHARGE_TABLES, Charge

ONE, TWO, THREE = (f"oracle:zone:test:oracle-{number}" for number in (1, 2, 3))
OPERATOR = "operator:zone:test:operator-1"
UPGRADES = (OUTBOX_TABLES, CHARGE_TABLES)


class ChargeCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "state.db"
        Store.create(self.path, owner="pep", upgrades=UPGRADES)
        self.steady, self.stops, self.store = 0, 0, None
        # Those that the operator has taken as they are.
        self.accepted = []
        # The histories that somebody has to begin.
        names = (SimpleNamespace(hex=name) for name in "hijklmnopqrstuvwxyz")
        made = SimpleNamespace(uuid4=lambda: next(names))
        self.enterContext(patch.object(charge, "uuid", made))
        self.addCleanup(lambda: self.store.close())
        self.charge = self.open()

    def open(self, *declared):
        """Start the enforcement point with these Oracles in its declaration."""
        if self.store is not None:
            self.store.close()
        self.store = Store(self.path, owner="pep", upgrades=UPGRADES)
        self.charge = Charge(
            self.store,
            declared=declared or (ONE, TWO),
            put=self.put,
            now=lambda: 1_800_000_000_000,
            stop=self.stop,
            accept=self.accept,
            steady=lambda: self.steady,
        )
        return self.charge

    def put(self, db, record):
        _, raw = pack_record(record)
        db.execute("INSERT INTO outbox (at, raw) VALUES (0, ?)", (raw,))

    def stop(self):
        self.stops += 1

    def accept(self, db, name):
        self.assertTrue(db.in_transaction)
        self.accepted.append(name)
        return lambda: self.accepted.remove(name)

    def records(self):
        with self.store.read() as db:
            found = db.execute("SELECT raw FROM outbox ORDER BY number").fetchall()
        return [json.loads(raw)["content"] for (raw,) in found]

    def ask(self, caller, wish="look", number=None, **more):
        if number is None:
            number = self.charge.shown()["number"]
        body = {"place": "second" if wish == "take" else "none", "filled": False}
        body |= {"well": True, "history": "h", "changes": 1, "former": (), **more}
        return self.charge.ask(caller, wish=wish, number=number, **body)

    def begin(self):
        """Let the first one be in charge, with a complete second one."""
        self.ask(ONE)
        self.ask(TWO)
        self.ask(ONE, "together", place="first")
        # The first one began with nothing, too.
        self.assertEqual(self.stops, 1)
        self.stops = 0

    def assertState(self, number, in_charge, complete):
        found = self.ask(ONE, well=False)
        self.assertEqual(
            (found["number"], found["in_charge"], found["complete"]),
            (number, in_charge, complete),
        )
        self.assertEqual(self.charge.leader(), in_charge)


class Beginning(ChargeCase):
    def test_a_zone_without_a_standby(self):
        """Nobody has to ask for anything, and nothing is stored."""
        charge = self.open(ONE)
        self.assertEqual((charge.leader(), charge.problem()), (ONE, None))
        self.assertEqual(self.records(), [])

    def test_both_have_to_say_who_they_are(self):
        """Otherwise an empty one could begin while the other has everything."""
        self.assertRegex(self.charge.problem(), "waits for oracle-1 and oracle-2")
        self.assertIsNone(self.ask(ONE)["in_charge"])
        self.assertRegex(self.charge.problem(), "waits for oracle-2$")
        found = self.ask(TWO)
        self.assertEqual(found["in_charge"], ONE)
        self.assertIsNone(found["complete"])
        self.assertIsNone(self.charge.problem())
        (record,) = self.records()
        self.assertEqual(
            record,
            {
                "event": "oracle_in_charge",
                "number": 1,
                "in_charge": ONE,
                "former": None,
                "why": "first",
            },
        )

    def test_what_somebody_said_long_ago(self):
        self.ask(ONE)
        self.steady = 31
        self.assertIsNone(self.ask(TWO)["in_charge"])
        # That was not too long ago.
        self.steady = 61
        self.assertEqual(self.ask(ONE)["in_charge"], ONE)

    def test_a_second_one_that_has_something(self):
        """What it has would be lost. So somebody has to look."""
        self.ask(ONE, filled=True)
        found = self.ask(TWO, filled=True)
        self.assertIsNone(found["in_charge"])
        self.assertRegex(found["why"], "oracle-2 has data of its own")
        self.assertRegex(self.charge.problem(), "ktp-admin oracle give")
        self.assertEqual(self.records(), [])

    def test_a_first_one_that_has_something(self):
        """That is a zone that declares a standby later."""
        self.ask(TWO)
        self.assertEqual(self.ask(ONE, filled=True)["in_charge"], ONE)

    def test_an_enforcement_point_that_knows_nothing_any_more(self):
        """Each says what it was. Only the operator knows whether that is still true."""
        for one, two in (("first", "second"), ("none", "first"), ("second", "none")):
            with self.subTest(one=one, two=two):
                self.open()
                self.ask(ONE, place=one)
                found = self.ask(TWO, place=two)
                self.assertIsNone(found["in_charge"])
                self.assertRegex(found["why"], "nobody knows any more")
        charge = self.open(ONE)
        self.assertIsNone(self.ask(ONE, place="second")["in_charge"])
        self.assertIsNone(charge.leader())
        self.assertRegex(charge.problem(), "nobody knows any more")

    def test_one_that_the_zone_does_not_declare(self):
        with self.assertRaises(Refusal) as caught:
            self.ask(THREE)
        self.assertEqual(caught.exception.status, 403)


class Changing(ChargeCase):
    def setUp(self):
        super().setUp()
        self.begin()

    def test_the_second_one_is_complete_until_the_first_one_says_no(self):
        self.assertState(2, ONE, TWO)
        self.ask(ONE, "together")
        self.assertState(2, ONE, TWO)
        self.ask(ONE, "alone")
        self.assertState(3, ONE, None)
        # The number rises each time, but this is no other state.
        self.ask(ONE, "alone")
        self.assertState(4, ONE, None)
        self.assertEqual(
            self.records()[1:],
            [
                {
                    "event": f"standby_{word}",
                    "number": number,
                    "in_charge": ONE,
                    "standby": TWO,
                }
                for number, word in ((2, "complete"), (3, "incomplete"))
            ],
        )

    def test_a_word_that_comes_late(self):
        """That the second one was complete once must not count again."""
        self.ask(ONE, "alone")
        found = self.ask(ONE, "together", number=1)
        self.assertIsNone(found["complete"])
        self.assertState(3, ONE, None)
        found = self.ask(ONE, "together", number=4)
        self.assertState(3, ONE, None)

    def test_a_word_that_was_on_its_way(self):
        """After "alone", the one in charge stores without the other. So nothing that it
        has said before can count any more, also if nothing else has changed."""
        self.ask(ONE, "alone")
        before = self.charge.shown()["number"]
        found = self.ask(ONE, "alone")
        self.assertGreater(found["number"], before)
        self.ask(ONE, "together", number=before)
        self.assertState(found["number"], ONE, None)

    def test_only_the_one_in_charge_says_that(self):
        self.ask(TWO, "alone")
        self.assertState(2, ONE, TWO)
        self.ask(ONE, "alone")
        self.ask(TWO, "together")
        self.assertState(3, ONE, None)

    def test_after_30_seconds_of_silence(self):
        self.ask(ONE)
        self.steady = 29.9
        self.assertEqual(self.ask(TWO, "take")["in_charge"], ONE)
        self.assertEqual(self.stops, 0)
        self.steady = 30
        found = self.ask(TWO, "take")
        self.assertEqual((found["number"], found["in_charge"]), (3, TWO))
        self.assertIsNone(found["complete"])
        self.assertEqual(self.stops, 1)
        self.assertEqual(self.charge.leader(), TWO)
        self.assertEqual(
            self.records()[-1],
            {
                "event": "oracle_in_charge",
                "number": 3,
                "in_charge": TWO,
                "former": ONE,
                "why": "silence",
            },
        )
        # It has the usual time to begin.
        self.ask(TWO, "together")
        self.steady = 59.9
        self.assertEqual(self.ask(ONE, "take")["in_charge"], TWO)
        self.steady = 60
        self.assertEqual(self.ask(ONE, "take")["in_charge"], ONE)

    def test_only_a_report_that_all_is_well_counts(self):
        self.steady = 20
        self.ask(ONE, well=False)
        self.ask(TWO)
        self.steady = 30
        self.assertEqual(self.ask(TWO, "take")["in_charge"], TWO)

    def test_a_report_from_before_the_number_has_changed(self):
        """It shows that the one in charge is there. Nobody else can show that."""
        for caller, well, expected in (
            (ONE, True, ONE),
            (ONE, False, TWO),
            (TWO, True, TWO),
        ):
            with self.subTest(caller=caller, well=well):
                self.doCleanups()
                self.setUp()
                self.steady = 20
                self.ask(caller, "take", number=0, well=well)
                self.steady = 30
                self.assertEqual(self.ask(TWO, "take")["in_charge"], expected)

    def test_a_report_keeps_it_in_charge(self):
        self.steady = 20
        self.ask(ONE)
        self.steady = 49.9
        self.assertEqual(self.ask(TWO, "take")["in_charge"], ONE)

    def test_nobody_takes_over_with_a_hole(self):
        self.ask(ONE, "alone")
        self.steady = 1000
        self.assertEqual(self.ask(TWO, "take")["in_charge"], ONE)
        self.assertEqual(self.ask(TWO, "take", number=2)["in_charge"], ONE)

    def test_nobody_takes_over_with_another_database(self):
        """The name is the same, but somebody has made it anew or put an old copy back."""
        self.ask(ONE, changes=7)
        self.steady = 1000
        good = {"history": "h", "changes": 7}
        for more in (
            {"place": "none"},
            {"place": "first"},
            {"history": "", "changes": 7},
            {"history": "b"},
            {"history": "b", "former": [("h", 6)]},
            {"changes": 6},
        ):
            with self.subTest(more=more):
                found = self.ask(TWO, "take", **{**good, **more})
                self.assertEqual(found["in_charge"], ONE)
        # It can have one that the other did not report any more.
        found = self.ask(TWO, "take", changes=8)
        self.assertEqual(found["in_charge"], TWO)
        # Now this one says how far it is.
        self.ask(TWO, "together", history="c", changes=1, former=[("h", 8)])
        self.steady = 2000
        found = self.ask(ONE, "take", history="h", changes=9)
        self.assertEqual(found["in_charge"], TWO)
        # The other one can have begun another history with a change that it did not name.
        found = self.ask(ONE, "take", history="d", changes=1, former=[("c", 1)])
        self.assertEqual(found["in_charge"], ONE)

    def test_one_that_only_looks(self):
        self.steady = 1000
        self.assertEqual(self.ask(TWO, "look", place="second")["in_charge"], ONE)

    def test_nobody_takes_over_with_an_old_answer(self):
        self.steady = 1000
        self.assertEqual(self.ask(TWO, "take", number=1)["in_charge"], ONE)

    def test_one_that_is_not_well_does_not_take_over(self):
        self.steady = 1000
        self.assertEqual(self.ask(TWO, "take", well=False)["in_charge"], ONE)

    def test_the_enforcement_point_ends_in_between(self):
        """The time begins again, because nobody could tell it anything."""
        self.steady = 1000
        self.open()
        self.assertState(2, ONE, TWO)
        self.assertEqual(self.ask(TWO, "take")["in_charge"], ONE)
        self.steady = 1030
        self.assertEqual(self.ask(TWO, "take")["in_charge"], TWO)
        self.open()
        self.assertState(3, TWO, None)

    def test_nothing_changes_without_its_record(self):
        def fail(db, record):
            raise ZeroDivisionError

        self.charge._put = fail
        self.steady = 1000
        with self.assertRaises(ZeroDivisionError):
            self.ask(TWO, "take")
        self.assertState(2, ONE, TWO)


class Declaring(ChargeCase):
    """The operator changes who is there."""

    def setUp(self):
        super().setUp()
        self.begin()

    def test_the_names_change_places(self):
        self.open(TWO, ONE)
        self.assertState(2, ONE, TWO)

    def test_the_standby_goes(self):
        """It misses everything from now on, also if somebody declares it again."""
        self.open(ONE)
        self.assertEqual(self.charge.leader(), ONE)
        self.assertIsNone(self.charge.problem())
        self.assertState(3, ONE, None)
        self.open()
        self.assertState(3, ONE, None)

    def test_nobody_can_be_complete(self):
        self.open(ONE)
        for _ in range(2):
            self.ask(ONE, "together")
        self.assertState(3, ONE, None)

    def test_another_standby(self):
        self.open(ONE, THREE)
        self.assertState(3, ONE, None)
        self.ask(ONE, "together")
        self.assertState(4, ONE, THREE)

    def test_the_one_in_charge_goes(self):
        """A complete standby takes over as always."""
        self.open(TWO, THREE)
        self.assertRegex(self.charge.problem(), "oracle-1 .* does not declare")
        self.steady = 30
        self.assertEqual(self.ask(TWO, "take")["in_charge"], TWO)
        self.assertIsNone(self.charge.problem())

    def test_the_one_in_charge_goes_and_nobody_has_everything(self):
        self.ask(ONE, "alone")
        self.open(TWO)
        self.assertIsNone(self.charge.leader())
        self.assertRegex(self.charge.problem(), "ktp-admin oracle give")
        self.steady = 1000
        self.assertEqual(self.ask(TWO, "take", place="second")["in_charge"], ONE)


class Giving(ChargeCase):
    def setUp(self):
        super().setUp()
        self.begin()

    def give(self, name="oracle-2", *, loses=False):
        self.charge.give(name, "maintenance", loses=loses, by=OPERATOR)

    def test_the_operator_decides(self):
        self.give()
        self.assertEqual(self.charge.leader(), TWO)
        self.assertEqual(self.stops, 1)
        self.assertEqual(
            self.records()[-1],
            {
                "event": "oracle_in_charge",
                "number": 3,
                "in_charge": TWO,
                "former": ONE,
                "why": "operator",
                "by": OPERATOR,
                "reason": "maintenance",
                "loses": False,
            },
        )
        self.assertEqual(self.accepted, [])

    def test_one_that_was_complete(self):
        """It is not there, or somebody has set it back since then."""
        self.ask(ONE, changes=5)
        self.steady = 1
        self.ask(TWO, changes=5)
        self.steady = 31
        with self.assertRaises(Refusal):
            self.give()
        for _ in range(2):
            self.ask(TWO, changes=4)
        with self.assertRaises(Refusal):
            self.give()
        self.ask(TWO, changes=5)
        # After an upgrade, the one in charge begins with something else.
        self.ask(ONE, history="b", changes=1, former=[["h", 5]])
        with self.assertRaises(Refusal):
            self.give()
        self.ask(TWO, history="b", changes=1, former=[["h", 5]])
        self.give()
        self.assertEqual(self.charge.leader(), TWO)

    def test_one_that_has_said_nothing_since_the_start(self):
        """It was complete, but nobody knows whether it still is."""
        self.ask(ONE, changes=5)
        self.open()
        with self.assertRaises(Refusal) as caught:
            self.give()
        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(self.charge.leader(), ONE)

    def test_one_that_misses_changes(self):
        """The operator has to say that they may be lost."""
        self.ask(ONE, "alone")
        with self.assertRaises(Refusal) as caught:
            self.give()
        self.assertEqual(caught.exception.status, 409)
        self.assertRegex(caught.exception.message, "--lose-changes")
        self.assertState(3, ONE, None)
        self.give(loses=True)
        self.assertState(4, TWO, None)
        self.assertIs(self.records()[-1]["loses"], True)
        self.assertEqual(self.accepted, [TWO])

    def test_nothing_is_accepted_if_that_is_not_stored(self):
        self.ask(ONE, "alone")
        real, accepted = self.store.write, []

        @contextmanager
        def write(**more):
            """The disk is full, as it turns out at the end."""
            with real(**more) as db:
                yield db
                accepted.extend(self.accepted)
                raise sqlite3.OperationalError

        with (
            patch.object(self.store, "write", write),
            self.assertRaises(sqlite3.OperationalError),
        ):
            self.give(loses=True)
        self.assertEqual(accepted, [TWO])
        self.assertEqual(self.charge.leader(), ONE)
        self.assertEqual(self.accepted, [])

    def test_nothing_is_lost_if_nobody_has_anything(self):
        """This one was in charge before, or there is only one."""
        for name in ("oracle-1", "oracle-3", "", "oracle:zone:test:oracle-2"):
            with self.subTest(name=name), self.assertRaises(Refusal) as caught:
                self.give(name, loses=name != "oracle-1")
            if name == "oracle-1":
                self.assertRegex(caught.exception.message, "in charge already")
        self.assertState(2, ONE, TWO)

    def test_an_enforcement_point_that_knows_nothing(self):
        """Nobody can say whether something is lost."""
        with self.store.write() as db:
            db.execute("DELETE FROM charge")
        self.open()
        with self.assertRaises(Refusal):
            self.give()
        self.give(loses=True)
        self.assertState(1, TWO, None)
        self.assertIsNone(self.records()[-1]["former"])
        self.assertNotIn("compared_with", self.records()[-1])

    def test_which_one_knows_more(self):
        """The enforcement point has forgotten who was in charge, but each of them says
        how far it is."""
        one, two = {"place": "first", "changes": 7}, {"place": "second", "changes": 7}
        later = {"history": "b", "changes": 1}
        empty = {"place": "none", "history": ""}
        for more, others, newest in (
            ({}, {}, [ONE, TWO]),
            ({}, {"changes": 6}, [ONE]),
            ({}, {"changes": 8}, [TWO]),
            ({}, {"history": "b"}, []),
            ({}, {"place": "first", **later, "former": [["h", 7]]}, [TWO]),
            ({}, {"place": "first", **later, "former": [["h", 6]]}, []),
            # It has just begun to follow, or it is empty.
            ({}, {"history": "", "changes": 0}, [ONE]),
            ({}, empty, [ONE]),
            ({}, {**empty, "filled": True}, []),
        ):
            with self.subTest(more=more, others=others):
                with self.store.write() as db:
                    db.execute("DELETE FROM charge")
                self.open()
                self.ask(ONE, **{**one, **more})
                self.assertIsNone(self.charge.shown()["newest"])
                with self.assertRaises(Refusal):
                    self.give("oracle-1")
                self.ask(TWO, **{**two, **others})
                self.assertEqual(self.charge.shown()["newest"], newest)
                self.steady += 31
                self.assertIsNone(self.charge.shown()["newest"])
                self.ask(ONE, **{**one, **more})
                self.ask(TWO, **{**two, **others})
                for name in (ONE, TWO):
                    if name not in newest:
                        with self.assertRaises(Refusal):
                            self.give(name.rpartition(":")[2])
                if newest:
                    # Nothing gets lost then.
                    self.give(newest[-1].rpartition(":")[2])
                    self.assertEqual(self.charge.leader(), newest[-1])
                    # Whoever reads that later knows what this one has.
                    others_have = "history" not in others or others["history"]
                    expected = [ONE if newest[-1] == TWO else TWO] * bool(others_have)
                    self.assertEqual(self.records()[-1]["compared_with"], expected)
                    # What that one has said counts from now on.
                    said = {ONE: {**one, **more}, TWO: {**two, **others}}[newest[-1]]
                    with self.assertRaises(Refusal):
                        self.ask(newest[-1], "take", **{**said, "history": "c"})
                    found = self.ask(newest[-1], "take", **said)
                    self.assertEqual(found["history"], said.get("history", "h"))
                    self.assertIsNone(self.charge.shown()["newest"])

    def test_the_last_one_that_is_declared(self):
        self.ask(ONE, "alone")
        self.open(TWO)
        self.give(loses=True)
        self.assertEqual((self.charge.leader(), self.charge.problem()), (TWO, None))


class Losing(ChargeCase):
    """Somebody has put an old copy in the place of the one in charge."""

    def setUp(self):
        super().setUp()
        self.begin()
        self.report("a", 10, former=[["h", 1]])

    def report(self, history, changes, caller=ONE, **more):
        about = {"place": "first", "history": history, "changes": changes}
        return self.ask(caller, **about, **more)

    def assertRefused(self, *about, times=2, wish="take", **more):
        for _ in range(times):
            with self.assertRaises(Refusal) as caught:
                self.report(*about, wish=wish, **more)
        found = caught.exception.status, caught.exception.code
        self.assertEqual(found, (409, "OLD"))
        if wish == "take" and times > 1:
            expected = "oracle-1 has lost changes.*oracle give"
            self.assertRegex(self.charge.problem(), expected)

    def test_it_knows_less_than_before(self):
        self.report("a", 10)
        self.report("a", 11)
        self.assertRefused("a", 10)
        # That may have been another program with the same name.
        self.report("a", 11)
        self.assertIsNone(self.charge.problem())

    def test_one_message_that_comes_late(self):
        """It counts for nothing, and says nothing about the one that has sent it."""
        for _ in range(2):
            self.report("a", 11)
            self.assertRefused("a", 10, times=1)
            self.assertIsNone(self.charge.problem())

    def test_messages_of_one_that_is_at_work(self):
        """However many of them come late, it is the right one."""
        self.report("a", 11)
        for wish in ("look", "alone", "together", "behind"):
            self.assertRefused("a", 10, wish=wish)
        self.assertIsNone(self.charge.problem())
        self.assertEqual(self.charge.shown()["complete"], TWO)

    def test_a_message_from_an_earlier_time(self):
        """It could name what nobody here knows. The true one must not look old then."""
        number = self.charge.shown()["number"]
        self.report("b", 5, number=number - 1)
        self.report("b", 5, number=number + 1)
        self.report("a", 10)
        # Whoever would still take over begins a history of its own next.
        self.report("b", 5, wish="take", former=[["a", 10]])
        self.report("a", 10)

    def test_another_history_that_goes_on_from_there(self):
        for former in ([], [["h", 1]], [["a", 9]], [["b", 10], ["h", 12]]):
            with self.subTest(former=former):
                self.assertRefused("c", 12, former=former)
        former = [["h", 1], ["a", 10], ["b", 0]]
        self.assertEqual(self.report("c", 1, former=former)["history"], "c")
        self.assertIsNone(self.charge.problem())
        self.assertRefused("a", 12)

    def test_how_far_it_was_stays_known(self):
        """Otherwise an old copy could go on after everything has started again."""
        self.report("a", 12)
        self.open()
        for about in (("h", 99), ("", 0), ("c", 1), ("a", 11)):
            with self.subTest(about=about):
                self.assertRefused(*about)
        self.assertEqual(self.report("a", 12)["history"], "a")
        self.open()
        self.steady += 30
        for about, taken in ((("h", 9), False), (("a", 11), False), (("a", 12), True)):
            history, changes = about
            found = self.ask(TWO, "take", history=history, changes=changes)
            self.assertEqual(found["in_charge"] == TWO, taken)

    def test_what_is_stored_at_once(self):
        """Which history it is must stay. If the last number gets lost, an older one is
        as right, so nobody waits for the disk then."""
        with patch.object(self.store, "write", wraps=self.store.write) as write:
            self.report("a", 11)
            self.report("a", 11)
            self.report("b", 1, former=[["a", 11]])
        waited = [call.kwargs["wait"] for call in write.call_args_list]
        self.assertEqual(waited, [False, True])

    def test_the_other_one_takes_over(self):
        """Nothing is lost then."""
        for second in range(31):
            self.steady = second
            self.assertRefused("a", 9)
        found = self.ask(TWO, "take", history="a", changes=10)
        self.assertEqual((found["in_charge"], found["history"]), (TWO, "a"))
        self.assertRefused("a", 9, caller=TWO, times=1)
        self.assertIsNone(self.charge.problem())
        # It has to go on from there, too.
        with self.assertRaises(Refusal):
            self.report("c", 1, TWO, former=[["a", 9]])
        self.report("c", 1, TWO, former=[["a", 11]])
        self.assertEqual(self.report("a", 9)["in_charge"], TWO)

    def test_the_operator_gives_it_to_a_complete_one(self):
        self.ask(TWO, "take", history="a", changes=10)
        self.charge.give("oracle-2", "why", loses=False, by=OPERATOR)
        with self.assertRaises(Refusal):
            self.report("b", 1, TWO)
        self.report("b", 1, TWO, former=[["a", 10]])

    def test_nothing_ends_if_the_rest_cannot_be_forgotten(self):
        """Otherwise this one would be in charge, and nothing that it says would count."""
        for _ in range(2):
            self.assertRefused("a", 9)
        self.assertRegex(self.charge.problem(), "lost changes")
        self.steady += 50
        before = self.records()
        full = sqlite3.OperationalError("database or disk is full")
        with (
            patch.object(self.charge, "_accept", side_effect=full),
            self.assertRaises(sqlite3.OperationalError),
        ):
            self.charge.give("oracle-1", "why", loses=True, by=OPERATOR)
        self.assertRegex(self.charge.problem(), "lost changes")
        self.assertEqual(self.records(), before)
        self.charge.give("oracle-1", "why", loses=True, by=OPERATOR)
        self.assertIsNone(self.charge.problem())
        self.assertEqual(self.charge.shown()["silent_seconds"], 0)

    def test_the_operator_accepts_that(self):
        with self.assertRaises(Refusal) as caught:
            self.charge.give("oracle-1", "why", loses=False, by=OPERATOR)
        self.assertRegex(caught.exception.message, "--lose-changes")
        self.assertRefused("a", 9)
        self.charge.give("oracle-1", "why", loses=True, by=OPERATOR)
        self.assertIsNone(self.charge.problem())
        # Whatever it has is right now, also if this one starts again.
        self.open()
        found = self.report("a", 9, wish="take")
        self.assertEqual((found["in_charge"], found["complete"]), (ONE, None))
        self.assertEqual(found["history"], "i")
        # A message from before says nothing about what it has begun now.
        self.assertRefused("a", 10, wish="look")
        self.assertEqual(self.report("i", 1)["history"], "i")
        self.assertRefused("a", 10)
        self.assertIs(self.records()[-1]["loses"], True)


class Starting(ChargeCase):
    """The one in charge begins again. Its database can be an old copy although nobody was
    told of what it misses."""

    def setUp(self):
        super().setUp()
        self.begin()
        self.say(ONE, "look", ["h", 5])
        self.say(TWO, "take", ["h", 5])
        self.steady = 10

    def say(self, caller, wish, *lines, **more):
        *former, (history, changes) = lines
        place = "first" if caller == ONE else "second"
        about = {"place": place, "history": history, "changes": changes, **more}
        return self.ask(caller, wish, former=former, **about)

    def assertWaits(self, found, expected):
        self.assertIs(found["waits"], expected is not None)
        if expected is not None:
            self.assertRegex(found["why"], expected)
        self.assertEqual(found["in_charge"], ONE)

    def test_it_waits_for_the_other_one(self):
        for _ in range(4):
            self.assertWaits(self.say(ONE, "take", ["h", 5]), "oracle-2 can know more")
            # That is no trouble yet.
            self.assertIsNone(self.charge.problem())
            self.steady += 3
        self.assertEqual(self.steady, 22)
        self.steady -= 2.1
        self.say(TWO, "take", ["h", 5])
        self.steady += 3
        self.assertWaits(self.say(ONE, "take", ["h", 5]), None)
        self.assertEqual(self.charge.shown()["complete"], TWO)

    def test_the_other_one_does_not_come(self):
        """Then nobody could know it, and the zone goes on."""
        for second in range(10, 20, 2):
            self.steady = second
            self.assertWaits(self.say(ONE, "take", ["h", 5]), "oracle-2 can know more")
        self.steady = 20
        self.assertWaits(self.say(ONE, "take", ["h", 5]), None)
        # At its next start it has to wait again.
        self.say(ONE, "look", ["h", 5])
        self.steady = 21
        self.assertWaits(self.say(ONE, "take", ["h", 5]), "oracle-2 can know more")
        # Also if it did not get as far as that.
        self.steady = 40
        self.assertWaits(self.say(ONE, "take", ["h", 5]), "oracle-2 can know more")

    def test_nobody_waits_for_one_that_misses_something(self):
        self.say(ONE, "alone", ["h", 5])
        self.assertWaits(self.say(ONE, "take", ["h", 5]), None)
        self.open(ONE)
        self.assertWaits(self.say(ONE, "take", ["h", 5]), None)

    def test_the_other_one_has_more(self):
        """Then it goes on, and nobody has to wait."""
        for more in (["h", 6], ["h", 9]):
            with self.subTest(more=more):
                self.say(TWO, "take", more)
                found = self.say(ONE, "take", ["h", 5])
                self.assertEqual((found["in_charge"], found["history"]), (TWO, "h"))
                self.assertIsNone(self.charge.problem())
                record = self.records()[-1]
                self.assertEqual((record["why"], record["former"]), ("behind", ONE))
            self.doCleanups()
            self.setUp()
        # That can also be a history that nobody has named.
        self.say(TWO, "take", ["h", 5], ["b", 1])
        self.assertEqual(self.say(ONE, "take", ["h", 5])["in_charge"], TWO)
        # What was named before counts for the new one, too.
        with self.assertRaises(Refusal):
            self.ask(TWO, "take", history="h", changes=4)

    def test_the_other_one_could_not_take_over(self):
        """Then the operator has to look, or it has to get well."""
        expected = "oracle-1 misses changes that oracle-2 has.*an old copy. See"
        self.say(TWO, "take", ["h", 9], well=False)
        self.assertWaits(self.say(ONE, "take", ["h", 5]), expected)
        self.assertRegex(self.charge.problem(), expected)
        # That stays, whoever is there.
        self.steady += 100
        self.assertWaits(self.say(ONE, "take", ["h", 5]), expected)
        self.steady += 100
        self.assertWaits(self.say(ONE, "take", ["h", 5]), expected)
        self.say(TWO, "take", ["h", 9])
        self.assertEqual(self.say(ONE, "take", ["h", 5])["in_charge"], TWO)

    def test_the_other_one_has_one_more_and_could_not_take_over(self):
        """That is what a crash can leave, and then nobody was told that it was done. But
        it can also be the last change before a copy, and the other one just starts."""
        for second in range(10, 20, 2):
            self.steady = second
            self.say(TWO, "take", ["h", 6], well=False)
            self.assertWaits(self.say(ONE, "take", ["h", 5]), "oracle-2 can know more")
            self.assertIsNone(self.charge.problem())
        self.steady = 20
        self.say(TWO, "take", ["h", 6], well=False)
        self.assertWaits(self.say(ONE, "take", ["h", 5]), None)
        self.assertIsNone(self.charge.problem())

    def test_the_other_one_has_one_more_and_gets_well(self):
        self.say(TWO, "take", ["h", 6], well=False)
        self.assertWaits(self.say(ONE, "take", ["h", 5]), "oracle-2 can know more")
        self.steady += 1
        self.say(TWO, "take", ["h", 6])
        self.assertEqual(self.say(ONE, "take", ["h", 5])["in_charge"], TWO)

    def test_the_other_one_has_one_more_and_misses_something(self):
        """It could not take over anyway."""
        self.say(ONE, "alone", ["h", 5])
        self.say(TWO, "take", ["h", 6], well=False)
        self.assertWaits(self.say(ONE, "take", ["h", 5]), None)

    def test_both_have_something_else(self):
        self.say(ONE, "alone", ["h", 5])
        self.say(TWO, "take", ["h", 9])
        found = self.say(ONE, "take", ["h", 5], ["b", 3])
        expected = "oracle-1 misses changes that oracle-2 has.*and it went on with that"
        self.assertWaits(found, expected)
        # The operator can give it to either of them, but only with a loss.
        for name in ("oracle-1", "oracle-2"):
            with self.assertRaises(Refusal):
                self.charge.give(name, "why", loses=False, by=OPERATOR)
        self.charge.give("oracle-1", "why", loses=True, by=OPERATOR)
        self.assertIsNone(self.charge.problem())
        self.assertWaits(self.say(ONE, "take", ["h", 5], ["b", 3]), None)

    def test_both_have_something_else_and_nobody_has_said_so(self):
        """That the other one is complete does not help. Each of them would lose what
        only it has."""
        for wish in ("take", "behind"):
            with self.subTest(wish=wish):
                self.doCleanups()
                self.setUp()
                self.say(TWO, "take", ["h", 5], ["c", 9])
                self.say(ONE, wish, ["h", 5], ["b", 3])
                self.assertEqual(self.charge.shown()["complete"], TWO)
                self.assertEqual(self.charge.leader(), ONE)
                self.assertRegex(self.charge.problem(), "oracle-1 misses changes")

    def test_the_other_one_has_more_but_is_away_again(self):
        """It cannot go on now, and at its next report it can."""
        self.say(TWO, "take", ["h", 9])
        self.steady += 4
        self.say(ONE, "behind", ["h", 5])
        self.assertEqual(self.charge.leader(), ONE)
        self.assertRegex(self.charge.problem(), "oracle-1 misses changes")
        self.say(TWO, "take", ["h", 9])
        self.say(ONE, "behind", ["h", 5])
        self.assertEqual(self.charge.leader(), TWO)

    def test_the_other_one_is_new(self):
        """It has nothing, or it was in charge of something else."""
        self.say(ONE, "alone", ["h", 5])
        for about in ({"place": "none"}, {}, {"place": "none", "filled": True}):
            with self.subTest(about=about):
                self.say(TWO, "take", ["", 0], **about)
                self.assertWaits(self.say(ONE, "take", ["h", 5]), None)
        self.say(TWO, "take", ["x", 9])
        self.assertWaits(self.say(ONE, "take", ["h", 5]), None)

    def test_it_sees_only_at_work_that_it_misses_something(self):
        """It has compared both, so this program does not have to."""
        self.say(TWO, "take", ["h", 5])
        self.say(ONE, "behind", ["h", 5], ["b", 2])
        self.assertRegex(self.charge.problem(), "oracle-1 misses changes")
        # The other one was replaced.
        self.say(ONE, "look", ["h", 5], ["b", 2])
        self.assertIsNone(self.charge.problem())
        self.say(TWO, "take", ["h", 5], ["b", 4])
        self.say(ONE, "behind", ["h", 5], ["b", 2])
        self.assertEqual(self.charge.leader(), TWO)
        self.assertEqual(self.records()[-1]["why"], "behind")


class Showing(ChargeCase):
    def test_what_an_operator_sees(self):
        self.begin()
        self.steady = 12.4
        self.assertEqual(
            self.charge.shown(),
            {
                "declared": [ONE, TWO],
                "number": 2,
                "in_charge": ONE,
                "complete": TWO,
                "silent_seconds": 12,
                "why": None,
                "trouble": None,
                "newest": None,
            },
        )

    def test_a_complete_standby_that_could_not_take_over(self):
        """It has everything, but nobody would be there if the other one was lost."""
        self.begin()

        def assertTrouble(expected):
            self.assertEqual(self.charge.shown()["trouble"], expected)
            found = expected and (
                f"oracle-2 has everything, but could not take over now: {expected}"
            )
            self.assertEqual(self.charge.warnings(), [found] if found else [])

        self.open()
        # It has time to say something after a start.
        self.steady = 29.9
        self.ask(ONE)
        assertTrouble(None)
        self.steady = 30
        assertTrouble("it has said nothing for 30 seconds")
        self.ask(TWO, "take", well=False)
        assertTrouble("it has a problem of its own")
        self.ask(TWO, "take")
        assertTrouble(None)
        self.steady = 59
        self.ask(ONE)
        assertTrouble(None)
        self.steady = 60
        assertTrouble("it has said nothing for 30 seconds")
        # Somebody has set it back, or made it anew.
        self.ask(TWO, "take")
        self.ask(ONE, changes=5)
        for _ in range(2):
            # What the other one has just done can be on its way.
            assertTrouble(None)
            self.ask(TWO, "take", changes=4)
        old = "it misses changes that oracle-1 had, so its database can be an old copy"
        assertTrouble(old)
        self.ask(TWO, "take", place="none", history="")
        assertTrouble(old)
        self.ask(TWO, "take", changes=5)
        assertTrouble(None)
        self.ask(ONE, "alone", changes=5)
        self.assertIsNone(self.charge.shown()["trouble"])

    def test_a_standby_that_has_just_got_everything(self):
        """What it said before that is about the time when it missed something."""
        self.begin()
        for well in (True, False):
            with self.subTest(well=well):
                self.ask(ONE, "alone", changes=5)
                for _ in range(2):
                    self.ask(TWO, changes=4, well=well)
                self.ask(ONE, "together", changes=5)
                self.assertIsNone(self.charge.shown()["trouble"])
                self.assertEqual(self.charge.warnings(), [])
                # But the operator has to wait until it has said that itself.
                with self.assertRaises(Refusal):
                    self.charge.give("oracle-2", "why", loses=False, by=OPERATOR)
        # From now on, what it says counts, and also if it says nothing.
        self.ask(TWO, "take", changes=5, well=False)
        self.assertRegex(self.charge.shown()["trouble"], "a problem of its own")
        self.ask(TWO, "take", changes=4)
        self.assertRegex(self.charge.shown()["trouble"], "can be an old copy")
        self.ask(ONE, "alone", changes=5)
        self.ask(ONE, "together", changes=5)
        self.steady = 30
        self.assertRegex(self.charge.shown()["trouble"], "said nothing")

    def test_a_standby_that_is_not_complete(self):
        self.assertEqual(self.charge.warnings(), [])
        self.begin()
        self.assertEqual(self.charge.warnings(), [])
        self.ask(ONE, "alone")
        (text,) = self.charge.warnings()
        self.assertRegex(text, "oracle-2 .* cannot take over")
        self.open(ONE)
        self.assertEqual(self.charge.warnings(), [])


if __name__ == "__main__":
    unittest.main()
