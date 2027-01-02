"""What the enforcement point remembers of the Oracles and of the supervisors."""

import sqlite3
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.common.supervisors import read_supervisors
from kinetic_trust_service.server.enforcement.app import UPGRADES
from kinetic_trust_service.server.enforcement.presence import Presence
from kinetic_trust_service.server.enforcement.reached import Reached

from .test_store import StoreCase
from .test_supervisors import supervision
from .zone import ZONE

ONE, TWO = "oracle:zone:test:oracle-1", "oracle:zone:test:oracle-2"


def state(run, epoch, revision, former=None, end=None):
    """``end`` is how far the ``former`` run had come."""
    about = former and {"run": former, "revision": end}
    return {"run": run, "epoch": epoch, "revision": revision, "former": about}


class Remembering(StoreCase):
    """An Oracle with an old database does not know what was taken away since then."""

    def setUp(self):
        super().setUp()
        self.path = self.path.with_name("pep.db")
        Store.create(self.path, owner="pep", upgrades=UPGRADES)
        self.leader = ONE
        self.store, self.records = None, []
        self.start()

    def start(self):
        if self.store is not None:
            self.store.close()
        self.store = Store(self.path, owner="pep", upgrades=UPGRADES)
        self.addCleanup(self.store.close)
        self.reached = Reached(
            self.store, leader=lambda: self.leader, put=self.put, now=lambda: 0
        )

    def put(self, db, record):
        self.records.append(record["content"])

    def hear(self, *found, of=ONE):
        """Return about which run the Oracle has to say more, or None."""
        with self.store.write() as db:
            return self.reached.hear(db, of, state(*found))

    def take(self, *found, asked=None):
        """Say whether an answer counts. ``asked`` is from before the question."""
        asked = asked or self.reached.known()
        with self.store.write() as db:
            return self.reached.take(db, asked, state(*found))

    def forget(self, name):
        """Take this Oracle as it is, as in the transaction that gives it the charge."""
        remember = None
        try:
            with self.store.write() as db:
                remember = self.reached.forget(db, name)
        except BaseException:
            remember()
            raise

    def test_a_number_only_grows(self):
        self.assertTrue(self.take("run-1", 1, 5))
        self.assertTrue(self.take("run-1", 1, 5))
        self.assertTrue(self.take("run-1", 1, 6))
        self.assertIsNone(self.reached.problem())
        self.assertFalse(self.take("run-1", 1, 5))

    def test_another_run_says_what_became_of_this_one(self):
        self.take("run-1", 1, 5)
        self.assertTrue(self.take("run-2", 5, 5, "run-1", 5))
        # This program has not heard of the one in between.
        self.assertTrue(self.take("run-4", 9, 12, "run-2", 7))
        # It has more by now than the former one had, and some of that is missing.
        self.assertFalse(self.take("run-5", 20, 30, "run-4", 11))

    def test_an_old_copy_that_was_started_more_than_once(self):
        """Its numbers are as high again, and the first start has asked for nothing."""
        self.take("run-1", 1, 5)
        self.assertEqual(self.hear("copy-1", 4, 6), "run-1")
        self.assertIsNone(self.reached.problem())
        self.assertFalse(self.take("copy-2", 7, 8, "run-1", 4))
        self.assertIn("oracle-1 has lost changes", self.reached.problem())

    def test_a_copy_from_before_that_run(self):
        self.take("run-1", 1, 5)
        self.assertFalse(self.take("copy-2", 7, 8, "run-1", None))
        self.assertIn("oracle-1", self.reached.problem())

    def test_a_stop_says_it_as_soon_as_somebody_has_asked(self):
        """Then nobody has to wait for an action."""
        self.take("run-1", 1, 5)
        self.assertEqual(self.hear("copy-1", 4, 4), "run-1")
        self.assertIsNone(self.hear("copy-1", 4, 4, "run-1", 4))
        self.assertIn("oracle-1", self.reached.problem())

    def test_a_stop_of_the_next_run(self):
        self.take("run-1", 1, 5)
        self.assertEqual(self.hear("run-2", 5, 8), "run-1")
        self.assertIsNone(self.hear("run-2", 5, 8, "run-1", 5))
        self.assertIsNone(self.hear("run-2", 5, 9))
        self.assertFalse(self.take("run-3", 8, 8, "run-2", 8))

    def test_a_stop_of_the_next_run_before_the_answer(self):
        """The answer says nothing about the run that this program knows by then."""
        self.take("run-1", 1, 5)
        asked = self.reached.known()
        self.hear("run-2", 5, 9, "run-1", 5)
        with self.store.write() as db:
            self.assertFalse(self.reached.take(db, asked, state("run-1", 1, 6)))
        self.assertIsNone(self.reached.problem())
        self.assertTrue(self.take("run-2", 5, 9))

    def test_an_answer_that_does_not_say_it(self):
        """It is not wrong for certain, so the next one can be right."""
        self.take("run-1", 1, 5)
        for about in ((), ("run-0", 9)):
            self.assertFalse(self.take("run-2", 9, 9, *about))
            self.assertIsNone(self.reached.problem())
        self.assertTrue(self.take("run-2", 9, 9, "run-1", 5))

    def test_what_a_stop_says_counts_as_well(self):
        self.take("run-1", 1, 5)
        self.hear("run-1", 1, 8)
        self.assertFalse(self.take("run-1", 1, 7))

    def test_a_late_stop_changes_nothing(self):
        for late in ("run-1", 1, 5), ("run-0", 1, 3), ("run-0", 1, 9):
            self.take("run-1", 1, 8)
            self.hear(*late)
            self.assertIsNone(self.reached.problem())
            self.assertTrue(self.take("run-1", 1, 8))

    def test_an_answer_from_before_a_newer_stop(self):
        """Both were on their way at the same time. Another check finds that."""
        self.take("run-1", 1, 5)
        asked = self.reached.known()
        self.hear("run-1", 1, 6)
        self.assertTrue(self.take("run-1", 1, 5, asked=asked))
        self.assertFalse(self.take("run-1", 1, 5))

    def test_until_the_right_one_is_back(self):
        self.take("run-1", 1, 5)
        for _ in range(2):
            for copy in "copy-1", "copy-2":
                self.assertFalse(self.take(copy, 50, 60, "run-1", 3))
                self.hear(copy, 50, 70, "run-1", 3)
                self.hear(copy, 50, 70)
                self.assertIn("oracle-1", self.reached.problem())
                # Also if this one was faster.
                self.hear("run-1", 1, 6)
                self.assertIn("oracle-1", self.reached.problem())
            self.start()
        self.assertEqual(
            self.records,
            [
                {
                    "event": "oracle_set_back",
                    "oracle": ONE,
                    "had": {"run": "run-1", "revision": 5},
                    "has": state("copy-1", 50, 60, "run-1", 3),
                }
            ],
        )
        self.assertIsNone(self.hear("run-2", 6, 7, "run-1", 6))
        self.assertIsNone(self.reached.problem())
        self.assertTrue(self.take("run-2", 6, 7))
        events = [record["event"] for record in self.records]
        self.assertEqual(events, ["oracle_set_back", "oracle_has_all_again"])

    def test_less_within_one_run(self):
        """Somebody has written into its database. Later runs cannot tell that any more."""
        self.take("run-1", 1, 5)
        self.assertFalse(self.take("run-1", 1, 4))
        self.start()
        for found in (("run-1", 1, 9), ("run-2", 9, 9, "run-1", 9)):
            self.assertFalse(self.take(*found))
            self.hear(*found)
            self.assertIn("oracle-1", self.reached.problem())

    def test_the_operator_takes_it_as_it_is(self):
        self.take("run-1", 1, 5)
        self.take("copy-1", 3, 3, "run-1", 3)
        real = self.store.write

        @contextmanager
        def write():
            """The disk is full, as it turns out at the end."""
            with real() as db:
                yield db
                raise sqlite3.OperationalError

        with patch.object(self.store, "write", write):
            with self.assertRaises(sqlite3.OperationalError):
                self.forget(ONE)
        self.assertIsNotNone(self.reached.problem())
        self.forget(ONE)
        self.forget(TWO)
        self.assertIsNone(self.reached.problem())
        self.start()
        self.assertTrue(self.take("copy-1", 3, 3))
        self.assertFalse(self.take("copy-1", 3, 2))

    def test_a_message_while_it_is_forgotten(self):
        """It waits for the database, and then it is the first one."""
        self.take("run-1", 1, 5)
        self.take("copy-1", 3, 3, "run-1", 3)
        real = self.store.write

        @contextmanager
        def write():
            with real() as db:
                yield db
            with real() as db:
                self.reached.hear(db, ONE, state("copy-1", 3, 4))

        with patch.object(self.store, "write", write):
            self.forget(ONE)
        self.assertIsNone(self.reached.problem())
        self.start()
        self.assertIsNone(self.reached.problem())

    def test_an_answer_to_a_question_from_before(self):
        """The operator has taken this Oracle as it is meanwhile."""
        self.take("run-1", 1, 5)
        asked = self.reached.known()
        self.forget(ONE)
        with self.store.write() as db:
            self.assertFalse(self.reached.take(db, asked, state("run-1", 1, 4)))
        self.assertIsNone(self.reached.problem())
        self.assertTrue(self.take("run-1", 1, 4))

    def test_it_lasts_beyond_this_program(self):
        self.take("run-1", 1, 5)
        self.hear("run-1", 1, 6)
        self.start()
        self.assertFalse(self.take("run-2", 5, 5, "run-1", 5))

    def test_each_oracle_has_numbers_of_its_own(self):
        self.take("run-1", 1, 50)
        self.leader = TWO
        self.assertTrue(self.take("run-9", 1, 2))
        self.assertFalse(self.take("run-9", 1, 1))
        self.assertIn("oracle-2", self.reached.problem())
        # Nobody asks that one any more.
        self.leader = ONE
        self.assertIsNone(self.reached.problem())
        self.assertTrue(self.take("run-1", 1, 50))

    def test_nobody_is_in_charge(self):
        self.leader = None
        self.assertIsNone(self.reached.problem())

    def test_the_same_again_needs_no_disk(self):
        self.take("run-1", 1, 5)
        with self.store.write() as db:
            before = db.total_changes
            self.reached.take(db, self.reached.known(), state("run-1", 1, 5))
            self.reached.hear(db, ONE, state("run-1", 1, 4))
            self.assertEqual(db.total_changes, before)

    def test_every_stop_waits_for_the_disk(self):
        """One about nothing is there to measure the others."""
        log = self.path.with_name("pep.db-wal")
        for count in range(3):
            before = log.stat().st_size
            with self.store.write() as db:
                found = self.reached.stop(db, ONE, state("run-1", 1, 5))
            self.assertIsNone(found)
            with self.subTest(count):
                self.assertGreater(log.stat().st_size, before)
        with self.store.write() as db:
            self.assertEqual(self.reached.stop(db, ONE, state("run-2", 6, 6)), "run-1")


class There(unittest.TestCase):
    """Who could agree to an action, if somebody asked now."""

    def setUp(self):
        self.now, self.steady = 1_800_000_000_000, 50.0
        self.supervisors = read_supervisors(supervision(), ZONE)
        self.presence = Presence(
            self.supervisors,
            longest=300,
            now=lambda: self.now,
            steady=lambda: self.steady,
        )

    def see(self, name, kind="supervisor"):
        caller = SimpleNamespace(kind=kind, ktp_id=f"{kind}:{ZONE}:{name}")
        self.presence.saw(caller)

    def test_nobody_was_there(self):
        self.assertEqual(self.presence.there(), {"assisted": None, "regulated": None})

    def test_everybody_has_to_be_there(self):
        """The one that was away for longer counts."""
        first = self.now
        self.see("checker-1")
        self.assertIsNone(self.presence.there()["assisted"])
        self.now += 1000
        self.see("checker-2")
        self.assertEqual(self.presence.there()["assisted"], first)
        self.now += 1000
        self.see("checker-1")
        self.assertEqual(self.presence.there()["assisted"], first + 1000)
        self.assertIsNone(self.presence.there()["regulated"])
        self.see("approver")
        self.assertEqual(self.presence.there()["regulated"], self.now)

    def test_a_clock_that_was_wrong_for_a_moment(self):
        """Somebody would be there for longer, or again after a while."""
        right = self.now
        self.now += 100_000
        self.see("approver")
        self.assertEqual(self.presence.there()["regulated"], self.now)
        self.now = right
        self.assertIsNone(self.presence.there()["regulated"])
        self.assertIn("approver", " ".join(self.presence.warnings()))
        self.steady, self.now = self.steady + 299.9, right + 299_900
        self.assertEqual(self.presence.there()["regulated"], right + 100_000)
        self.steady += 0.1
        self.assertIsNone(self.presence.there()["regulated"])
        self.assertIn("approver", " ".join(self.presence.warnings()))
        self.see("approver")
        self.assertEqual(self.presence.there()["regulated"], self.now)

    def test_others_do_not_count(self):
        self.see("approver", kind="agent")
        self.see("somebody")
        self.assertIsNone(self.presence.there()["regulated"])

    def test_a_zone_without_supervisors(self):
        presence = Presence(None, longest=300, now=lambda: self.now)
        presence.saw(SimpleNamespace(kind="supervisor", ktp_id="supervisor:x:y"))
        self.assertEqual(presence.there(), {"assisted": None, "regulated": None})
        self.assertEqual(presence.warnings(), [])

    def test_the_operator_hears_who_is_missing(self):
        missing = f"supervisor:{ZONE}:"
        for name in ("checker-1", "approver"):
            self.see(name)
        (found,) = self.presence.warnings()
        self.assertEqual(
            found,
            "no action with the level assisted can be done: in the last 300 seconds, "
            f"these have not looked for questions: {missing}checker-2",
        )
        self.see("checker-2")
        # A decision counts for two seconds, so this one still does, and a later one not.
        self.now += 298_999
        self.assertEqual(self.presence.warnings(), [])
        self.now += 1
        self.assertEqual(len(self.presence.warnings()), 2)
        self.now += 1_000
        self.see("checker-2")
        assisted, regulated = self.presence.warnings()
        self.assertRegex(assisted, f"assisted can.* questions: {missing}checker-1$")
        self.assertRegex(regulated, f"regulated can.* questions: {missing}approver$")
        self.now += 300_000
        names = f"{missing}checker-1, {missing}checker-2$"
        self.assertRegex(self.presence.warnings()[0], names)


if __name__ == "__main__":
    unittest.main()
