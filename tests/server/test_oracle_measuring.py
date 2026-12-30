"""Every score of an agent, and what follows from it."""

import unittest
from contextlib import contextmanager
from dataclasses import replace
from unittest.mock import patch

from kinetic_trust_service.server.common.restoring import forget
from kinetic_trust_service.server.oracle.app import FORGET

from .issuing import IssuingCase
from .oracle import AGENT, OPERATOR, OTHER
from .zone import REPORT

# With this much stress the score falls below 22.
CRISIS = {"actions": 100, "stability": 0, "anomaly": 100, "drift": 1}


class MeasuringCase(IssuingCase):
    def take(self, *, accepted=True, start=True, **more):
        measured = self.measuring.measure(AGENT, REPORT, request_id="r-1")
        return self.measuring.keep(measured, accepted=accepted, start=start, **more)

    def set_back(self, seconds):
        """The operator corrects a clock that was ahead."""
        self.now -= seconds * 1000
        self.open()
        self.report()
        self.answer()

    def kinds(self, kind):
        return [
            record["content"]
            for record in self.records()
            if record["record_type"] == kind
        ]

    def recover(self, seconds=70, **more):
        """Read good scores for so long, often enough. Return the last state."""
        state = self.take(**more)
        for _ in range(seconds // 10):
            self.pass_time(10)
            state = self.take(**more)
        return state


class Sleeping(MeasuringCase):
    def test_a_low_score_puts_the_agent_to_sleep(self):
        self.assertFalse(self.take().hibernating)
        self.pass_time(1, **CRISIS)
        self.assertTrue(self.take().hibernating)

    def test_only_a_minute_of_good_scores_wakes_it(self):
        self.pass_time(1, **CRISIS)
        self.take()
        self.pass_time(1)
        self.assertTrue(self.recover(60).hibernating)
        self.pass_time(1)
        self.assertFalse(self.take().hibernating)

    def test_a_restart_wakes_nobody(self):
        self.pass_time(1, **CRISIS)
        self.take()
        self.open()
        self.pass_time(1)
        self.assertTrue(self.take().hibernating)

    def test_a_new_registration_wakes_nobody(self):
        self.pass_time(1, **CRISIS)
        self.take()
        self.knowledge.agents.remove(AGENT, by="operator:zone:test:operator-1")
        self.register()
        self.pass_time(1)
        self.assertTrue(self.take().hibernating)

    def test_a_restored_oracle_wakes_nobody(self):
        """Nobody knows how often each agent had to sleep since the copy, also not of one
        that was only registered in it."""

        def fall_asleep():
            self.pass_time(1, **CRISIS)
            self.take()
            self.pass_time(1)

        for name, before in (
            ("was awake", self.take),
            ("slept", fall_asleep),
            ("was about to wake", lambda: (fall_asleep(), self.recover(50))),
            ("was never read", lambda: None),
        ):
            with self.subTest(name):
                self.setUp()
                before()
                with self.store.write() as db:
                    forget(db, FORGET, zone=self.rules.zone)
                self.open()
                self.answer()
                self.pass_time(1)
                self.assertTrue(self.recover(60).hibernating)
                self.pass_time(1)
                self.assertFalse(self.take().hibernating)

    def test_a_restored_oracle_remembers_who_was_here(self):
        """An agent that is registered again after the copy sleeps, too."""
        self.take()
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        with self.store.write() as db:
            forget(db, FORGET, zone=self.rules.zone)
        self.open()
        self.register()
        self.answer()
        self.pass_time(1)
        self.assertTrue(self.take().hibernating)

    def test_a_good_score_counts_only_if_it_was_accepted(self):
        self.pass_time(1, **CRISIS)
        self.take()
        self.pass_time(1)
        self.assertTrue(self.recover(accepted=False).hibernating)
        self.assertFalse(self.recover().hibernating)

    def test_a_low_score_counts_always(self):
        self.take()
        self.pass_time(1, **CRISIS)
        self.assertTrue(self.take(accepted=False).hibernating)

    def test_a_low_score_that_could_not_be_stored_is_stored_next_time(self):
        self.take()

        def fail(db, record):
            raise OSError("the disk is gone")

        put, self.measuring._put = self.measuring._put, fail
        self.pass_time(1, **CRISIS)
        with self.assertRaises(OSError):
            self.take()
        self.measuring._put = put
        self.pass_time(1)
        self.assertTrue(self.take().hibernating)
        # What is stored needs no more room in memory.
        self.assertFalse(self.measuring._unsaved[AGENT])

    def test_a_breach_begins_the_minute_again(self):
        """Library refuses to calculate then. That is no sustained recovery."""
        self.pass_time(1, **CRISIS)
        self.take()
        self.pass_time(1)
        self.recover(20)
        breach = self.enter_breach(AGENT)
        self.pass_time(1)
        self.assertIsNone(self.take().recovering_since)
        self.knowledge.breaches.withdraw(breach, "It was a mistake", by=OPERATOR)
        self.pass_time(1)
        self.assertTrue(self.recover(60).hibernating)
        self.pass_time(1)
        self.assertFalse(self.take().hibernating)

    def test_readings_from_a_wrong_future_are_forgotten(self):
        """Nobody can say what they were worth, so the agent starts asleep."""
        self.pass_time(1000)
        self.take()
        self.set_back(500)
        self.assertTrue(self.take().hibernating)
        self.pass_time(10)
        self.assertFalse(self.recover(60).hibernating)
        self.assertLessEqual(self.measuring.state(AGENT).read_at, self.now // 1000)

    def test_a_score_from_a_wrong_future_is_no_earlier_one(self):
        self.pass_time(1000)
        self.assess_again()
        self.issue()
        self.set_back(500)
        self.take()
        for later in (0, 1000):
            at = self.now // 1000 + later
            self.assertIsNone(self.measuring.last_score(AGENT, at=at))

    def assess_again(self):
        self.answer()
        self.assess()

    def test_a_slow_measurement_wakes_nobody_and_forgets_nothing(self):
        """It comes after a newer one. The clock itself is right."""
        slow = self.measuring.measure(AGENT, REPORT, request_id="r-1")
        self.pass_time(20, **CRISIS)
        self.take()
        self.pass_time(1)
        self.take()
        before = self.measuring.state(AGENT)
        self.assertIsNotNone(before.recovering_since)
        self.measuring.keep(slow)
        self.assertEqual(self.measuring.state(AGENT), before)

    def test_a_stranger_has_no_score(self):
        self.assertIsNone(self.measuring.measure(OTHER, REPORT, request_id="r-1"))


class Waiting(MeasuringCase):
    """Facts count only for a moment, and to wait for the disk takes long."""

    def waited(self, **more):
        """Take a reading, and tell whether what is stored now is on the disk."""
        real, waits = self.store.write, []

        @contextmanager
        def write(*, wait=True):
            with real(wait=wait) as db:
                yield db
            waits.append(wait)

        with patch.object(self.store, "write", write):
            self.take(**more)
        (wait,) = waits
        return wait

    def test_a_good_score_does_not_wait_unless_something_changes(self):
        """If the power fails then, a sleeping agent sleeps for longer."""
        self.assertTrue(self.waited())
        self.pass_time(1)
        self.assertFalse(self.waited())
        self.assertFalse(self.waited(accepted=False))
        self.pass_time(1, **CRISIS)
        self.assertTrue(self.waited())
        self.pass_time(1)
        # So large a change is recorded.
        self.assertTrue(self.waited())
        for _ in range(6):
            self.pass_time(10)
            self.assertFalse(self.waited())
        self.pass_time(10)
        # Now it wakes up.
        self.assertTrue(self.waited())
        self.assertFalse(self.waited())
        self.assertEqual(self.measuring.state(AGENT).read_at, self.now // 1000)

    def test_a_low_score_that_was_not_stored_makes_a_good_one_wait(self):
        self.take()
        self.pass_time(1, **CRISIS)
        self.take()
        self.pass_time(1)
        self.take()
        self.pass_time(1, **CRISIS)
        with patch.object(self.store, "write", side_effect=OSError("the disk is full")):
            with self.assertRaises(OSError):
                self.take()
        self.pass_time(1)
        self.assertTrue(self.waited())
        self.assertFalse(self.waited())
        state = self.measuring.state(AGENT)
        self.assertEqual(state.recovering_since, self.now // 1000)

    def test_a_correction_of_the_clock_waits(self):
        """It takes the recovery from a sleeping agent."""
        self.take()
        self.pass_time(1, **CRISIS)
        self.take()
        for _ in range(4):
            self.pass_time(10)
            self.take()
        self.assertFalse(self.waited())
        self.set_back(20)
        self.assertTrue(self.waited())
        self.assertFalse(self.waited())
        state = self.measuring.state(AGENT)
        self.assertEqual(state.recovering_since, self.now // 1000)

    def test_a_record_waits(self):
        self.take()
        self.pass_time(1, anomaly=100)
        self.assertTrue(self.waited())
        self.assertEqual(len(self.kinds("trust_score_change")), 1)

    def test_a_score_that_says_nothing_waits(self):
        self.take()
        self.pass_time(1)
        with patch.object(self.measuring, "measure", self.refused):
            self.assertTrue(self.waited())

    def refused(self, agent, action, *, request_id):
        measured = type(self.measuring).measure(
            self.measuring, agent, action, request_id=request_id
        )
        return replace(measured, trust=None, soul_clear=None)


class Noting(MeasuringCase):
    def test_a_change_of_the_tier_is_recorded(self):
        self.take()
        self.assertEqual(self.kinds("tier_transition"), [])
        self.assertEqual(self.kinds("trust_score_change"), [])
        self.pass_time(10, **CRISIS)
        after = self.score()
        self.take()
        (content,) = self.kinds("tier_transition")
        self.assertEqual(
            content,
            {
                "transition": {
                    "from_tier": "observer",
                    "to_tier": "hibernation",
                    "direction": "demotion",
                    "e_trust_at_transition": after,
                },
                "duration_in_previous_tier_seconds": 10,
            },
        )
        record = [r for r in self.records() if r["record_type"] == "tier_transition"]
        self.assertEqual(record[0]["agent_id"], AGENT)
        # KTP-AUDIT asks for both records then.
        (content,) = self.kinds("trust_score_change")
        self.assertEqual(content["change"]["e_trust_after"], after)
        # Its score is good again, but it sleeps on for a minute.
        self.pass_time(1)
        self.recover(60)
        self.assertEqual(len(self.kinds("tier_transition")), 1)
        self.pass_time(1)
        self.take()
        *_, content = self.kinds("tier_transition")
        self.assertEqual(content["transition"]["direction"], "promotion")
        self.assertEqual(content["duration_in_previous_tier_seconds"], 62)

    def test_an_agent_that_sleeps_from_the_beginning(self):
        """Nothing else would tell whoever has an old copy of the database."""
        self.pass_time(1, **CRISIS)
        after = self.score()
        self.take()
        (content,) = self.kinds("tier_transition")
        self.assertEqual(
            content,
            {
                "transition": {
                    "from_tier": None,
                    "to_tier": "hibernation",
                    "direction": "demotion",
                    "e_trust_at_transition": after,
                },
                "duration_in_previous_tier_seconds": None,
            },
        )
        self.assertEqual(self.kinds("trust_score_change"), [])
        self.pass_time(1, **CRISIS)
        self.take()
        self.assertEqual(len(self.kinds("tier_transition")), 1)

    def score(self):
        return self.measuring.measure(AGENT, REPORT, request_id="r-1").trust

    def test_a_large_change_within_a_tier_is_recorded(self):
        self.take()
        first = self.score()
        self.pass_time(1, anomaly=20)
        self.take()
        self.assertEqual(self.kinds("trust_score_change"), [])
        self.pass_time(1, anomaly=100)
        last = self.score()
        self.take()
        (content,) = self.kinds("trust_score_change")
        self.assertEqual(
            content,
            {
                "change": {
                    "e_trust_before": first,
                    "e_trust_after": last,
                    "delta": round(last - first, 6),
                }
            },
        )
        # The next change counts from here.
        self.pass_time(1, anomaly=100)
        self.take()
        self.assertEqual(len(self.kinds("trust_score_change")), 1)
        self.assertEqual(self.kinds("tier_transition"), [])

    def test_an_unknown_score_says_nothing(self):
        self.take()
        before = len(self.records())
        self.now += 6000
        self.assertIsNone(self.score())
        self.assertFalse(self.take().hibernating)
        self.assertEqual(len(self.records()), before)

    def test_the_notes_survive_a_restart(self):
        self.take()
        self.open()
        self.pass_time(1, **CRISIS)
        self.take()
        self.assertEqual(len(self.kinds("tier_transition")), 1)


if __name__ == "__main__":
    unittest.main()
