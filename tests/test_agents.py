"""What the zone remembers about an agent: its dormancy, and its last score."""

import json
import sqlite3
from base64 import urlsafe_b64decode
from contextlib import closing, suppress
from copy import deepcopy
from dataclasses import replace
from unittest import main
from unittest.mock import patch

from kinetic_trust_library import HibernationState

from kinetic_trust_service.v3 import local
from kinetic_trust_service.v3.agents import AgentMemory
from kinetic_trust_service.v3.flight_recorder import FlightRecorder
from tests.test_local_v3 import LocalCase, history

VALID = "NATIVE_PREREQUISITES_VALID"
DORMANT = "SOFTWARE_HIBERNATING"


def claims(action):
    segment = action.invocation.compact_proof.split(".")[1]
    raw = urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    return json.loads(raw)["ktp"]


class DormancyTests(LocalCase):
    """KTP-ENFORCE: below 22 an agent hibernates, until 24 has lasted a minute."""

    def setUp(self):
        super().setUp()
        self.tries = 0
        self.interrupt = None

    def read(self):
        if self.interrupt is not None:
            interrupt, self.interrupt = self.interrupt, None
            interrupt()
        return super().read()

    def attempt(self, *, wait=0, **changes):
        """Let ``wait`` seconds pass, then prepare and dispatch one action."""
        self.clock.advance(wait)
        self.current = replace(history(), **changes)
        self.tries += 1
        return self.action(f"try-{self.tries}").dispatch(self.target).reason

    def fall(self):
        """Let trust fall to 15 between the proof and the write."""
        self.current = history()
        action = self.action("fall")
        self.current = replace(history(), stress=0.5)
        self.assertEqual(action.dispatch(self.target).reason, "TRUST_INSUFFICIENT")

    def recover_for(self, seconds, *, step=5):
        for _ in range(0, seconds, step):
            self.assertEqual(self.attempt(wait=step), DORMANT)

    def test_an_agent_that_fell_acts_again_after_a_minute(self):
        self.assertEqual(self.attempt(), VALID)
        self.fall()
        # The first good reading is at 5 seconds, so the minute ends at 65.
        self.recover_for(60)
        self.assertEqual(self.attempt(wait=5), VALID)
        self.assertEqual(self.attempt(), VALID)

    def test_a_good_score_alone_does_not_end_the_dormancy(self):
        self.fall()
        self.assertEqual(self.attempt(), DORMANT)
        (*_, record) = self.recover()
        self.assertEqual((record["live_e_trust"], record["outcome"]), (30, "denied"))

    def test_a_recovery_that_nobody_watched_starts_over(self):
        self.fall()
        self.recover_for(60)
        # A reading speaks for ten seconds, so nobody knows about the eleventh.
        self.assertEqual(self.attempt(wait=11), DORMANT)
        self.recover_for(55)
        self.assertEqual(self.attempt(wait=5), VALID)

    def test_a_setback_starts_the_recovery_over(self):
        for name, change in (
            ("low", dict(stress=0.25)),
            ("silent", dict(stress=None)),
            ("veto", dict(veto=True)),
        ):
            with self.subTest(setback=name):
                self.ledger = self.root / f"{name}-ledger.sqlite"
                self.target = self.root / f"{name}-target.sqlite"
                self.fall()
                self.recover_for(55)
                self.clock.advance(5)
                self.current = replace(history(), **change)
                with suppress(local.IssuanceFailure):
                    self.action(name)
                self.recover_for(60)
                self.assertEqual(self.attempt(wait=5), VALID)

    def test_a_low_score_at_issuance_counts_too(self):
        self.current = replace(history(), stress=0.5)
        self.assertEqual(claims(self.action("low"))["e_trust"], 15)
        self.assertEqual(self.attempt(), DORMANT)

    def test_every_receiver_knows_of_it(self):
        self.fall()
        self.current = history()
        self.target = self.root / "other.sqlite"
        action = self.action("other", oracle=local.LocalOracle(clock=self.clock))
        self.assertEqual(action.dispatch(self.target).reason, DORMANT)

    def test_a_fall_during_the_last_check_is_kept(self):
        """The databases are locked then, so it goes through the target."""
        action = self.action("first")
        recover = FlightRecorder.recover

        def during(recorder, connection):
            self.current = replace(history(), stress=0.5)
            return recover(recorder, connection)

        with patch.object(FlightRecorder, "recover", during):
            outcome = action.dispatch(self.target)
        self.assertEqual(outcome.reason, "TRUST_INSUFFICIENT")
        self.assertEqual(self.attempt(), DORMANT)

    def test_an_agent_that_nobody_remembers_does_not_act(self):
        """Its history was lost, and with it any sign that it hibernated."""
        for name, loss in (
            ("row", "DELETE FROM agent_dormancy"),
            ("table", "DROP TABLE agent_dormancy"),
        ):
            with self.subTest(lost=name):
                action = self.action(name)
                with closing(sqlite3.connect(self.ledger)) as db, db:
                    db.execute(loss)
                outcome = action.dispatch(self.target)
                self.assertEqual(
                    (outcome.dispatched, outcome.reason),
                    (False, "HIBERNATION_UNAVAILABLE"),
                )
        self.assertEqual(self.written(), [])

    def overlap(self, stress=0):
        """Let another action be issued a second later, while the next one is read."""

        def another():
            self.clock.advance(1)
            current, profile = self.current, deepcopy(self.profile)
            self.current = replace(history(), stress=stress)
            self.action(f"overlap-{self.tries}")
            self.current, self.profile = current, profile

        self.tries += 1
        self.interrupt = another

    def test_actions_of_one_agent_may_overlap(self):
        """The later reading is stored first. That says nothing against the earlier."""
        self.overlap()
        action = self.action("first")
        self.overlap()
        outcome = action.dispatch(self.target)
        self.assertTrue(outcome.dispatched, outcome.reason)

    def test_a_low_reading_that_is_stored_late_still_counts(self):
        self.current = replace(history(), stress=0.5)
        self.overlap()
        self.action("low")
        self.assertEqual(self.attempt(), DORMANT)

    def test_a_good_reading_that_is_stored_late_wakes_nobody(self):
        self.overlap(stress=0.5)
        self.action("good")
        self.assertEqual(self.attempt(), DORMANT)

    def test_a_recovery_may_begin_with_an_overlap(self):
        self.fall()
        self.overlap()
        self.assertEqual(self.attempt(), DORMANT)
        # The first good reading that counts is the later one, at one second.
        self.recover_for(55)
        self.assertEqual(self.attempt(wait=4), DORMANT)
        self.assertEqual(self.attempt(wait=1), VALID)

    def test_an_overlap_does_not_restart_the_recovery(self):
        self.fall()
        self.recover_for(55)
        self.overlap()
        self.assertEqual(self.attempt(wait=4), DORMANT)
        self.assertEqual(self.attempt(wait=5), VALID)

    def test_no_proof_before_the_last_reading_of_the_agent(self):
        """A restarted product forgets its clock, but the agent's readings remain.

        A reading may be stored late, but no evaluation lasts more than six seconds.
        """
        self.assertEqual(self.attempt(), VALID)
        self.clock = local.SimulatedClock(994)
        self.action("late")
        self.clock = local.SimulatedClock(993)
        with self.assertRaisesRegex(local.IssuanceFailure, "behind the last reading"):
            self.action("earlier")
        record = local.recover_issuances(self.ledger)[-1]
        self.assertEqual(
            (record["outcome"], record["reason"]), ("refused", "CLOCK_UNTRUSTED")
        )


class MemoryTests(LocalCase):
    def memory(self, agent="agent:one", zone="zone:one"):
        return AgentMemory(self.ledger, agent=agent, zone=zone)

    def stored(self, memory):
        reading = memory.reading()
        agent, zone = memory._key
        return reading.source(actor=agent, zone=zone, evaluated_at=2000).previous

    def test_each_agent_and_zone_has_its_own_state(self):
        one = self.memory()
        others = [self.memory(agent="agent:two"), self.memory(zone="zone:two")]
        for memory in others:
            memory.advance(effective_trust=30, soul_clear=True, now=1000)
        one.advance(effective_trust=15, soul_clear=True, now=1000)
        self.assertTrue(self.stored(one).hibernating)
        for memory in others:
            self.assertFalse(self.stored(memory).hibernating)

    def test_nobody_gets_the_state_of_another_agent(self):
        memory = self.memory()
        memory.advance(effective_trust=30, soul_clear=True, now=1000)
        for actor, zone in (("agent:two", "zone:one"), ("agent:one", "zone:two")):
            with self.subTest(actor=actor, zone=zone):
                source = memory.reading().source
                self.assertIsNone(source(actor=actor, zone=zone, evaluated_at=1000))

    def test_two_readings_at_once_keep_the_stricter_state(self):
        awake = HibernationState(False, None, 1000)
        low = HibernationState(True, None, 1001)
        recovering = HibernationState(True, 990, 1001)
        for name, first, second, kept in (
            ("low first", low, awake, low),
            ("low last", awake, low, low),
            ("recovery", recovering, low, low),
            ("recovery last", low, recovering, low),
            ("later", recovering, replace(recovering, recovering_since=995), 995),
            (
                "awake",
                HibernationState(False, None, 1002),
                HibernationState(False, None, 1001),
                HibernationState(False, None, 1002),
            ),
        ):
            with self.subTest(name):
                memory = self.memory(agent=f"agent:{name}")
                agent, zone = memory._key
                memory.advance(effective_trust=30, soul_clear=True, now=990)
                readings = memory.reading(), memory.reading()
                for reading in readings:
                    reading.source(actor=agent, zone=zone, evaluated_at=1000)
                for reading, state in zip(readings, (first, second)):
                    reading.keep(state)
                if kept == 995:
                    kept = replace(recovering, recovering_since=995)
                self.assertEqual(self.stored(memory), kept)

    def test_a_reading_that_is_stored_late_does_not_hide_a_later_one(self):
        """Trust was low after this reading, so no recovery began with it."""
        low = HibernationState(True, None, 1001)
        for name in ("issuance", "evaluation"):
            with self.subTest(name):
                memory = self.memory(agent=f"agent:{name}")
                agent, zone = memory._key
                memory.advance(effective_trust=15, soul_clear=True, now=1001)
                if name == "issuance":
                    memory.advance(effective_trust=30, soul_clear=True, now=1000)
                else:
                    reading = memory.reading()
                    seen = reading.source(actor=agent, zone=zone, evaluated_at=1000)
                    self.assertEqual(seen.previous.read_at, 1000)
                    reading.keep(HibernationState(True, 1000, 1000))
                self.assertEqual(self.stored(memory), low)

    def test_an_evaluation_that_read_nothing_changes_nothing(self):
        memory = self.memory()
        memory.advance(effective_trust=15, soul_clear=True, now=1000)
        memory.reading().keep(None)
        self.assertTrue(self.stored(memory).hibernating)


class VelocityTests(LocalCase):
    """KTP-CORE 8.3: how fast the agent's trust changes, in points per second."""

    def test_a_proof_tells_the_change_since_the_last_one(self):
        self.assertNotIn("de_dt", claims(self.action("first")))
        self.clock.advance(5)
        self.current = replace(history(), stress=0.1)
        second = claims(self.action("second"))
        self.assertEqual((second["e_trust"], second["de_dt"]), (27, -0.6))
        self.clock.advance(3)
        self.current = history()
        self.assertEqual(claims(self.action("third"))["de_dt"], 1)

    def test_the_newest_score_is_kept(self):
        memory = AgentMemory(self.ledger, agent="agent:one", zone="zone:one")
        for score, now in ((30, 1001), (27, 1000)):
            memory.keep_score("sha256:one", score, now=now)
        kept = memory.last_score("sha256:one", now=1002)
        self.assertEqual((kept.effective_trust, kept.measured_at), ("30", 1001))
        # An action that began before that proof has no earlier score.
        self.assertIsNone(memory.last_score("sha256:one", now=1000))

    def test_two_proofs_in_one_second_show_no_change(self):
        self.action("first")
        self.current = replace(history(), stress=0.1)
        self.assertNotIn("de_dt", claims(self.action("second")))

    def test_scores_under_different_declarations_are_not_compared(self):
        self.action("first")
        self.clock.advance(5)
        self.profile["deployment"]["version"] += 1
        self.assertNotIn("de_dt", claims(self.action("second")))


if __name__ == "__main__":
    main()
