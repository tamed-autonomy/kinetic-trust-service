"""What the zone remembers about an agent: its dormancy, and its last score."""

import json
import random
import sqlite3
from base64 import urlsafe_b64decode
from contextlib import closing, suppress
from copy import deepcopy
from dataclasses import replace
from unittest import main
from unittest.mock import patch

from kinetic_trust_library import HibernationState, advance_hibernation

from kinetic_trust_service.v3 import agents, local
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
        # The first good reading is at 5 seconds. A whole minute has passed at 66,
        # because the clock counts only full seconds.
        self.recover_for(65)
        self.assertEqual(self.attempt(wait=1), VALID)
        self.assertEqual(self.attempt(), VALID)

    def test_the_records_show_when_an_agent_hibernates(self):
        """KTP-ENFORCE, Tier Transitions: both directions are logged."""
        self.attempt()
        self.fall()
        self.recover_for(65)
        self.attempt(wait=1)
        dispatched = [record["hibernating"] for record in self.recover()]
        self.assertEqual(dispatched, [False, True, *[True] * 13, False])
        issued = [r["hibernating"] for r in local.recover_issuances(self.ledger)]
        self.assertEqual(issued, [False, False, *[True] * 13, False])

    def test_a_record_does_not_guess_the_state_of_an_agent(self):
        action = self.action("first")
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("DELETE FROM agent_dormancy")
        action.dispatch(self.target)
        self.current = None
        with self.assertRaises(local.IssuanceFailure):
            self.action("second")
        self.assertIsNone(self.recover()[-1]["hibernating"])
        self.assertIsNone(local.recover_issuances(self.ledger)[-1]["hibernating"])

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
        self.recover_for(60)
        self.assertEqual(self.attempt(wait=1), VALID)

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
                self.recover_for(65)
                self.assertEqual(self.attempt(wait=1), VALID)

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
        self.recover_for(60)
        self.assertEqual(self.attempt(wait=1), VALID)

    def test_an_overlap_does_not_restart_the_recovery(self):
        self.fall()
        self.recover_for(55)
        self.overlap()
        self.assertEqual(self.attempt(wait=4), DORMANT)
        self.assertEqual(self.attempt(wait=6), VALID)

    def slow_reading(self, name, seconds, change):
        """Issue an action whose sources take ``seconds`` to give their answer."""

        def meanwhile():
            self.clock.advance(seconds)
            profile, self.current = deepcopy(self.profile), history()
            self.action(f"meanwhile-{self.tries}")
            self.profile, self.current = profile, replace(history(), **change)

        self.tries += 1
        self.interrupt = meanwhile
        return self.action(name)

    def test_a_low_score_counts_however_late_it_is_stored(self):
        for seconds in (6, 7, 30):
            with self.subTest(seconds=seconds):
                self.ledger = self.root / f"{seconds}-ledger.sqlite"
                self.target = self.root / f"{seconds}-target.sqlite"
                if seconds == 6:
                    self.slow_reading("slow", seconds, dict(stress=0.5))
                else:
                    with self.assertRaisesRegex(local.IssuanceFailure, "last reading"):
                        self.slow_reading("slow", seconds, dict(stress=0.5))
                self.assertEqual(self.attempt(), DORMANT)

    def test_a_low_score_of_a_slow_dispatch_counts_too(self):
        action = self.action("slow")
        self.tries += 1

        def meanwhile():
            self.clock.advance(7)
            self.current = history()
            self.action("meanwhile")
            self.current = replace(history(), stress=0.5)

        self.interrupt = meanwhile
        self.assertFalse(action.dispatch(self.target).dispatched)
        self.assertEqual(self.attempt(), DORMANT)

    def test_a_setback_that_is_stored_after_the_wake_up_undoes_it(self):
        for name, change in (
            ("low", dict(stress=0.25)),
            ("silent", dict(stress=None)),
            ("veto", dict(veto=True)),
        ):
            with self.subTest(setback=name):
                self.ledger = self.root / f"{name}-ledger.sqlite"
                self.target = self.root / f"{name}-target.sqlite"
                self.fall()
                self.recover_for(60)
                self.clock.advance(5)
                # Another action completes the minute while this one is read.
                with suppress(local.IssuanceFailure):
                    self.slow_reading(name, 1, change)
                self.assertEqual(self.attempt(), DORMANT)
                self.recover_for(60)
                self.assertEqual(self.attempt(wait=1), VALID)

    def test_a_good_score_of_an_action_that_was_refused_before_it_does_not_count(self):
        """Library reports such a score only if it is low."""
        self.fall()
        self.current = history()
        self.clock.advance(5)
        late = self.action("late")
        self.clock.advance(6)
        self.assertEqual(late.dispatch(self.target).reason, "DG_CONTEXT")
        # So nobody watched for eleven seconds, and the minute begins at 16.
        self.recover_for(65)
        self.assertEqual(self.attempt(wait=1), VALID)

    def test_overlapping_good_readings_do_not_restart_the_recovery(self):
        self.fall()
        self.recover_for(60)
        self.clock.advance(5)
        first, others = self.action("first"), [self.action("second")]
        evaluate = local.evaluate_invocation

        def overlapping(*args, **options):
            result = evaluate(*args, **options)
            if others:
                # The other one completes the minute before this one is stored.
                other = others.pop()
                self.clock.advance(1)
                self.assertEqual(other.dispatch(self.target).reason, VALID)
            return result

        with patch.object(local, "evaluate_invocation", overlapping):
            self.assertEqual(first.dispatch(self.target).reason, DORMANT)
        self.assertEqual(self.attempt(), VALID)

    def test_a_low_score_is_kept_when_the_database_was_locked(self):
        """The record that names the score and the agent's state are stored together."""
        for name in ("dispatch", "issuance"):
            with self.subTest(during=name):
                self.ledger = self.root / f"{name}-ledger.sqlite"
                self.target = self.root / f"{name}-target.sqlite"
                self.current = history()
                action = self.action("first")
                self.current = replace(history(), stress=0.5)
                locks = []

                def lock():
                    held = sqlite3.connect(self.ledger, isolation_level=None)
                    held.execute("BEGIN EXCLUSIVE")
                    locks.append(held)

                def unlock(*_):
                    while locks:
                        locks.pop().close()

                self.interrupt = lock
                with (
                    patch.object(agents, "WAIT", 0.1),
                    patch.object(local._LOG, "error", unlock),
                    patch.object(local._Attempt, "record", self.after(unlock)),
                ):
                    if name == "dispatch":
                        self.assertFalse(action.dispatch(self.target).dispatched)
                        self.assertEqual(self.recover()[-1]["live_e_trust"], 15)
                    else:
                        with self.assertRaises(sqlite3.OperationalError):
                            self.action("second")
                unlock()
                self.assertEqual(self.attempt(), DORMANT)

    @staticmethod
    def after(first):
        """Return ``_Attempt.record``, which then runs after ``first``."""
        record = local._Attempt.record

        def both(attempt, *args, **options):
            first()
            return record(attempt, *args, **options)

        return both

    def test_a_low_score_is_kept_when_the_write_is_rolled_back(self):
        action = self.action("first")
        recover = FlightRecorder.recover

        def during(recorder, connection):
            self.current = replace(history(), stress=0.5)
            return recover(recorder, connection)

        def full(*_, **__):
            raise sqlite3.OperationalError("database or disk is full")

        with (
            patch.object(FlightRecorder, "recover", during),
            patch.object(FlightRecorder, "record", full),
            self.assertRaisesRegex(sqlite3.OperationalError, "disk is full"),
        ):
            action.dispatch(self.target)
        self.assertEqual(self.written(), [])
        self.assertEqual(self.attempt(), DORMANT)

    def test_a_low_score_is_kept_when_the_evaluation_fails_after_it(self):
        action = self.action("first")
        self.current = replace(history(), stress=0.5)
        evaluate = local.evaluate_invocation

        def failing(*args, **options):
            evaluate(*args, **options)
            raise LookupError("a defect")

        with (
            patch.object(local, "evaluate_invocation", failing),
            self.assertLogs("kinetic_trust_service.v3", "ERROR"),
        ):
            outcome = action.dispatch(self.target)
        self.assertEqual(outcome.reason, "EVALUATION_ERROR")
        self.assertEqual(self.attempt(), DORMANT)

    def test_a_low_score_counts_for_an_agent_that_nobody_remembers(self):
        action = self.action("first")
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("DROP TABLE agent_dormancy")
        self.current = replace(history(), stress=0.5)
        self.assertEqual(action.dispatch(self.target).reason, "TRUST_INSUFFICIENT")
        self.assertEqual(self.attempt(), DORMANT)

    def test_a_setback_does_not_bring_back_an_agent_that_nobody_remembers(self):
        """Only an issuance starts an agent anew."""
        first, second = self.action("first"), self.action("second")
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("DELETE FROM agent_dormancy")
        self.current = replace(history(), stress=0.25)
        self.assertEqual(first.dispatch(self.target).reason, "TRUST_INSUFFICIENT")
        self.current = history()
        self.assertEqual(second.dispatch(self.target).reason, "HIBERNATION_UNAVAILABLE")

    def test_no_proof_before_the_last_reading_of_the_agent(self):
        """A restarted product forgets its clock, but the agent's readings remain.

        A reading may be stored late, but its action has then ended after six seconds.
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

    @staticmethod
    def read(memory, trust, now, *, soul_clear=True, **options):
        return memory.keep(
            effective_trust=trust, soul_clear=soul_clear, now=now, **options
        )

    def start(self, memory, trust=30, now=1000):
        return self.read(memory, trust, now, start=True)

    def seen(self, memory, now, **changed):
        """Return the state that Library gets for an evaluation at ``now``."""
        agent, zone = memory._key
        asked = dict(actor=agent, zone=zone, evaluated_at=now) | changed
        answer = memory.dormancy(**asked)
        return None if answer is None else answer.previous

    def test_each_agent_and_zone_has_its_own_state(self):
        one = self.memory()
        others = [self.memory(agent="agent:two"), self.memory(zone="zone:two")]
        for memory in others:
            self.start(memory)
        self.start(one, trust=15)
        self.assertTrue(self.seen(one, 1000).hibernating)
        for memory in others:
            self.assertFalse(self.seen(memory, 1000).hibernating)

    def test_nobody_gets_the_state_of_another_agent(self):
        memory = self.memory()
        self.start(memory)
        for changed in (dict(actor="agent:two"), dict(zone="zone:two")):
            with self.subTest(changed):
                self.assertIsNone(self.seen(memory, 1000, **changed))
        for other in (self.memory(agent="agent:two"), self.memory(zone="zone:two")):
            self.assertIsNone(self.seen(other, 1000))

    def test_an_evaluation_sees_no_later_than_its_own_time(self):
        """Library takes no state from the future, but a later fall counts."""
        memory = self.memory()
        self.start(memory, trust=15)
        for now in (1001, 1006):
            self.read(memory, 30, now)
        recovering = HibernationState(True, 1001, 1003)
        self.assertEqual(self.seen(memory, 1003), recovering)
        # At 1000 the recovery had not begun.
        self.assertEqual(self.seen(memory, 1000), HibernationState(True, None, 1000))
        # Library refuses a state that is newer than the evaluation.
        self.assertEqual(self.seen(memory, 999), HibernationState(True, 1001, 1006))

    def test_only_an_issuance_starts_an_agent_awake(self):
        memory = self.memory()
        self.start(self.memory(agent="agent:two"))
        for trust in (30, 23, None):
            with self.subTest(trust=trust):
                self.assertIsNone(self.read(memory, trust, 1000))
                self.assertIsNone(self.seen(memory, 1000))
        self.assertTrue(self.read(memory, 21.9, 1000).hibernating)

    def test_a_good_score_counts_only_if_the_evaluation_accepted_it(self):
        memory = self.memory()
        self.start(memory, trust=15)
        fallen = HibernationState(True, None, 1000)
        self.assertEqual(self.read(memory, 30, 1001, accepted=False), fallen)
        recovering = HibernationState(True, 1002, 1002)
        self.assertEqual(self.read(memory, 30, 1002), recovering)
        # Anything that stops the recovery counts in any case.
        stopped = HibernationState(True, None, 1003)
        self.assertEqual(self.read(memory, 23, 1003, accepted=False), stopped)

    def test_a_good_score_from_a_clock_far_behind_does_not_count(self):
        memory = self.memory()
        self.start(memory, trust=15, now=900)
        self.read(memory, 30, 1000)
        for now in (980, 990, 993):
            self.read(memory, 30, now)
        self.assertEqual(self.seen(memory, 1000).recovering_since, 1000)
        self.read(memory, 30, 994)
        self.assertEqual(self.seen(memory, 1000).recovering_since, 994)

    def test_the_strictest_reading_of_a_second_counts(self):
        for name, trusts in (("last", (30, 15)), ("first", (15, 30))):
            with self.subTest(low=name):
                memory = self.memory(agent=f"agent:{name}")
                self.start(memory)
                for trust in trusts:
                    state = self.read(memory, trust, 1001)
                self.assertEqual(state, HibernationState(True, None, 1001))

    def test_readings_count_in_order_of_time_however_they_are_stored(self):
        """Compare the kept state with Library's own answer to the ordered readings."""
        kinds = [(15, True), (22.5, True), (30, True), (None, True), (None, False)]
        for seed in range(60):
            chance = random.Random(seed)
            memory = self.memory(agent=f"agent:{seed}")
            self.start(memory)
            readings, now = {1000: [(30, True)]}, 1000
            for _ in range(60):
                now += chance.choice((0, 1, 2, 5, 9, 11))
                late = max(1000, now - chance.choice((0, 0, 0, 1, 4, 6)))
                kind = (30, True) if chance.random() < 0.93 else chance.choice(kinds)
                state = self.read(memory, kind[0], late, soul_clear=kind[1])
                readings.setdefault(late, []).append(kind)
                expected = HibernationState(False, None, 1000)
                for time in sorted(readings):
                    # The good readings of a second come first, so they hide nothing.
                    for trust, clear in sorted(
                        readings[time], key=lambda k: k[0] != 30
                    ):
                        expected = advance_hibernation(
                            expected, effective_trust=trust, soul_clear=clear, now=time
                        )
                self.assertEqual(state, expected, seed)

    def test_readings_that_outlive_the_rest_of_the_history_count(self):
        for name, now in (("later", 1001), ("earlier", 999)):
            with self.subTest(started=name):
                memory = self.memory(agent=f"agent:{name}")
                self.start(memory, trust=15)
                with closing(sqlite3.connect(self.ledger)) as db, db:
                    db.execute("DELETE FROM agent_dormancy")
                self.assertIsNone(self.seen(memory, 1000))
                self.assertTrue(self.start(memory, now=now).hibernating)

    def test_the_history_stays_short(self):
        """Older readings are combined. One that comes later still counts."""
        memory = self.memory()
        self.start(memory)
        for now in range(1000, 1400, 5):
            self.read(memory, 30, now)
        with closing(sqlite3.connect(self.ledger)) as db:
            ((rows,),) = db.execute("SELECT COUNT(*) FROM agent_reading")
        self.assertLess(rows, 30)
        self.assertFalse(self.seen(memory, 1395).hibernating)
        # The agent has been well for more than a minute since then.
        self.assertFalse(self.read(memory, 15, 1100).hibernating)
        self.assertTrue(self.read(memory, 15, 1350).hibernating)

    def test_an_old_fall_counts_until_a_recovery_was_seen(self):
        memory = self.memory()
        self.start(memory)
        # Nobody watched for a full minute after the first reading.
        for now in range(1100, 1300, 20):
            self.read(memory, 30, now)
        self.assertTrue(self.read(memory, 15, 1001).hibernating)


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
