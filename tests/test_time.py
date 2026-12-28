"""Every deadline follows the installed clock, from issuance to the write."""

import logging
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from threading import Event
from time import sleep
from unittest import main, skipUnless
from unittest.mock import patch

from kinetic_trust_service.v3 import local
from kinetic_trust_service.v3.flight_recorder import FlightRecorder
from kinetic_trust_service.v3.storage import ReportTarget
from tests.test_local_v3 import LocalCase, history

FROST = os.environ.get("KTP_FROST_TOOLS")


class DeadlineTests(LocalCase):
    def begin(self, start=1000):
        """Start a new clock with new databases, whose history it cannot precede."""
        self.clock = local.SimulatedClock(start)
        number = len(list(self.root.iterdir()))
        self.ledger = self.root / f"ledger-{number}.sqlite"
        self.target = self.root / f"target-{number}.sqlite"

    def test_action_works_until_its_earliest_deadline(self):
        """The local evaluation profile lasts six seconds, the proof eight."""
        cases = [(False, 1000, waited) for waited in range(6)]
        cases += [(True, 1000, 1), (True, 1000, 5), (False, 1_800_000_000, 5)]
        for cross_zone, start, waited in cases:
            with self.subTest(cross_zone=cross_zone, start=start, waited=waited):
                self.begin(start)
                action = self.action(
                    f"act-{cross_zone}-{start}-{waited}", cross_zone=cross_zone
                )
                self.clock.advance(waited)
                self.assertTrue(action.dispatch(self.target).dispatched)
                record = self.recover()[-1]
                self.assertEqual(record["recorded_at"], start + waited)
                self.assertEqual(record["outcome"], "appended")

    def test_action_after_a_deadline_is_refused_and_recorded(self):
        for waited, reason, proof_reason in (
            (6, "DG_CONTEXT", None),
            (8, "RB_PROOF", "TP_TIME"),
            (100, "RB_PROOF", "TP_TIME"),
        ):
            with self.subTest(waited=waited):
                self.begin()
                action = self.action(f"late-{waited}")
                self.clock.advance(waited)
                outcome = action.dispatch(self.target)
                self.assertEqual(
                    (outcome.dispatched, outcome.reason, outcome.proof_reason),
                    (False, reason, proof_reason),
                )
                self.assertEqual(self.recover()[-1]["reason"], reason)
                self.assertEqual(self.written(), [])

    def test_an_expired_carrier_is_refused_and_recorded(self):
        action = self.action(cross_zone=True)
        self.clock.advance(8)
        self.assertEqual(action.dispatch(self.target).reason, "RB_PROOF")
        self.assertEqual(self.recover()[-1]["outcome"], "denied")

    def test_the_real_clock_is_the_default(self):
        action = local.prepare_action(self.profile, read=self.read, ledger=self.ledger)
        self.assertTrue(action.dispatch(self.target).dispatched)
        self.assertGreater(self.recover()[0]["recorded_at"], 1_700_000_000)

    def test_no_proof_without_a_healthy_clock(self):
        self.clock.healthy = False
        with self.assertRaisesRegex(local.IssuanceFailure, "healthy"):
            self.action()

    def test_only_one_clock_can_be_installed(self):
        with self.assertRaisesRegex(ValueError, "already has a clock"):
            local.prepare_action(
                self.profile,
                read=self.read,
                ledger=self.ledger,
                clock=self.clock,
                oracle=local.LocalOracle(clock=self.clock),
            )

    @skipUnless(FROST, "set KTP_FROST_TOOLS to the built FROST tools")
    def test_threshold_participation_follows_the_clock(self):
        for level, assurance in (
            (2, "classical_and_threshold_participation"),
            (3, "hybrid_proof_and_threshold_participation"),
        ):
            for waited in range(6):
                with self.subTest(level=level, waited=waited):
                    self.begin()
                    action = self.action(
                        f"threshold-{level}-{waited}",
                        oracle=local.LocalOracle(level, clock=self.clock),
                        frost_tools=Path(FROST),
                    )
                    self.clock.advance(waited)
                    outcome = action.dispatch(self.target)
                    self.assertTrue(outcome.dispatched, outcome.reason)
                    self.assertEqual(outcome.assurance, assurance)

    @skipUnless(FROST, "set KTP_FROST_TOOLS to the built FROST tools")
    def test_faulty_participation_is_refused_at_any_second(self):
        for level in (2, 3):
            for fault in ("missing", "swapped"):
                for waited in (0, 3):
                    with self.subTest(level=level, fault=fault, waited=waited):
                        self.begin()
                        action = self.action(
                            f"fault-{level}-{fault}-{waited}",
                            oracle=local.LocalOracle(level, clock=self.clock),
                            frost_tools=Path(FROST),
                            threshold_fault=fault,
                        )
                        self.clock.advance(waited)
                        self.assertEqual(
                            action.dispatch(self.target).reason,
                            "READINESS_THRESHOLD_UNVERIFIED",
                        )


class WriteTests(LocalCase):
    """The target reads the clock again once nothing else can delay its write."""

    delay = 0

    def setUp(self):
        super().setUp()
        self.action("first").dispatch(self.target)

    def read(self):
        self.clock.advance(self.delay)
        return super().read()

    def dispatch(self, action, change):
        """Change the clock after the target is locked and before it writes."""
        recover = FlightRecorder.recover

        def during(recorder, connection):
            change()
            return recover(recorder, connection)

        with patch.object(FlightRecorder, "recover", during):
            return action.dispatch(self.target)

    def refused(self, outcome, reason):
        self.assertEqual(
            (outcome.dispatched, outcome.reason, outcome.supervision),
            (False, reason, "silent_veto"),
        )
        record = self.recover()[-1]
        self.assertEqual((record["outcome"], record["reason"]), ("denied", reason))
        self.assertEqual(self.written(), ["first"])
        return record

    def test_write_within_the_deadline_may_follow_the_check(self):
        outcome = self.dispatch(self.action("second"), lambda: self.clock.advance(5))
        self.assertTrue(outcome.dispatched)
        self.assertEqual(self.recover()[-1]["recorded_at"], 1005)

    def test_write_at_or_after_expiry_is_refused(self):
        for waited in (6, 100):
            with self.subTest(waited=waited):
                action = self.action(f"late-{waited}")
                start = self.clock.time
                outcome = self.dispatch(action, lambda: self.clock.advance(waited))
                record = self.refused(outcome, "NATIVE_EVALUATION_EXPIRED")
                self.assertEqual(record["recorded_at"], start + waited)

    def test_time_spent_waiting_for_the_target_counts(self):
        action = self.action("second")
        with (
            closing(sqlite3.connect(self.target, isolation_level=None)) as other,
            ThreadPoolExecutor(1) as pool,
            self.arrival_at_the_target() as arrived,
        ):
            other.execute("BEGIN IMMEDIATE")
            waiting = pool.submit(action.dispatch, self.target)
            self.assertTrue(arrived.wait(30))
            sleep(0.2)
            self.assertFalse(waiting.done())
            self.clock.advance(100)
            other.execute("ROLLBACK")
            self.refused(waiting.result(), "NATIVE_EVALUATION_EXPIRED")

    def test_a_reader_cannot_delay_the_write_past_the_deadline(self):
        """The write waits for every reader before the time is read, not after."""
        for number, (path, table) in enumerate(
            ((self.target, "report"), (self.ledger, "flight_head"))
        ):
            with self.subTest(reader=table):
                self.clock = local.SimulatedClock(1000)
                action = self.action(f"read-{number}")
                reading, recorded = Event(), Event()
                dispatch, record = ReportTarget.dispatch, FlightRecorder.record

                def read_first(*args, **options):
                    reader.execute("BEGIN")
                    reader.execute(f"SELECT * FROM {table}").fetchall()
                    reading.set()
                    return dispatch(*args, **options)

                def marked(*args, **options):
                    recorded.set()
                    return record(*args, **options)

                with (
                    closing(
                        sqlite3.connect(
                            path, isolation_level=None, check_same_thread=False
                        )
                    ) as reader,
                    ThreadPoolExecutor(1) as pool,
                    patch.object(ReportTarget, "dispatch", read_first),
                    patch.object(FlightRecorder, "record", marked),
                ):
                    waiting = pool.submit(action.dispatch, self.target)
                    # On a slow computer, the evaluation before it can take any time.
                    self.assertTrue(reading.wait(30))
                    # Without the wait, the time would already have been read.
                    self.assertFalse(recorded.wait(0.5))
                    self.clock.advance(100)
                    reader.execute("ROLLBACK")
                    outcome = waiting.result()
                self.refused(outcome, "NATIVE_EVALUATION_EXPIRED")

    def test_every_connection_waits_for_a_dispatch_to_finish(self):
        """A dispatch can hold both files for as long as its last check takes."""
        waits, connect = [], sqlite3.connect

        def observed(database, *args, **options):
            if database != ":memory:":
                waits.append(options.get("timeout"))
            return connect(database, *args, **options)

        with patch.object(sqlite3, "connect", observed):
            self.assertTrue(self.action("second").dispatch(self.target).dispatched)
            self.recover()
            local.recover_issuances(self.ledger)
        self.assertEqual(set(waits), {30})

    def test_time_spent_evaluating_counts(self):
        action = self.action("second")
        self.delay = 100
        self.refused(action.dispatch(self.target), "NATIVE_EVALUATION_EXPIRED")

    def test_what_changes_during_the_wait_stops_the_write(self):
        """Authority must still hold when the write happens."""

        def revoke():
            self.oracle.revoke()

        def revoke_proof():
            self.oracle.revoke_proof("proof-revoke-proof")

        def veto():
            self.current = replace(self.current, veto=True)

        def outage():
            self.current = None

        def worse():
            self.current = replace(self.current, stress=0.5)

        for name, change, reason in (
            ("revoke", revoke, "RB_PROOF"),
            ("veto", veto, "SOVEREIGNTY_CONSTRAINT"),
            ("outage", outage, "REPAIR_UNAVAILABLE"),
            ("revoke-proof", revoke_proof, "RB_PROOF"),
            # Last, because the agent hibernates afterwards.
            ("worse", worse, "TRUST_INSUFFICIENT"),
        ):
            with self.subTest(change=name):
                self.current = history()
                self.oracle = local.LocalOracle(clock=self.clock)
                action = self.action(name, oracle=self.oracle)
                with self.assertLogs(level="WARNING") as logged:
                    logging.warning("the check needs one line")
                    self.refused(self.dispatch(action, change), reason)
                self.assertNotIn("private", "".join(logged.output))

    def test_time_spent_on_the_last_check_counts(self):
        action = self.action("second")

        def slow_from_now_on():
            self.delay = 100

        self.refused(
            self.dispatch(action, slow_from_now_on), "NATIVE_EVALUATION_EXPIRED"
        )

    def test_untrusted_clock_at_the_write_is_refused(self):
        def fails():
            self.clock.healthy = False

        def goes_back():
            self.clock.advance(-1)

        for name, change in (("fails", fails), ("goes-back", goes_back)):
            with self.subTest(clock=name):
                self.clock = local.SimulatedClock(1000)
                action = self.action(name)
                record = self.refused(self.dispatch(action, change), "CLOCK_UNTRUSTED")
                self.assertIs(record["clock_healthy"], False)

    def test_rollback_does_not_restore_an_expired_action(self):
        action = self.action("second")
        self.clock.advance(100)
        self.refused(action.dispatch(self.target), "RB_PROOF")
        self.clock.advance(-100)
        self.refused(action.dispatch(self.target), "RB_PROOF")

    def test_clock_behind_the_recorded_history_is_refused(self):
        """A restarted product forgets its clock, but its records remain."""
        self.clock = local.SimulatedClock(999)
        outcome = self.action("second").dispatch(self.target)
        self.refused(outcome, "CLOCK_UNTRUSTED")


if __name__ == "__main__":
    main()
