"""Every deadline follows the installed clock, from issuance to the write."""

import os
from pathlib import Path
from unittest import main, skipUnless

from kinetic_trust_service.v3 import local
from tests.test_local_v3 import LocalCase

FROST = os.environ.get("KTP_FROST_TOOLS")


class DeadlineTests(LocalCase):
    def test_action_works_until_its_earliest_deadline(self):
        """The local evaluation profile lasts six seconds, the proof eight."""
        cases = [(False, 1000, waited) for waited in range(6)]
        cases += [(True, 1000, 1), (True, 1000, 5), (False, 1_800_000_000, 5)]
        for cross_zone, start, waited in cases:
            with self.subTest(cross_zone=cross_zone, start=start, waited=waited):
                self.clock = local.SimulatedClock(start)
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
                self.clock = local.SimulatedClock(1000)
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
                    self.clock = local.SimulatedClock(1000)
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
                        self.clock = local.SimulatedClock(1000)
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


if __name__ == "__main__":
    main()
