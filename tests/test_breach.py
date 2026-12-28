"""An agent with an unreconciled breach does not act (KTP-REPAIR, Standing)."""

import json
from dataclasses import replace
from decimal import Decimal
from fractions import Fraction
from hashlib import sha256
from unittest import main

import rfc8785

from kinetic_trust_service.v3 import local
from kinetic_trust_service.v3.breach import _Pressure, install_breach_checks
from tests.test_local_v3 import LocalCase, history


def breached():
    return replace(history(), open_breach=True)


class BreachTests(LocalCase):
    def refused(self, action, reason):
        outcome = action.dispatch(self.target)
        self.assertEqual((outcome.dispatched, outcome.reason), (False, reason))
        self.assertEqual(self.written(), [])
        return self.recover()[-1]

    def test_both_breach_checks_are_installed(self):
        self.assertTrue(self.action().dispatch(self.target).dispatched)
        (record,) = self.recover()
        self.assertFalse({"repair", "ambient"} & set(record["checks_not_installed"]))
        (term,) = [
            entry
            for entry in json.loads(record["geometry"])["inputs"]
            if entry["name"] == "ambient_repair"
        ]
        self.assertEqual(term["value"]["pressure_floor"], {"n": "0", "d": "1"})

    def test_a_breach_that_opens_after_issuance_stops_the_action(self):
        action = self.action()
        self.current = breached()
        record = self.refused(action, "REPAIR_UNRECONCILED")
        self.assertEqual(
            record["review_routes"],
            [{"class": "customer", "review_route": "urn:review:customer"}],
        )

    def test_an_open_breach_gives_no_way_to_act(self):
        self.current = breached()
        with self.assertRaisesRegex(local.IssuanceFailure, "REPAIR_UNRECONCILED"):
            self.action()
        (record,) = local.recover_issuances(self.ledger)
        self.assertEqual(
            (record["outcome"], record["reason"]), ("refused", "REPAIR_UNRECONCILED")
        )

    def test_a_breach_check_that_cannot_answer_stops_the_action(self):
        action = self.action()
        self.current = None
        with self.assertLogs("kinetic_trust_library.v3", "WARNING") as logged:
            self.refused(action, "REPAIR_UNAVAILABLE")
        self.assertNotIn("private", "".join(logged.output))

    def test_a_breach_audit_without_an_answer_stops_the_action(self):
        """Unknown is not the same as no breach."""
        for answer in (None, 0, ""):
            with self.subTest(answer=answer):
                self.current = history()
                action = self.action(f"before-{answer!r}")
                self.current = replace(history(), open_breach=answer)
                with self.assertLogs("kinetic_trust_library.v3", "WARNING"):
                    self.refused(action, "REPAIR_UNAVAILABLE")
                with self.assertRaisesRegex(local.IssuanceFailure, "breach is open"):
                    self.action(f"after-{answer!r}")
                record = local.recover_issuances(self.ledger)[-1]
                self.assertEqual(
                    (record["outcome"], record["reason"]),
                    ("refused", "REPAIR_UNAVAILABLE"),
                )

    def test_an_open_breach_leaves_the_repair_capacity_unproven(self):
        """The repair check stops this agent first, so ask the zone's own check.

        The zone has never repaired a breach, and one is open now. Library then
        relies on what the zone has shown, which is nothing.
        """
        operation = self.profile["operation"]
        for observed, capacity, load in ((history(), 4, 0), (breached(), 0, None)):
            with self.subTest(open_breach=observed.open_breach):
                _, ambient = install_breach_checks(
                    self.profile["deployment"],
                    operation,
                    "sha256",
                    lambda value: "sha256:" + sha256(rfc8785.dumps(value)).hexdigest(),
                    1000,
                    lambda: observed,
                )
                assessed = ambient.evaluate(
                    actual_operation=operation, evaluated_at=1000, clock_healthy=True
                )
                self.assertEqual(assessed.capacity.effective_capacity, capacity)
                self.assertEqual(assessed.maximum_utilization, load)
                self.assertEqual(assessed.pressure_floor, load)

    def test_breaches_beyond_the_repair_capacity_add_pressure(self):
        pressure = _Pressure()
        for index, banked, floor in (
            (Fraction(1), Fraction(0), "0"),
            (Fraction(3, 2), Fraction(0), "0.2"),
            (Fraction(0), Fraction(1, 3), "0.133334"),
            (Fraction(9), Fraction(0), "1"),
        ):
            with self.subTest(index=index, banked=banked):
                self.assertEqual(
                    pressure.normalize(index=index, banked_excess=banked),
                    Decimal(floor),
                )


class DeclarationTests(LocalCase):
    def test_a_signal_without_a_feed_gives_no_proof(self):
        """The factor's other signal has one, so the factor is only in part unknown."""
        del self.profile["deployment"]["feeds"]["feed-03"]
        with self.assertRaisesRegex(local.IssuanceFailure, "TP_UNDETERMINED"):
            self.action()
        (record,) = local.recover_issuances(self.ledger)
        # Nobody measured the zone, so nobody knows the score.
        self.assertIsNone(record["live_e_trust"])
        self.assertEqual(record["action_risk"], 24)

    def test_a_risk_factor_without_any_feed_is_refused_by_name(self):
        del self.profile["deployment"]["feeds"]["feed-04"]
        with self.assertRaisesRegex(
            local.UnsupportedDeployment, "no feed for attestation_coverage"
        ):
            self.action()
        (record,) = local.recover_issuances(self.ledger)
        self.assertEqual(record["reason"], "UNSUPPORTED_DEPLOYMENT")

    def test_a_signal_that_goes_silent_gives_no_live_score(self):
        action = self.action()
        self.current = replace(history(), stress=None)
        self.assertEqual(action.dispatch(self.target).reason, "TRUST_INSUFFICIENT")
        (record,) = self.recover()
        self.assertEqual((record["live_e_trust"], record["e_trust"]), (None, 30))
        self.assertTrue(json.loads(record["live_reading"])["undefined_inputs"])

    def test_a_requester_that_nobody_vouches_for_counts_as_a_person(self):
        for change in (dict(software_requesters=[]), None):
            with self.subTest(change=change):
                if change is None:
                    self.profile.pop("software_requesters")
                else:
                    self.profile.update(change)
                name = "listed-empty" if change else "not-listed"
                outcome = self.action(name).dispatch(self.target)
                self.assertEqual(
                    (outcome.dispatched, outcome.reason),
                    (False, "HUMAN_POLICY_REQUIRED"),
                )


if __name__ == "__main__":
    main()
