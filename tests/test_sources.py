"""The zone's ceiling, the agent's duties as a sponsor, and its sensors."""

import json
from dataclasses import replace
from unittest import main
from unittest.mock import patch

from kinetic_trust_library.v3.sensor_config import installed_signal_slots

from kinetic_trust_service.v3 import local
from kinetic_trust_service.v3.sensors import ModeledSensors, sensor_configurations
from tests.test_agents import claims
from tests.test_local_v3 import LocalCase, history


class CeilingTests(LocalCase):
    """KTP-ENFORCE: every zone defines the Mass Ceiling that its agents cannot pass."""

    def ceilings(self, action):
        return {
            entry["ceiling"]: entry["value"]
            for entry in claims(action)["applicable_ceilings"]
        }

    def test_the_proof_names_the_ceiling(self):
        self.assertEqual(self.ceilings(self.action())["zone_mass"], 95)

    def test_the_receiver_requires_the_ceiling_of_every_proof(self):
        for ceiling, required in ((95, {"zone_mass": 95}), (None, {})):
            with self.subTest(ceiling=ceiling):
                self.profile["zone_mass_ceiling"] = ceiling
                oracle = local.LocalOracle(clock=self.clock)
                with patch.object(oracle, "install", wraps=oracle.install) as installed:
                    self.action(f"ceiling-{ceiling}", oracle=oracle)
                self.assertEqual(installed.call_args.args[2], required)

    def test_a_low_ceiling_limits_the_score(self):
        self.profile["zone_mass_ceiling"] = 25
        self.assertEqual(claims(self.action())["e_trust"], 25)

    def test_a_record_says_that_the_ceiling_is_missing(self):
        self.assertTrue(self.action("with").dispatch(self.target).dispatched)
        del self.profile["zone_mass_ceiling"]
        action = self.action("without")
        self.assertNotIn("zone_mass", self.ceilings(action))
        self.assertTrue(action.dispatch(self.target).dispatched)
        self.assertEqual(
            [record["settings_missing"] for record in self.recover()],
            [[], ["zone_mass_ceiling"]],
        )


def bond(*severities):
    """Return one bond of this agent, with a violation of each severity."""
    return dict(
        capital=dict(
            bond_id="bond:1",
            stake_amount=8,
            intrinsic_base=0,
            depth=1,
            opened_at=100,
            expires_at=2000,
            without_cause_terminated=False,
            for_cause_state="none",
            transferred_residual=None,
            previously_closed=False,
            violated=bool(severities),
        ),
        penalty_rate=2,
        violations=[
            dict(
                anchor=f"finding:{index}",
                severity=severity,
                occurred_at=500,
                after_closure=False,
            )
            for index, severity in enumerate(severities)
        ],
    )


class SponsorTests(LocalCase):
    """KTP-IDENTITY: a sponsor answers for the agents that it vouches for."""

    def test_a_violation_costs_the_sponsor_trust(self):
        before = claims(self.action("before"))
        self.current = replace(history(), obligations=(bond(),))
        self.assertEqual(claims(self.action("held"))["e_base"], before["e_base"])
        self.current = replace(history(), obligations=(bond("MINOR"),))
        after = claims(self.action("after"))
        self.assertLess(after["e_base"], before["e_base"])
        self.assertIn(
            "sponsor_penalty",
            [entry["ceiling"] for entry in after["applicable_ceilings"]],
        )

    def test_a_violation_after_issuance_stops_the_action(self):
        action = self.action()
        self.current = replace(history(), obligations=(bond("SEVERE", "SEVERE"),))
        outcome = action.dispatch(self.target)
        self.assertEqual(
            (outcome.dispatched, outcome.reason), (False, "TRUST_INSUFFICIENT")
        )

    def test_a_registry_without_an_answer_stops_the_action(self):
        """Unknown is not the same as no bond."""
        for number, answer in enumerate((None, [], "", {}, 0)):
            with self.subTest(answer=answer):
                self.current = history()
                action = self.action(f"before-{number}")
                self.current = replace(history(), obligations=answer)
                with self.assertLogs("kinetic_trust_library.v3", "WARNING"):
                    outcome = action.dispatch(self.target)
                self.assertEqual(
                    (outcome.dispatched, outcome.reason),
                    (False, "SOFTWARE_SOURCE_UNAVAILABLE"),
                )
                with self.assertRaisesRegex(local.IssuanceFailure, "what is owed"):
                    self.action(f"after-{number}")
                record = local.recover_issuances(self.ledger)[-1]
                self.assertEqual(
                    (record["outcome"], record["reason"]),
                    ("refused", "SPONSOR_OBLIGATIONS_UNAVAILABLE"),
                )

    def test_an_unreadable_bond_gives_no_proof(self):
        incomplete = bond()
        del incomplete["penalty_rate"]
        self.current = replace(history(), obligations=(incomplete,))
        with self.assertRaises(local.IssuanceFailure):
            self.action()
        record = local.recover_issuances(self.ledger)[-1]
        self.assertEqual(record["reason"], "EVIDENCE_INVALID")


class SensorTests(LocalCase):
    def readings(self, stress, signal):
        evidence = ModeledSensors(self.profile["deployment"], stress).verify(
            b"", evaluated_at_ms=1000
        )
        for factor in json.loads(evidence.body_bytes)["factors"].values():
            if signal in factor["signals"]:
                return factor["signals"][signal]["readings"]

    def add_backup(self, evidence="https://example.com/evidence/separate-vendors"):
        feeds = self.profile["deployment"]["feeds"]
        for name, group in (("feed-01", "vendor-one"), ("feed-05", "vendor-two")):
            feeds[name] = dict(
                populates=["world.security.anomaly_score"],
                independence_group=group,
                independence_evidence=evidence,
            )

    def test_a_reading_is_on_the_scale_of_its_feed(self):
        for stress, raw in ((0, 0), (0.07, 7), (1, 100), (None, None)):
            with self.subTest(stress=stress):
                reading = self.readings(stress, "world.security.anomaly_score")
                self.assertEqual(reading["feed-01"]["raw"], raw)

    def test_a_signal_that_library_cannot_calculate_comes_normalized(self):
        reading = self.readings(0.25, "soul.temporal.pattern_stability")["feed-02"]
        self.assertEqual(reading["normalized"], 0.25)
        self.assertNotIn("raw", reading)

    def test_every_sensor_reports_the_same_stress(self):
        """Whatever the scales are, stress of a tenth costs a tenth of the trust."""
        self.current = replace(history(), stress=0.1)
        self.assertEqual(claims(self.action())["r"], 0.1)

    def test_a_declared_backup_is_installed_in_its_order(self):
        self.add_backup()
        action = self.action()
        self.assertTrue(action.dispatch(self.target).dispatched)
        deployment = dict(self.profile["deployment"])
        deployment["label_sets"] = {"body.hardware.bmc_reachable": {"labels": ["yes"]}}
        slots = installed_signal_slots(sensor_configurations(deployment), deployment)
        feeds = slots["adversarial_pressure"]["world.security.anomaly_score"]
        self.assertEqual([feed.name for feed in feeds], ["feed-01", "feed-05"])

    def test_a_backup_says_that_it_measures_the_same(self):
        self.add_backup()
        evidence = ModeledSensors(self.profile["deployment"], 0).verify(
            b"", evaluated_at_ms=1000
        )
        factor = json.loads(evidence.body_bytes)["factors"]["adversarial_pressure"]
        signal = factor["signals"]["world.security.anomaly_score"]
        self.assertEqual(signal["equivalent_backups"], ["feed-05"])
        self.assertEqual(set(signal["readings"]), {"feed-01", "feed-05"})


if __name__ == "__main__":
    main()
