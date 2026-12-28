"""What follows from all that the Oracle knows, for one action."""

import copy
import unittest

from kinetic_trust_library.v3.api import ValidationError

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.sources import Sources, measure

from .oracle import AGENT, OPERATOR, OTHER, SENSOR, KnowledgeCase
from .zone import REPORT, zone_rules

CALM = {
    "actions": 1,
    "stability": 0.95,
    "anomaly": 5,
    "drift": 0.02,
    "controller": "reachable",
}
DAY = 86_400_000


class EvidenceCase(KnowledgeCase):
    def setUp(self):
        super().setUp()
        self.register()

    def report(self, **changes):
        """Let every sensor report now, except one whose value is None."""
        for feed, value in {**CALM, **changes}.items():
            if value is not None:
                body = {"timestamp": write_time(self.now), "value": value}
                self.knowledge.readings.add(feed, body, by=SENSOR)

    def answer(self, state="clear"):
        veto = {"constraint_type": "ocap", "authority": "https://example.com/ocap"}
        self.knowledge.soul.answer(
            {
                "framework": "example-registry",
                "operation": REPORT,
                "state": state,
                "until": write_time(self.now + DAY),
                "reason": "Asked on the phone",
                "constraint": veto if state == "veto" else None,
            },
            by=OPERATOR,
        )

    def measure(self, *, later=0):
        """Return E and whether Soul is clear, as Library computes both."""
        evidence = self.knowledge.evidence(AGENT, REPORT)
        operation = self.rules.operation(REPORT, agent=AGENT, request_id="r-1")
        sources = Sources(self.rules.policy, operation, lambda _: evidence)
        core, _, _ = sources.compute(
            sources._operation_bytes, evaluated_at=(self.now + later) // 1000
        )
        return measure(core, sources._deployment)


class Measuring(EvidenceCase):
    def test_a_complete_zone_has_a_trust_score(self):
        self.report()
        self.answer()
        trust, clear = self.measure()
        self.assertTrue(clear)
        self.assertGreater(trust, 0)
        self.assertLess(trust, float(self.knowledge.standing(AGENT)))

    def test_more_stress_lowers_the_score(self):
        self.report()
        self.answer()
        before, _ = self.measure()
        self.now += 1000
        self.report(anomaly=80)
        after, _ = self.measure()
        self.assertLess(after, before)

    def test_without_one_sensor_there_is_no_score(self):
        self.answer()
        for feed in CALM:
            with self.subTest(feed=feed):
                self.open()
                self.report(**{feed: None})
                self.assertEqual(self.measure(), (None, True))

    def test_an_old_reading_is_no_reading(self):
        self.answer()
        self.report()
        self.now += 5001
        self.report(anomaly=None)
        self.assertEqual(self.measure(), (None, True))

    def test_a_backup_stands_in_for_a_silent_sensor(self):
        rules = zone_rules()
        feeds = rules["sensors"]["world.security.anomaly_score"]["feeds"]
        backup = copy.deepcopy(feeds[0])
        backup.update(feed="second", sensor="second")
        for index, feed in enumerate((feeds[0], backup)):
            feed["independence"] = {
                "group": f"g-{index}",
                "evidence": "https://example.com/two-makers",
            }
        feeds.append(backup)
        self.open(rules)
        self.answer()
        self.report(anomaly=None)
        self.assertEqual(self.measure(), (None, True))
        self.knowledge.readings.add(
            "second",
            {"timestamp": write_time(self.now), "value": 5},
            by="sensor:zone:test:second",
        )
        self.assertIsNotNone(self.measure()[0])

    def test_soul_stops_without_an_answer_and_with_a_veto(self):
        self.report()
        self.assertFalse(self.measure()[1])
        self.answer("veto")
        self.assertFalse(self.measure()[1])

    def test_a_breach_of_this_agent_leaves_no_score_at_all(self):
        self.report()
        self.answer()
        self.enter_breach(AGENT)
        with self.assertRaisesRegex(ValidationError, "REPAIR_UNRECONCILED"):
            self.measure()

    def enter_breach(self, agent):
        self.knowledge.breaches.enter(
            {
                "agent_id": agent,
                "entry_class": "act-outside-decision",
                "breached_at": write_time(self.now),
                "affected": ["zone:test"],
                "reason": "It acted without asking",
            },
            by=OPERATOR,
        )

    def test_a_breach_of_another_agent_leaves_no_score_either(self):
        self.register(agent_id=OTHER, lineage_id="lineage-2")
        self.report()
        self.answer()
        self.enter_breach(OTHER)
        self.assertEqual(self.measure(), (None, True))


class Knowing(EvidenceCase):
    def test_nothing_is_known_about_a_stranger(self):
        self.assertIsNone(self.knowledge.evidence(OTHER, REPORT))
        self.assertIsNone(self.knowledge.standing(OTHER))

    def test_the_evidence_is_from_one_moment(self):
        self.report()
        self.answer()
        evidence = self.knowledge.evidence(AGENT, REPORT)
        self.assertEqual(evidence.taken_at, self.now)
        self.assertEqual(evidence.obligations, [])
        self.assertEqual(set(evidence.readings), set(CALM))


if __name__ == "__main__":
    unittest.main()
