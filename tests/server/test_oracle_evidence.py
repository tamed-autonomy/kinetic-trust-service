"""What follows from all that the Oracle knows, for one action."""

import copy
import unittest
from unittest.mock import patch

from kinetic_trust_library.v3.api import ValidationError

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.sources import Sources, measure

from .oracle import AGENT, CALM, OPERATOR, OTHER, KnowledgeCase, Voices, crisis
from .zone import REPORT, zone_rules


class EvidenceCase(Voices, KnowledgeCase):
    def setUp(self):
        super().setUp()
        self.register()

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
        for feed in CALM.keys() - {"store"}:
            with self.subTest(feed=feed):
                self.open()
                self.report(**{feed: None})
                self.assertEqual(self.measure(), (None, True))
        # How busy the store is matters for an action, and not for an agent.
        self.open()
        self.report(store=None)
        self.assertIsNotNone(self.measure()[0])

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

    def test_a_breach_of_another_agent_leaves_no_score_either(self):
        self.register(agent_id=OTHER, lineage_id="lineage-2")
        self.report()
        self.answer()
        self.enter_breach(OTHER)
        self.assertEqual(self.measure(), (None, True))


class Warning(KnowledgeCase):
    """KTP has a standing for each kind of action. Nobody may find that out late."""

    def out_of_reach(self):
        return [text for text in self.knowledge.warnings() if "no agent" in text]

    def need(self, action_class, demand):
        rules = zone_rules()
        rules["actions"][REPORT].update({"class": action_class, "demand": demand})
        self.open(rules)

    def test_without_any_agent_there_is_nothing_to_say(self):
        self.assertEqual(self.out_of_reach(), [])

    def test_a_standing_that_is_too_low_for_the_action(self):
        self.register()
        self.assertEqual(
            self.out_of_reach(),
            [
                f"no agent can do {REPORT}: it needs the tier observer and 20 points, "
                "and the highest standing is 12.7"
            ],
        )

    def test_the_best_agent_decides(self):
        history = [crisis(number) for number in range(50)]
        self.register(agent_id=OTHER, resilience_history=history)
        self.assertEqual(self.out_of_reach(), [])
        self.register()
        self.assertEqual(self.out_of_reach(), [])

    def test_the_demand_of_the_action(self):
        history = [crisis(number) for number in range(50)]
        self.register(resilience_history=history)
        self.need("Write (logs)", 26)
        self.assertEqual(self.out_of_reach(), [])
        self.need("Write (logs)", 27)
        self.assertRegex(self.out_of_reach()[0], "observer and 27 points")

    def test_the_margin_that_the_rules_declare(self):
        """Library stops the action before the demand reaches the whole standing."""
        self.register(resilience_history=[crisis(number) for number in range(50)])
        rules = zone_rules()
        rules["margins"].update(veto=0.3, assisted=0.4, metacognitive=0.5, allow=0.6)
        self.open(rules)
        self.assertRegex(self.out_of_reach()[0], "observer and 20 points")

    def test_an_agent_that_the_rules_entitle_no_more(self):
        self.register()
        rules = zone_rules()
        rules["boundary"]["entitled_subjects"] = ["independent"]
        self.open(rules)
        self.assertIn(
            f"the rules do not entitle {AGENT}: only agents of: independent",
            self.knowledge.warnings(),
        )

    def test_a_standing_is_calculated_once(self):
        """The operator's page asks for that of every agent, again and again."""
        self.register()
        self.knowledge.warnings()
        with patch.object(Sources, "standing", side_effect=AssertionError):
            self.knowledge.warnings()
            self.knowledge.shown(AGENT)
        history = [crisis(number) for number in range(50)]
        self.knowledge.agents.change(
            AGENT, {"resilience_history": history}, by=OPERATOR
        )
        self.assertEqual(self.out_of_reach(), [])

    def test_the_class_of_the_action(self):
        self.register(resilience_history=[crisis(number) for number in range(500)])
        self.need("Read (internal)", 20)
        self.assertRegex(self.out_of_reach()[0], "the tier analyst and 20 points")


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
