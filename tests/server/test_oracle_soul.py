"""What the sovereignty frameworks of the zone say about each action."""

import copy
import unittest

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.rules import digest

from .oracle import AGENT, OPERATOR, KnowledgeCase
from .test_rules import changed
from .zone import RANGE, REPORT, parted_rules, zone_rules

FRAMEWORK = "example-registry"
DAY = 86_400_000
CONSTRAINT = {"constraint_type": "ocap", "authority": "https://example.com/ocap"}


class Answering(KnowledgeCase):
    def setUp(self):
        super().setUp()
        self.register()

    def answer(self, state="clear", *, days=1, **changes):
        body = {
            "framework": FRAMEWORK,
            "operation": REPORT,
            "state": state,
            "until": write_time(self.now + days * DAY),
            "reason": "Asked on the phone",
            "constraint": None if state == "clear" else CONSTRAINT,
            **changes,
        }
        return self.knowledge.soul.answer(body, by=OPERATOR)

    def known(self):
        return self.knowledge.evidence(AGENT, REPORT).soul

    def test_silence_is_no_answer(self):
        """Library counts a framework without an answer as a stop."""
        self.assertEqual(self.known(), {})

    def test_an_answer_counts_until_its_end(self):
        self.answer()
        self.open()
        clear = {FRAMEWORK: {"state": "clear", "constraint": None}}
        self.now += DAY - 1
        self.assertEqual(self.known(), clear)
        self.now += 1
        self.assertEqual(self.known(), {})
        self.assertEqual(self.knowledge.soul.listed(), [])

    def test_a_veto_replaces_a_clear_answer_and_names_its_authority(self):
        self.answer()
        self.answer("veto")
        self.assertEqual(
            self.known(),
            {FRAMEWORK: {"state": "veto", "constraint": {"soul": 1, **CONSTRAINT}}},
        )

    def test_an_answer_from_a_wrong_future_never_counts(self):
        """The operator corrects the clock. The answer was never meant for later."""
        self.now += 366 * DAY
        self.answer(days=30)
        end = self.now
        self.now -= 366 * DAY
        self.assertEqual(self.known(), {})
        self.assertEqual(self.knowledge.soul.listed(), [])
        self.knowledge.soul.forget()
        self.now = end + DAY
        self.assertEqual(self.known(), {})

    def test_only_an_answer_that_has_ended_is_forgotten(self):
        self.answer()
        self.knowledge.soul.forget()
        self.assertTrue(self.known())
        self.now += DAY
        self.knowledge.soul.forget()
        with self.store.read() as db:
            left = db.execute("SELECT count(*) FROM soul_answers").fetchone()
        self.assertEqual(left, (0,))

    def test_the_last_day_is_a_whole_one(self):
        today = self.now // DAY * DAY
        self.now = today + DAY // 2
        self.answer(until=write_time(today + 32 * DAY - 1))
        self.assertTrue(self.known())
        self.refused(400, "31 days", self.answer, until=write_time(today + 32 * DAY))

    def test_a_shorter_answer_replaces_a_longer_one(self):
        self.answer(days=9)
        self.answer(days=1)
        self.now += DAY
        self.assertEqual(self.known(), {})

    def test_every_answer_is_recorded(self):
        self.answer()
        self.answer("veto")
        clear, veto = self.records()[1:]
        self.assertEqual(clear["record_type"], "system_event")
        self.assertEqual(
            clear["content"],
            {
                "event": "soul_answered",
                "by": OPERATOR,
                "framework": FRAMEWORK,
                "state": "clear",
                "until": write_time(self.now + DAY),
                "constraint": None,
            },
        )
        for record in (clear, veto):
            self.assertEqual(record["action"], REPORT)
            self.assertEqual(record["resource"], "urn:ktp:resource:reports")
            self.assertEqual(record["reason"], "Asked on the phone")
        self.assertEqual(veto["content"]["constraint"], {"soul": 1, **CONSTRAINT})

    def test_an_action_without_a_range_is_the_same_question_as_ever(self):
        """An answer that was given before there were ranges still counts."""
        self.answer()
        action = zone_rules()["actions"][REPORT]
        del action["assessment"]
        with self.store.read() as db:
            found = db.execute("SELECT question FROM soul_answers").fetchone()
        self.assertEqual(found, (digest(action),))

    def test_an_answer_counts_only_for_the_action_as_it_was(self):
        """Another resource or content is another question."""
        for path, value in (
            (f"actions/{REPORT}/parameters", {"text": "Something else."}),
            (f"actions/{REPORT}/parameter_range", RANGE),
            (f"actions/{REPORT}/path", "/reports/2027"),
            (f"actions/{REPORT}/method", "POST"),
            (f"actions/{REPORT}/class", "Write (modify)"),
            (f"actions/{REPORT}/affected_outside", []),
            (f"actions/{REPORT}/irreversibility", 0.2),
            (f"actions/{REPORT}/consequence", "Coordination"),
            (f"actions/{REPORT}/demand", 19),
            (f"actions/{REPORT}/limits/effectBytes", 1_000_000),
            (f"actions/{REPORT}/limits/affectedObjects", 2),
            (f"actions/{REPORT}/limits/fanoutTargets", 2),
        ):
            with self.subTest(path=path):
                self.open()
                self.answer()
                self.assertTrue(self.known())
                self.open(changed(path, value))
                self.assertEqual(self.known(), {})
        rules = zone_rules()
        rules["boundary"]["resources"].append("urn:ktp:resource:others")
        rules["actions"][REPORT]["resource"] = "urn:ktp:resource:others"
        self.open(rules)
        self.assertEqual(self.known(), {})
        self.open(changed("mass_ceiling", 90))
        self.assertTrue(self.known())

    def test_an_answer_counts_only_for_the_parts_as_they_were(self):
        self.open(parted_rules())
        self.answer()
        self.assertTrue(self.known())
        self.open(parted_rules(parts={"longest_pause_seconds": 61}))
        self.assertEqual(self.known(), {})

    def test_an_answer_counts_only_for_its_own_action(self):
        rules = zone_rules()
        other = copy.deepcopy(rules["actions"][REPORT])
        other["path"] = "/reports/2027"
        rules["actions"]["urn:ktp:operation:another"] = other
        self.open(rules)
        self.answer()
        self.assertEqual(
            self.knowledge.evidence(AGENT, "urn:ktp:operation:another").soul, {}
        )

    def test_a_framework_that_left_the_zone_is_not_shown_to_library(self):
        """Library refuses an answer from anyone whom the zone does not ask."""
        self.answer()
        self.open(changed("soul_veto/frameworks", ["another-registry"]))
        self.assertEqual(self.known(), {})
        self.assertEqual(self.knowledge.soul.listed(), [])

    def test_the_form_is_checked(self):
        end = write_time(self.now + 32 * DAY)
        for changes, text in (
            ({"framework": "nobody"}, "framework"),
            ({"framework": []}, "framework"),
            ({"operation": "nothing"}, "operation"),
            ({"operation": {}}, "operation"),
            ({"state": "maybe"}, "state"),
            ({"state": []}, "state"),
            ({"until": write_time(self.now)}, "until"),
            ({"until": end}, "until"),
            ({"until": "1969-12-31T23:59:59.999Z"}, "until: .* 1970"),
            ({"until": "soon"}, "time"),
            ({"until": None}, "time"),
            ({"reason": ""}, "reason"),
            ({"constraint": CONSTRAINT}, "constraint"),
            ({"state": "veto", "constraint": None}, "constraint"),
            ({"more": 1}, "more is unknown"),
        ):
            with self.subTest(changes=changes):
                self.refused(400, text, self.answer, **changes)
        for name, value in (
            ("constraint_type", "own"),
            ("constraint_type", None),
            ("constraint_type", []),
            ("authority", ""),
            ("authority", "nobody"),
            ("constraint_id", ""),
            ("community", 5),
            ("more", "x"),
        ):
            with self.subTest(name=name, value=value):
                self.refused(
                    400,
                    f"constraint.*{name}",
                    self.answer,
                    "veto",
                    constraint={**CONSTRAINT, name: value},
                )
        self.answer(days=31)

    def test_the_operator_sees_every_answer_that_counts(self):
        self.answer()
        self.assertEqual(
            self.knowledge.soul.listed(),
            [
                {
                    "framework": FRAMEWORK,
                    "operation": REPORT,
                    "state": "clear",
                    "until": write_time(self.now + DAY),
                    "reason": "Asked on the phone",
                    "constraint": None,
                }
            ],
        )

    def test_an_answer_counts_only_with_its_record(self):
        self.answer("veto")
        with self.assertRaises(OSError):
            self.knowledge = self.fail_to_record()
            self.answer()
        self.assertEqual(self.known()[FRAMEWORK]["state"], "veto")


if __name__ == "__main__":
    unittest.main()
