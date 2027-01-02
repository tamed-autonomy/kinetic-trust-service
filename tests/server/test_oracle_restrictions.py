"""What the operator has restricted. Nothing but another word of the operator ends it."""

import copy
import unittest

from kinetic_trust_service.server.oracle.standby import has_data

from .oracle import AGENT, OPERATOR, KnowledgeCase
from .zone import REPORT, zone_rules

NOTE = "urn:ktp:operation:write-note"
OTHER = "agent:guarantor:7gen:optimized:0000beef"


class Restricting(KnowledgeCase):
    def setUp(self):
        super().setUp()
        self.register()

    @property
    def restrictions(self):
        return self.knowledge.restrictions

    def enter(self, **changes):
        body = {
            "agent_id": None,
            "operation": None,
            "supervision": "silent_veto",
            "limits": {},
            "reason": "The store is being moved",
            **changes,
        }
        return self.restrictions.enter(body, by=OPERATOR)["number"]

    def lift(self, number, **changes):
        body = {"number": number, "reason": "It has been moved", **changes}
        return self.restrictions.lift(body, by=OPERATOR)

    def about(self, agent=AGENT, operation=REPORT):
        return self.restrictions.about(agent, operation)

    def test_nothing_is_restricted(self):
        self.assertEqual(self.about(), [])
        self.assertEqual(self.restrictions.listed(), [])

    def test_it_counts_for_whom_and_what_it_names(self):
        self.register(agent_id=OTHER)
        for agent, operation, counts in (
            (None, None, (True, True, True)),
            (AGENT, None, (True, False, True)),
            (None, REPORT, (True, True, False)),
            (AGENT, REPORT, (True, False, False)),
        ):
            with self.subTest(agent=agent, operation=operation):
                number = self.enter(agent_id=agent, operation=operation)
                found = (
                    self.about(),
                    self.about(OTHER),
                    self.about(operation="another"),
                )
                self.assertEqual(tuple(map(bool, found)), counts)
                self.lift(number)

    def test_what_both_programs_hear(self):
        first = self.enter(supervision="regulated")
        self.now += 5
        second = self.enter(supervision=None, limits={"effectBytes": 9})
        self.assertEqual(
            self.about(),
            [
                {
                    "number": first,
                    "supervision": "regulated",
                    "limits": {},
                    "set_at": self.now - 5,
                },
                {
                    "number": second,
                    "supervision": None,
                    "limits": {"effectBytes": 9},
                    "set_at": self.now,
                },
            ],
        )

    def test_neither_time_nor_a_restart_ends_it(self):
        self.enter()
        before = self.about()
        self.now += 10 * 366 * 86_400_000
        self.open()
        self.assertEqual(self.about(), before)
        # A clock that somebody has corrected does not end it either.
        self.now -= 20 * 366 * 86_400_000
        self.assertEqual(self.about(), before)

    def test_an_agent_cannot_shed_it_with_a_new_registration(self):
        self.enter(agent_id=AGENT)
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.register()
        self.assertTrue(self.about())

    def test_only_this_one_is_lifted(self):
        first, second = self.enter(), self.enter()
        entered = self.restrictions.listed()[0]
        self.assertEqual(self.lift(first), entered)
        self.assertEqual([each["number"] for each in self.about()], [second])
        self.refused(404, "no such restriction", self.lift, first)
        self.refused(404, "no such restriction", self.lift, 77)
        self.lift(second)
        # A number is never used again.
        self.assertGreater(self.enter(), second)

    def test_a_stop_is_not_forgotten(self):
        self.enter(supervision="assisted")
        self.assertEqual(self.restrictions.warnings(), [])
        number = self.enter()
        (found,) = self.restrictions.warnings()
        self.assertIn(f"restriction {number}. ktp-admin", found)
        self.assertIn(found, self.knowledge.warnings())
        for _ in range(11):
            self.enter()
        (found,) = self.restrictions.warnings()
        self.assertIn(f"{number + 9}, 2 more. ktp-admin", found)

    def test_the_operator_sees_why(self):
        number = self.enter(agent_id=AGENT)
        (found,) = self.restrictions.listed()
        self.assertEqual(
            found,
            {
                "number": number,
                "agent_id": AGENT,
                "operation": None,
                "supervision": "silent_veto",
                "limits": {},
                "reason": "The store is being moved",
                "set_at": found["set_at"],
            },
        )
        self.assertRegex(found["set_at"], r"\A\d{4}-.*Z\Z")

    def test_it_is_recorded_with_who_said_it(self):
        number = self.enter(operation=REPORT, limits={}, supervision="assisted")
        self.lift(number)
        imposed, lifted = self.records()[1:]
        self.assertEqual(
            imposed["content"],
            {
                "event": "restricted",
                "by": OPERATOR,
                "number": number,
                "supervision": "assisted",
                "limits": {},
            },
        )
        self.assertEqual(imposed["reason"], "The store is being moved")
        self.assertEqual(
            lifted["content"],
            {"event": "restriction_lifted", "by": OPERATOR, "number": number},
        )
        self.assertEqual(lifted["reason"], "It has been moved")
        for record in (imposed, lifted):
            self.assertEqual(record["record_type"], "system_event")
            self.assertEqual(record["action"], REPORT)
            self.assertEqual(record["resource"], "urn:ktp:resource:reports")
            self.assertIsNone(record["agent_id"])

    def test_without_its_record_nothing_changes(self):
        number = self.enter()
        for change in (self.enter, lambda: self.lift(number)):
            self.knowledge = self.fail_to_record()
            with self.assertRaises(OSError):
                change()
            self.open()
            self.assertEqual([each["number"] for each in self.about()], [number])

    def test_it_can_only_make_something_stricter(self):
        granted = self.rules.actions[REPORT].limits["effectBytes"]
        self.enter(supervision=None, limits={"effectBytes": granted})
        self.enter(supervision=None, limits={"effectBytes": 0})
        for text, changes in (
            ("limits.effectBytes", {"limits": {"effectBytes": granted + 1}}),
            ("limits.fanoutTargets", {"limits": {"fanoutTargets": 2}}),
            ("supervision", {"supervision": "stable"}),
            ("supervision", {"supervision": "metacognitive"}),
            ("restricts nothing", {}),
        ):
            with self.subTest(text, **changes):
                body = {"supervision": None, "operation": REPORT, **changes}
                self.refused(400, text, self.enter, **body)

    def test_for_all_actions_the_largest_grant_counts(self):
        rules = zone_rules()
        small = copy.deepcopy(rules["actions"][REPORT])
        small["path"] = "/notes/2026"
        small["limits"]["effectBytes"] = 500
        rules["actions"][NOTE] = small
        self.open(rules)
        granted = self.rules.actions[REPORT].limits["effectBytes"]
        for operation, most in ((None, granted), (REPORT, granted), (NOTE, 500)):
            about = {"operation": operation, "supervision": None}
            with self.subTest(operation=operation):
                self.enter(**about, limits={"effectBytes": most})
                about["limits"] = {"effectBytes": most + 1}
                self.refused(400, "limits.effectBytes", self.enter, **about)

    def test_an_oracle_that_has_one_is_not_new(self):
        """Or a standby without anything could take over, and it would be gone."""
        with self.store.write() as db:
            db.execute("DELETE FROM agents")
        self.assertFalse(has_data(self.store))
        self.enter()
        self.assertTrue(has_data(self.store))

    def test_a_stop_has_no_limits(self):
        self.refused(400, "limits", self.enter, limits={"effectBytes": 1})

    def test_what_makes_no_sense(self):
        """If the operator makes a mistake in a name, nobody would be stopped."""
        self.refused(404, "no such agent", self.enter, agent_id=OTHER)
        for text, changes in (
            ("operation", {"operation": "another"}),
            ("agent_id", {"agent_id": 1}),
            ("reason", {"reason": ""}),
            ("limits", {"limits": None}),
            ("limits: size is unknown", {"limits": {"size": 1}}),
            ("limits.effectBytes", {"limits": {"effectBytes": True}}),
            ("limits.effectBytes", {"limits": {"effectBytes": -1}}),
            ("until is unknown", {"until": None}),
        ):
            with self.subTest(text):
                body = {"supervision": "assisted", **changes}
                self.refused(400, text, self.enter, **body)
        number = self.enter()
        for text, changes in (
            ("number", {"number": str(number)}),
            ("number", {"number": True}),
            ("reason", {"reason": None}),
        ):
            with self.subTest(text, **changes):
                body = {"number": number, **changes}
                self.refused(400, text, self.lift, **body)


if __name__ == "__main__":
    unittest.main()
