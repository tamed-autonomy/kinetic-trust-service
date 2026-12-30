"""What an agent says against a breach or a decision, and what it hears about that."""

import json
import unittest
from unittest.mock import patch

from kinetic_trust_service.server.common.declaration import (
    DeclarationRefused,
    check_declaration,
)
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.oracle import contests as module

from .oracle import AGENT, OPERATOR, OTHER
from .test_oracle_breaches import DAY, BreachCase
from .zone import Zone

BOARD = "Write to the board of the zone"
DECISION = "authorization_decision-1"


class ContestCase(BreachCase):
    contests = {"answer_days": 14, "escalation": BOARD}

    def file(self, name, *, about="breach_id", by=AGENT, reason="I had asked"):
        return self.knowledge.contests.file({about: name, "reason": reason}, by=by)

    def decide(self, name, upheld, reason="The log was wrong"):
        body = {"contest_id": name, "upheld": upheld, "reason": reason}
        return self.knowledge.contests.answer(body, by=OPERATOR)

    def listed(self):
        return self.knowledge.contests.listed()


class Filing(ContestCase):
    def test_an_agent_contests_a_breach(self):
        breach = self.enter()
        found = self.file(breach)
        due = write_time(self.now + 14 * DAY)
        self.assertRegex(found["contest_id"], "^contest-")
        self.assertEqual(
            found,
            {
                "contest_id": found["contest_id"],
                "agent_id": AGENT,
                "breach_id": breach,
                "decision_id": None,
                "reason": "I had asked",
                "filed_at": write_time(self.now),
                "due_at": due,
                "escalation": BOARD,
                "answered_at": None,
                "upheld": None,
                "answer": None,
            },
        )
        self.assertEqual(self.listed(), [found])
        record = self.records()[-1]
        self.assertEqual(record["record_type"], "system_event")
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(record["reason"], "I had asked")
        self.assertEqual(
            record["content"],
            {
                "event": "contest_filed",
                "contest_id": found["contest_id"],
                "breach_id": breach,
                "decision_id": None,
                "due_at": due,
            },
        )

    def test_it_changes_nothing_by_itself(self):
        breach = self.enter()
        before = self.evidence().breaches
        name = self.file(breach)["contest_id"]
        self.assertFalse(self.repair().reentry_eligible)
        self.decide(name, False)
        self.assertEqual(self.evidence().breaches, before)

    def test_a_breach_of_somebody_else(self):
        """Nobody hears whether there is such a breach."""
        breach = self.enter()
        self.refused(404, "no such breach", self.file, breach, by=OTHER)
        self.refused(404, "no such breach", self.file, "breach-none")

    def test_a_breach_that_nobody_has_registered_an_agent_for_any_more(self):
        breach = self.enter()
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.assertEqual(self.file(breach)["agent_id"], AGENT)

    def test_a_decision(self):
        found = self.file(DECISION, about="decision_id")
        self.assertEqual(found["decision_id"], DECISION)
        self.assertIsNone(found["breach_id"])

    def test_each_thing_once(self):
        first = self.file(self.enter())
        text = f"contested already: {first['contest_id']}"
        self.refused(409, text, self.file, first["breach_id"], reason="Again")
        self.decide(first["contest_id"], False)
        self.refused(409, text, self.file, first["breach_id"], reason="Again")
        self.file(self.enter())

    def test_what_a_filing_needs(self):
        breach = self.enter()
        for body, text in (
            ({}, "reason"),
            ({"breach_id": breach}, "reason"),
            ({"reason": "x"}, "either a breach_id or a decision_id"),
            (
                {"reason": "x", "breach_id": breach, "decision_id": DECISION},
                "either a breach_id or a decision_id",
            ),
            ({"reason": "x", "breach_id": 5}, "breach_id"),
            ({"reason": "x", "breach_id": None}, "breach_id"),
            ({"reason": "x", "decision_id": "a\nb"}, "decision_id"),
            ({"reason": "", "breach_id": breach}, "reason"),
            ({"reason": "a\nb", "breach_id": breach}, "reason"),
            ({"reason": "x", "breach_id": breach, "more": 1}, "more"),
            ([], "the contest"),
        ):
            with self.subTest(body=body):
                self.refused(400, text, self.knowledge.contests.file, body, by=AGENT)

    def test_an_agent_cannot_fill_the_disk(self):
        names = [
            self.file(f"decision-{number}", about="decision_id")["contest_id"]
            for number in range(20)
        ]
        self.refused(
            409,
            "20 contests of this agent wait for an answer",
            *(self.file, "decision-20"),
            about="decision_id",
        )
        # Another one has its own.
        self.file("decision-20", about="decision_id", by=OTHER)
        self.decide(names[0], False)
        self.file("decision-21", about="decision_id")

    def test_nobody_has_declared_when_there_is_an_answer(self):
        self.contests = None
        self.open()
        found = self.file(self.enter())
        self.assertIsNone(found["due_at"])
        self.assertIsNone(found["escalation"])

    def test_a_filing_and_its_record_belong_together(self):
        breach = self.enter()
        broken = self.fail_to_record()
        body = {"breach_id": breach, "reason": "I had asked"}
        with self.assertRaises(OSError):
            broken.contests.file(body, by=AGENT)
        self.assertEqual(self.listed(), [])
        name = self.file(breach)["contest_id"]
        body = {"contest_id": name, "upheld": False, "reason": "No"}
        with self.assertRaises(OSError):
            broken.contests.answer(body, by=OPERATOR)
        self.assertIsNone(self.listed()[0]["upheld"])


class Answering(ContestCase):
    def test_the_agent_was_wrong(self):
        name = self.file(self.enter())["contest_id"]
        self.now += DAY
        self.decide(name, False, "The log shows it")
        (found,) = self.listed()
        self.assertEqual(found["answered_at"], write_time(self.now))
        self.assertIs(found["upheld"], False)
        self.assertEqual(found["answer"], "The log shows it")
        record = self.records()[-1]
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(record["reason"], "The log shows it")
        self.assertEqual(
            record["content"],
            {
                "event": "contest_answered",
                "by": OPERATOR,
                "contest_id": name,
                "breach_id": found["breach_id"],
                "decision_id": None,
                "upheld": False,
                "late": False,
            },
        )

    def test_the_agent_was_right(self):
        """Words do not end a breach. The operator has to take it back."""
        breach = self.enter()
        name = self.file(breach)["contest_id"]
        self.refused(409, "withdraw the breach first", self.decide, name, True)
        self.knowledge.breaches.withdraw(breach, "The log was wrong", by=OPERATOR)
        self.assertEqual(self.listed()[0]["breach_id"], breach)
        self.decide(name, True)
        self.assertIs(self.listed()[0]["upheld"], True)
        self.assertTrue(self.repair().reentry_eligible)

    def test_a_decision_cannot_be_taken_back(self):
        name = self.file(DECISION, about="decision_id")["contest_id"]
        self.decide(name, True)
        self.assertIs(self.records()[-1]["content"]["upheld"], True)

    def test_one_answer(self):
        name = self.file(self.enter())["contest_id"]
        self.decide(name, False)
        self.refused(409, "answered already", self.decide, name, False)
        self.refused(404, "no such contest", self.decide, "contest-none", False)

    def test_what_an_answer_needs(self):
        name = self.file(self.enter())["contest_id"]
        good = {"contest_id": name, "upheld": False, "reason": "x"}
        for changes, text in (
            ({"upheld": 0}, "upheld"),
            ({"upheld": "no"}, "upheld"),
            ({"reason": ""}, "reason"),
            ({"contest_id": 5}, "contest_id"),
            ({"more": 1}, "more"),
        ):
            with self.subTest(changes=changes):
                answer, body = self.knowledge.contests.answer, {**good, **changes}
                self.refused(400, text, answer, body, by=OPERATOR)

    def test_an_answer_that_is_late(self):
        for late, expected in ((0, False), (1, True)):
            name = self.file(self.enter())["contest_id"]
            self.now += 14 * DAY + late
            self.decide(name, False)
            with self.subTest(late=late):
                self.assertIs(self.records()[-1]["content"]["late"], expected)

    def test_an_answer_that_nobody_has_declared_a_date_for(self):
        self.contests = None
        self.open()
        self.decide(self.file(self.enter())["contest_id"], False)
        self.assertIs(self.records()[-1]["content"]["late"], False)

    def test_a_breach_of_the_rules_with_the_name_of_an_agent(self):
        """It is not the agent's, so nobody has to withdraw it for the agent."""
        breach = self.enter()
        found = self.knowledge.breaches.all

        def of_rules(db):
            return [{**each, "rule": "tier"} for each in found(db)]

        name = self.file(breach)["contest_id"]
        with patch.object(self.knowledge.breaches, "all", of_rules):
            self.assertEqual(self.knowledge.contests.shown(AGENT)["breaches"], [])
            self.decide(name, True)

    def test_another_declaration_moves_no_date(self):
        name = self.file(self.enter())["contest_id"]
        due = self.listed()[0]["due_at"]
        self.contests = {"answer_days": 90, "escalation": "Nobody"}
        self.open()
        (found,) = self.listed()
        self.assertEqual((found["contest_id"], found["due_at"]), (name, due))


class Showing(ContestCase):
    def test_an_agent_sees_what_is_said_about_it(self):
        self.enter(OTHER)
        breach = self.enter(affected=["Somebody"], reason="It did it")
        entered = self.now
        self.now += 1000
        self.file("decision-9", about="decision_id", by=OTHER)
        mine = self.file(DECISION, about="decision_id")
        self.assertEqual(
            self.knowledge.contests.shown(AGENT),
            {
                "agent_id": AGENT,
                "breaches": [
                    {
                        "breach_id": breach,
                        "entry_class": "act-outside-decision",
                        "breached_at": write_time(entered),
                        "entered_at": write_time(entered),
                        "reason": "It did it",
                    }
                ],
                "contests": [mine],
            },
        )
        # It hears nothing of the people who were harmed.
        shown = json.dumps(self.knowledge.contests.shown(AGENT))
        self.assertNotIn("Somebody", shown)

    def test_the_operator_hears_of_it(self):
        contests = self.knowledge.contests
        self.assertEqual(contests.warnings(), [])
        first = self.file(self.enter())["contest_id"]
        self.now += DAY
        self.file(self.enter())
        due = write_time(self.now + 13 * DAY)
        self.assertEqual(
            contests.warnings(),
            [f"2 contests of agents wait for an answer, the first one until {due}"],
        )
        self.now += 13 * DAY
        self.assertNotIn("late", contests.warnings()[0])
        self.now += 1
        self.assertEqual(
            contests.warnings(),
            [
                "2 contests of agents wait for an answer, the first one until "
                f"{due}: {first} is late"
            ],
        )
        self.decide(first, False)
        due = write_time(self.now + DAY - 1)
        self.assertEqual(
            contests.warnings(),
            [f"1 contest of an agent waits for an answer, until {due}"],
        )
        self.decide(self.listed()[-1]["contest_id"], False)
        self.assertEqual(contests.warnings(), [])
        self.file(self.enter())
        self.assertIn(contests.warnings()[0], self.knowledge.warnings())

    def test_the_operator_hears_that_nothing_is_declared(self):
        self.contests = None
        self.open()
        self.file(self.enter())
        self.assertEqual(
            self.knowledge.contests.warnings(),
            [
                "1 contest of an agent waits for an answer. Declare in contests until "
                "when there has to be one"
            ],
        )

    def test_a_long_list_comes_in_parts(self):
        """Nobody can make it so long that the operator cannot read it."""
        names = [self.file(self.enter())["contest_id"] for _ in range(5)]
        self.decide(names[1], False)
        contests, found, after = self.knowledge.contests, [], 0
        with patch.object(module, "_PART", 2):
            while after is not None:
                part = contests.page(after)
                self.assertLessEqual(len(part["contests"]), 2)
                found += part["contests"]
                after = part["next"]
        self.assertEqual([each["contest_id"] for each in found], names)
        self.assertEqual(contests.page(0), {"contests": found, "next": None})

    def test_one_part_of_the_longest_contests(self):
        """A program of the zone takes at most four megabytes."""
        self.contests = {"answer_days": 14, "escalation": "\x01" * 1000}
        self.open()
        found = self.file(self.enter(), reason="\x01" * 1000)
        found["answer"] = "\x01" * 1000
        size = len(json.dumps(found))
        self.assertLess(size * module._PART, 2**22 - 1000)

    def test_old_answers_are_forgotten(self):
        answered = self.file(self.enter())["contest_id"]
        waiting = self.file(self.enter())["contest_id"]
        self.decide(answered, False)
        # Those of a reconciliation do not count here.
        self.assertNotEqual(self.kept_days, self.contest_days)
        self.now += self.contest_days * DAY
        self.knowledge.contests.forget()
        self.assertEqual(len(self.listed()), 2)
        self.now += 1
        self.clock.distrust()
        self.knowledge.contests.forget()
        self.assertEqual(len(self.listed()), 2)
        self.clock.trust()
        calendar = self.knowledge.contests._calendar
        with patch.object(calendar, "pause", return_value="the date has jumped"):
            self.knowledge.contests.forget()
        self.assertEqual(len(self.listed()), 2)
        self.knowledge.contests.forget()
        self.assertEqual([each["contest_id"] for each in self.listed()], [waiting])
        # Then nothing is deleted any more, so the disk has nothing to tidy up.
        self.store.untidy = False
        self.knowledge.contests.forget()
        self.assertFalse(self.store.untidy)
        # A date that jumps later is noticed.
        self.assertEqual(self.store.floor("retention")[0], self.now // 1000)
        self.assertIn(self.knowledge.contests.forget, self.knowledge.jobs)


class Declaring(unittest.TestCase):
    def test_until_when_and_who_is_next(self):
        body = Zone(self).declare()
        good = {"answer_days": 14, "escalation": BOARD}
        check_declaration({**body, "contests": good})
        for changes, text in (
            ({"answer_days": 0}, "answer_days"),
            ({"answer_days": 366}, "answer_days"),
            ({"answer_days": "14"}, "answer_days"),
            ({"escalation": ""}, "say to whom somebody can turn"),
            ({"escalation": 5}, "say to whom somebody can turn"),
            ({"more": 1}, "more"),
        ):
            with (
                self.subTest(changes=changes),
                self.assertRaisesRegex(DeclarationRefused, f"^contests.*{text}"),
            ):
                check_declaration({**body, "contests": {**good, **changes}})
        with self.assertRaisesRegex(DeclarationRefused, "^contests"):
            check_declaration({**body, "contests": None})


if __name__ == "__main__":
    unittest.main()
