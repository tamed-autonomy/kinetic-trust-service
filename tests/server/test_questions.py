"""Actions that somebody has to agree to before they are done."""

import json
import unittest
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import patch

import rfc8785
from cryptography import x509
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding
from kinetic_trust_library.v3.demand_operation import digest_demand_operation

from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.rules import ALGORITHM
from kinetic_trust_service.server.common.supervisors import read_supervisors

from kinetic_trust_service.server.enforcement.case import _Operator
from kinetic_trust_service.server.enforcement.app import FORGET
from kinetic_trust_service.server.enforcement.questions import Bond

from .enforcing import TEXT, geometry_of
from .oracle import OPERATOR, OTHER
from .supervising import (
    ASSISTED,
    METACOGNITIVE,
    REGULATED,
    SupervisedCase,
    demanding,
    ranged,
)
from .crashing import MOMENTS
from .test_enforcement import EndingCase
from .test_supervisors import CHECKER, supervision
from .zone import AGENT, REPORT, ZONE, ranged_rules, zone_rules

APPROVER = f"supervisor:{ZONE}:approver"
POLICY = 403, "POLICY_VIOLATION"
INVALID = 401, "INVALID_TRUST_PROOF"
SECOND = "urn:ktp:operation:write-another"


class Asking(SupervisedCase):
    def test_nobody_is_asked_about_what_is_too_large(self):
        """It could not be done whatever they say."""
        rules = ranged(self.level)
        limits = rules["actions"][REPORT]["limits"]
        limits["effectBytes"] = len(rfc8785.dumps(TEXT))
        self.renew(rules)
        text = rfc8785.dumps({"text": "a" * 26})
        _, record = self.denied("CONSTRAINTS_EXCEEDED", *POLICY, body=text)
        self.assertIsNone(record["content"]["question"])
        self.ask_first(request_id="request-2")

    def test_the_answer_names_what_is_missing(self):
        asked = self.ask_first()
        self.assertRegex(asked.request_id, r"\Arequest-[0-9a-f-]{36}\Z")
        self.assertEqual(
            vars(asked),
            {
                "level": ASSISTED,
                "request_id": asked.request_id,
                "ends_at": "2027-01-15T08:05:00.000Z",
                "asked": [CHECKER, f"supervisor:{ZONE}:checker-2"],
            },
        )
        self.assertEqual(self.record["content"]["question"], vars(asked))
        self.assertIsNone(self.record["content"]["agreement"])
        self.assertEqual(self.reserved(), ["request-1"])
        answer, _ = self.denied("RB_REPLAY", *POLICY)
        self.assertIn("needs somebody who agrees", answer.found["message"])

    def test_everybody_agrees(self):
        asked = self.ask_first()
        self.agree(asked)
        answer = self.send(self.again(asked))
        self.assertEqual(answer.status, 200)
        self.assertEqual(answer.found["request_id"], asked.request_id)
        self.assertEqual(self.written(), [asked.request_id])
        record = self.decisions()[-1]
        self.assertEqual(record["supervision"], ASSISTED)
        self.assertEqual(record["content"]["outcome"], "written")
        self.assertIsNone(record["content"]["question"])
        agreement = record["content"]["agreement"]
        self.assertEqual(agreement["request_id"], asked.request_id)
        self.assertEqual(agreement["first_request_id"], "request-1")
        self.assertEqual(agreement["level"], ASSISTED)
        self.assertEqual(
            [each["participant"] for each in agreement["statements"]], asked.asked
        )
        self.assertEqual(
            {each["favorable"] for each in agreement["statements"]}, {True}
        )
        # Nothing waits any more.
        self.assertEqual(self.select("SELECT * FROM questions"), [])
        self.assertEqual(self.select("SELECT * FROM answers"), [])

    def test_somebody_has_not_answered_yet(self):
        """The name of the request is not used up by that."""
        asked = self.ask_first()
        for name in ("checker-1", "checker-2"):
            answer, record = self.denied(
                "SUPERVISION_PENDING", *POLICY, self.again(asked)
            )
            self.assertEqual(answer.found["details"]["supervision"], vars(asked))
            self.assertEqual(record["content"]["question"], vars(asked))
            self.assertIsNone(record["content"]["agreement"])
            self.assertEqual(self.reserved(), ["request-1"])
            self.say(asked, name)
        self.assertEqual(self.send(self.again(asked)).status, 200)

    def test_somebody_does_not_agree(self):
        """Nobody has to wait for the others then."""
        asked = self.ask_first()
        self.say(asked, "checker-2", favorable=False)
        answer, record = self.denied("SUPERVISION_REFUSED", *POLICY, self.again(asked))
        self.assertNotIn("supervision", answer.found["details"])
        (statement,) = record["content"]["agreement"]["statements"]
        self.assertFalse(statement["favorable"])
        self.assertIsNone(record["content"]["question"])
        self.assertEqual(self.select("SELECT * FROM questions"), [])
        self.say_again = self.again(asked)
        self.denied("RB_REPLAY", *POLICY, self.say_again)

    def test_a_no_beside_a_yes(self):
        asked = self.ask_first()
        self.say(asked, "checker-1")
        self.say(asked, "checker-2", favorable=False)
        _, record = self.denied("SUPERVISION_REFUSED", *POLICY, self.again(asked))
        self.assertEqual(len(record["content"]["agreement"]["statements"]), 2)

    def test_an_agreement_counts_once(self):
        asked = self.ask_first()
        self.agree(asked)
        self.assertEqual(self.send(self.again(asked)).status, 200)
        self.denied("RB_REPLAY", *POLICY, self.again(asked))
        self.pass_time(1)
        self.proof = self.issue()
        # With another proof it is the same name for something else.
        self.denied("RB_COLLISION", *POLICY, self.again(asked))
        self.assertNotEqual(
            self.ask_first(request_id="request-2").request_id, asked.request_id
        )

    def test_a_new_proof_for_the_second_attempt(self):
        asked = self.ask_first()
        self.agree(asked)
        self.pass_time(1)
        self.proof = self.issue()
        self.assertEqual(self.send(self.again(asked)).status, 200)

    def test_the_program_starts_again_in_between(self):
        asked = self.ask_first()
        self.say(asked, "checker-1")
        self.start()
        self.say(asked, "checker-2")
        self.start()
        self.assertEqual(self.send(self.again(asked)).status, 200)

    def test_time_is_over(self):
        asked = self.ask_first()
        self.agree(asked)
        self.pass_time(300)
        self.proof = self.issue()
        later = self.ask_first(request_id=asked.request_id)
        self.assertNotEqual(later.request_id, asked.request_id)

    def test_the_last_moment(self):
        asked = self.ask_first()
        self.agree(asked)
        self.pass_time(299)
        self.proof = self.issue()
        self.assertEqual(self.send(self.again(asked)).status, 200)

    def test_another_content(self):
        """What they agreed to is exactly one report."""
        asked = self.ask_first()
        self.agree(asked)
        self.say_more = {"body": json.dumps({**TEXT, "more": 1}).encode()}
        self.denied("ACTION_UNDECLARED", *POLICY, self.again(asked, **self.say_more))
        self.assertEqual(self.send(self.again(asked)).status, 200)

    def test_another_content_before_anybody_has_answered(self):
        """Nobody was asked about that, so it does not wait for their answers."""
        self.renew(ranged(ASSISTED))
        asked = self.ask_first()
        other = {"body": json.dumps({"text": "Another text."}).encode()}
        answer, _ = self.denied(
            "SUPERVISION_REQUIRED", *POLICY, self.again(asked, **other)
        )
        found = answer.found["details"]["supervision"]["request_id"]
        self.assertNotEqual(found, asked.request_id)

    def test_nobody_is_declared_for_this(self):
        self.supervisors = read_supervisors(supervision(assisted=[]), ZONE)
        self.start()
        answer, record = self.denied("SUPERVISION_UNAVAILABLE", *POLICY)
        self.assertNotIn("supervision", answer.found["details"])
        self.assertIsNone(record["content"]["question"])

    def test_nobody_is_declared_at_all(self):
        self.supervisors = None
        self.start()
        self.denied("SUPERVISION_POLICY_REQUIRED", *POLICY)

    def test_the_facts_are_too_old_the_first_time(self):
        """Nothing of the attempt before counts then."""
        asked = self.ask_first()
        self.agree(asked)
        waits = iter((0.2, 0.0))
        self.oracle.after = lambda what: (
            self.wait(next(waits)) if what == "facts" else 0
        )
        with self.assertLogs("kinetic_trust_service.server", "WARNING"):
            self.assertEqual(self.send(self.again(asked)).status, 200)
        self.assertCountEqual(self.reserved(), ["request-1", asked.request_id])

    def wait(self, seconds):
        self.steady += seconds

    def test_something_else_is_wrong_by_then(self):
        """An approval adds a gate, and removes none. It is used up all the same."""
        asked = self.ask_first()
        self.agree(asked)
        with self.pep_store.write() as db:
            self.change_reports(db, asked.request_id)
        _, record = self.denied("REPORT_EXISTS", *POLICY, self.again(asked))
        self.assertEqual(len(record["content"]["agreement"]["statements"]), 2)
        self.assertEqual(self.select("SELECT * FROM questions"), [])


class Unknown(SupervisedCase):
    """The usual action needs nobody else, as long as every sensor reports."""

    usual_rules = None

    def test_a_silent_sensor(self):
        """It counts as the highest stress, and somebody has to look at the action."""
        self.now += 4000
        self.report(drift=None)
        self.proof = self.issue()
        self.assertEqual(self.send().status, 200)
        # A sensor is silent after 5 seconds. The proof lasts longer.
        self.now += 2000
        asked = self.ask_first(self.request(request_id="request-2"))
        self.assertEqual(asked.level, ASSISTED)
        reading = self.record["content"]["live_reading"]
        self.assertIs(reading["capacity"]["capacityKnown"], False)
        self.denied("SUPERVISION_PENDING", *POLICY, self.again(asked))
        self.agree(asked)
        self.assertEqual(self.send(self.again(asked)).status, 200)
        agreement = self.decisions()[-1]["content"]["agreement"]
        self.assertEqual(len(agreement["statements"]), 2)


def text(words):
    """Return the change that lets a request have other content."""
    return {"body": json.dumps({"text": words}).encode()}


class FirstName(SupervisedCase):
    """An agent that starts again may know only the name that it chose itself."""

    def test_the_same_request_again_names_the_question(self):
        asked = self.ask_first()
        for renew in (False, True):
            if renew:
                self.pass_time(1)
                self.proof = self.issue()
            with self.subTest(renew=renew):
                reason = "RB_COLLISION" if renew else "RB_REPLAY"
                answer, record = self.denied(reason, *POLICY)
                found = answer.found["details"]["supervision"]
                self.assertEqual(found, vars(asked))
                self.assertEqual(record["content"]["question"], vars(asked))
        self.agree(asked)
        self.assertEqual(self.send(self.again(asked)).status, 200)
        answer, record = self.denied("RB_COLLISION", *POLICY)
        self.assertNotIn("supervision", answer.found["details"])
        self.assertIsNone(record["content"]["question"])

    def test_it_was_another_request(self):
        """Its name says nothing about this content, this action, or this agent."""
        self.renew(ranged(ASSISTED))
        self.ask_first()
        other = {"body": json.dumps({"text": "Another text."}).encode()}
        answer, _ = self.denied("RB_COLLISION", *POLICY, **other)
        self.assertNotIn("supervision", answer.found["details"])

    def test_the_question_about_another_agent(self):
        """It stays as it is, also if somebody else uses up its name."""
        asked = self.ask_first()
        self.register_other()
        self.proof = self.issue(OTHER)
        caller = self.certify("agent", "agent-2", identifier=OTHER).caller()
        other = self.ask_first(request_id=asked.request_id, caller=caller)
        self.assertNotEqual(other.request_id, asked.request_id)
        self.assertEqual(self.shown(other)["first_request_id"], asked.request_id)
        self.assertEqual(self.shown(asked)["operation"]["actor"], AGENT)
        self.assertEqual(self.shown(other)["operation"]["actor"], OTHER)
        self.assertIsNone(self.record["content"]["agreement"])

    def test_no_question_is_open_any_more(self):
        self.ask_first()
        self.now += 1000
        self.ask_first(request_id="request-2")
        answer, _ = self.denied("RB_REPLAY", *POLICY)
        self.assertNotIn("supervision", answer.found["details"])
        # The agent hears how it can go on.
        self.assertIn("request ID counted before", answer.found["message"])
        self.assertIn("a new request ID", answer.found["details"]["remediation"])

    def test_what_came_of_it(self):
        asked = self.ask_first()
        agent = self.people["agent"].caller().ktp_id
        self.assertIsNone(self.gate.result(agent, "request-1"))
        self.agree(asked)
        done = self.send(self.again(asked)).found
        self.assertEqual(self.gate.result(agent, asked.request_id), done)
        self.assertEqual(
            self.gate.result(agent, "request-1"),
            {**done, "earlier_request_id": "request-1"},
        )
        self.assertIsNone(self.gate.result(OTHER, "request-1"))
        self.assertIsNone(self.gate.result(agent, "request-2"))

    def ends_unused(self, asked):
        """Let the time for a question go by."""
        self.pass_time(300)
        self.proof = self.issue()

    def test_a_question_that_ended_leads_back_to_it(self):
        """The new question is about the same action, so its name is no new beginning."""
        first = self.ask_first()
        self.agree(first)
        self.ends_unused(first)
        second = self.ask_first(request_id=first.request_id)
        shown = self.shown(second)
        self.assertEqual(shown["first_request_id"], "request-1")
        self.ends_unused(second)
        third = self.ask_first(request_id=second.request_id)
        # The answer with the third name can be lost.
        self.pass_time(1)
        self.proof = self.issue()
        for name in ("request-1", first.request_id, second.request_id):
            answer, _ = self.denied("RB_COLLISION", *POLICY, request_id=name)
            found = answer.found["details"]["supervision"]
            with self.subTest(name=name):
                self.assertEqual(found["request_id"], third.request_id)
        self.agree(third)
        done = self.send(self.again(third)).found
        agent = self.people["agent"].caller().ktp_id
        for name in ("request-1", first.request_id, second.request_id):
            with self.subTest(name=name):
                self.assertEqual(
                    self.gate.result(agent, name),
                    {**done, "earlier_request_id": name},
                )
        self.assertEqual(self.gate.result(agent, third.request_id), done)
        self.assertEqual(
            self.decisions()[-1]["content"]["agreement"]["first_request_id"],
            "request-1",
        )

    def ask_again_in_a_new_domain(self, rules):
        """The question has ended, and the operator has declared a new domain."""
        asked = self.ask_first()
        self.pass_time(300)
        self.replay_domain = 2
        self.renew(rules)
        return asked

    def results(self, *names):
        agent = self.people["agent"].caller().ktp_id
        return [self.gate.result(agent, name) for name in names]

    def test_a_name_that_was_used_in_the_next_domain(self):
        """The name is from a question of the domain before, and nothing is asked."""
        asked = self.ask_again_in_a_new_domain(zone_rules())
        done = self.send(self.again(asked)).found
        self.assertTrue(done["replay_domain"].endswith(":2"))
        self.assertEqual(
            self.results(asked.request_id, "request-1"),
            [done, {**done, "earlier_request_id": "request-1"}],
        )

    def test_a_question_in_each_domain(self):
        first = self.ask_again_in_a_new_domain(demanding(ASSISTED))
        second = self.ask_first(request_id=first.request_id)
        self.assertEqual(self.shown(second)["first_request_id"], "request-1")
        self.agree(second)
        done = self.send(self.again(second)).found
        names = "request-1", first.request_id
        self.assertEqual(
            self.results(*names, second.request_id),
            [*({**done, "earlier_request_id": name} for name in names), done],
        )

    def test_nothing_is_done_twice_with_two_names(self):
        """An agent starts again, and knows only the name that it chose itself. In this
        domain nobody has used that yet."""
        for level in ("stable", ASSISTED):
            rules = zone_rules() if level == "stable" else demanding(level)
            asked = self.ask_again_in_a_new_domain(rules)
            last = asked
            if level != "stable":
                last = self.ask_first(request_id=asked.request_id)
                self.agree(last)
            done = self.send(self.again(last)).found
            count = len(self.written())
            with self.subTest(level=level):
                answer, record = self.denied("REPORT_EXISTS", *POLICY)
                self.assertNotIn("supervision", answer.found["details"])
                self.assertEqual(len(self.written()), count)
                (found,) = self.results("request-1")
                self.assertEqual(found, {**done, "earlier_request_id": "request-1"})
            self.doCleanups()
            self.replay_domain = None
            self.setUp()

    def test_the_same_again_in_a_new_domain(self):
        """What a former domain knows does not count any more. The operator says so."""
        asked = self.ask_first()
        self.agree(asked)
        self.send(self.again(asked))
        self.replay_domain = 2
        self.renew(zone_rules())
        done = self.send().found
        self.assertEqual(self.results("request-1"), [done])

    def test_a_question_of_the_former_domain(self):
        """No answer to it can count any more."""
        asked = self.ask_first()
        self.assertEqual(len(self.questions.listed(self.people["agent"].caller())), 1)
        self.replay_domain = 2
        self.renew(demanding(ASSISTED))
        self.assertEqual(self.questions.listed(self.people["agent"].caller()), [])
        with self.assertRaises(Refusal):
            self.shown(asked)
        self.questions.tidy()
        self.assertEqual(self.select("SELECT * FROM questions"), [])

    def test_a_name_that_the_agent_uses_for_something_else(self):
        """It is the first name of that. The request that had it before was not done."""
        other = {"body": json.dumps({"text": "Another text."}).encode()}
        self.renew(ranged(ASSISTED))
        asked = self.ask_first()
        second = self.ask_first(self.again(asked, **other))
        self.assertEqual(self.shown(second)["first_request_id"], asked.request_id)
        self.agree(second)
        done = self.send(self.again(second, **other)).found
        self.assertEqual(
            self.results("request-1", asked.request_id, second.request_id),
            [None, {**done, "earlier_request_id": asked.request_id}, done],
        )

    def test_one_name_for_something_else_in_each_domain(self):
        """The agent hears nothing about the other one, whichever name it asks with."""
        for number in range(5):
            self.ask_first(request_id=f"other-{number}")
        self.renew(ranged(ASSISTED))
        first = self.ask_first()
        self.pass_time(300)
        self.renew(ranged(ASSISTED))
        same = self.ask_first(self.again(first))
        self.replay_domain = 2
        self.renew(ranged(ASSISTED))
        other = {"body": json.dumps({"text": "Another text."}).encode()}
        second = self.ask_first(self.request(**other))
        self.agree(second)
        done = self.send(self.again(second, **other)).found
        self.assertEqual(
            self.results(first.request_id, same.request_id, "request-1"),
            [None, None, {**done, "earlier_request_id": "request-1"}],
        )
        third = self.ask_first(self.again(first))
        self.agree(third)
        done = self.send(self.again(third)).found
        self.assertEqual(
            self.results(same.request_id, "other-3"),
            [{**done, "earlier_request_id": same.request_id}, None],
        )

    def test_the_name_itself_comes_first(self):
        """Something else was done with exactly this name. That another name of its
        former request came later does not change that."""
        self.renew(ranged(ASSISTED))
        first = self.ask_first(**text("One"))
        self.pass_time(300)
        self.replay_domain = 2
        self.renew(ranged_rules())
        other = self.send(self.again(first, **text("Two"))).found
        done = self.send(**text("One")).found
        self.assertEqual(self.results(first.request_id, "request-1"), [other, done])

    def test_the_first_name_was_used_for_something_else(self):
        self.renew(ranged(ASSISTED))
        first = self.ask_first(**text("One"))
        self.pass_time(300)
        self.replay_domain = 2
        self.renew(ranged_rules())
        other = self.send(**text("Two")).found
        done = self.send(self.again(first, **text("One"))).found
        self.assertEqual(self.results("request-1", first.request_id), [other, done])

    def test_the_newest_domain_comes_before_the_name_itself(self):
        """There, nobody has used exactly this name."""
        first = self.ask_first()
        self.agree(first)
        self.send(self.again(first))
        self.replay_domain = 2
        self.renew(zone_rules())
        done = self.send().found
        self.assertEqual(
            self.results(first.request_id),
            [{**done, "earlier_request_id": first.request_id}],
        )

    def test_the_first_name_was_used_directly(self):
        """The name from the question would do the same once more."""
        first = self.ask_again_in_a_new_domain(zone_rules())
        self.assertEqual(self.send().status, 200)
        self.denied("REPORT_EXISTS", *POLICY, self.again(first))
        self.assertEqual(len(self.written()), 1)

    def test_something_else_was_done_with_a_name(self):
        """That says nothing about the request that had it before."""
        self.renew(ranged(ASSISTED))
        first = self.ask_first(**text("One"))
        self.pass_time(300)
        self.replay_domain = 2
        self.renew(ranged_rules())
        self.send(self.again(first, **text("Two")))
        self.assertEqual(self.send(**text("One")).status, 200)
        self.assertEqual(len(self.written()), 2)

    def test_another_action_with_the_same_content(self):
        """The name of a question belongs to its action as well."""
        rules = zone_rules()
        rules["actions"] = {
            name: {**rules["actions"][REPORT], "path": path, "demand": 32}
            for name, path in ((REPORT, "/reports/2026"), (SECOND, "/reports/2027"))
        }
        self.renew(rules)
        for action in (REPORT, SECOND):
            self.answer(operation=action)
            self.assess(operation=action)
        self.pass_time(1)
        self.proof = self.issue()
        first = self.ask_first()
        self.proof = self.issue(action=SECOND)
        second = self.ask_first(self.again(first, path="/reports/2027"))
        self.assertEqual(self.shown(second)["first_request_id"], first.request_id)

    def test_another_agent_with_the_same_names(self):
        """What it has done with them is not told to the first one."""
        first = self.ask_first()
        self.register_other()
        self.proof = self.issue(OTHER)
        self.people["other"] = self.certify("agent", "agent-2", identifier=OTHER)
        caller = self.people["other"].caller()
        other = self.ask_first(request_id=first.request_id, caller=caller)
        mine = self.people["agent"]
        self.people["agent"] = self.people["other"]
        self.agree(other)
        done = self.send(self.again(other)).found
        self.people["agent"] = mine
        self.assertEqual(done["request_id"], other.request_id)
        self.assertEqual(self.results("request-1", first.request_id), [None, None])

    def test_the_first_name_after_a_new_key(self):
        """No answer to the open question could count for this key."""
        for level, name in ((METACOGNITIVE, "agent"), (ASSISTED, "checker-1")):
            self.raise_need(level)
            first = self.ask_first(request_id=f"report-{name}")
            self.people["agent"] = self.certify("agent", "agent-1")
            again = {"request_id": f"report-{name}"}
            answer, _ = self.denied("RB_REPLAY", *POLICY, **again)
            asked = SimpleNamespace(**answer.found["details"]["supervision"])
            with self.subTest(level=level):
                self.assertNotEqual(asked.request_id, first.request_id)
                self.assertEqual(asked.level, level)
                shown = self.shown(asked, name)
                self.assertEqual(shown["first_request_id"], again["request_id"])
                # The next try does not ask once more.
                answer, _ = self.denied("RB_REPLAY", *POLICY, **again)
                found = answer.found["details"]["supervision"]
                self.assertEqual(found, vars(asked))
                self.agree(asked)
                self.assertEqual(self.send(self.again(asked)).status, 200)

    def test_the_first_name_after_a_new_key_and_a_no(self):
        """Nobody has to say it twice."""
        first = self.ask_first()
        self.say(first, favorable=False)
        self.people["agent"] = self.certify("agent", "agent-1")
        answer, _ = self.denied("RB_REPLAY", *POLICY)
        self.assertEqual(answer.found["details"]["supervision"], vars(first))
        self.denied("SUPERVISION_REFUSED", *POLICY, self.again(first))

    def test_how_much_an_agent_has_asked_before(self):
        """Every question leaves a name for good. The work for one request must not grow
        with them, because it is done while everybody else waits."""

        def steps():
            """Return how much SQLite does to find out what was done."""
            count = 0

            def step():
                nonlocal count
                count += 1

            operation = self.shown(first)["operation"]
            with self.pep_store.read() as db:
                db.set_progress_handler(step, 1)
                try:
                    self.questions.was_done(db, operation)
                    for name in (first.request_id, "request-1", "request-2"):
                        next(iter(self.questions._done(db, AGENT, name)), None)
                finally:
                    db.set_progress_handler(None, 0)
            return count

        first = self.ask_first()
        before = steps()
        with self.pep_store.write() as db:
            # Of the same request, and of others.
            for number in range(2000):
                name = "request-1" if number % 2 else f"other-{number}"
                db.execute(
                    """INSERT INTO renamed (agent_id, request_id, first_id, operation,
                                            parameters_digest)
                       SELECT agent_id, ?, ?, operation, parameters_digest FROM renamed
                       WHERE request_id = ?""",
                    (f"request-0-{number}", name, first.request_id),
                )
        self.assertLess(steps(), before + 100)

    def test_something_else_is_done_with_the_name_of_a_question(self):
        self.renew(ranged(ASSISTED))
        asked = self.ask_first()
        self.pass_time(300)
        self.renew(ranged_rules())
        other = {"body": json.dumps({"text": "Another text."}).encode()}
        done = self.send(self.again(asked, **other)).found
        self.assertEqual(self.results("request-1", asked.request_id), [None, done])

    def test_a_name_from_a_question_that_led_to_nothing(self):
        """It says nothing about a later request with the same first name."""
        asked = self.ask_first()
        self.say(asked, "checker-1", favorable=False)
        self.denied("SUPERVISION_REFUSED", *POLICY, self.again(asked))
        agent = self.people["agent"].caller().ktp_id
        self.rules.replay_domain = "urn:ktp:replay:zone:test:2"
        with self.pep_store.write() as db:
            self.change_reports(db, "request-1", agent)
        self.assertIsNotNone(self.gate.result(agent, "request-1"))
        self.assertIsNone(self.gate.result(agent, asked.request_id))

    def test_nobody_has_to_agree_any_more(self):
        """The question has ended, and the action needs less by then."""
        asked = self.ask_first()
        self.pass_time(300)
        self.renew(zone_rules())
        done = self.send(self.again(asked)).found
        agent = self.people["agent"].caller().ktp_id
        self.assertEqual(
            self.gate.result(agent, "request-1"),
            {**done, "earlier_request_id": "request-1"},
        )

    def test_the_name_counts_in_every_domain(self):
        """The operator can change the domain. What was done stays done."""
        asked = self.ask_first()
        self.agree(asked)
        done = self.send(self.again(asked)).found
        self.rules.replay_domain = "urn:ktp:replay:zone:test:2"
        agent = self.people["agent"].caller().ktp_id
        found = self.gate.result(agent, "request-1")
        self.assertEqual(found, {**done, "earlier_request_id": "request-1"})
        # The agent can use its name again there. Then the last one counts.
        with self.pep_store.write() as db:
            self.change_reports(db, "request-1", agent)
        found = self.gate.result(agent, "request-1")
        self.assertEqual(found["replay_domain"], self.rules.replay_domain)
        self.assertNotIn("earlier_request_id", found)
        # A name from a question belongs to one request, whatever comes after it.
        self.assertEqual(self.gate.result(agent, asked.request_id), done)

    def test_a_restored_program_knows_the_names(self):
        """It forgets the question. What was done stays done, and says so."""
        asked = self.ask_first()
        self.agree(asked)
        done = self.send(self.again(asked)).found
        self.now += 1000
        self.ask_first(request_id="request-2")
        with self.pep_store.write() as db:
            for statement in FORGET:
                db.execute(statement)
        self.rules.replay_domain = "urn:ktp:replay:zone:test:2"
        agent = self.people["agent"].caller().ktp_id
        self.assertEqual(
            self.gate.result(agent, "request-1"),
            {**done, "earlier_request_id": "request-1"},
        )
        self.assertIsNone(self.gate.result(agent, "request-2"))
        self.assertEqual(self.questions.listed(self.people["agent"].caller()), [])

    def test_the_report_is_not_there(self):
        """The request was permitted, and then the write failed."""
        asked = self.ask_first()
        self.agree(asked)
        self.send(self.again(asked))
        with self.pep_store.write() as db:
            db.execute("DELETE FROM reports")
        agent = self.people["agent"].caller().ktp_id
        self.assertIsNone(self.gate.result(agent, "request-1"))

    def test_the_proof_is_revoked(self):
        """Whoever has no valid proof hears nothing about the question."""
        self.ask_first()
        self.proofs.revoke(self.proof["proof_id"], by=OPERATOR)
        answer, record = self.denied("RB_PROOF", *INVALID)
        self.assertNotIn("supervision", answer.found["details"])
        self.assertIsNone(record["content"]["question"])

    def test_nothing_came_of_it(self):
        asked = self.ask_first()
        self.say(asked, "checker-1", favorable=False)
        self.denied("SUPERVISION_REFUSED", *POLICY, self.again(asked))
        self.assertIsNone(self.gate.result(AGENT, "request-1"))


class Levels(SupervisedCase):
    def test_an_agent_checks_itself(self):
        self.raise_need(METACOGNITIVE)
        asked = self.ask_first()
        self.assertEqual((asked.level, asked.asked), (METACOGNITIVE, [AGENT]))
        self.say(asked, "agent")
        self.assertEqual(self.send(self.again(asked)).status, 200)
        self.assertEqual(self.decisions()[-1]["supervision"], METACOGNITIVE)

    def test_an_agent_with_a_new_key_is_asked_again(self):
        """It could not answer what its former key was asked."""
        self.raise_need(METACOGNITIVE)
        asked = self.ask_first()
        self.people["agent"] = self.certify("agent", "agent-1")
        self.refused(400, "no answer to exactly this", self.say, asked, "agent")
        second = self.ask_first(self.again(asked))
        self.assertNotEqual(second.request_id, asked.request_id)
        self.say(second, "agent")
        self.assertEqual(self.send(self.again(second)).status, 200)

    def test_somebody_approves(self):
        self.raise_need(REGULATED)
        asked = self.ask_first()
        self.assertEqual((asked.level, asked.asked), (REGULATED, [APPROVER]))
        self.say(asked, "approver")
        self.assertEqual(self.send(self.again(asked)).status, 200)
        self.assertEqual(self.decisions()[-1]["supervision"], REGULATED)

    def test_the_level_of_the_record_is_signed_or_higher(self):
        asked = self.ask_first()
        self.agree(asked)
        self.send(self.again(asked))
        record = self.decisions()[-1]
        self.assertEqual(geometry_of(record)["result"]["supervision"], ASSISTED)


class Questioning(SupervisedCase):
    """What the supervisors and the agent see of a question."""

    def test_the_whole_question(self):
        asked = self.ask_first()
        found = self.shown(asked)
        operation = self.rules.operation(
            REPORT, agent=AGENT, request_id=asked.request_id
        )
        self.assertEqual(found["operation"], operation)
        self.assertEqual(
            found["terms"]["operation_digest"],
            digest_demand_operation(operation, algorithm=ALGORITHM),
        )
        self.assertEqual(found["decision_id"], self.record["record_id"])
        self.assertEqual(found["first_request_id"], "request-1")
        self.assertEqual(found["action_risk"], 32)
        self.assertEqual(found["asked_at"], "2027-01-15T08:00:00.000Z")
        self.assertEqual(found["ends_at"], asked.ends_at)
        self.assertEqual(
            found["terms"],
            {
                "kind": "consensus",
                "level": ASSISTED,
                "zone_id": ZONE,
                "exp": 1_800_000_300,
                "operation_digest": digest_demand_operation(
                    operation, algorithm=ALGORITHM
                ),
                "actor": AGENT,
                "cnf_jkt": self.people["agent"].caller().key_id,
                "grant_digest": found["terms"]["grant_digest"],
                "topology_epoch": self.rules.policy.topology_epoch,
            },
        )

    def test_who_has_to_answer(self):
        """Each supervisor sees what still waits for its own answer, and no other."""
        asked = self.ask_first()
        listed = {
            "request_id": asked.request_id,
            "first_request_id": "request-1",
            "agent_id": AGENT,
            "operation": REPORT,
            "level": ASSISTED,
            "asked_at": "2027-01-15T08:00:00.000Z",
            "ends_at": asked.ends_at,
        }
        self.assertEqual(self.waiting("checker-1"), [listed])
        self.assertEqual(self.waiting("checker-2"), [listed])
        for name in ("approver", "somebody"):
            self.assertEqual(self.waiting(name), [])
        self.say(asked, "checker-1")
        self.assertEqual(self.waiting("checker-1"), [])
        # The agent may have lost the answer that named it.
        self.assertEqual(self.waiting("agent"), [listed])
        self.assertEqual(self.waiting("checker-2"), [listed])
        self.now += 300_000
        self.assertEqual(self.waiting("checker-2"), [])

    def waiting(self, name):
        return self.questions.listed(self.people[name].caller())

    def test_the_oldest_ones_come_first(self):
        with self.pep_store.write() as db:
            for number in range(120):
                self.questions.open(
                    db,
                    self.rules.operation(
                        REPORT, agent=f"{AGENT}{number}", request_id="x"
                    ),
                    first_id="x",
                    level=ASSISTED,
                    bond=Bond("key", "grant", self.now),
                )
        found = [each["agent_id"] for each in self.waiting("checker-1")]
        self.assertEqual(found, [f"{AGENT}{number}" for number in range(100)])

    def test_who_sees_the_answers(self):
        asked = self.ask_first()
        self.say(asked, "checker-2", favorable=False)
        answers = [
            {"participant": CHECKER, "favorable": None},
            {"participant": f"supervisor:{ZONE}:checker-2", "favorable": False},
        ]
        for name in ("agent", "checker-1", "checker-2"):
            with self.subTest(name):
                self.assertEqual(self.shown(asked, name)["answers"], answers)
        for name in ("approver", "somebody"):
            with self.subTest(name):
                self.refused(404, "open question", self.shown, asked, name)
        self.now += 300_000
        self.refused(404, "open question", self.shown, asked)

    def test_nobody_trusts_the_clock(self):
        """It can be ahead, and then every question would seem to be over."""
        asked = self.ask_first()
        self.now += 3_600_000
        self.clock.distrust()
        caller = self.people["checker-1"].caller()
        for look in (
            lambda: self.questions.listed(caller),
            lambda: self.questions.shown(caller, asked.request_id),
        ):
            self.refused(503, "what time it is", look)
        self.now -= 3_600_000
        self.clock.trust()
        self.assertEqual(len(self.questions.listed(caller)), 1)

    def test_a_newer_question_about_the_same_action(self):
        """The one before is over, and what was signed for it is not lost."""
        first = self.ask_first()
        self.say(first, "checker-1")
        second = self.ask_first(request_id="request-2")
        self.assertNotEqual(first.request_id, second.request_id)
        self.refused(404, "open question", self.shown, first)
        ((count,),) = self.select("SELECT count(*) FROM questions")
        self.assertEqual(count, 1)
        ((count,),) = self.select("SELECT count(*) FROM answers")
        self.assertEqual(count, 2)
        (record,) = self.unused()
        self.assertEqual(record["agent_id"], AGENT)
        content = record["content"]
        self.assertEqual(content["request_id"], first.request_id)
        self.assertEqual(content["operation"], REPORT)
        (statement,) = content["statements"]
        self.assertEqual(statement["participant"], CHECKER)

    def unused(self):
        return [
            record
            for record in self.sent()
            if record["content"].get("event") == "supervision_unused"
        ]

    def test_what_is_forgotten(self):
        asked = self.ask_first()
        self.say(asked, "checker-1")
        self.now += 299_000
        self.questions.tidy()
        self.assertEqual(len(self.select("SELECT * FROM questions")), 1)
        self.now += 1000
        self.questions.tidy()
        self.questions.tidy()
        self.assertEqual(self.select("SELECT * FROM questions"), [])
        self.assertEqual(self.select("SELECT * FROM answers"), [])
        self.assertEqual(len(self.unused()), 1)

    def test_nothing_ends_while_nobody_trusts_the_clock(self):
        asked = self.ask_first()
        self.say(asked, "checker-1")
        now = self.now
        self.now += 3600_000
        self.clock.distrust(now)
        self.questions.tidy()
        self.now = now
        self.clock.trust()
        self.assertEqual(self.unused(), [])
        self.say(asked, "checker-2")
        self.assertEqual(self.send(self.again(asked)).status, 200)

    def test_nothing_is_recorded_if_nobody_had_answered(self):
        self.ask_first()
        self.now += 300_000
        self.questions.tidy()
        self.assertEqual(self.select("SELECT * FROM questions"), [])
        self.assertEqual(self.unused(), [])

    def test_the_operator_declares_other_supervisors(self):
        """What was asked before counts for nothing."""
        for supervisors in (
            read_supervisors(supervision(assisted=["checker-1"]), ZONE),
            None,
        ):
            with self.subTest(supervisors=supervisors):
                self.supervisors = read_supervisors(self.declared, ZONE)
                self.start()
                asked = self.ask_first(request_id=f"request-{supervisors is None}")
                self.agree(asked)
                self.supervisors = supervisors
                self.start()
                self.refused(404, "open question", self.shown, asked)
                self.assertEqual(self.waiting("checker-1"), [])
                self.questions.tidy()
                self.assertEqual(self.select("SELECT * FROM questions"), [])


class Answering(SupervisedCase):
    """Only a right answer to exactly this question counts."""

    def setUp(self):
        super().setUp()
        self.asked = self.ask_first()

    def wrong(self, text, *arguments, status=400, **more):
        self.refused(status, text, self.say, self.asked, *arguments, **more)
        query = "SELECT count(*) FROM answers WHERE statement IS NOT NULL"
        self.assertEqual(self.select(query), [(0,)])

    def test_every_member_counts(self):
        now = self.now // 1000
        for changes in (
            {"kind": "approval"},
            {"participant_id": f"supervisor:{ZONE}:checker-2"},
            {"favorable": 1},
            {"favorable": None},
            {"level": REGULATED},
            {"zone_id": "zone:other"},
            {"iat": now + 1},
            {"iat": now - 1},
            {"exp": now},
            {"exp": now + 301},
            {"jti": ""},
            {"operation_digest": "sha256:" + "0" * 64},
            {"actor": "agent:somebody"},
            {"cnf_jkt": "key"},
            {"grant_digest": "sha256:" + "0" * 64},
            {"topology_epoch": 2},
            {"more": 1},
        ):
            with self.subTest(changes=changes):
                self.wrong("exactly this question", "checker-1", **changes)
        self.say(self.asked, "checker-1")

    def test_somebody_else_signs(self):
        self.wrong("certificate of their own", "checker-1", by="checker-2")
        self.wrong("certificate of their own", "checker-1", by="agent")

    def test_somebody_hands_in_the_word_of_another(self):
        compact = self.statement(self.asked, "checker-2")
        self.refused(
            *(400, "certificate of their own", self.questions.answer),
            *(self.people["checker-1"].caller(), self.asked.request_id, compact),
        )

    def test_whoever_is_not_asked(self):
        for name in ("approver", "somebody", "agent"):
            with self.subTest(name):
                self.wrong("open question", name, status=404)

    def test_a_certificate_that_is_revoked(self):
        self.revoked.add(self.people["checker-1"].caller().serial)
        self.wrong("is revoked", "checker-1")

    def test_a_supervisor_with_the_key_of_the_agent(self):
        """Library sees the key, whatever the name in the certificate is."""
        agent = self.people["agent"]
        with self.pep_store.write() as db:
            query = "UPDATE questions SET body = json_set(body, '$.terms.cnf_jkt', ?)"
            db.execute(query, (self.people["checker-1"].caller().key_id,))
        self.wrong("exactly this question", "checker-1")
        self.assertNotEqual(agent.caller().key_id, "")

    def test_a_second_answer(self):
        compact = self.statement(self.asked)
        caller = self.people["checker-1"].caller()
        for _ in range(2):
            self.questions.answer(caller, self.asked.request_id, compact)
        other = self.statement(self.asked, favorable=False)
        answer = self.questions.answer
        text = "answered already"
        self.refused(409, text, answer, caller, self.asked.request_id, other)

    def test_two_supervisors_with_one_key(self):
        """Library counts them once. So the second one hears it at once."""
        one, two = (self.people[f"checker-{number}"] for number in (1, 2))
        request = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
        raw = self.zone.authority.issue(
            request.sign(one.private_key(), SHA256()).public_bytes(Encoding.PEM),
            kind="supervisor",
            name="checker-2",
            now=datetime.fromtimestamp(1_800_000_000 - 30, UTC),
        )
        two.certificate.write_bytes(raw)
        two.key.write_bytes(one.key.read_bytes())
        compact = self.statement(self.asked)
        for _ in range(2):
            self.questions.answer(one.caller(), self.asked.request_id, compact)
        self.refused(409, "the same key", self.say, self.asked, "checker-2")
        self.assertEqual(
            [each["favorable"] for each in self.shown(self.asked)["answers"]],
            [True, None],
        )

    def test_what_is_no_statement(self):
        answer, caller = self.questions.answer, self.people["checker-1"].caller()
        for compact in ("", "a.b.c", "é", "a" * 20_000):
            with self.subTest(compact=compact[:9]):
                name = self.asked.request_id
                self.refused(400, "statement", answer, caller, name, compact)

    def test_nobody_trusts_the_clock(self):
        self.clock.distrust()
        self.wrong("what time", "checker-1", status=503)

    def test_a_question_that_is_over(self):
        compact = self.statement(self.asked)
        self.now += 300_000
        self.refused(
            *(404, "open question", self.questions.answer),
            *(self.people["checker-1"].caller(), self.asked.request_id, compact),
        )


class LaterOn(SupervisedCase):
    """Between the answer and the action something changes."""

    def setUp(self):
        super().setUp()
        self.asked = self.ask_first()
        self.agree(self.asked)

    def asked_again(self, **changes):
        """The statements do not count any more, so there is another question."""
        answer, record = self.denied(
            "SUPERVISION_REQUIRED", *POLICY, self.again(self.asked), **changes
        )
        found = answer.found["details"]["supervision"]
        self.assertNotEqual(found["request_id"], self.asked.request_id)
        self.assertEqual(record["content"]["question"], found)
        agreement = record["content"]["agreement"]
        self.assertEqual(agreement["request_id"], self.asked.request_id)
        self.assertEqual(len(agreement["statements"]), 2)
        ((first, count),) = self.select("SELECT first_id, count(*) FROM questions")
        self.assertEqual((first, count), ("request-1", 1))
        return found

    def test_the_certificate_of_a_supervisor_is_revoked(self):
        self.revoked.add(self.people["checker-2"].caller().serial)
        self.asked_again()

    def test_the_agent_has_another_key(self):
        self.people["agent"] = self.certify("agent", "agent-1")
        self.asked_again()

    def test_somebody_changes_what_was_signed(self):
        with self.pep_store.write() as db:
            db.execute(
                """UPDATE answers SET statement = substr(statement, 1, 900) || 'A'
                   WHERE participant = ?""",
                (CHECKER,),
            )
        self.asked_again()

    def test_somebody_signs_for_another(self):
        """The database says that it is the word of the second one."""
        compact = self.statement(self.asked, "checker-2", by="approver")
        with self.pep_store.write() as db:
            db.execute(
                "UPDATE answers SET statement = ? WHERE participant != ?",
                (compact, CHECKER),
            )
        self.asked_again()

    def test_somebody_turns_a_no_into_a_yes(self):
        """What was signed counts, and not what the table says besides."""
        self.asked = self.ask_first(request_id="request-3")
        self.say(self.asked, "checker-1", favorable=False)
        self.say(self.asked, "checker-2")
        with self.pep_store.write() as db:
            db.execute("UPDATE answers SET favorable = 1")
        self.denied("SUPERVISION_REFUSED", *POLICY, self.again(self.asked))

    def test_the_action_has_more_risk_now(self):
        """The operator declared that, and it needs another level."""
        self.raise_need(REGULATED)
        self.assertEqual(self.asked_again()["level"], REGULATED)

    def test_the_operator_grants_something_else_before_anybody_answers(self):
        """Nobody has to sign for limits that do not count any more."""
        asked = self.ask_first(request_id="request-2")
        declared = self.questions._declared
        operator = type("Other", (_Operator,), {"digest": "sha256:" + "0" * 64})
        with patch(f"{_Operator.__module__}._Operator", operator):
            again = self.ask_first(self.again(asked))
        self.assertEqual(self.questions._declared, declared)
        self.assertNotEqual(again.request_id, asked.request_id)

    def test_the_operator_grants_something_else(self):
        """What was signed is about the limits that counted then."""
        rules = demanding(ASSISTED)
        rules["actions"][REPORT]["limits"]["effectBytes"] -= 1
        self.renew(rules)
        self.asked_again()


class Weather(SupervisedCase):
    """The conditions are other ones than when the supervisors were asked."""

    def change(self, **readings):
        self.pass_time(1, **readings)
        self.proof = self.issue()

    def test_they_get_worse(self):
        """What was signed is for less than what the action needs now."""
        asked = self.ask_first()
        self.agree(asked)
        self.change(stability=0.8)
        answer, record = self.denied("SUPERVISION_REQUIRED", *POLICY, self.again(asked))
        found = answer.found["details"]["supervision"]
        self.assertEqual((found["level"], found["asked"]), (REGULATED, [APPROVER]))
        self.assertEqual(record["content"]["agreement"]["level"], ASSISTED)

    def test_they_get_worse_after_a_no(self):
        """Whoever is asked for the higher level would not hear of it."""
        asked = self.ask_first()
        self.say(asked, "checker-1", favorable=False)
        self.change(stability=0.8)
        answer, record = self.denied("SUPERVISION_REFUSED", *POLICY, self.again(asked))
        self.assertNotIn("supervision", answer.found["details"])
        (said,) = record["content"]["agreement"]["statements"]
        self.assertIs(said["favorable"], False)
        self.assertEqual(self.select("SELECT * FROM questions"), [])

    def test_a_no_is_about_one_request(self):
        """The agent can ask for something else, also with that name."""
        self.renew(ranged(ASSISTED))
        asked = self.ask_first()
        self.say(asked, "checker-1", favorable=False)
        other = {"body": json.dumps({"text": "Another text."}).encode()}
        second = self.ask_first(self.again(asked, **other))
        self.assertNotEqual(second.request_id, asked.request_id)

    def test_they_get_better(self):
        """KTP-CORE 6.7: nobody lowers a level that is set already."""
        self.change(stability=0.8)
        asked = self.ask_first()
        self.assertEqual(asked.level, REGULATED)
        self.change()
        self.denied("SUPERVISION_PENDING", *POLICY, self.again(asked))
        self.say(asked, "approver")
        self.assertEqual(self.send(self.again(asked)).status, 200)
        self.assertEqual(self.decisions()[-1]["supervision"], REGULATED)


class Killed(SupervisedCase, EndingCase):
    """The enforcement point ends in the middle of an action that somebody agreed to."""

    def test_the_answers_are_used_up_with_the_action(self):
        for moment, is_done in MOMENTS.items():
            with self.subTest(moment=moment):
                self.doCleanups()
                self.setUp()
                asked = self.ask_first()
                self.agree(asked)
                self.end_after(
                    moment,
                    self.again(asked),
                    least=self.level,
                    supervision=self.declared,
                    authority=str(self.zone.directory / "authority.pem"),
                )
                agent = self.people["agent"].caller().ktp_id
                self.assertEqual(
                    self.select("SELECT 1 FROM questions"), [(1,)] * (not is_done)
                )
                if is_done:
                    self.denied("RB_REPLAY", *POLICY, self.again(asked))
                else:
                    self.assertIsNone(self.gate.result(agent, "request-1"))
                    self.assertEqual(self.send(self.again(asked)).status, 200)
                self.assertEqual(self.written(), [asked.request_id])
                found = self.gate.result(agent, "request-1")
                self.assertEqual(found["request_id"], asked.request_id)
                agreement = self.decisions()[1]["content"]["agreement"]
                self.assertEqual(len(agreement["statements"]), 2)


if __name__ == "__main__":
    unittest.main()
