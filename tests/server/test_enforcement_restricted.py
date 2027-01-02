"""What the operator has restricted, at the enforcement point."""

import unittest
from unittest.mock import patch

from kinetic_trust_library.v3.canonical_json import canonical_json

from kinetic_trust_service.server.common.execution import SoftwareProfile
from kinetic_trust_service.server.common.records import new_name
from kinetic_trust_service.server.enforcement.software import Moment

from .enforcing import FACTS, TEXT
from .oracle import AGENT, OPERATOR, OTHER
from .supervising import ASSISTED, METACOGNITIVE, REGULATED, SupervisedCase, demanding
from .test_enforcement_software import POLICY, SoftwareCase
from .zone import REPORT

SIZE = len(canonical_json(TEXT))
STOP = "silent_veto"
STOPPED = "STOPPED_BY_OPERATOR", *POLICY
TOO_LARGE = "CONSTRAINTS_EXCEEDED", *POLICY


class RestrictedCase(SoftwareCase):
    def restrict(self, supervision=None, *, limits=None, **changes):
        body = {
            "agent_id": None,
            "operation": None,
            "supervision": supervision,
            "limits": limits or {},
            "reason": "The store is being moved",
            **changes,
        }
        return self.knowledge.restrictions.enter(body, by=OPERATOR)["number"]

    def lift(self, number):
        body = {"number": number, "reason": "It has been moved"}
        self.knowledge.restrictions.lift(body, by=OPERATOR)

    def forgetting(self, change):
        """Let the Oracle sign as if nothing was restricted."""
        about = self.knowledge.restrictions.about

        def answer(what, found):
            return change(found) if what == FACTS else found

        def nothing(agent, operation):
            self.known = about(agent, operation)
            return []

        self.knowledge.restrictions.about = nothing
        self.oracle.change = answer


class Restricted(RestrictedCase):
    @staticmethod
    def signed_sizes(record):
        """Return the largest sizes that the Oracle has signed for."""
        result = record["content"]["execution"]["decision"]["result"]
        ceilings = result["tightenedConstraints"]["ceilings"]
        return {each["magnitude"]: each["max"] for each in ceilings}

    def test_a_stop_counts_until_somebody_lifts_it(self):
        number = self.restrict(STOP)
        answer, record = self.denied(*STOPPED)
        self.assertIn("operator has stopped", answer.found["message"])
        (found,) = record["content"]["execution"]["restrictions"]
        self.assertEqual((found["number"], found["supervision"]), (number, STOP))
        signed = record["content"]["execution"]["decision"]["result"]
        self.assertEqual(signed["supervision"], STOP)
        # Neither time nor another proof ends it.
        self.pass_time(5)
        self.proof = self.issue()
        self.denied(*STOPPED, request_id="request-2")
        self.lift(number)
        self.assertEqual(self.send(request_id="request-3").status, 200)
        self.assertEqual(self.written(), ["request-3"])

    def test_somebody_else_is_stopped(self):
        self.register_other()
        self.restrict(STOP, agent_id=OTHER)
        self.assertEqual(self.send().status, 200)
        self.restrict(STOP, agent_id=AGENT, operation=REPORT)
        self.denied(*STOPPED, request_id="request-2")

    def test_a_smaller_size(self):
        self.restrict(limits={"effectBytes": SIZE})
        self.assertEqual(self.send().status, 200)
        sizes = self.signed_sizes(self.decisions()[-1])
        self.assertEqual(sizes["effectBytes"], SIZE)
        self.restrict(limits={"effectBytes": SIZE - 1})
        answer, record = self.denied(*TOO_LARGE, request_id="request-2")
        self.assertIn("larger than it may be now", answer.found["message"])
        self.assertEqual(self.signed_sizes(record)["effectBytes"], SIZE - 1)
        # The smallest one counts, in any order.
        self.restrict(limits={"effectBytes": SIZE + 1})
        self.denied(*TOO_LARGE, request_id="request-3")

    def test_the_oracle_signs_as_if_there_was_none(self):
        """Then this program still knows better, because it has heard of it."""

        for number, (reason, more) in enumerate(
            (
                (STOPPED, {"supervision": STOP}),
                (TOO_LARGE, {"limits": {"effectBytes": 1}}),
                # Nobody in this zone can agree to anything.
                (("SUPERVISION_POLICY_REQUIRED", *POLICY), {"supervision": ASSISTED}),
            )
        ):
            with self.subTest(**more):
                self.start()
                entered = self.restrict(**more)
                real = self.knowledge.restrictions.about
                self.forgetting(self.say_all_the_same)
                self.denied(*reason, request_id=f"request-{number}")
                self.knowledge.restrictions.about = real
                self.lift(entered)

    def test_nobody_here_can_agree(self):
        """More trust does not help the agent then, so it has to hear what does."""
        self.restrict(ASSISTED)
        answer, _ = self.denied("SUPERVISION_POLICY_REQUIRED", *POLICY)
        self.assertIn("only the operator can change that", str(answer.found))

    def test_a_stop_comes_first(self):
        """It is what the agent has to hear, and not that it can send less."""
        self.restrict(STOP)
        self.restrict(limits={"effectBytes": 1})
        self.denied(*STOPPED)

    def say_all_the_same(self, answer):
        """Tell of what is restricted, although the decision does not respect it."""
        answer["execution"]["restrictions"] = self.known
        return answer

    def test_library_looks_at_a_stop_as_well(self):
        self.restrict(STOP)
        self.forgetting(self.say_all_the_same)
        with patch.object(Moment, "is_stopped", False):
            self.denied("SOFTWARE_RESTRICTION_UNRESOLVED", *POLICY)

    def signing(self, change):
        """Let the Oracle know what is restricted, and sign something else."""
        judge = SoftwareProfile.judge

        def generous(profile, asked, found, **more):
            result = judge(profile, asked, found, **more)
            change(result, asked)
            return result

        return patch.object(SoftwareProfile, "judge", generous)

    def test_library_looks_at_the_level_as_well(self):
        self.restrict(ASSISTED)
        lower = self.signing(lambda result, _: result.update(supervision="stable"))
        with lower, patch.object(Moment, "level", "stable"):
            self.denied("SOFTWARE_SUPERVISION_LOWERED", *POLICY)

    def test_library_looks_at_the_sizes_as_well(self):
        self.restrict(limits={"effectBytes": 1})

        def widen(result, asked):
            for each in result["tightenedConstraints"]["ceilings"]:
                each["max"] = asked.sizes[each["magnitude"]]

        blind = patch.object(Moment, "limits", lambda _, granted: granted)
        with self.signing(widen), blind:
            self.denied("SOFTWARE_CEILINGS_WIDENED", *POLICY)

    def test_somebody_restricts_it_while_the_oracle_is_asked(self):
        """The enforcement point has the facts, and hears then that they are old."""

        def late(what):
            if what == FACTS and not self.knowledge.restrictions.listed():
                self.restrict(STOP)
                self.count_stop()

        self.oracle.after = late
        self.denied(*STOPPED)
        self.assertEqual(self.oracle.asked.count(FACTS), 2)
        self.assertEqual(self.written(), [])

    def test_the_oracle_does_not_tell_of_it(self):
        """What it has signed is not about the same evidence."""
        self.restrict(limits={"effectBytes": SIZE})

        def hide(answer):
            answer["execution"]["restrictions"] = []
            return answer

        self.answering(hide)
        self.denied("SOFTWARE_CURRENT_BINDING_INVALID", *POLICY)

    def test_the_clock_was_wrong(self):
        """Somebody has corrected it since. Each restriction counts all the same."""
        self.now += 86_400_000
        self.restrict(limits={"effectBytes": SIZE})
        self.now -= 86_400_000
        self.restrict(limits={"effectBytes": SIZE + 1})
        self.assertEqual(self.send().status, 200)
        self.restrict(STOP)
        self.denied(*STOPPED, request_id="request-2")

    def test_what_the_oracle_cannot_say(self):
        right = {"number": 1, "supervision": STOP, "limits": {}, "set_at": 0}
        for number, wrong in enumerate(
            (
                *(None, {}, [None], [{}]),
                [{**right, "supervision": "stable"}],
                [{**right, "number": 0}],
                [right, right],
                [{**right, "limits": {"size": 1}}],
                [{**right, "limits": {"effectBytes": -1}}],
                [{**right, "set_at": None}],
                [{**right, "until": None}],
            )
        ):

            def change(answer, wrong=wrong):
                answer["execution"]["restrictions"] = wrong
                return answer

            self.answering(change)
            with self.subTest(wrong), self.assertLogs("kinetic_trust_service", "ERROR"):
                name = f"request-{number}"
                self.denied("EVALUATION_ERROR", *POLICY, request_id=name)


class Agreeing(RestrictedCase, SupervisedCase):
    """The operator asks for more agreement than the action needs."""

    @property
    def usual_rules(self):
        return demanding(METACOGNITIVE)

    def test_somebody_has_to_agree_now(self):
        self.restrict(ASSISTED)
        asked = self.ask_first()
        self.assertEqual(asked.level, ASSISTED)
        self.agree(asked)
        self.assertEqual(self.send(self.again(asked)).status, 200)
        self.assertEqual(self.decisions()[-1]["supervision"], ASSISTED)

    def test_the_strictest_one_counts(self):
        self.restrict(REGULATED)
        self.restrict(ASSISTED)
        self.assertEqual(self.ask_first().level, REGULATED)

    def test_it_is_stopped_while_they_think(self):
        self.restrict(ASSISTED)
        asked = self.ask_first()
        self.agree(asked)
        self.restrict(STOP)
        self.denied(*STOPPED, self.again(asked))
        self.assertEqual(self.written(), [])

    def still_open(self):
        caller = self.people["checker-1"].caller()
        return [each["request_id"] for each in self.questions.listed(caller)]

    def test_it_is_restricted_before_they_answer(self):
        """Nobody has to think about it any more, and the agent hears why."""
        self.restrict(ASSISTED)
        for reason, more in (
            (STOPPED, {"supervision": STOP}),
            (TOO_LARGE, {"limits": {"effectBytes": 1}}),
        ):
            with self.subTest(**more):
                name = new_name("request")
                asked = self.ask_first(self.request(request_id=name))
                self.assertEqual(self.still_open(), [asked.request_id])
                number = self.restrict(**more)
                _, record = self.denied(*reason, self.again(asked))
                found = record["content"]["execution"]["restrictions"]
                self.assertEqual(found[-1]["number"], number)
                self.assertEqual(self.still_open(), [])
                self.lift(number)

    def test_others_have_to_agree_before_they_answer(self):
        self.restrict(ASSISTED)
        asked = self.ask_first()
        self.say(asked)
        self.restrict(REGULATED)
        again = self.ask_first(self.again(asked))
        self.assertEqual(again.level, REGULATED)
        self.assertEqual(self.still_open(), [])
        # That is the last word as long as nothing changes.
        self.denied("SUPERVISION_PENDING", *POLICY, self.again(again))
        self.agree(again)
        self.assertEqual(self.send(self.again(again)).status, 200)

    def test_a_restriction_that_changes_nothing_for_them(self):
        self.restrict(REGULATED)
        asked = self.ask_first()
        self.restrict(ASSISTED, limits={"effectBytes": SIZE})
        self.denied("SUPERVISION_PENDING", *POLICY, self.again(asked))

    def test_nobody_is_asked_about_what_is_too_large(self):
        self.restrict(ASSISTED, limits={"effectBytes": SIZE - 1})
        self.denied(*TOO_LARGE)
        self.assertEqual(self.still_open(), [])

    def test_more_has_to_agree_than_were_asked(self):
        first = self.restrict(ASSISTED)
        asked = self.ask_first()
        self.agree(asked)
        self.restrict(REGULATED)
        answer, _ = self.denied("SUPERVISION_REQUIRED", *POLICY, self.again(asked))
        level = answer.found["details"]["supervision"]["level"]
        self.assertEqual(level, REGULATED)
        self.lift(first)

    def test_it_is_lifted_while_they_think(self):
        """KTP-CORE 6.7: nobody lowers a level that is set already."""
        number = self.restrict(ASSISTED)
        asked = self.ask_first()
        self.lift(number)
        self.denied("SUPERVISION_PENDING", *POLICY, self.again(asked))
        self.agree(asked)
        self.assertEqual(self.send(self.again(asked)).status, 200)
        self.assertEqual(self.decisions()[-1]["supervision"], ASSISTED)


if __name__ == "__main__":
    unittest.main()
