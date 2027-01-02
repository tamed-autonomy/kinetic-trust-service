"""What KTP's software profile has to say about an action, right before it is done."""

import copy
import unittest
from unittest.mock import patch

from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.software_decision_signature import (
    InstalledSoftwareDecisionSignatureVerifier,
)

from kinetic_trust_service.server.common.execution import KIND
from kinetic_trust_service.server.common.proof_check import EXECUTION
from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.enforcement.case import Case

from .enforcing import EVIDENCE, FACTS, TEXT, EnforcingCase, silent
from .oracle import AGENT, OPERATOR, OTHER
from .supervising import ASSISTED, METACOGNITIVE, REGULATED, SupervisedCase, demanding
from .test_oracle_acts import STRESS
from .test_rules import changed
from .zone import REPORT

POLICY = 403, "POLICY_VIOLATION"
SILENT = 503, "ORACLE_UNAVAILABLE"


class SoftwareCase(EnforcingCase):
    def sign_again(self, answer, **changes):
        """Let the Oracle sign something else, with its own key."""
        body = copy.deepcopy(answer["execution"]["decision"])
        del body["signature"]
        for path, value in changes.items():
            *way, last = path.split("__")
            place = body
            for name in way:
                place = place[name]
            place[last] = value
        key = self.keys.current(EXECUTION)
        decision = self.facts._sign(body, EXECUTION, KIND, key)
        answer["execution"]["decision"] = decision
        return answer

    def answering(self, change):
        """Change each answer about the facts on its way."""
        self.start()
        self.oracle.change = lambda what, answer: (
            change(answer) if what == FACTS else answer
        )


class Permitted(SoftwareCase):
    def test_what_the_record_keeps(self):
        """Somebody else can check it with that later."""
        self.assertEqual(self.send().status, 200)
        (record,) = self.decisions()
        found = record["content"]["execution"]
        self.assertEqual(
            set(found),
            {
                *("parameters_digest", "session_digest", "sizes", "least", "there"),
                *("state", "stop", "restrictions", "decision"),
            },
        )
        self.assertEqual(found["state"], self.progress.now())
        self.assertEqual(found["stop"], self.last_stop())
        self.assertEqual((found["least"], found["there"]), ("stable", self.there()))
        sizes = {
            "effectBytes": len(canonical_json(TEXT)),
            "affectedObjects": 1,
            "fanoutTargets": 1,
        }
        self.assertEqual(found["sizes"], sizes)
        self.assertEqual(found["parameters_digest"], digest(TEXT))
        caller = self.request().caller
        session = {"agent_id": caller.ktp_id, "key_id": caller.key_id}
        self.assertEqual(found["session_digest"], digest(session))
        decision = found["decision"]
        binding = decision["request_binding"]
        for name in ("parameters_digest", "identity_session_digest"):
            other = name.replace("identity_", "")
            self.assertEqual(binding[name], found[other])
        keys = self.facts.about(self.question())["keys"][EXECUTION]
        verifier = InstalledSoftwareDecisionSignatureVerifier(
            canonical_json(keys), self.software.signature
        )
        checked = verifier.verify(
            canonical_json(decision), now=self.now // 1000, clock_healthy=True
        )
        self.assertTrue(checked.verified)

    def question(self):
        return {
            "agent_id": AGENT,
            "operation": REPORT,
            "request_id": "request-1",
            "proof_id": self.proof["proof_id"],
            "execution": self.wish_about(self.request()),
            "known_run": None,
        }

    def test_the_second_after_that_of_the_oracle(self):
        """This program calculates a little later, and nothing has changed."""
        self.oracle.after = lambda what: what == FACTS and self.wait(1000)
        self.assertEqual(self.send().status, 200)
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS])

    def wait(self, milliseconds):
        self.now += milliseconds

    def test_two_seconds_later(self):
        def after(what):
            if what == FACTS and self.oracle.asked.count(FACTS) == 1:
                self.pass_time(2)

        self.oracle.after = after
        self.assertEqual(self.send().status, 200)
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS, FACTS])

    def test_it_ends_while_this_program_signs(self):
        real, signed = Case.sign, []

        def sign(case, *arguments, **more):
            if not signed:
                self.pass_time(2)
            signed.append(1)
            return real(case, *arguments, **more)

        with patch.object(Case, "sign", sign):
            self.assertEqual(self.send().status, 200)
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS, FACTS])
        self.assertEqual(self.written(), ["request-1"])


class Busy(SoftwareCase):
    """How the system is counts as well as whom it trusts."""

    def renew(self, rules):
        self.open(rules)
        self.answer()
        self.assess()
        self.load(0)
        self.start()

    def load(self, percent):
        self.pass_time(1, store=percent)
        self.proof = self.issue()

    def test_a_busy_store_leaves_less_trust(self):
        self.renew(changed("execution/shares/load", 0.5))
        self.assertEqual(self.send().status, 200)
        self.load(100)
        answer, record = self.denied(
            "KINETIC_CAPACITY_EXCEEDED", *POLICY, request_id="request-2"
        )
        self.assertIn("cannot take an action of this risk now", answer.found["message"])
        result = record["content"]["execution"]["decision"]["result"]
        self.assertLess(result["environmentalCapacity"], 20)
        # The agent is trusted as before.
        self.assertGreater(record["content"]["live_e_trust"], 34)

    def test_how_long_a_stop_takes(self):
        unknown = "SOFTWARE_CONTROL_LATENCY_UNAVAILABLE"
        at = self.now
        for number, (stop, reason) in enumerate(
            (
                (None, unknown),
                ({"took_ms": None, "measured_at": at}, unknown),
                ({"took_ms": 1, "measured_at": at - 29_000}, unknown),
                ({"took_ms": 1001, "measured_at": at}, "SOFTWARE_CONTROL_LATENCY"),
            )
        ):
            self.stop = stop
            with self.subTest(stop):
                _, record = self.denied(reason, *POLICY, request_id=f"request-{number}")
                found = record["content"]["execution"]
                self.assertEqual((found["stop"], found["decision"]), (stop, None))
        self.stop = {"took_ms": 1000, "measured_at": at}
        self.assertEqual(self.send(request_id="request-9").status, 200)

    def test_the_oracle_has_no_key_for_it(self):
        kid = self.keys.current(EXECUTION).kid
        with patch.object(self.keys, "make_missing"):
            self.keys.revoke(kid, "key_compromise", by=OPERATOR)
        answer, _ = self.denied("SOFTWARE_DECISION_MISSING", *POLICY)
        self.assertIn("unavailable", answer.found["message"])

    def test_another_reason_comes_first(self):
        """It says more than that there is no decision about this moment."""
        self.suspend_test()
        self.denied("READINESS_UNAVAILABLE", *POLICY)


class Altered(SoftwareCase):
    """Library compares what the Oracle signed with what this program knows."""

    INVALID = "SOFTWARE_CURRENT_BINDING_INVALID"

    def test_a_decision_about_something_else(self):
        other = "sha256:" + "0" * 64
        for number, changes in enumerate(
            (
                {"request_binding__request_id": "request-x"},
                {"request_binding__parameters_digest": other},
                {"request_binding__identity_session_digest": other},
                {"request_binding__actor_id": OTHER},
                {"request_digest": other},
                {"proof_digest": other},
                {"evidence_digest": other},
                {"prerequisite_digests": [other]},
                {"consumption_epoch": 99},
            )
        ):
            self.answering(lambda answer, c=changes: self.sign_again(answer, **c))
            with self.subTest(changes):
                name = f"request-{number}"
                self.denied(self.INVALID, *POLICY, request_id=name)

    def test_other_evidence_than_what_was_signed(self):
        def loaded(answer):
            for reading in answer["evidence"]["readings"]["store"].values():
                reading["value"] = 1
            return answer

        def stopped(answer):
            answer["execution"]["stop"]["took_ms"] = 1
            return answer

        def later(answer):
            answer["execution"]["state"]["revision"] += 1
            return answer

        def elsewhere(answer):
            answer["execution"]["state"]["run"] = "run-x"
            return answer

        for change in (loaded, stopped, later, elsewhere):
            # This program remembers how far the Oracle was.
            self.doCleanups()
            self.setUp()
            self.answering(change)
            with self.subTest(change.__name__):
                self.denied(self.INVALID, *POLICY)

    def test_more_than_this_program_would_sign(self):
        """An agent's trust changes with time, so this asks again. It does not help."""
        for number, changes in enumerate(
            (
                {"result__environmentalCapacity": 34.5},
                {"result__autonomyDemand": 19},
            )
        ):
            self.answering(lambda answer, c=changes: self.sign_again(answer, **c))
            with self.subTest(changes):
                self.denied("FACTS_TOO_OLD", *SILENT, request_id=f"request-{number}")
                self.assertEqual(self.oracle.asked, [EVIDENCE, *[FACTS] * 3])

    def test_less_than_this_program_would_sign(self):
        """The Oracle may be stricter."""
        self.answering(
            lambda answer: self.sign_again(answer, result__environmentalCapacity=28)
        )
        self.assertEqual(self.send().status, 200)
        self.answering(
            lambda answer: self.sign_again(
                answer,
                result__environmentalCapacity=19,
                result__supervision="silent_veto",
                result__policyCode="KINETIC_CAPACITY_EXCEEDED",
            )
        )
        self.denied("KINETIC_CAPACITY_EXCEEDED", *POLICY, request_id="request-2")

    def test_the_lower_one_of_two_trust_values_counts(self):
        """That in the proof, and that of this moment."""
        self.open(changed(f"actions/{REPORT}/demand", 18))
        self.answer()
        self.assess()
        for number, (before, now) in enumerate((({}, STRESS), (STRESS, {}))):
            with self.subTest(before=before, now=now):
                self.pass_time(1, **before)
                self.proof = self.issue()
                self.pass_time(1, **now)
                self.start()
                name = f"right-{number}"
                self.assertEqual(self.send(request_id=name).status, 200)
                content = self.decisions()[-1]["content"]
                trust = content["e_trust"], content["live_e_trust"]
                signed = content["execution"]["decision"]["result"]
                left = signed["environmentalCapacity"]
                # Library does not know that the state of the system takes something.
                between = round((left + min(trust)) / 2, 2)
                self.assertTrue(left < between < min(trust) < 30 < max(trust) * 0.9)
                for name, capacity in (("more", 30), ("little", between)):
                    self.answering(
                        lambda answer, capacity=capacity: self.sign_again(
                            answer, result__environmentalCapacity=capacity
                        )
                    )
                    name = f"{name}-{number}"
                    self.denied("FACTS_TOO_OLD", *SILENT, request_id=name)

    def test_it_lasts_longer_than_its_evidence(self):
        self.answering(
            lambda answer: self.sign_again(
                answer, expires_at=answer["execution"]["decision"]["expires_at"] + 1
            )
        )
        self.denied("SOFTWARE_VALIDITY_WIDENED", *POLICY)

    def test_somebody_else_has_signed(self):
        """A key for other decisions of the same Oracle does not count either."""

        def signed(answer):
            decision = answer["execution"]["decision"]
            body = {k: v for k, v in decision.items() if k != "signature"}
            purpose = "readiness-decision"
            key = self.keys.current(purpose)
            answer["execution"]["decision"] = self.facts._sign(body, purpose, KIND, key)
            return answer

        def changed(answer):
            answer["execution"]["decision"]["result"]["environmentalCapacity"] = 30
            return answer

        for number, change in enumerate((signed, changed)):
            self.answering(change)
            with self.subTest(change.__name__):
                name = f"request-{number}"
                self.denied("SOFTWARE_SIGNATURE_INVALID", *POLICY, request_id=name)


class Unknown(SoftwareCase, SupervisedCase):
    """With a silent sensor, the highest level has to agree, and both programs know it."""

    level = METACOGNITIVE

    def setUp(self):
        super().setUp()
        self.now += 4000
        self.report(drift=None)
        self.proof = self.issue()
        # A sensor is silent after 5 seconds. The proof lasts longer.
        self.now += 2000

    def test_the_oracle_says_that_it_knows_everything(self):
        asked = self.ask_first()
        self.assertEqual(asked.level, REGULATED)
        self.agree(asked)
        self.oracle.change = lambda what, answer: (
            self.sign_again(answer, result__capacityKnown=True)
            if what == FACTS
            else answer
        )
        self.denied("FACTS_TOO_OLD", *SILENT, self.again(asked))

    def test_both_know_it(self):
        asked = self.ask_first()
        self.agree(asked)
        self.assertEqual(self.send(self.again(asked)).status, 200)
        content = self.decisions()[-1]["content"]
        self.assertIs(
            content["execution"]["decision"]["result"]["capacityKnown"], False
        )


class SetBack(SoftwareCase):
    """KTP-CORE: an old copy must not bring back what was taken away since then."""

    def less(self, answer):
        state = answer["execution"]["state"]
        answer["execution"]["state"] = {**state, "revision": state["revision"] - 1}
        return answer

    def test_the_oracle_has_less_than_before(self):
        self.assertEqual(self.send().status, 200)
        self.oracle.change = lambda what, answer: (
            self.less(answer) if what == FACTS else answer
        )
        state = self.progress.now()
        answer, record = self.denied("ORACLE_SET_BACK", *SILENT, request_id="request-2")
        self.assertIsNone(record["content"]["evidence"])
        self.assertIn("old copy", self.reached.problem())
        self.oracle.change = lambda what, answer: answer
        # What it has lost within one run does not come back by itself.
        self.denied("ORACLE_SET_BACK", *SILENT, request_id="request-3")
        events = [
            r["content"] for r in self.sent() if r["record_type"] == "system_event"
        ]
        self.assertEqual(
            [e for e in events if e["event"] == "oracle_set_back"],
            [
                {
                    "event": "oracle_set_back",
                    "oracle": self.owner,
                    "had": {"run": state["run"], "revision": state["revision"]},
                    "has": {**state, "revision": state["revision"] - 1},
                }
            ],
        )

    def test_it_says_what_became_of_the_former_run(self):
        """Without that, its numbers alone would prove nothing."""
        former = self.progress.now()
        self.count_stop()
        self.start_again()
        self.assertEqual(self.send().status, 200)
        end = self.progress.now()["epoch"]
        (record,) = self.decisions()
        about = {"run": former["run"], "revision": end}
        self.assertEqual(record["content"]["execution"]["state"]["former"], about)
        self.assertEqual(self.send(request_id="request-2").status, 200)
        state = self.decisions()[-1]["content"]["execution"]["state"]
        self.assertIsNone(state["former"])

    def start_again(self):
        """Only the Oracle. It has the same database."""
        self.progress.__init__(self.store)

    def test_an_old_copy_that_was_started_often(self):
        self.count_stop()
        former = self.progress.now()
        self.start_again()
        for end in (former["revision"] - 1, None):
            self.progress._ends[former["run"]] = end
            with self.subTest(end):
                self.denied("ORACLE_SET_BACK", *SILENT, request_id=f"request-{end}")
                self.assertIn("old copy", self.reached.problem())

    def test_another_oracle_takes_over_before_it_is_asked(self):
        """Its numbers would be compared with those of the former one."""
        self.count_stop()
        asked, ask = [], self.oracle.ask

        async def note(*question, of=None, **more):
            asked.append(of)
            return await ask(*question, **more)

        self.start(oracle=note)
        self.assertEqual(self.send().status, 200)
        self.assertEqual(asked, [None, self.owner])

    def test_a_stop_says_it_first(self):
        state = self.progress.now()
        newer = {**state, "revision": state["revision"] + 1}
        self.gate._count_stop(OTHER, self.owner, newer)
        self.denied("ORACLE_SET_BACK", *SILENT)

    def test_a_stop_is_on_the_disk(self):
        """Otherwise an old copy of the Oracle could get through after a loss of power.
        One about nothing takes as long, because it is there to measure the others."""
        waits, write = [], self.pep_store.write

        def note(*, wait=True, **more):
            waits.append(wait)
            return write(wait=wait, **more)

        with patch.object(self.pep_store, "write", note):
            for _ in range(2):
                with self.pep_store.read() as db:
                    before = db.execute("SELECT * FROM reached").fetchall()
                self.count_stop()
                with self.pep_store.read() as db:
                    after = db.execute("SELECT * FROM reached").fetchall()
                self.assertNotEqual(before, after)
        self.assertEqual(waits, [True, True])

    def test_a_stop_during_the_question(self):
        """Then the answer can have less than the stop, and only the next one counts."""

        def after(what):
            if what == FACTS and self.oracle.asked.count(FACTS) == 1:
                self.register_other()
                self.count_stop(AGENT)

        self.oracle.after = after
        self.assertEqual(self.send().status, 200)
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS, FACTS])
        self.assertIsNone(self.reached.problem())

    def test_a_stop_for_another_agent_during_the_question(self):
        def after(what):
            if what == FACTS:
                state = self.progress.now()
                newer = {**state, "revision": state["revision"] + 1}
                self.gate._count_stop(OTHER, self.owner, newer)

        self.oracle.after = after
        self.assertEqual(self.send().status, 200)
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS])
        self.assertIsNone(self.reached.problem())

    def test_an_answer_without_a_state(self):
        for number, state in enumerate((None, {}, {"run": "x", "epoch": 1}, 7)):

            def change(answer, state=state):
                answer["execution"]["state"] = state
                return answer

            self.answering(change)
            with self.subTest(state), self.assertLogs("kinetic_trust_service", "ERROR"):
                name = f"request-{number}"
                self.denied("EVALUATION_ERROR", *POLICY, request_id=name)


class Answered(SoftwareCase):
    """Whoever reads the record makes the evidence again from it."""

    def test_the_question_of_the_answer_that_is_recorded(self):
        seen = [self.now - 20_000]

        def after(what):
            if what == FACTS:
                # This answer is too old, and a supervisor looks for questions again.
                self.steady += 1
                seen.append(seen[-1] + 1000)
                if self.oracle.asked.count(FACTS) == 2:
                    self.oracle.before = silent

        self.start(there=lambda: dict.fromkeys(("assisted", "regulated"), seen[-1]))
        self.oracle.after = after
        self.denied("ORACLE_UNAVAILABLE", *SILENT)
        found = self.decisions()[-1]["content"]["execution"]
        self.assertEqual(len(seen), 3)
        self.assertEqual(found["there"]["assisted"], seen[1])


class Narrow(SupervisedCase):
    """The trust is enough for the risk, but leaves no room, so nobody is asked."""

    @property
    def usual_rules(self):
        rules = changed(f"actions/{REPORT}/demand", 32.7)
        rules["margins"] = {
            "veto": 0.05,
            "assisted": 0.06,
            "metacognitive": 0.07,
            "allow": 0.2,
        }
        return rules

    def test_it_is_too_much_risk(self):
        answer, record = self.denied("KINETIC_CAPACITY_EXCEEDED", *POLICY)
        self.assertIn("of this risk now", answer.found["message"])
        result = record["content"]["execution"]["decision"]["result"]
        self.assertGreater(result["environmentalCapacity"], result["autonomyDemand"])
        self.assertEqual(result["policyCode"], "KINETIC_CAPACITY_EXCEEDED")


class Reaching(SupervisedCase):
    """Nobody is asked who cannot be reached."""

    seen = ...

    def there(self):
        return super().there() if self.seen is ... else self.seen

    def unreachable(self, reason, seen, name):
        self.seen = seen
        self.oracle.asked.clear()
        answer, record = self.denied(reason, *POLICY, request_id=name)
        self.assertEqual(self.oracle.asked.count(FACTS), 1)
        self.assertIsNone(record["content"]["question"])
        self.assertNotIn("supervision", answer.found["details"])
        self.assertIn("nobody who can give it is there", answer.found["message"])
        self.assertEqual(self.select("SELECT 1 FROM questions"), [])

    def test_nobody_is_there(self):
        for seen in (None, self.now - 300_000):
            with self.subTest(seen):
                there = {"assisted": seen, "regulated": seen}
                self.unreachable("SOFTWARE_RESTRICTED", there, f"request-{seen}")

    def test_somebody_else_is_there(self):
        there = {"assisted": self.now, "regulated": None}
        self.raise_need(REGULATED)
        self.unreachable("SOFTWARE_RESTRICTED", there, "request-1")

    def test_a_moment_ago_is_enough(self):
        moment = self.now - 298_000
        self.seen = {"assisted": moment, "regulated": None}
        self.ask_first()

    def test_they_agreed_and_went_away(self):
        """Nobody has to be there any more who has agreed. KTP wants it all the same."""
        asked = self.ask_first()
        self.agree(asked)
        self.seen = {"assisted": None, "regulated": None}
        self.denied("SOFTWARE_RESTRICTED", *POLICY, self.again(asked))


class Levels(SupervisedCase):
    """The state of the system can need more supervision than the agent does."""

    @property
    def usual_rules(self):
        return demanding(METACOGNITIVE)

    def load(self, percent):
        self.pass_time(1, store=percent)
        self.proof = self.issue()

    def test_a_busy_store_needs_somebody_who_agrees(self):
        self.load(30)
        asked = self.ask_first()
        self.assertEqual(asked.level, ASSISTED)
        found = self.record["content"]["execution"]
        self.assertEqual(found["decision"]["result"]["supervision"], ASSISTED)
        self.agree(asked)
        self.load(30)
        self.assertEqual(self.send(self.again(asked)).status, 200)
        record = self.decisions()[-1]
        self.assertEqual(record["supervision"], ASSISTED)
        self.assertEqual(record["content"]["execution"]["least"], ASSISTED)

    def test_what_was_asked_before_stays(self):
        """KTP-CORE 6.7: nobody lowers a level that is set already."""
        self.load(30)
        asked = self.ask_first()
        self.agree(asked)
        self.load(0)
        self.assertEqual(self.send(self.again(asked)).status, 200)
        self.assertEqual(self.decisions()[-1]["supervision"], ASSISTED)

    def test_the_oracle_did_not_know_of_the_question(self):
        """Then it has to decide again."""
        self.load(30)
        asked = self.ask_first()
        self.agree(asked)
        self.load(0)
        self.oracle.asked.clear()
        with patch.object(Case, "look_for_question"):
            self.assertEqual(self.send(self.again(asked)).status, 200)
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS, FACTS])
        record = self.decisions()[-1]
        self.assertEqual(record["supervision"], ASSISTED)

    def test_it_gets_worse_after_they_agreed(self):
        self.load(30)
        asked = self.ask_first()
        self.agree(asked)
        self.load(50)
        answer, record = self.denied("SUPERVISION_REQUIRED", *POLICY, self.again(asked))
        supervision = answer.found["details"]["supervision"]
        self.assertEqual(supervision["level"], REGULATED)
        self.assertEqual(len(record["content"]["agreement"]["statements"]), 2)

    def test_trust_falls_after_the_proof(self):
        """More has to agree than the trust in the proof would need."""
        for anomaly, level in ((5, METACOGNITIVE), (20, ASSISTED), (40, REGULATED)):
            with self.subTest(level):
                self.start()
                self.pass_time(1, anomaly=5)
                self.proof = self.issue()
                self.pass_time(1, anomaly=anomaly)
                asked = self.ask_first(request_id=f"request-{anomaly}")
                self.assertEqual(asked.level, level)
                signed = self.record["content"]["execution"]["decision"]
                self.assertEqual(signed["result"]["supervision"], level)
                self.agree(asked)
                self.assertEqual(self.send(self.again(asked)).status, 200)
                self.assertEqual(self.decisions()[-1]["supervision"], level)


if __name__ == "__main__":
    unittest.main()
