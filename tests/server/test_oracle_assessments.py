"""Readiness tests: who orders one, who signs it, and how long it counts."""

import base64
import copy
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.rules import digest as digest_of
from kinetic_trust_service.server.oracle.assessor import (
    AssessmentRefused,
    seal_attestation,
    sign_order,
)

from .oracle import AGENT, NOW, OPERATOR, OTHER, KnowledgeCase, digest, registration
from .test_rules import changed
from .zone import ASSESSOR, RANGE, REPORT, assessor_key, ranged_rules, zone_rules

DAY = 86_400
KID = "assessor-key-1"
# The end of that key, 2100-01-01.
END = 4_102_444_800
ANOTHER = "urn:ktp:operation:another"


class AssessmentCase(KnowledgeCase):
    def setUp(self):
        super().setUp()
        self.register()
        self.assessments = self.knowledge.assessments

    def open(self, rules=None):
        super().open(rules)
        self.assessments = self.knowledge.assessments

    def order(self, **changes):
        body = {"agent_id": AGENT, "operation": REPORT, "assessor": "assessor-1"}
        return self.assessments.begin({**body, **changes}, by=OPERATOR)

    def sign(self, order, *, key=ASSESSOR, kid=KID, checks=None):
        """Do the test, as an assessor does, and sign its result."""
        now = self.now // 1000
        if checks is None:
            checks = {
                name: (now, digest(index))
                for index, name in enumerate(("rollback", "permissions"))
            }
        return sign_order(order, checks, key=key, kid=kid, now=now)

    def enter(self, signed):
        return self.assessments.enter(signed, by=OPERATOR)

    def assess(self, **changes):
        signed = self.sign(self.order(**changes))
        self.enter(signed)
        return signed

    def result(self, *, agent=AGENT, operation=REPORT):
        return self.assessments.check(
            self.rules.operation(operation, agent=agent, request_id="r-1"),
            at=self.now // 1000,
        )

    def ready(self, **more):
        return self.result(**more).valid


class Ordering(AssessmentCase):
    def test_an_order_binds_everything_before_the_test(self):
        order = self.order()
        challenge = order.pop("challenge")
        nonce = base64.urlsafe_b64decode(challenge.pop("nonce") + "=")
        self.assertEqual(len(nonce), 32)
        self.assertRegex(challenge.pop("challenge_id"), r"\Achallenge-[0-9a-f-]{36}\Z")
        self.assertEqual(challenge, {"issued_at": NOW})
        self.assertRegex(order.pop("attestation_id"), r"\Aattestation-[0-9a-f-]{36}\Z")
        action = self.rules.actions[REPORT]
        self.assertEqual(
            order,
            {
                "attestation_version": "ktp-readiness-attestation-v1",
                "subject": {
                    "agent_id": AGENT,
                    "lineage_id": "lineage-1",
                    **registration()["software"],
                },
                "deployment_profile_digest": self.rules.deployment_digest,
                "readiness_profile_digest": self.rules.readiness_digest,
                "readiness_epoch": 1,
                "operation_id": REPORT,
                "scope": action.scope,
                "tested": {
                    "software": self.rules.software,
                    "method": "PUT",
                    "path": "/reports/2026",
                    "irreversibility": 0.1,
                    "parameters": {"text": "All programs are running."},
                    "parameter_range": None,
                    "parts": None,
                },
                "assessment_spec_digest": action.specification,
                "assessor_id": "assessor-1",
                "required_checks": ["rollback", "permissions"],
                "max_age_seconds": DAY,
                "assessor_keys": {KID: END},
            },
        )

    def test_every_order_has_its_own_challenge(self):
        nonces = {self.order()["challenge"]["nonce"] for _ in range(5)}
        self.assertEqual(len(nonces), 5)

    def test_an_order_names_the_keys_that_can_sign_it(self):
        rules = zone_rules()
        second = assessor_key(Ed25519PrivateKey.generate())
        old = assessor_key(Ed25519PrivateKey.generate())
        rules["assessors"]["key-2"] = {**second, "assessor": "assessor-2"}
        rules["assessors"]["old"] = {**old, "not_after": write_time(NOW * 1000)}
        self.open(rules)
        self.assertEqual(self.order()["assessor_keys"], {KID: END})
        rules["assessors"][KID]["not_after"] = write_time(NOW * 1000)
        self.open(rules)
        self.refused(400, "every key of assessor-1 has ended", self.order)

    def test_an_order_is_recorded(self):
        """The scope names the content by its digest. A record holds none of it."""
        order = self.order()
        del order["tested"]
        record = self.records()[-1]
        self.assertEqual((record["agent_id"], record["action"]), (AGENT, REPORT))
        self.assertEqual(
            record["content"],
            {"event": "assessment_ordered", "by": OPERATOR, "order": order},
        )

    def test_only_what_the_zone_knows_can_be_tested(self):
        for changes, status, text in (
            ({"agent_id": OTHER}, 404, "no such agent"),
            ({"operation": "nothing"}, 400, "operation"),
            ({"operation": []}, 400, "operation"),
            ({"assessor": "somebody"}, 400, "assessor"),
            ({"assessor": []}, 400, "assessor"),
            ({"agent_id": 5}, 400, "agent_id"),
            ({"more": 1}, 400, "more is unknown"),
        ):
            with self.subTest(changes=changes):
                self.refused(status, text, self.order, **changes)


class Entering(AssessmentCase):
    def test_no_agent_is_ready_without_a_test(self):
        self.assertEqual(self.result().reason, "READINESS_UNAVAILABLE")
        self.order()
        self.assertEqual(self.result().reason, "READINESS_UNAVAILABLE")
        self.assertFalse(self.ready(agent=OTHER))

    def test_a_test_counts_for_its_time_and_after_a_restart(self):
        signed = self.sign(self.order())
        self.assertEqual(
            self.enter(signed),
            {
                "agent_id": AGENT,
                "operation": REPORT,
                "readiness_epoch": 1,
                "until": write_time((NOW + DAY) * 1000),
            },
        )
        self.assertTrue(self.ready())
        self.open()
        found = self.result()
        self.assertTrue(found.valid)
        self.assertEqual(json.loads(found.attestation_bytes), signed)
        self.now += (DAY - 1) * 1000
        self.assertTrue(self.ready())
        self.now += 1000
        self.assertFalse(self.ready())

    def test_a_test_is_recorded_whole(self):
        signed = self.assess()
        record = self.records()[-1]
        self.assertEqual((record["agent_id"], record["action"]), (AGENT, REPORT))
        self.assertEqual(
            record["content"],
            {"event": "assessment_entered", "by": OPERATOR, "attestation": signed},
        )

    def test_a_test_counts_only_for_its_own_agent_and_action(self):
        self.register(agent_id=OTHER, lineage_id="lineage-2")
        rules = zone_rules()
        rules["actions"][ANOTHER] = copy.deepcopy(rules["actions"][REPORT])
        rules["actions"][ANOTHER]["path"] = "/reports/2027"
        self.open(rules)
        self.assess()
        self.assertTrue(self.ready())
        self.assertFalse(self.ready(agent=OTHER))
        self.assertFalse(self.ready(operation=ANOTHER))

    def test_only_the_assessor_can_sign(self):
        own = Ed25519PrivateKey.generate()
        order = self.order()
        self.refused(400, "not valid", self.enter, self.sign(order, key=own))
        forged = {**order, "assessor_keys": {"another": END}}
        self.refused(400, "not valid", self.enter, self.sign(forged, kid="another"))
        unsigned = self.sign(order)
        del unsigned["signature"]
        self.refused(400, "not valid", self.enter, unsigned)
        self.assertFalse(self.ready())
        self.enter(self.sign(order))

    def test_the_named_assessor_has_to_do_it(self):
        """Another one of the zone could be a friend of the agent's maker."""
        second = Ed25519PrivateKey.generate()
        rules = zone_rules()
        rules["assessors"]["key-2"] = {
            **assessor_key(second),
            "assessor": "assessor-2",
        }
        test = rules["actions"][REPORT]["assessment"]
        test["assessors"] = ["assessor-1", "assessor-2"]
        self.open(rules)
        order = self.order()
        forged = {
            **order,
            "assessor_id": "assessor-2",
            "assessor_keys": {"key-2": END},
        }
        signed = self.sign(forged, key=second, kid="key-2")
        self.refused(400, "assessor_id is not as ordered", self.enter, signed)
        other = self.order(assessor="assessor-2")
        self.enter(self.sign(other, key=second, kid="key-2"))
        self.assertTrue(self.ready())

    def test_nothing_differs_from_the_order(self):
        order = self.order()
        self.now += 1000
        for name, value in (
            ("attestation_id", "attestation-1"),
            ("scope", {**order["scope"], "resource_id": "another"}),
            ("readiness_epoch", 2),
            ("deployment_profile_digest", digest(7)),
            ("readiness_profile_digest", digest(7)),
            ("assessment_spec_digest", digest(7)),
            ("challenge", {**order["challenge"], "issued_at": NOW + 1}),
            ("subject", {**order["subject"], "model_digest": digest(7)}),
        ):
            with self.subTest(name=name):
                signed = self.sign({**order, name: value})
                self.refused(400, f"{name} is not as ordered", self.enter, signed)

    def test_the_assessor_sees_what_the_digests_stand_for(self):
        """Or an assessor would sign for something that nobody showed."""
        for rules in (zone_rules(), ranged_rules()):
            self.open(rules)
            order = self.order()
            tested, scope = order["tested"], order["scope"]
            for changes in (
                {"tested": {**tested, "path": "/reports/2027"}},
                {"tested": {**tested, "method": "POST"}},
                {"tested": {**tested, "irreversibility": 0.2}},
                {"tested": {**tested, "software": {}}},
                {"tested": {**tested, "parameters": {"text": "a!"}}},
                {"tested": {**tested, "more": 1}},
                {"tested": None},
                {"scope": {**scope, "parameters_digest": digest(7)}},
                {"scope": {**scope, "environment_digest": digest(7)}},
                {"scope": None},
            ):
                with (
                    self.subTest(changes=changes),
                    self.assertRaisesRegex(AssessmentRefused, "tested|scope"),
                ):
                    self.sign({**order, **changes})
            self.enter(self.sign(order))
        self.assertEqual(tested["parameter_range"], RANGE)
        wider = {**RANGE, "parameters": {**RANGE["parameters"], "more": 1}}
        with self.assertRaisesRegex(AssessmentRefused, "subject"):
            self.sign({**order, "subject": [AGENT]})
        for other in (None, wider, 5):
            with (
                self.subTest(range=other),
                self.assertRaisesRegex(AssessmentRefused, "tested"),
            ):
                self.sign({**order, "tested": {**tested, "parameter_range": other}})

    def test_one_test_counts_for_the_whole_range(self):
        self.open(ranged_rules())
        self.assess()
        for text, ready in (("a", True), ("é" * 60, True), ("a!", False), ("", False)):
            with self.subTest(text=text):
                operation = self.rules.operation(
                    REPORT,
                    agent=AGENT,
                    request_id="r-1",
                    parameters=json.dumps({"text": text}).encode(),
                )
                found = self.assessments.check(operation, at=self.now // 1000)
                self.assertIs(found.valid, ready)

    def test_a_test_of_one_text_is_none_of_the_range(self):
        signed = self.assess()
        rules = ranged_rules()
        rules["version"] = 2
        self.open(rules)
        self.assertFalse(self.ready())
        former = {**self.sign(self.order()), "scope": signed["scope"]}
        self.refused(400, "scope is not as ordered", self.enter, former)

    def test_every_check_has_to_be_done_after_the_order(self):
        order = self.order()
        self.now += 60_000
        now = self.now // 1000
        good = {"rollback": (now, digest(1)), "permissions": (now, digest(2))}
        signed = self.sign(order, checks=good)
        del signed["signature"]
        rollback, permissions = signed["checks"]
        for checks in (
            [rollback],
            [rollback, permissions, {**rollback, "check_id": "more"}],
            [{**rollback, "observed_at": NOW - 1}, permissions],
        ):
            with self.subTest(checks=checks):
                forged = seal_attestation(
                    {**signed, "checks": checks}, key=ASSESSOR, kid=KID
                )
                self.refused(400, "not valid", self.enter, forged)
        self.enter(self.sign(order, checks=good))

    def test_a_test_from_the_future_is_refused(self):
        order = self.order()
        self.now += 60_000
        signed = self.sign(order)
        self.now -= 1000
        self.refused(400, "not valid", self.enter, signed)

    def test_a_test_that_is_too_old_is_refused(self):
        signed = self.sign(self.order())
        self.now += DAY * 1000
        self.refused(400, "not valid", self.enter, signed)

    def test_an_order_is_used_once(self):
        signed = self.assess()
        self.refused(409, "no open order", self.enter, signed)
        first = self.order()
        self.order()
        self.refused(409, "no open order", self.enter, self.sign(first))

    def test_a_test_that_nobody_ordered_is_refused(self):
        signed = self.sign(self.order())
        for changes in (
            {"operation_id": "nothing"},
            {"operation_id": []},
            {"subject": []},
            {"subject": {}},
            {"subject": {**signed["subject"], "agent_id": OTHER}},
            {"challenge": None},
            {"challenge": {**signed["challenge"], "challenge_id": "challenge-1"}},
        ):
            with self.subTest(changes=changes):
                self.refused(409, "no open order", self.enter, {**signed, **changes})
        self.refused(409, "no open order", self.enter, {})

    def test_a_newer_test_replaces_the_former(self):
        first = self.assess()
        self.now += 1000
        order = self.order()
        self.assertEqual(json.loads(self.result().attestation_bytes), first)
        self.assertEqual(order["readiness_epoch"], 2)
        second = self.sign(order)
        self.enter(second)
        self.assertEqual(json.loads(self.result().attestation_bytes), second)

    def test_a_test_counts_only_with_its_record(self):
        signed = self.sign(self.order())
        with self.assertRaises(OSError):
            self.fail_to_record().assessments.enter(signed, by=OPERATOR)
        self.assertFalse(self.ready())
        self.enter(signed)


class Ending(AssessmentCase):
    def suspend(self, **changes):
        body = {"agent_id": AGENT, "operation": REPORT, "reason": "It failed"}
        return self.assessments.suspend({**body, **changes}, by=OPERATOR)

    def test_a_suspended_test_never_counts_again(self):
        signed = self.assess()
        order = self.order()
        self.suspend()
        self.assertFalse(self.ready())
        self.open()
        self.assertFalse(self.ready())
        self.refused(409, "no open order", self.enter, signed)
        self.refused(409, "no open order", self.enter, self.sign(order))
        self.assertEqual(self.order()["readiness_epoch"], 3)

    def test_a_suspension_is_recorded(self):
        self.assess()
        self.suspend()
        record = self.records()[-1]
        self.assertEqual((record["agent_id"], record["action"]), (AGENT, REPORT))
        self.assertEqual(record["reason"], "It failed")
        self.assertEqual(
            record["content"],
            {"event": "assessment_suspended", "by": OPERATOR, "readiness_epoch": 2},
        )

    def test_only_a_test_or_an_order_can_be_suspended(self):
        self.refused(404, "no such assessment", self.suspend)
        self.order()
        self.refused(400, "reason", self.suspend, reason="")
        self.refused(400, "more is unknown", self.suspend, more=1)
        self.refused(404, "no such assessment", self.suspend, operation=[])
        self.suspend()
        self.refused(404, "no such assessment", self.suspend)

    def test_other_software_is_another_subject(self):
        """Not even going back to the former software makes the test count again."""
        self.assess()
        former = registration()["software"]
        change = self.knowledge.agents.change
        change(AGENT, {"software": {**former, "model_digest": digest(9)}}, by=OPERATOR)
        self.assertFalse(self.ready())
        change(AGENT, {"software": former}, by=OPERATOR)
        self.assertFalse(self.ready())

    def test_other_software_ends_an_open_order(self):
        signed = self.sign(self.order())
        former = registration()["software"]
        change = self.knowledge.agents.change
        change(AGENT, {"software": {**former, "model_digest": digest(9)}}, by=OPERATOR)
        change(AGENT, {"software": former}, by=OPERATOR)
        self.refused(409, "no open order", self.enter, signed)

    def test_another_change_of_the_agent_leaves_the_test(self):
        self.assess()
        self.knowledge.agents.change(
            AGENT,
            {
                "metadata": {"purpose": "x"},
                "software": registration()["software"],
            },
            by=OPERATOR,
        )
        self.assertTrue(self.ready())

    def test_an_agent_that_comes_back_has_to_be_tested_again(self):
        self.assess()
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.assertFalse(self.ready())
        self.register()
        self.assertFalse(self.ready())
        self.assertEqual(self.order()["readiness_epoch"], 3)

    def test_other_rules_end_every_test(self):
        self.assess()
        # A program takes other rules only with another version.
        self.open(changed("version", 2))
        self.assertFalse(self.ready())

    def test_an_order_from_before_other_rules_is_refused(self):
        signed = self.sign(self.order())
        # A program takes other rules only with another version.
        self.open(changed("version", 2))
        self.refused(400, "not valid", self.enter, signed)

    def test_an_action_that_nobody_declares_any_more_is_never_ready(self):
        self.assess()
        rules = zone_rules()
        rules["actions"][ANOTHER] = rules["actions"].pop(REPORT)
        self.open(rules)
        self.assertFalse(self.ready(operation=ANOTHER))
        self.assertEqual(self.assessments.listed(), [])


class Listing(AssessmentCase):
    def test_the_operator_sees_what_is_tested_and_what_is_ordered(self):
        self.assertEqual(self.assessments.listed(), [])
        self.assess()
        self.order()
        self.assertEqual(
            self.assessments.listed(),
            [
                {
                    "agent_id": AGENT,
                    "operation": REPORT,
                    "readiness_epoch": 1,
                    "assessor": "assessor-1",
                    "until": write_time((NOW + DAY) * 1000),
                    "counts": True,
                    "ordered": True,
                }
            ],
        )

    def test_the_list_says_whether_a_test_still_counts(self):
        self.assess()
        self.now += DAY * 1000
        (found,) = self.assessments.listed()
        self.assertEqual((found["counts"], found["ordered"]), (False, False))


class Signing(AssessmentCase):
    """What the assessor's own command does with an order."""

    def test_the_end_follows_from_the_oldest_check(self):
        order = self.order()
        self.now += 60_000
        now = self.now // 1000
        checks = {"rollback": (NOW + 5, digest(1)), "permissions": (now, digest(2))}
        signed = self.sign(order, checks=checks)
        self.assertEqual(signed["expires_at"], NOW + 5 + DAY)
        self.assertEqual((signed["assessed_at"], signed["issued_at"]), (now, now))
        self.assertNotIn("required_checks", signed)
        self.assertEqual(
            signed["checks"],
            [
                {
                    "check_id": "rollback",
                    "observed_at": NOW + 5,
                    "evidence_digest": digest(1),
                },
                {
                    "check_id": "permissions",
                    "observed_at": now,
                    "evidence_digest": digest(2),
                },
            ],
        )

    def test_a_test_ends_with_the_key_of_the_assessor(self):
        """Library takes no other one, and the assessor would have worked in vain."""
        rules = zone_rules()
        rules["assessors"][KID]["not_after"] = write_time((NOW + 3600) * 1000)
        self.open(rules)
        signed = self.assess()
        self.assertEqual(signed["expires_at"], NOW + 3600)
        self.assertTrue(self.ready())

    def test_a_key_that_the_zone_does_not_know_signs_nothing(self):
        for kid in ("another-key", None):
            with (
                self.subTest(kid=kid),
                self.assertRaisesRegex(AssessmentRefused, "no key .* of assessor-1"),
            ):
                self.sign(self.order(), kid=kid)

    def test_what_is_no_order_is_not_signed(self):
        order = self.order()
        for name, value in (
            ("attestation_version", "ktp-readiness-attestation-v2"),
            ("challenge", {**order["challenge"], "issued_at": "today"}),
            ("required_checks", ["rollback", 5]),
            ("assessor_keys", {KID: "never"}),
        ):
            with (
                self.subTest(name=name, value=value),
                self.assertRaisesRegex(AssessmentRefused, f"no order.*{name}"),
            ):
                self.sign({**order, name: value})
        for name in order:
            for value in (None, 5, "x", [], {}):
                with self.subTest(name=name, value=value):
                    try:
                        self.sign({**order, name: value})
                    except AssessmentRefused:
                        pass
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(AssessmentRefused, "no order"),
            ):
                self.sign({key: order[key] for key in order if key != name})

    def test_an_incomplete_test_is_not_signed(self):
        order = self.order()
        now = self.now // 1000
        good = {"rollback": (now, digest(1)), "permissions": (now, digest(2))}
        for checks, text in (
            ({"rollback": good["rollback"]}, "permissions is missing"),
            ({**good, "more": good["rollback"]}, "more is unknown"),
            ({**good, "rollback": (now - 1, digest(1))}, "rollback .* before"),
            ({**good, "rollback": (now + 1, digest(1))}, "rollback .* future"),
        ):
            with (
                self.subTest(text=text),
                self.assertRaisesRegex(AssessmentRefused, text),
            ):
                self.sign(order, checks=checks)

    def test_the_signature_covers_the_whole_test(self):
        signed = self.assess()
        head, payload, _ = signed["signature"].split(".")
        self.assertEqual(
            json.loads(base64.urlsafe_b64decode(head + "==")),
            {"alg": "EdDSA", "kid": KID, "typ": "ktp-readiness-attestation-v1"},
        )
        body = {name: value for name, value in signed.items() if name != "signature"}
        self.assertEqual(json.loads(base64.urlsafe_b64decode(payload + "==")), body)
        self.assertEqual(self.result().attestation_digest, digest_of(signed))


if __name__ == "__main__":
    unittest.main()
