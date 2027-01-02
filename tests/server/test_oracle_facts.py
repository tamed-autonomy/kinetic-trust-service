"""The facts for one request: current, signed, and never better than they are."""

import json
import unittest
from types import SimpleNamespace

import rfc8785
from kinetic_trust_library.v3.api import (
    AuthenticatedGeometryAuthority,
    AuthenticatedReadinessContext,
    InstalledReadinessDecisionVerifier,
    InstalledRequestAssociationVerifier,
    NativeGeometrySource,
)

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.rules import SIZES
from kinetic_trust_service.server.common.sources import Evidence, Roots, claims_again
from kinetic_trust_service.server.common.web import Refusal

from kinetic_trust_service.server.oracle.registry import Registry

from .issuing import IssuingCase
from .oracle import AGENT, NOW, OPERATOR, OTHER, registration, digest
from .test_oracle_measuring import CRISIS
from .zone import REPORT


class FactsCase(IssuingCase):
    def setUp(self):
        super().setUp()
        self.proof = self.issue()

    def about(self, **changes):
        return self.ask(self.proof, **changes)


class Answering(FactsCase):
    def test_the_evidence_is_from_now(self):
        self.pass_time(1, anomaly=33)
        found = self.about()
        evidence = Evidence(**found["evidence"])
        self.assertEqual(evidence.taken_at, self.now)
        reading = evidence.readings["anomaly"]["world.security.anomaly_score"]
        self.assertEqual(reading["raw"], 33)
        self.assertEqual(found["taken_at"], write_time(self.now))
        self.assertEqual(found["request_id"], "request-1")

    def test_a_history_is_one_total(self):
        """It can have thousands of acts, and nobody has to read them again."""
        self.pass_time(1)
        found = self.about()["evidence"]
        self.assertEqual(found.keys(), Evidence.__dataclass_fields__.keys())
        total = {"acts": 500, "score": "4500", "maximum_friction": "0.95"}
        self.assertEqual(found["agent"]["resilience_total"], total)
        self.assertEqual(found["agent"]["trajectory_length"], 20000)
        self.assertNotIn("resilience_history", found["agent"])
        count = {"transaction_count": 999}
        self.knowledge.agents.change(AGENT, count, by=OPERATOR)
        found = self.about()
        self.assertEqual(found["evidence"]["agent"]["trajectory_length"], 999)
        # A proof from before the change does not count any more.
        self.assertTrue(found["proof"]["revoked"])

    def test_everything_is_json(self):
        found = self.about()
        self.assertEqual(json.loads(rfc8785.dumps(found)), found)

    def test_the_state_of_the_agent_is_that_after_this_reading(self):
        found = self.about()
        self.assertEqual(
            found["dormancy"],
            {
                "hibernating": False,
                "recovering_since": None,
                "read_at": self.now // 1000,
            },
        )
        self.pass_time(1, **CRISIS)
        self.assertTrue(self.about()["dormancy"]["hibernating"])
        # A good score in the next second does not wake it.
        self.pass_time(1)
        self.assertTrue(self.about()["dormancy"]["hibernating"])

    def test_the_keys_come_with_the_facts(self):
        found = self.about()["keys"]
        proof = self.keys.current("trust-proof")
        decision = self.keys.current("readiness-decision")
        entry = found["trust-proof"][proof.kid]
        self.assertEqual(entry["role"], "trust-proof-oracle")
        self.assertEqual(entry["issuer"], self.rules.issuer)
        self.assertEqual(entry["zone"], "zone:test")
        self.assertFalse(entry["revoked"])
        self.assertEqual(entry["not_before"], proof.not_before)
        self.assertEqual(entry["not_after"], proof.not_after)
        entry = found["readiness-decision"][decision.kid]
        self.assertEqual(entry["subject"], self.owner)
        self.assertEqual(entry["purpose"], "ktp-readiness-decision-v1")
        self.keys.revoke(proof.kid, "key_compromise", by=OPERATOR)
        found = self.about()["keys"]["trust-proof"]
        self.assertTrue(found[proof.kid]["revoked"])
        self.assertEqual(len(found), 2)

    def test_a_good_score_helps_an_agent_to_wake_up(self):
        self.pass_time(1, **CRISIS)
        self.about()
        self.pass_time(1)
        found = self.about()["dormancy"]
        self.assertTrue(found["hibernating"])
        self.assertEqual(found["recovering_since"], self.now // 1000)


class Refusing(FactsCase):
    def test_what_nobody_issued(self):
        for changes in (
            {"proof_id": "proof-unknown"},
            {"agent_id": OTHER},
            {"operation": "urn:ktp:operation:another"},
        ):
            with self.subTest(changes=changes):
                self.refused(404, "no such proof", self.about, **changes)

    def test_a_proof_that_has_ended(self):
        self.pass_time(8)
        self.refused(404, "no such proof", self.about)

    def test_the_form_is_checked(self):
        for changes, text in (
            ({"request_id": ""}, "request_id"),
            ({"request_id": "x" * 256}, "request_id"),
            ({"request_id": 5}, "request_id"),
            ({"more": 1}, "more is unknown"),
            ({"proof_id": 5}, "proof_id"),
        ):
            with self.subTest(changes=changes):
                self.refused(400, text, self.about, **changes)

    def test_an_agent_that_was_removed(self):
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.refused(404, "no such agent", self.about)


class Restricting(FactsCase):
    """The facts are given, and the enforcement point refuses because of them."""

    def after_measuring(self, change):
        """Let something happen while the Oracle still works on its answer."""
        measure = self.measuring.measure

        def slow(*arguments, **more):
            found = measure(*arguments, **more)
            change()
            return found

        self.measuring.measure = slow

    def test_a_proof_that_is_revoked_just_now(self):
        name = self.proof["proof_id"]
        self.after_measuring(lambda: self.proofs.revoke(name, by=OPERATOR))
        found = self.about()
        self.assertTrue(found["proof"]["revoked"])
        self.assertIsNone(found["readiness"])

    def test_an_answer_that_took_too_long(self):
        self.after_measuring(self.wait)
        self.refused(503, "too late", self.about)

    def low_score(self, change, error):
        """Measure a low score, let ``change`` happen, and look what is stored."""
        self.pass_time(1, **CRISIS)
        self.assertFalse(self.measuring.state(AGENT).hibernating)
        self.after_measuring(change)
        with self.assertRaises(error):
            self.about()
        return self.measuring.state(AGENT).hibernating

    def test_a_low_score_counts_if_the_proof_ends_meanwhile(self):
        def end():
            self.now += 7000

        self.assertTrue(self.low_score(end, Refusal))

    def test_a_low_score_counts_if_something_fails(self):
        def fail(*_):
            raise OSError("the disk is gone")

        def break_down():
            self.facts._readiness = fail

        self.assertTrue(self.low_score(break_down, OSError))

    def test_a_good_score_does_not_count_if_nothing_came_of_it(self):
        self.pass_time(1, **CRISIS)
        self.about()
        self.pass_time(1)
        name = self.proof["proof_id"]

        def forget():
            with self.store.write() as db:
                db.execute("DELETE FROM proofs WHERE proof_id = ?", (name,))

        self.after_measuring(forget)
        with self.assertRaisesRegex(Refusal, "NOT_FOUND"):
            self.about()
        self.assertIsNone(self.measuring.state(AGENT).recovering_since)

    def wait(self):
        """Another request is faster, after the first one was measured."""
        del self.measuring.measure
        self.pass_time(7)
        self.about()

    def revoke_key(self, purpose):
        kid = self.keys.current(purpose).kid
        self.keys.revoke(kid, "key_compromise", by=OPERATOR)
        return kid

    def test_a_proof_with_a_revoked_key_gets_no_decision(self):
        kid = self.revoke_key("trust-proof")
        found = self.about()
        self.assertTrue(found["keys"]["trust-proof"][kid]["revoked"])
        self.assertIsNone(found["readiness"])

    def test_without_a_trusted_clock_there_is_no_decision(self):
        self.clock.distrust()
        self.assertIsNone(self.about()["readiness"])

    def test_without_a_valid_test_there_is_no_decision(self):
        self.suspend_test()
        found = self.about()
        self.assertIsNone(found["readiness"])

    def test_other_software_is_not_what_was_tested(self):
        software = {**registration()["software"], "model_digest": digest(9)}
        self.knowledge.agents.change(AGENT, {"software": software}, by=OPERATOR)
        self.assertIsNone(self.about()["readiness"])

    def test_a_revoked_proof_gets_no_decision(self):
        self.proofs.revoke(self.proof["proof_id"], by=OPERATOR)
        found = self.about()
        self.assertTrue(found["proof"]["revoked"])
        self.assertIsNone(found["readiness"])

    def test_a_good_score_does_not_count_without_a_decision(self):
        self.pass_time(1, **CRISIS)
        self.about()
        self.suspend_test()
        self.pass_time(1)
        self.about()
        self.assertIsNone(self.measuring.state(AGENT).recovering_since)

    def test_a_breach_leaves_the_evidence_as_it_is(self):
        self.enter_breach(AGENT)
        found = self.about()
        self.assertEqual(len(found["evidence"]["breaches"]), 1)

    def test_a_veto_is_part_of_the_evidence(self):
        self.answer("veto")
        soul = self.about()["evidence"]["soul"]
        self.assertEqual(soul["example-registry"]["state"], "veto")


class Grant:
    """The agent holds what the action needs, and nobody restricted it before."""

    def verify(self, **scope):
        return AuthenticatedGeometryAuthority(
            rfc8785.dumps(
                {
                    "prior": {
                        "state": "observed",
                        "supervision": "stable",
                        "ceilings": {},
                    },
                    "grant": {"state": "observed", "ceilings": dict.fromkeys(SIZES, 1)},
                }
            ),
            b"test",
        )


class Deciding(FactsCase):
    """Library takes the signed decision, as the enforcement point will ask it to."""

    def verify(self, found, *, request_id="request-1", later=0):
        rules, at = self.rules, self.now // 1000 + later
        readiness = found["readiness"]
        keys = {**rules.assessors, **found["keys"]["readiness-decision"]}

        class Source:
            def resolve(self, *, evaluated_at, **scope):
                return AuthenticatedReadinessContext(
                    rfc8785.dumps(readiness["request"]),
                    rfc8785.dumps({**readiness["state"], "checked_at": evaluated_at}),
                    rfc8785.dumps(keys),
                )

        proofs = Registry(rules, self.keys).verifier(
            AGENT, revoked=lambda _: False, roots=lambda: Roots(AGENT, "sha256")
        )
        claims = claims_again(
            rules.policy,
            rules.operation(REPORT, agent=AGENT, request_id=request_id),
            self.proofs.behind(self.proof["proof_id"])["basis"],
        )
        geometry = NativeGeometrySource(
            claims,
            claims.core.classified_demand,
            self.proof["jws"],
            proofs,
            rules.geometry,
            Grant(),
            request_id,
            True,
        )
        body = json.loads(geometry.produce(evaluated_at=claims.context.evaluated_at))
        request = geometry.request_bytes
        bound = InstalledRequestAssociationVerifier(
            SimpleNamespace(reconstruct=lambda evidence, *, evaluated_at: request),
            proofs,
            SimpleNamespace(reserve=lambda **scope: "RB_BOUND"),
            "sha256",
        ).verify(
            request,
            rfc8785.dumps(body["association"]),
            self.proof["jws"],
            invocation_evidence=b"test",
            now=at,
            clock_healthy=True,
        )
        self.assertEqual(bound.reason, "RB_BOUND")
        found = InstalledReadinessDecisionVerifier(
            rules.readiness_verifier(Source()), proofs
        ).verify(
            rfc8785.dumps(readiness["decision"]),
            rfc8785.dumps(readiness["attestation"]),
            bound,
            evaluated_at=at,
            clock_healthy=True,
        )
        return found.reason

    def test_library_takes_it(self):
        self.pass_time(1)
        self.assertEqual(self.verify(self.about()), "READINESS_DECISION_VALID")

    def test_it_ends_with_the_proof(self):
        found = self.about()
        self.assertEqual(found["readiness"]["decision"]["expires_at"], NOW + 8)
        self.assertEqual(self.verify(found, later=7), "READINESS_DECISION_VALID")

    def test_it_ends_with_the_key(self):
        with self.store.write() as db:
            db.execute(
                "UPDATE signing_keys SET not_after = ? WHERE purpose = ?",
                (NOW + 3, "readiness-decision"),
            )
        self.open()
        self.report()
        found = self.about()
        self.assertEqual(found["readiness"]["decision"]["expires_at"], NOW + 3)
        self.assertEqual(self.verify(found, later=2), "READINESS_DECISION_VALID")

    def test_it_is_for_this_request_only(self):
        self.assertNotEqual(
            self.verify(self.about(), request_id="request-2"),
            "READINESS_DECISION_VALID",
        )

    def test_it_is_for_this_proof_only(self):
        found = self.about()
        self.proof = self.issue()
        self.assertEqual(self.verify(found), "READINESS_DECISION_INVALID")


if __name__ == "__main__":
    unittest.main()
