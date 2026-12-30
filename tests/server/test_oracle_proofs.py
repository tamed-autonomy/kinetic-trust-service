"""Trust Proofs: who gets one, what is in it, and what the Oracle keeps of it."""

import base64
import hashlib
import json
import unittest

from kinetic_trust_service.server.common.sources import Evidence, claims_again
from kinetic_trust_service.server.common.web import Refusal

from .issuing import IssuingCase
from .oracle import AGENT, NOW, OPERATOR, OTHER
from .test_oracle_measuring import CRISIS
from .test_rules import changed
from .zone import REPORT

MINE = {"by": AGENT, "agent": AGENT}


def parts(compact):
    """Return the header and the claims of a proof."""
    return [
        json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        for part in compact.split(".")[:2]
    ]


class ProofCase(IssuingCase):
    def stopped(self, status, code, function, *arguments, **more):
        """The Oracle refuses, and records why. Return the reason in the record."""
        with self.assertRaises(Refusal) as caught:
            function(*arguments, **more)
        found = caught.exception
        self.assertEqual((found.status, found.code), (status, code))
        record = self.last()
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(record["action"], REPORT)
        self.details = found.details
        return record["reason"]


class Issuing(ProofCase):
    def test_a_proof_says_what_library_calculated(self):
        found = self.issue()
        header, claims = parts(found["jws"])
        measured = self.measuring.measure(AGENT, REPORT, request_id="r-1")
        self.assertEqual(header["kid"], self.keys.current("trust-proof").kid)
        self.assertEqual(header["alg"], "ES256")
        self.assertEqual(claims["sub"], AGENT)
        self.assertEqual(claims["iss"], self.rules.issuer)
        self.assertEqual(claims["aud"], self.rules.audience)
        self.assertEqual((claims["iat"], claims["exp"]), (NOW, NOW + 8))
        self.assertEqual(claims["jti"], found["proof_id"])
        self.assertEqual(claims["ktp"]["gate_state"], "clear")
        self.assertEqual(claims["ktp"]["e_trust"], measured.trust)
        self.assertEqual(claims["ktp"]["zone"], "zone:test")
        self.assertNotIn("de_dt", claims["ktp"])
        self.assertEqual(
            {name: found[name] for name in ("expires_at", "valid_for_seconds")},
            {"expires_at": self.at(8), "valid_for_seconds": 8},
        )

    def test_the_next_one_says_how_fast_the_score_changed(self):
        first = parts(self.issue()["jws"])[1]["ktp"]["e_trust"]
        self.pass_time(2, anomaly=40)
        claims = parts(self.issue()["jws"])[1]["ktp"]
        self.assertLess(claims["de_dt"], 0)
        self.assertAlmostEqual(claims["de_dt"], (claims["e_trust"] - first) / 2, 6)

    def test_an_agent_can_ask_for_less_time(self):
        found = self.issue(seconds=3)
        self.assertEqual(found["valid_for_seconds"], 3)
        self.assertEqual(parts(found["jws"])[1]["exp"], NOW + 3)
        self.assertEqual(self.issue(seconds=10)["valid_for_seconds"], 8)

    def test_a_proof_ends_with_the_readiness_test(self):
        until = self.result().expires_at
        self.pass_time(until - NOW - 2)
        self.answer()
        self.assertEqual(self.issue()["valid_for_seconds"], 2)

    def test_the_record_shows_what_the_score_rests_on(self):
        found = self.issue()
        record = self.last()
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(record["action"], REPORT)
        content = record["content"]
        self.assertEqual(content["event"], "trust_proof_issued")
        self.assertEqual(content["proof_id"], found["proof_id"])
        self.assertEqual(content["claims"], parts(found["jws"])[1])
        self.assertEqual(content["key_id"], parts(found["jws"])[0]["kid"])
        evidence = content["evidence"]
        self.assertEqual(set(evidence["readings"]), {*self.knowledge.readings.newest()})
        self.assertEqual(evidence["soul"]["example-registry"]["state"], "clear")
        # What the agent has done is one total, and the acts are in other records.
        self.assertEqual(evidence["agent"]["resilience_total"]["acts"], 500)
        # Nobody can use a proof that was read in a record.
        self.assertNotIn("jws", content)

    def test_two_proofs_have_two_names(self):
        self.assertNotEqual(self.issue()["proof_id"], self.issue()["proof_id"])

    def test_nothing_leaves_that_is_not_recorded(self):
        def fail(db, record):
            raise OSError("the disk is gone")

        self.build(put=fail)
        with self.assertRaises(OSError):
            self.issue()
        with self.store.read() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM proofs").fetchone(), (0,))
        self.build()
        _, claims = parts(self.issue()["jws"])
        # The one that never left is no earlier score.
        self.assertNotIn("de_dt", claims["ktp"])


class Refusing(ProofCase):
    def test_a_stranger(self):
        self.refused(404, "no such agent", self.issue, agent=OTHER)

    def test_an_action_that_nobody_declared(self):
        self.refused(400, "action", self.issue, action="urn:ktp:operation:other")

    def test_a_stranger_does_not_learn_what_is_declared(self):
        self.refused(
            404, "no such agent", self.issue, agent=OTHER, action="urn:x:nothing"
        )

    def test_an_agent_that_sleeps(self):
        self.pass_time(1, **CRISIS)
        reason = self.stopped(403, "AGENT_HIBERNATING", self.issue)
        self.assertEqual(reason, "SOFTWARE_HIBERNATING")
        self.assertLess(self.details["e_trust"], 22)
        self.assertEqual(self.details["required_tier"], "observer")
        # Asking again and again is how it wakes up.
        self.pass_time(1)
        for _ in range(7):
            self.stopped(403, "AGENT_HIBERNATING", self.issue)
            self.pass_time(10)
        self.issue()

    def test_a_veto_comes_before_everything_else(self):
        self.pass_time(1, **CRISIS)
        self.stopped(403, "AGENT_HIBERNATING", self.issue)
        self.enter_breach(AGENT)
        self.stopped(403, "POLICY_VIOLATION", self.issue)
        self.answer("veto")
        self.stopped(403, "AUTHZ_SOUL_VETO", self.issue)

    def test_a_sleeping_agent_can_still_send_a_heartbeat(self):
        rules = changed(f"actions/{REPORT}/class", "Heartbeat")
        self.open({**rules, "version": 2})
        self.answer()
        self.assess()
        self.pass_time(1, **CRISIS)
        _, claims = parts(self.issue()["jws"])
        self.assertLess(claims["ktp"]["e_trust"], 22)

    def test_a_veto_of_a_sovereignty_framework(self):
        self.answer("veto")
        reason = self.stopped(403, "AUTHZ_SOUL_VETO", self.issue)
        self.assertEqual(reason, "SOVEREIGNTY_CONSTRAINT")
        self.assertEqual(
            self.details["constraints"],
            [
                {
                    "framework": "example-registry",
                    "state": "veto",
                    "constraint_type": "ocap",
                    "authority": "https://example.com/ocap",
                }
            ],
        )
        record = self.last()
        self.assertEqual(record["record_type"], "soul_veto")
        self.assertEqual(record["content"]["constraints"], self.details["constraints"])

    def test_no_answer_is_no_permission(self):
        self.now += 2 * 86_400_000
        self.report()
        reason = self.stopped(403, "AUTHZ_SOUL_VETO", self.issue)
        self.assertEqual(reason, "SOVEREIGNTY_UNDETERMINED")
        self.assertEqual(self.details["constraints"][0]["state"], "absent")

    def test_a_breach_of_this_agent(self):
        self.enter_breach(AGENT)
        reason = self.stopped(403, "POLICY_VIOLATION", self.issue)
        self.assertEqual(reason, "REPAIR_UNRECONCILED")

    def test_a_breach_of_another_agent_stops_this_one_too(self):
        self.register(agent_id=OTHER, lineage_id="lineage-2")
        self.enter_breach(OTHER)
        reason = self.stopped(503, "UNAVAILABLE", self.issue)
        self.assertEqual(reason, "TRUST_NOT_MEASURED")

    def test_the_record_says_why_library_refused(self):
        """The agent does not hear it. KTP asks to keep it for whoever looks later."""
        self.enter_breach(AGENT)
        self.stopped(403, "POLICY_VIOLATION", self.issue)
        self.assertEqual(self.last()["content"]["why"], "REPAIR_UNRECONCILED")
        self.assertNotIn("why", self.details)

    def test_the_record_says_what_library_could_not_learn(self):
        self.now += 6000
        self.report(anomaly=None)
        self.stopped(503, "UNAVAILABLE", self.issue)
        unknown = self.last()["content"]["undefined_inputs"]
        self.assertIn({"input": "anomaly", "layer": "feed", "state": "stale"}, unknown)
        self.assertNotIn("undefined_inputs", self.details)

    def test_the_record_says_why_a_proof_cannot_be_signed(self):
        end = self.now // 1000 + 3
        with self.store.write() as db:
            db.execute(
                "UPDATE signing_keys SET not_after = ? WHERE purpose = 'trust-proof'",
                (end,),
            )
        self.open()
        self.report()
        reason = self.stopped(503, "UNAVAILABLE", self.issue)
        self.assertEqual(reason, "PROOF_INVALID")
        self.assertRegex(self.last()["content"]["why"], "TP_")

    def test_a_silent_sensor(self):
        self.now += 6000
        self.report(anomaly=None)
        reason = self.stopped(503, "UNAVAILABLE", self.issue)
        self.assertEqual(reason, "TRUST_NOT_MEASURED")

    def test_an_agent_without_a_valid_test(self):
        self.suspend_test()
        reason = self.stopped(403, "POLICY_VIOLATION", self.issue)
        self.assertEqual(reason, "READINESS_INVALID")

    def after_measuring(self, change):
        """Let something happen between the measurement and the signature."""
        measure = self.measuring.measure

        def slow(*arguments, **more):
            found = measure(*arguments, **more)
            change()
            return found

        self.measuring.measure = slow

    def test_a_measurement_that_took_too_long(self):
        self.issue()

        def wait():
            del self.measuring.measure
            self.pass_time(20)
            self.issue()

        self.after_measuring(wait)
        reason = self.stopped(503, "UNAVAILABLE", self.issue)
        self.assertEqual(reason, "CLOCK_UNTRUSTED")

    def test_a_revoked_key_signs_nothing(self):
        kid = self.keys.current("trust-proof").kid
        self.keys.revoke(kid, "key_compromise", by=OPERATOR)
        self.assertNotEqual(parts(self.issue()["jws"])[0]["kid"], kid)

    def test_without_a_trusted_clock_nothing_is_signed(self):
        self.clock.distrust()
        reason = self.stopped(503, "UNAVAILABLE", self.issue)
        self.assertEqual(reason, "SIGNING_KEY_UNAVAILABLE")
        # Now there is not even a new key.
        self.keys.revoke(
            self.keys.current("trust-proof").kid, "key_compromise", by=OPERATOR
        )
        reason = self.stopped(503, "UNAVAILABLE", self.issue)
        self.assertEqual(reason, "SIGNING_KEY_UNAVAILABLE")

    def test_a_proof_does_not_outlive_its_key(self):
        with self.store.write() as db:
            db.execute("UPDATE signing_keys SET not_after = ?", (NOW + 3,))
        self.open()
        self.report()
        reason = self.stopped(503, "UNAVAILABLE", self.issue)
        self.assertEqual(reason, "PROOF_INVALID")


class Refreshing(ProofCase):
    def test_a_refresh_is_a_new_proof_for_the_same_action(self):
        first = self.issue()
        self.pass_time(4, anomaly=20)
        second = self.proofs.refresh(AGENT, first["proof_id"])
        _, before = parts(first["jws"])
        _, after = parts(second["jws"])
        self.assertNotEqual(after["jti"], before["jti"])
        self.assertEqual(after["iat"], before["iat"] + 4)
        self.assertLess(after["ktp"]["e_trust"], before["ktp"]["e_trust"])
        self.assertFalse(self.ask(first)["proof"]["revoked"])

    def test_only_a_proof_that_counts_can_be_refreshed(self):
        proof = self.issue()
        for agent, name in ((OTHER, proof["proof_id"]), (AGENT, "proof-unknown")):
            with self.subTest(agent=agent):
                self.refused(404, "no such proof", self.proofs.refresh, agent, name)
        self.pass_time(8)
        with self.assertRaises(Refusal) as caught:
            self.proofs.refresh(AGENT, proof["proof_id"])
        self.assertEqual(
            (caught.exception.status, caught.exception.code),
            (400, "TRUST_PROOF_EXPIRED"),
        )

    def test_a_revoked_proof_is_not_refreshed(self):
        proof = self.issue()
        self.proofs.revoke(proof["proof_id"], **MINE)
        with self.assertRaises(Refusal) as caught:
            self.proofs.refresh(AGENT, proof["proof_id"])
        self.assertEqual(caught.exception.code, "TRUST_PROOF_REVOKED")


class Revoking(ProofCase):
    def test_a_revoked_proof_does_not_count(self):
        proof, other = self.issue(), self.issue()
        self.proofs.revoke(proof["proof_id"], **MINE)
        self.assertTrue(self.ask(proof)["proof"]["revoked"])
        self.assertFalse(self.ask(other)["proof"]["revoked"])
        record = next(
            record
            for record in self.records()
            if record["content"].get("event") == "trust_proof_revoked"
        )
        self.assertEqual(
            record["content"],
            {
                "event": "trust_proof_revoked",
                "proof_id": proof["proof_id"],
                "by": AGENT,
            },
        )

    def test_twice_is_the_same_as_once(self):
        proof = self.issue()
        self.proofs.revoke(proof["proof_id"], **MINE)
        before = self.records()
        self.proofs.revoke(proof["proof_id"], **MINE)
        self.assertEqual(self.records(), before)

    def test_an_agent_revokes_only_its_own(self):
        proof = self.issue()["proof_id"]
        self.refused(
            404, "no such proof", self.proofs.revoke, proof, by=OTHER, agent=OTHER
        )
        self.proofs.revoke(proof, by=OPERATOR)
        self.refused(404, "no such proof", self.proofs.revoke, "x", by=OPERATOR)

    def test_a_change_of_the_agent_takes_its_proofs_back(self):
        """They say what the former registration was worth."""
        other = "agent:guarantor:7gen:optimized:00000001"
        self.register(agent_id=other)
        agents = self.knowledge.agents
        for change in (
            lambda: agents.change(AGENT, {"assurance_level": 2}, by=OPERATOR),
            lambda: agents.remove(AGENT, by=OPERATOR),
        ):
            mine = self.issue()
            theirs = self.issue_for(other)
            change()
            with self.store.read() as db:
                self.assertTrue(self.proofs.find(db, mine["proof_id"]).revoked)
                self.assertFalse(self.proofs.find(db, theirs["proof_id"]).revoked)

    def issue_for(self, agent):
        self.assess(agent_id=agent)
        return self.issue(agent=agent)

    def test_a_revocation_survives_a_restart(self):
        proof = self.issue()
        self.proofs.revoke(proof["proof_id"], **MINE)
        self.open()
        self.report()
        self.assertTrue(self.ask(proof)["proof"]["revoked"])


class Keeping(ProofCase):
    def test_the_enforcement_point_gets_what_the_proof_rests_on(self):
        self.issue()
        self.pass_time(1, anomaly=10)
        proof = self.issue()
        basis = self.basis(proof)
        _, claims = parts(proof["jws"])
        self.assertEqual(basis["evaluated_at"], claims["iat"])
        self.assertEqual(basis["operation"], REPORT)
        self.assertEqual(basis["agent_id"], AGENT)
        self.assertEqual(
            basis["metadata"],
            {
                "iss": claims["iss"],
                "aud": claims["aud"],
                "jti": claims["jti"],
                "exp": claims["exp"],
                "zone": "zone:test",
                "advancement_floor": 0,
            },
        )
        self.assertEqual(basis["previous_measurement"]["measured_at"], NOW)
        evidence = Evidence(**basis["evidence"])
        self.assertEqual(evidence.taken_at, self.now)
        # Another program can calculate the same claims from it.
        self.assertEqual(self.recalculate(basis), claims)

    def basis(self, proof):
        return self.proofs.behind(proof["proof_id"])["basis"]

    def test_the_keys_come_with_it(self):
        """So the enforcement point can say what is wrong with any proof."""
        proof = self.issue()
        head, _ = parts(proof["jws"])
        for name in (proof["proof_id"], "proof-of-nobody"):
            with self.subTest(name=name):
                found = self.proofs.behind(name)
                self.assertEqual(list(found["keys"]), [head["kid"]])
                self.assertFalse(found["revoked"])
        self.assertIsNone(self.proofs.behind("proof-of-nobody")["basis"])
        self.keys.revoke(head["kid"], "key_compromise", by=OPERATOR)
        self.assertTrue(self.proofs.behind("any")["keys"][head["kid"]]["revoked"])

    def test_it_says_that_a_proof_is_revoked(self):
        proof = self.issue()
        self.proofs.revoke(proof["proof_id"], **MINE)
        self.assertTrue(self.proofs.behind(proof["proof_id"])["revoked"])

    def recalculate(self, basis):
        operation = self.rules.operation(REPORT, agent=AGENT, request_id="another")
        source = claims_again(self.rules.policy, operation, basis)
        return json.loads(source.produce(evaluated_at=basis["evaluated_at"]))

    def test_it_is_forgotten_after_the_proof_has_ended(self):
        proof = self.issue()
        self.now += 7999
        self.assertIsNotNone(self.basis(proof))
        self.now += 1
        self.assertIsNone(self.basis(proof))
        self.now += 60_000
        self.proofs.forget()
        with self.store.read() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM proofs").fetchone(), (0,))

    def test_a_proof_from_a_wrong_future_never_counts(self):
        """The operator corrects the clock. KTP: that restores nothing that ended."""
        self.now += 500_000
        self.answer()
        self.report()
        self.assess()
        proof = self.issue()
        name, issued_at = proof["proof_id"], self.now
        self.now -= 500_000
        self.open()
        self.report()
        self.refused(404, "no such proof", self.ask, proof)
        self.refused(404, "no such proof", self.proofs.refresh, AGENT, name)
        self.proofs.forget()
        self.now = issued_at
        self.report()
        self.refused(404, "no such proof", self.ask, proof)

    def test_a_proof_that_counts_is_not_forgotten(self):
        proof = self.issue()
        self.proofs.forget()
        self.now += 7999
        self.proofs.forget()
        self.assertIsNotNone(self.basis(proof))

    def test_the_digest_is_that_of_the_whole_proof(self):
        proof = self.issue()
        self.assertEqual(
            self.ask(proof)["readiness"]["decision"]["proof_digest"],
            "sha256:" + hashlib.sha256(proof["jws"].encode()).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()
