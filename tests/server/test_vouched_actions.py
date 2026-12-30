"""An agent with somebody behind it, from the attestation to the action."""

import unittest

from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.rules import digest

from .enforcing import EVIDENCE, FACTS, EnforcingCase
from .oracle import AGENT, OPERATOR
from .test_enforcement import claimed
from .vouching import (
    ATTESTOR,
    ENTRIES,
    EXPOSURE,
    JUDGED,
    SECOND,
    attested,
    found,
    stated,
)


# The agent needs another proof.
INVALID = "RB_PROOF", 401, "INVALID_TRUST_PROOF"
# What an attestation can give, exactly.
NOTHING, QUARTER, HALF = ({"n": n, "d": "1"} for n in ("0", "25", "50"))


class VouchedCase(EnforcingCase):
    entries = ENTRIES
    usual_rules = JUDGED

    def setUp(self):
        super().setUp()
        self.before = claimed(self.proof)
        self.signed = self.vouch()
        self.pass_time(10)
        self.proof = self.issue()

    @property
    def vouchers(self):
        return self.knowledge.vouchers

    def vouch(self, **more):
        signed = attested(self.vouchers.draft(AGENT), at=self.now // 1000, **more)
        self.vouchers.enter(signed, by=OPERATOR)
        return signed

    def state(self, signed):
        self.vouchers.state(signed, by=OPERATOR)


class Acting(VouchedCase):
    def test_who_stands_behind_an_agent_raises_its_score(self):
        after = claimed(self.proof)
        root = after["root_instrument"]
        self.assertEqual((root["attestor_id"], root["status"]), (ATTESTOR, "current"))
        self.assertEqual(self.before["root_instrument"]["kind"], "none")
        self.assertGreater(after["e_trust"], self.before["e_trust"])
        self.assertEqual(self.send().status, 200)
        self.assertEqual(self.written(), ["request-1"])

    def test_the_record_names_the_attestation_without_its_text(self):
        """Who it is stands in another record, once."""
        self.send()
        (name,) = self.decisions()[-1]["content"]["evidence"]["roots"]
        self.assertRegex(name, r"\Asha256:[0-9a-f]{64}\Z")

    def issued(self):
        """Return what the last record of a proof says about each attestation."""
        (*_, found) = (
            record["content"]
            for record in self.records()
            if "attestations" in record["content"]
        )
        self.assertEqual(
            [each["digest"] for each in found["attestations"]],
            found["evidence"]["roots"],
        )
        # Library decides between equal ones by this.
        with self.store.read() as db:
            roots = self.knowledge.vouchers.known(db, AGENT)
        self.assertEqual(
            [each["attestation_digest"] for each in found["attestations"]],
            [digest(root["attestation"]) for root in roots],
        )
        return [
            (each["outcome"], each["score"], each["selected"])
            for each in found["attestations"]
        ]

    def test_the_record_says_what_became_of_each_attestation(self):
        """external-root.md: so that somebody can repeat the choice."""
        half = {**EXPOSURE, "amount": 50}
        more = self.vouch(name="attestation-2", person=SECOND, exposure=half)
        self.issue()
        self.assertEqual(
            self.issued(), [("current", QUARTER, False), ("current", HALF, True)]
        )
        self.state(stated(more, "withdraw-without-cause", at=self.now // 1000))
        self.state(found(self.signed, "misattestation", at=self.now // 1000))
        self.issue()
        self.assertEqual(
            self.issued(),
            [("misattestation", NOTHING, False), ("non_renewable", HALF, True)],
        )
        cause = {"at": self.now // 1000, "happened_at": self.now // 1000}
        claim = stated(more, "withdraw-for-cause", **cause)
        self.state(claim)
        with self.assertRaises(Refusal):
            self.issue()
        # The breach stops the agent before anybody chooses.
        self.assertNotIn("attestations", self.records()[-1]["content"])
        self.state(found(more, "rejected", claim, at=self.now // 1000))
        self.issue()
        self.assertEqual(
            self.issued(),
            [
                ("misattestation", NOTHING, False),
                ("for_cause_rejected", NOTHING, False),
            ],
        )

    def test_a_proof_from_before_a_statement_does_not_count(self):
        now = self.now // 1000
        for signed, status in (
            (stated(self.signed, "withdraw-without-cause", at=now), "non_renewable"),
            (found(self.signed, "misattestation", at=now), "none"),
        ):
            with self.subTest(signed["kind"]):
                self.state(signed)
                name = signed["kind"]
                _, record = self.denied(*INVALID, request_id=name)
                # The Oracle has revoked it, and it does not fit either.
                reason = record["content"]["proof_reason"]
                self.assertIn(reason, ("TP_PROOF_REVOKED", "TP_INVARIANT"))
                self.proof = self.issue()
                claims = claimed(self.proof)
                self.assertEqual(claims["root_instrument"]["status"], status)
                self.assertEqual(self.send(request_id=f"{name}-again").status, 200)
        self.assertEqual(claims["e_base"], self.before["e_base"])

    def test_a_cause_stops_the_agent_until_the_judge_finds_none(self):
        now = self.now // 1000
        claim = stated(self.signed, "withdraw-for-cause", at=now, happened_at=now)
        self.state(claim)
        self.denied(*INVALID)
        with self.assertRaises(Refusal) as caught:
            self.issue()
        self.assertEqual(caught.exception.status, 403)
        self.state(found(self.signed, "rejected", claim, at=now))
        self.proof = self.issue()
        self.assertEqual(claimed(self.proof)["e_base"], self.before["e_base"])
        self.assertEqual(self.send(request_id="request-2").status, 200)

    def test_no_proof_lasts_longer_than_what_is_behind_it(self):
        """KTP-CORE 5.1."""
        end = self.now // 1000 + 50
        self.vouch(
            name="attestation-2",
            person=SECOND,
            end_time=end,
            exposure={**EXPOSURE, "amount": 50},
        )
        for left, seconds in ((20, 8), (5, 5), (1, 1), (0, 8)):
            self.pass_time(end - left - self.now // 1000)
            self.proof = self.issue()
            with self.subTest(left=left):
                self.assertEqual(self.proof["valid_for_seconds"], seconds)
                root = claimed(self.proof)["root_instrument"]
                # After its end the weaker one counts again.
                self.assertEqual(root["attestor_id"], SECOND if left else ATTESTOR)


class NotTrustingTheOracle(VouchedCase):
    """The enforcement point checks every signature, and what the proof says of it."""

    def answer_with(self, change, *, only):
        def changed(what, answer):
            found = answer["evidence"] if what == FACTS else answer["basis"]["evidence"]
            if what in only:
                found["roots"] = change(found["roots"])
            return answer

        self.oracle.change = changed

    def test_what_it_hears_has_to_fit_to_the_proof(self):
        ended = stated(self.signed, "withdraw-without-cause", at=self.now // 1000)
        root = {"attestation": self.signed, "statements": []}
        exposure = {**self.signed["exposure"], "amount": 100}
        for name, roots in (
            ("nobody", []),
            ("withdrawn", [{**root, "statements": [ended]}]),
            (
                "changed",
                [{**root, "attestation": self.signed | {"exposure": exposure}}],
            ),
        ):
            for what in (EVIDENCE, FACTS):
                with self.subTest(name, what=what):
                    # It keeps nothing from the request before.
                    self.start()
                    self.answer_with(lambda _, roots=roots: roots, only=(what,))
                    request = f"{name}-{what}"
                    _, record = self.denied(*INVALID, request_id=request)
                    reason = record["content"]["proof_reason"]
                    self.assertEqual(reason, "TP_INVARIANT")
        self.answer_with(lambda roots: roots, only=(EVIDENCE, FACTS))
        self.assertEqual(self.send(request_id="request-2").status, 200)


if __name__ == "__main__":
    unittest.main()
