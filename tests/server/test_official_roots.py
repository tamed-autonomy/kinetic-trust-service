"""The official KTP v3.0.0 cases about who stands behind an agent.

They use the parts of the Oracle and of the enforcement point without a connection.
docs/official-cases.md names every case.
"""

import copy
import unittest
from dataclasses import replace

from kinetic_trust_service.server.common.attestations import ATTESTATION
from kinetic_trust_service.server.common.forms import DeclarationRefused
from kinetic_trust_service.server.common.jws import sign_over
from kinetic_trust_service.server.common.rules import digest, read_rules
from kinetic_trust_service.server.common.sources import (
    Roots,
    chosen_root,
    no_credit_reason,
)

from .official import SUITES, cases_of, official
from .oracle import AGENT, NOW, OPERATOR, registration
from .test_official_cases import claims_in, sign_again
from .test_oracle_vouchers import VoucherCase
from .test_vouched_actions import INVALID, VouchedCase
from .vouching import (
    ATTESTOR,
    JUDGED,
    KEYS,
    KIDS,
    SECOND,
    attested,
    found,
    stated,
)
from .zone import REPORT, ZONE

ROOT = "external-root-v1"
FILE = SUITES[ROOT].found
PEOPLE = {"attestation": ATTESTOR, "stronger": SECOND, "tie": SECOND}


def signed_as(name, **more):
    """Return the attestation of a case, signed by somebody whom this zone knows."""
    body = FILE["instruments"][name]["body"]
    said = body["inputs"]
    return attested(
        person=PEOPLE[name],
        name=name,
        institution=body["terminator"],
        exposure={
            "class": said["exposure_class"],
            "amount": said["declared_exposure"],
            "capacity": said["anchored_capacity"],
            "unit": "EUR",
        },
        at=body["start_time"],
        end_time=body["end_time"],
        **more,
    )


def statements(names, signed):
    """Return what the people of a case say later, in its order and at its times."""
    made = {}
    for name in names:
        body = FILE["events"][name]["body"]
        at, action = body["event_time"], body["action"]
        if action == "finding":
            claim = made["attestation-for-cause"]
            made[name] = found(signed, body["finding"], claim, at=at)
        elif action == "withdraw_for_cause":
            made[name] = stated(signed, "withdraw-for-cause", at=at, happened_at=at)
        else:
            made[name] = stated(signed, "withdraw-without-cause", at=at)
    return [*made.values()]


def signed_with(name, **changes):
    """Return the attestation of a case with other members, and a good signature. The
    command of who signs would refuse it."""
    signed = signed_as(name)
    body = {k: v for k, v in signed.items() if k != "signature"} | changes
    person = body["person"]
    return sign_over(
        body,
        algorithm="EdDSA",
        kid=KIDS[person],
        kind=ATTESTATION,
        sign=KEYS[person].sign,
    )


def with_hops(number):
    rules = copy.deepcopy(JUDGED)
    rules["external_root"]["hop_bound"] = number
    return rules


class Projecting(VoucherCase):
    """What the Oracle says about the root of an agent at the time of a case."""

    def look(self, at, roots=None, **agent):
        """Return the member of a proof about the root, as Library makes it.

        A test can say who else stands behind the agent, or what the agent is.
        """
        self.now = at * 1000
        evidence = self.knowledge.evidence(AGENT, REPORT)
        if roots is not None:
            agent = {**evidence.agent, **agent}
            evidence = replace(evidence, roots=roots, agent=agent)
        chosen = Roots.of(self.rules.policy, AGENT, evidence).select(evaluated_at=at)
        return chosen_root(chosen) or {
            "kind": "none",
            "status": "none",
            "reason": no_credit_reason(chosen),
        }

    def expect(self, said, expected, signed=None):
        """Compare all but the names of who signed, and the digest over them."""
        if signed is not None:
            expected = {
                **expected,
                "attestation_digest": said["attestation_digest"],
                "attestor_id": signed["person"],
                "root_person": signed["person"],
            }
        self.assertEqual(said, expected)

    @official(
        ROOT,
        *("attestation-current", "attestation-without-cause-before-end"),
        *("attestation-without-cause-at-end", "attestation-expired"),
        *("attestation-pending-cause", "attestation-rejected-cause"),
        *("attestation-sustained-cause", "attestation-unresolved-at-end"),
        *("attestation-misattestation", "rejected-does-not-revive-at-expiry"),
    )
    def test_what_each_statement_makes_of_an_attestation(self):
        for case in cases_of(self):
            with self.subTest(case["id"]):
                self.setUp()
                given = case["given"]
                signed = self.enter(signed_as(given["instrument"]))
                for said in statements(given["events"], signed):
                    self.now = said["signed_at"] * 1000
                    self.state(said)
                expected = case["expected"]["projection"]
                lives = case["expected"]["rootCreditEligible"]
                self.expect(
                    self.look(given["now"]), expected, signed if lives else None
                )

    @official(ROOT, "attestation-without-cause-cannot-erase-cause")
    def test_a_cause_stays_a_cause(self):
        (case,) = cases_of(self)
        given, expected = case["given"], case["expected"]["projection"]
        signed = self.enter(signed_as("attestation"))
        said = statements(given["events"], signed)
        self.pass_time(2)
        self.state(said[0])
        self.refused(409, "has withdrawn this already", self.state, said[1])
        self.expect(self.look(given["now"]), expected)
        roots = [{"attestation": signed, "statements": said}]
        self.expect(self.look(given["now"], roots), expected)

    @official(ROOT, "attestation-event-not-yet-effective")
    def test_what_is_dated_later_does_not_count_yet(self):
        (case,) = cases_of(self)
        given = case["given"]
        signed = self.enter(signed_as("attestation"))
        said = statements(given["events"], signed)
        self.pass_time(given["now"] - NOW)
        self.refused(400, "in the future", self.state, said[0])
        roots = [{"attestation": signed, "statements": said}]
        self.expect(
            self.look(given["now"], roots), case["expected"]["projection"], signed
        )

    @official(ROOT, "missing-instrument")
    def test_nobody_stands_behind_the_agent(self):
        (case,) = cases_of(self)
        self.expect(self.look(case["given"]["now"]), case["expected"]["projection"])

    @official(ROOT, "attestation-over-installed-hop", "invalid-deployment-hop")
    def test_how_far_away_the_institution_may_be(self):
        shorter, wrong = cases_of(self)
        with self.assertRaisesRegex(DeclarationRefused, "hop_bound"):
            read_rules(with_hops(wrong["given"]["hop_bound"]), ZONE)
        # The new rules count for what somebody signed before them.
        self.enter(signed_as("attestation"))
        self.open(with_hops(shorter["given"]["hop_bound"]))
        self.expect(
            self.look(shorter["given"]["now"]), shorter["expected"]["projection"]
        )
        self.refused(400, "over_hop_bound", self.enter, signed_as("stronger"))

    @official(ROOT, "attestation-future-start")
    def test_it_does_not_count_before_its_start(self):
        (case,) = cases_of(self)
        now, signed = case["given"]["now"], signed_as("attestation")
        self.pass_time(now - NOW)
        self.refused(400, "in the future", self.enter, signed)
        roots = [{"attestation": signed, "statements": []}]
        self.expect(self.look(now, roots), case["expected"]["projection"])

    @official(
        ROOT,
        *("attestation-signature-substitution", "attestation-issuer-substitution"),
        "attestation-unknown-status",
    )
    def test_what_nobody_can_check_gives_no_credit(self):
        signed = self.enter(signed_as("attestation"))
        head, _, end = signed["signature"].rpartition(".")
        flipped = f"{head}.{'B' if end[0] == 'A' else 'A'}{end[1:]}"
        ended = stated(signed, "withdraw-without-cause", at=NOW + 2)
        for case, attestation, said in zip(
            cases_of(self),
            (
                {**signed, "signature": flipped},
                signed_as("attestation", key=KEYS[SECOND]),
                signed,
            ),
            # Somebody has said something about the last one, but nobody knows what.
            ((), (), ({**ended, "kind": "unknown"},)),
        ):
            with self.subTest(case["id"]):
                if not said:
                    self.refused(400, "signature", self.enter, attestation)
                roots = [{"attestation": attestation, "statements": [*said]}]
                self.expect(
                    self.look(case["given"]["now"], roots),
                    case["expected"]["projection"],
                )

    @official(ROOT, "zero-exposure", "attestation-terminator-not-outside")
    def test_what_is_no_attestation_at_all(self):
        """The person has nothing to lose, or belongs to nobody outside the zone."""
        nothing = signed_as("attestation")["exposure"] | {"amount": 0}
        for case, text, change in zip(
            cases_of(self),
            ("exposure.amount: has to be more than 0", "no person and no agent"),
            (
                {"exposure": nothing},
                {"institution": {"kind": "employer", "reference": AGENT}},
            ),
        ):
            with self.subTest(case["id"]):
                self.assertFalse(case["expected"]["rootCreditEligible"])
                signed = signed_with("attestation", **change)
                self.refused(400, text, self.enter, signed)
                self.assertEqual(self.look(NOW)["reason"], "missing")

    @official(ROOT, "attestation-sponsored-software")
    def test_an_agent_that_somebody_inside_answers_for(self):
        """There is none here. Nor does an agent of an early generation get credit."""
        (case,) = cases_of(self)
        given = case["given"]
        young = {"type": "sponsored", "generation": given["generation"]}
        body = registration(
            agent_id="agent:sponsored:tool:test:a1b2c3d4",
            lineage=young,
            lineage_id="lineage-2",
        )
        agents = self.knowledge.agents
        self.refused(400, "bond of a sponsor", agents.register, body, by=OPERATOR)
        signed = self.enter(signed_as("attestation"))
        said = self.look(
            given["now"],
            [{"attestation": signed, "statements": []}],
            generation=given["generation"],
        )
        self.expect(said, case["expected"]["projection"])

    @official(
        ROOT,
        *("strongest-single", "reordered-candidates", "equal-strength-tie"),
        "withdrawn-strongest-use-backup",
    )
    def test_one_counts_and_not_the_sum(self):
        for case in cases_of(self):
            with self.subTest(case["id"]):
                self.setUp()
                signed = {n: self.enter(signed_as(n)) for n in case["candidates"]}
                self.pass_time(2)
                for name in case.get("ineligible", ()):
                    self.state(statements(["attestation-for-cause"], signed[name])[0])
                chosen = signed[case["expected_selected"]]
                expected = case["expected_projection"]
                if case["id"] == "equal-strength-tie":
                    # The smaller digest counts, and here people sign with other keys.
                    chosen = min(signed.values(), key=digest)
                    expected = {**expected, "attestation_id": chosen["attestation_id"]}
                self.expect(self.look(NOW + 4), expected, chosen)


class Proving(VouchedCase):
    """What the enforcement point does with a proof."""

    def vouch(self, **more):
        # The first proof comes 10 seconds later, and then 6 are left.
        return super().vouch(end_time=self.now // 1000 + 16, **more)

    @official(
        ROOT,
        *("proof-exp-equals-root-end", "proof-outlives-root"),
        "attestation-projection-mismatch",
    )
    def test_a_proof_says_what_is_behind_it_and_lasts_no_longer(self):
        end = self.signed["end_time"]
        claims = claims_in(self.proof["jws"])
        self.assertEqual(claims["exp"], end)
        self.assertEqual(claims["ktp"]["root_instrument"]["end_time"], end)
        self.assertEqual(self.send().status, 200)

        def longer(claims):
            claims["exp"] = end + 1

        def otherwise(claims):
            claims["ktp"]["root_instrument"]["end_time"] = end + 1

        for change in (longer, otherwise):
            with self.subTest(change.__name__):
                self.proof = sign_again(self.issue(), self.keys, change)
                _, record = self.denied(*INVALID, request_id=change.__name__)
                self.assertEqual(record["content"]["proof_reason"], "TP_INVARIANT")


if __name__ == "__main__":
    unittest.main()
