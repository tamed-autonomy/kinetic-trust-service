"""What people outside the zone sign to stand behind an agent, or no longer to."""

import copy
import unittest

from kinetic_trust_service.server.common.forms import DeclarationRefused
from kinetic_trust_service.server.common.jws import check_over, sign_over
from kinetic_trust_service.server.common.people import alike
from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.common.attestations import (
    ATTESTATION,
    LONGEST,
    STATEMENT,
    check_attestation,
    check_draft,
    check_statement,
)

from .oracle import AGENT, NOW
from .vouching import (
    ATTESTOR,
    CAUSE,
    DRAFT,
    END,
    ENTRIES,
    EXPOSURE,
    INSTITUTION,
    JUDGE,
    KEYS,
    KIDS,
    SECOND,
    attested,
    found,
    stated,
)


def changed(body, path, value):
    """Return a copy with another value in one place, or without it for None."""
    body = copy.deepcopy(body)
    *parents, last = path.split(".")
    part = body
    for name in parents:
        part = part[name]
    if value is None:
        del part[last]
    else:
        part[last] = value
    return body


def is_signed(signed, kind):
    entry = ENTRIES[signed["key_id"]]
    jwk = {name: entry[name] for name in ("alg", "kty", "crv", "x")}
    return check_over(signed, jwk, kid=signed["key_id"], kind=kind)


class Drafts(unittest.TestCase):
    def test_a_complete_draft_is_one(self):
        check_draft(DRAFT)

    def test_every_member_is_checked(self):
        for path, value in (
            ("draft_version", "v2"),
            ("zone_id", ""),
            ("agent", []),
            ("agent.agent_id", None),
            ("agent.agent_id", 1),
            ("agent.lineage_id", "a\nb"),
            ("agent.name", ""),
            ("agent.purpose", None),
            ("agent.owner", ["x"]),
            ("agent.extra", "x"),
            ("adjudicator", " "),
            ("hop_bound", 0),
            ("hop_bound", 13),
            ("hop_bound", True),
            ("extra", 1),
        ):
            with (
                self.subTest(path=path, value=value),
                self.assertRaisesRegex(
                    DeclarationRefused,
                    f"no draft of an attestation: .*{path.split('.')[-1]}",
                ),
            ):
                check_draft(changed(DRAFT, path, value))


class Attestations(unittest.TestCase):
    def refused(self, text, signed):
        with self.assertRaisesRegex(DeclarationRefused, text):
            check_attestation(signed)

    def test_somebody_stands_behind_an_agent(self):
        signed = attested()
        check_attestation(signed)
        self.assertTrue(is_signed(signed, ATTESTATION))
        del signed["signature"]
        self.assertEqual(
            signed,
            {
                "attestation_version": "ktp-attestation-v1",
                "attestation_id": "attestation-1",
                "zone_id": "zone:test",
                "agent": DRAFT["agent"],
                "adjudicator": JUDGE,
                "person": ATTESTOR,
                "key_id": KIDS[ATTESTOR],
                "institution": INSTITUTION,
                # The person, and behind the person the institution.
                "chain_length": 2,
                "exposure": {**EXPOSURE, "cannot_be_shed": True},
                "start_time": NOW,
                "end_time": END,
            },
        )

    def test_every_member_is_checked(self):
        right = attested()
        for path, value, text in (
            ("attestation_version", "v2", "attestation_version"),
            ("attestation_id", "", "attestation_id"),
            ("attestation_id", "a" * 256, "attestation_id"),
            ("zone_id", None, "zone_id"),
            ("zone_id", 5, "zone_id"),
            ("zone_id", "a\nb", "zone_id"),
            ("agent.agent_id", 5, "agent_id"),
            ("agent.owner", None, "owner"),
            ("agent.extra", 1, "extra"),
            ("adjudicator", None, "adjudicator"),
            ("adjudicator", 5, "adjudicator"),
            ("adjudicator", "", "adjudicator"),
            ("person", None, "person"),
            ("person", "Dana", "person"),
            ("person", "person:", "person"),
            ("person", "person:da na", "person"),
            ("person", "person:da%na", "person"),
            ("person", ["person:dana"], "person"),
            ("key_id", "a b", "key_id"),
            ("institution", "employer", "institution"),
            ("institution.kind", "friend", "institution.kind"),
            ("institution.kind", ["board"], "institution.kind"),
            ("institution.reference", None, "reference"),
            ("institution.reference", "Example Ltd", "institution.reference"),
            ("institution.reference", "https://", "institution.reference"),
            ("institution.reference", 7, "institution.reference"),
            # A person is never the last one in the chain.
            ("institution.reference", "person:kim", "institution.reference"),
            ("institution.reference", "Person:kim", "institution.reference"),
            ("institution.reference", "agent:x", "institution.reference"),
            ("chain_length", 1, "chain_length"),
            ("chain_length", 2.0, "chain_length"),
            ("chain_length", None, "chain_length"),
            ("exposure.class", " ", "exposure.class"),
            ("exposure.unit", None, "unit"),
            ("exposure.unit", "", "exposure.unit"),
            ("exposure.amount", 0, "exposure.amount"),
            ("exposure.amount", -1, "exposure.amount"),
            ("exposure.amount", "25", "exposure.amount"),
            ("exposure.amount", True, "exposure.amount"),
            ("exposure.amount", 2**53, "exposure.amount"),
            ("exposure.capacity", 0, "exposure.capacity"),
            ("exposure.capacity", float("nan"), "exposure.capacity"),
            ("exposure.cannot_be_shed", False, "cannot_be_shed"),
            ("exposure.cannot_be_shed", 1, "cannot_be_shed"),
            ("exposure.cannot_be_shed", None, "cannot_be_shed"),
            ("start_time", "now", "start_time"),
            ("end_time", NOW, "end_time"),
            ("end_time", NOW + LONGEST + 1, "end_time"),
            ("signature", None, "signature"),
            ("signature", 5, "signature"),
            ("extra", 1, "extra"),
        ):
            with self.subTest(path=path, value=value):
                self.refused(f"no attestation: .*{text}", changed(right, path, value))

    def test_it_lasts_a_year_at_most(self):
        self.assertEqual(LONGEST, 366 * 86_400)
        check_attestation(attested(end_time=NOW + LONGEST))
        check_attestation(attested(end_time=NOW + 1))
        for end in (NOW + LONGEST + 1, NOW):
            with (
                self.subTest(end),
                self.assertRaisesRegex(DeclarationRefused, "end_time"),
            ):
                attested(end_time=end)

    def test_a_large_exposure_and_a_part_of_one_count(self):
        for amount in (0.5, 200, 2**53 - 1):
            check_attestation(attested(exposure={**EXPOSURE, "amount": amount}))

    def test_nobody_signs_what_the_zone_would_not_take(self):
        with self.assertRaisesRegex(DeclarationRefused, "hop_bound"):
            attested({**DRAFT, "hop_bound": 1})
        attested({**DRAFT, "hop_bound": 2})
        with self.assertRaisesRegex(DeclarationRefused, "institution.reference"):
            attested(institution={**INSTITUTION, "reference": "Example"})

    def test_nobody_judges_their_own_case(self):
        """KTP-CORE 5.1: neither the attestor nor the agent. Its owner speaks for it."""
        right = attested()
        for judge in (
            *(ATTESTOR, "team-reports", "Team-Reports", "person:DANA"),
            *("\uff50erson:dana", "dana", "Dana", "person:da\u200bna"),
            "team-reports\u200e",
        ):
            with (
                self.subTest(judge),
                self.assertRaisesRegex(DeclarationRefused, "adjudicator: .*own case"),
            ):
                attested({**DRAFT, "adjudicator": judge})
            self.refused("own case", {**right, "adjudicator": judge})

    def test_names_that_somebody_could_take_for_each_other(self):
        for name in (
            *("Review  Board", "review\u00a0board", "Review\u200b Board\u200e"),
            *("person: Review Board", "Person:review board", " Review Board "),
            # Unicode has more that nobody sees, and not all of it is a control.
            *(f"Review Board{chr(each)}" for each in (0xFE0F, 0x34F, 0x3164, 0x115F)),
            *("Review \uffa0Board", "Review\U000e0061 Board"),
        ):
            with self.subTest(name):
                self.assertEqual(alike(name), alike("Review Board"))
        # It can stand between a letter and its accent.
        self.assertEqual(alike("Ren\u00e9"), alike("Rene\u200d\u0301"))
        for name in ("ReviewBoard", "The Review Board", "Revi\u0435w Board"):
            with self.subTest(name):
                self.assertNotEqual(alike(name), alike("Review Board"))


class Statements(unittest.TestCase):
    def setUp(self):
        self.attestation = attested()
        self.claim = stated(self.attestation, "withdraw-for-cause")

    def refused(self, text, signed, claim=None):
        with self.assertRaisesRegex(DeclarationRefused, text):
            check_statement(signed, self.attestation, claim)

    def test_what_every_statement_says(self):
        about = {
            "statement_version": "ktp-attestation-statement-v1",
            "zone_id": "zone:test",
            "agent_id": AGENT,
            "attestation_id": "attestation-1",
            "attestation_digest": digest(self.attestation),
        }
        reason = "The board heard both sides"
        for signed, claim, more in (
            (
                self.claim,
                None,
                {
                    "kind": "withdraw-for-cause",
                    "person": ATTESTOR,
                    "signed_at": NOW + 10,
                    **CAUSE,
                },
            ),
            (
                stated(self.attestation, "withdraw-without-cause"),
                None,
                {
                    "kind": "withdraw-without-cause",
                    "person": ATTESTOR,
                    "signed_at": NOW + 10,
                },
            ),
            (
                found(self.attestation, "rejected", self.claim),
                self.claim,
                {
                    "kind": "finding",
                    "person": JUDGE,
                    "signed_at": NOW + 20,
                    "claim_digest": digest(self.claim),
                    "finding": "rejected",
                    "reason": reason,
                },
            ),
            (
                found(self.attestation, "misattestation"),
                None,
                {
                    "kind": "finding",
                    "person": JUDGE,
                    "signed_at": NOW + 20,
                    "claim_digest": digest(self.attestation),
                    "finding": "misattestation",
                    "reason": reason,
                },
            ),
        ):
            with self.subTest(more):
                check_statement(signed, self.attestation, claim)
                self.assertTrue(is_signed(signed, STATEMENT))
                body = {name: signed[name] for name in signed if name != "signature"}
                key = KIDS[signed["person"]]
                self.assertEqual(body, {**about, "key_id": key, **more})

    def test_every_finding_can_answer_a_withdrawal_for_cause(self):
        for finding in ("sustained", "rejected", "misattestation"):
            signed = found(self.attestation, finding, self.claim)
            check_statement(signed, self.attestation, self.claim)

    def test_without_a_cause_only_a_false_attestation_can_be_found(self):
        for finding in ("sustained", "rejected"):
            with (
                self.subTest(finding),
                self.assertRaisesRegex(DeclarationRefused, "for cause"),
            ):
                found(self.attestation, finding)
        ended = stated(self.attestation, "withdraw-without-cause")
        with self.assertRaisesRegex(DeclarationRefused, "for cause"):
            found(self.attestation, "sustained", ended)

    def test_only_who_gave_it_can_withdraw_it(self):
        for kind in ("withdraw-for-cause", "withdraw-without-cause"):
            for person in (SECOND, JUDGE):
                with (
                    self.subTest(kind=kind, person=person),
                    self.assertRaisesRegex(
                        DeclarationRefused, f"{person}: .*{ATTESTOR}"
                    ),
                ):
                    stated(self.attestation, kind, person)

    def test_only_the_judge_whom_it_names_decides(self):
        for person in (ATTESTOR, "team-reports", SECOND):
            with (
                self.subTest(person),
                self.assertRaisesRegex(
                    DeclarationRefused, f"{person}: only {JUDGE} can"
                ),
            ):
                stated(
                    self.attestation,
                    "finding",
                    person,
                    key=KEYS[JUDGE],
                    kid="key-1",
                    claim=self.claim,
                    finding="sustained",
                    reason="x",
                )

    def test_who_judges_has_a_name(self):
        judged = found(self.attestation, "sustained", self.claim)
        for name in (5, "", "a\nb"):
            with self.subTest(name):
                self.refused("person", {**judged, "person": name}, self.claim)

    def test_a_statement_is_about_no_other_attestation(self):
        other = attested(name="attestation-2")
        with self.assertRaisesRegex(DeclarationRefused, "another attestation"):
            check_statement(self.claim, other)
        for name in ("zone_id", "agent_id", "attestation_id", "attestation_digest"):
            with self.subTest(name):
                self.refused("another attestation", {**self.claim, name: "x"})
        # The same words, signed once more, are another attestation.
        again = attested(at=NOW + 1)
        with self.assertRaisesRegex(DeclarationRefused, "another attestation"):
            check_statement(self.claim, again)

    def test_a_finding_answers_one_withdrawal(self):
        signed = found(self.attestation, "sustained", self.claim)
        later = stated(self.attestation, "withdraw-for-cause", at=NOW + 11)
        self.refused("another withdrawal", signed, later)
        self.refused("another withdrawal", signed)
        direct = found(self.attestation, "misattestation")
        self.refused("another withdrawal", direct, self.claim)

    def test_every_member_is_checked(self):
        ended = stated(self.attestation, "withdraw-without-cause")
        judged = found(self.attestation, "sustained", self.claim)
        for signed, name, value, text in (
            (ended, "kind", "forgive", "kind"),
            (ended, "kind", ["finding"], "kind"),
            (ended, "kind", "withdraw-for-cause", "missing"),
            (ended, "statement_version", "v2", "statement_version"),
            (ended, "extra", 1, "extra"),
            (ended, "signature", None, "signature"),
            (ended, "person", 5, "person"),
            (ended, "key_id", "a b", "key_id"),
            (ended, "signed_at", "now", "signed_at"),
            (ended, "signed_at", NOW - 1, "signed_at"),
            (ended, "signed_at", END, "signed_at"),
            (self.claim, "reason", " ", "reason"),
            (self.claim, "reason", None, "reason"),
            (self.claim, "happened_at", NOW + 11, "happened_at"),
            (self.claim, "happened_at", -1, "happened_at"),
            (self.claim, "happened_at", "yesterday", "happened_at"),
            (judged, "finding", "forgiven", "finding"),
            (judged, "finding", ["sustained"], "finding"),
            (judged, "claim_digest", "sha256:1", "another withdrawal"),
            (judged, "claim_digest", None, "claim_digest"),
            (judged, "reason", "two\nlines", "reason"),
            # Before the withdrawal that it answers.
            (judged, "signed_at", NOW + 9, "signed_at"),
        ):
            body = {**signed, name: value}
            if value is None:
                del body[name]
            with self.subTest(name=name, value=value):
                claim = self.claim if signed is judged else None
                self.refused(text, body, claim)

    def test_the_first_and_the_last_second_count(self):
        for at in (NOW, END - 1):
            signed = stated(self.attestation, "withdraw-without-cause", at=at)
            check_statement(signed, self.attestation)
        found(self.attestation, "sustained", self.claim, at=NOW + 10)
        stated(self.attestation, "withdraw-for-cause", happened_at=0)
        for at in (NOW - 1, END):
            with (
                self.subTest(at),
                self.assertRaisesRegex(DeclarationRefused, "signed_at"),
            ):
                stated(self.attestation, "withdraw-without-cause", at=at)

    def test_a_signature_for_something_else_is_none_here(self):
        body = {name: self.claim[name] for name in self.claim if name != "signature"}
        sign, kid = KEYS[ATTESTOR].sign, KIDS[ATTESTOR]
        for kind in ("other", ATTESTATION):
            other = sign_over(body, algorithm="EdDSA", kid=kid, kind=kind, sign=sign)
            self.assertFalse(is_signed(other, STATEMENT))


if __name__ == "__main__":
    unittest.main()
