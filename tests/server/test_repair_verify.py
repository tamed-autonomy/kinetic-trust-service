"""``ktp-repair verify``: what somebody sees and signs who verifies a repair."""

import time
from unittest.mock import patch

from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.repair.review import make_review

from .oracle import OTHER
from .repairing import (
    AUTHORITY,
    CUSTOMER,
    CUSTOMER_ENTRY,
    KEYS,
    KIDS,
    OWNER,
    PEOPLE,
    VERIFIER,
    entries,
    said,
)
from .test_repair_command import RepairCase

FOLLOWED = "--route-followed"


class Verifying(RepairCase):
    def setUp(self):
        super().setUp()
        self.make_review()

    def make_review(self, *answers, affected=None):
        """Write what the operator sends to the verifier."""
        if affected is not None:
            self.order = {**self.order, "affected": affected}
        self.at = int(time.time()) - 4
        signed = [
            said(self.order, "seek", OWNER, at=self.at, attend_until=self.at + 9),
            said(self.order, "acknowledge", OWNER, at=self.at + 1),
            *(
                said(self.order, kind, person, at=self.at + 2, **more)
                for kind, person, more in (
                    answers or (("harm", CUSTOMER, {}), ("harm", AUTHORITY, {}))
                )
            ),
        ]
        self.review = make_review(self.order, entries(*signed))
        self.write(self.review)

    def test_a_verifier_signs_the_whole_review(self):
        self.sign("verify", VERIFIER)
        signed = self.signed()
        self.assertEqual(signed["review_digest"], digest(self.review))
        self.assertIs(signed["route_followed"], False)

    def test_a_verifier_sees_everything_before_the_passphrase(self):
        harm = {"residual_harm": "Two reports are lost", "unrepaired": True}
        self.make_review(("harm", CUSTOMER, harm), ("harm", AUTHORITY, {}))
        self.make_key(VERIFIER)
        printed = self.sign("verify", VERIFIER, answers=("wrong",), check="passphrase")
        for text in (
            self.order["nonce"],
            f"  {OWNER} asked for this repair",
            f"  {OWNER} took part, and acknowledged the breach",
            f"  {CUSTOMER} says that this harm remains: Two reports are lost",
            "It is not repaired",
            f"  {AUTHORITY} says that this harm remains: One report is lost",
            f"    signed with: {PEOPLE['key-1']['x']}\n",
            f"    signed with: {CUSTOMER_ENTRY['x']}, which the operator entered for "
            "this breach",
            f"independent of: {OWNER}, {CUSTOMER}, {AUTHORITY}",
            "shared founders",
            "employment",
            "substantial prior collaboration",
        ):
            with self.subTest(text):
                self.assertIn(text, printed)

    def test_a_repair_without_somebody_needs_the_route(self):
        """KTP-REPAIR: then the verifier confirms that it was followed."""
        declined = (("harm", AUTHORITY, {}), ("decline", CUSTOMER, {}))
        for text, answers, silent in (
            ("does not take part", declined, CUSTOMER),
            ("has not said anything", (("harm", CUSTOMER, {}),), AUTHORITY),
        ):
            with self.subTest(text):
                self.make_review(*answers)
                printed = self.sign("verify", VERIFIER, check=FOLLOWED, answers=())
                self.assertIn(silent, printed)
                self.assertIn(self.order["route"], printed)
                self.assertFalse(self.out.exists())
                printed = self.sign("verify", VERIFIER, FOLLOWED)
                self.assertIn(f"  {silent} {text}", printed)
                self.assertIn("You confirm that the route was followed", printed)
                self.assertNotIn("another breach", printed)
                self.assertIs(self.signed()["route_followed"], True)
                self.out.unlink()

    def test_a_verifier_learns_what_the_route_means_for_an_agent(self):
        self.make_review(
            ("harm", AUTHORITY, {}),
            affected={AUTHORITY: [AUTHORITY], "team-others": [OTHER]},
        )
        printed = self.sign("verify", VERIFIER, FOLLOWED)
        self.assertIn(f"team-others answers for {OTHER}", printed)
        self.assertIn("another breach", printed)

    def test_a_long_review_is_signed_too(self):
        many = {f"person {number}": [f"person {number}"] for number in range(80)}
        harm = {"residual_harm": "\U0001f9ea" * 1000}
        with patch.dict(KEYS, dict.fromkeys(many, KEYS[CUSTOMER])):
            with patch.dict(KIDS, dict.fromkeys(many, KIDS[CUSTOMER])):
                self.make_review(
                    *(("harm", person, harm) for person in many), affected=many
                )
        self.assertGreater(self.file.stat().st_size, 2**20)
        self.sign("verify", VERIFIER)
        self.assertEqual(self.signed()["review_digest"], digest(self.review))

    def test_a_changed_review_is_not_signed(self):
        self.review["statements"][1]["signed"]["signed_at"] += 1
        self.write(self.review)
        self.sign("verify", VERIFIER, check="signature", answers=())
        self.write(self.order)
        self.sign("verify", VERIFIER, check="this is no review", answers=())

    def test_only_the_verifier_can_verify(self):
        self.sign("verify", OWNER, check="not who verifies")
        self.assertFalse(self.out.exists())
