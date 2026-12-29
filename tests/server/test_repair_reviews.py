"""What the verifier of a repair gets, and signs."""

import copy
import unittest

from kinetic_trust_service.server.common.forms import DeclarationRefused
from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.repair.review import (
    check_review,
    make_review,
    silent_in,
)
from kinetic_trust_service.server.repair.statements import RELATIONS, check_statement

from .oracle import NOW, OTHER
from .repairing import (
    AUTHORITY,
    CUSTOMER,
    KEYS,
    OWNER,
    PEOPLE,
    VERIFIER,
    entries,
    said,
    verified,
)
from .test_repair_statements import DIGEST, ORDER
from .zone import person_key

SEEK = said(ORDER, "seek", OWNER)
CAME = said(ORDER, "acknowledge", OWNER, at=NOW + 1)
HARM = said(ORDER, "harm", CUSTOMER, at=NOW + 2)
AWAY = said(ORDER, "decline", AUTHORITY, at=NOW + 3)
REVIEW = make_review(ORDER, entries(SEEK, CAME, HARM, AWAY))


class Reviews(unittest.TestCase):
    def refused(self, review, text):
        with self.assertRaisesRegex(DeclarationRefused, text):
            check_review(review)

    def test_a_review_has_the_order_and_all_that_was_signed(self):
        check_review(REVIEW)
        self.assertEqual(REVIEW["order"], ORDER)
        first = REVIEW["statements"][0]
        self.assertEqual(first["signed"], SEEK)
        self.assertEqual(
            first["key"],
            {
                "alg": "EdDSA",
                "crv": "Ed25519",
                "kty": "OKP",
                "x": PEOPLE["key-1"]["x"],
            },
        )
        self.assertIs(first["entered_for_this_breach"], False)
        customer = REVIEW["statements"][2]
        self.assertEqual(customer["signed"], HARM)
        self.assertIs(customer["entered_for_this_breach"], True)

    def test_the_same_statements_make_the_same_review(self):
        """Its digest shows later that nobody has said anything else since."""
        for more in ((AWAY, HARM, CAME, SEEK), (HARM, SEEK, AWAY, CAME)):
            again = make_review(ORDER, entries(*more))
            self.assertEqual(digest(again), digest(REVIEW))
        without = make_review(ORDER, entries(SEEK, CAME, HARM))
        self.assertNotEqual(digest(without), digest(REVIEW))

    def test_who_said_nothing_about_the_harm_is_named(self):
        self.assertEqual(silent_in(REVIEW), [AUTHORITY])
        without = make_review(ORDER, entries(SEEK, CAME))
        self.assertEqual(silent_in(without), [AUTHORITY, CUSTOMER])
        both = said(ORDER, "harm", AUTHORITY, at=NOW + 3)
        self.assertEqual(
            silent_in(make_review(ORDER, entries(SEEK, CAME, HARM, both))), []
        )

    def test_every_signature_is_checked_again(self):
        """The verifier does not have to believe the operator."""
        for number in range(len(REVIEW["statements"])):
            review = copy.deepcopy(REVIEW)
            review["statements"][number]["signed"]["signed_at"] += 1
            with self.subTest(number=number):
                self.refused(review, "signature")
        review = copy.deepcopy(REVIEW)
        review["statements"][0]["key"]["x"] = PEOPLE["key-2"]["x"]
        self.refused(review, "signature")

    def test_nothing_that_the_repair_needs_is_missing(self):
        for missing, text in ((SEEK, "asked for"), (CAME, "acknowledged")):
            rest = [each for each in (SEEK, CAME, HARM, AWAY) if each is not missing]
            with self.subTest(text):
                self.refused(make_review(ORDER, entries(*rest)), text)

    def test_every_member_is_checked(self):
        order = {**ORDER, "nonce": "m" * 43}
        for name, change, text in (
            ("another version", {"review_version": "x"}, "review_version"),
            ("no order", {"order": {}}, "no order"),
            ("another order", {"order": order}, "another order"),
            ("more", {"extra": 1}, "extra"),
            ("no list", {"statements": {}}, "statements"),
            ("no object", {"statements": [1]}, "statement"),
            ("twice", {"statements": [*REVIEW["statements"]] * 2}, "twice"),
        ):
            with self.subTest(name):
                self.refused({**REVIEW, **change}, text)
        for member, value, text in (
            ("signed", [], "signed"),
            ("key", {}, "key"),
            ("entered_for_this_breach", 1, "entered_for_this_breach"),
            ("extra", 1, "extra"),
        ):
            review = copy.deepcopy(REVIEW)
            review["statements"][0][member] = value
            with self.subTest(member):
                self.refused(review, text)
        for member, value in (
            ("x", "A" * 42 + "B"),
            ("x", "short"),
            ("x", 1),
            ("alg", "ES256"),
            ("kty", "EC"),
        ):
            review = copy.deepcopy(REVIEW)
            review["statements"][0]["key"][member] = value
            with self.subTest(member, value=value):
                self.refused(review, "key")

    def test_a_verification_is_no_statement_of_a_review(self):
        checked = verified(REVIEW, at=NOW + 4)
        self.refused(make_review(ORDER, entries(SEEK, CAME, checked)), "verify")


class Verifying(unittest.TestCase):
    def test_a_verifier_signs_what_ktp_asks_for(self):
        """KTP-CONFORMANCE names the relationships that a verifier must not have."""
        signed = verified(REVIEW, at=NOW + 4, route_followed=True)
        check_statement(signed, ORDER)
        self.assertEqual(signed["review_digest"], digest(REVIEW))
        self.assertEqual(signed["independent_of"], [OWNER, CUSTOMER, AUTHORITY])
        self.assertEqual(signed["has_none_of"], list(RELATIONS))
        self.assertEqual(len(set(RELATIONS)), 9)
        self.assertIs(signed["route_followed"], True)

    def test_another_order_of_the_names_changes_nothing(self):
        backwards = dict(reversed(ORDER["affected"].items()))
        order = {**ORDER, "affected": {**backwards, OWNER: [OWNER]}}
        signed = verified({**REVIEW, "order": order})
        self.assertEqual(signed["independent_of"], [OWNER, CUSTOMER, AUTHORITY])

    def test_only_the_verifier_of_the_order_can_verify(self):
        for person in (OWNER, CUSTOMER):
            with (
                self.subTest(person),
                self.assertRaisesRegex(DeclarationRefused, VERIFIER),
            ):
                verified(REVIEW, person=person)
        other = person_key("Somebody else", 7)[0]
        with self.assertRaises(DeclarationRefused):
            verified(REVIEW, person="Somebody else", key=other, kid="key-7")

    def test_a_verifier_cannot_leave_out_anybody_or_anything(self):
        for member, value in (
            ("independent_of", [OWNER, CUSTOMER]),
            ("independent_of", [OWNER, CUSTOMER, AUTHORITY, OTHER]),
            ("independent_of", OWNER),
            ("has_none_of", list(RELATIONS)[1:]),
            ("has_none_of", None),
            ("review_digest", "sha256:1"),
            ("review_digest", None),
            ("route_followed", "yes"),
            ("route_followed", None),
        ):
            with (
                self.subTest(member, value=value),
                self.assertRaisesRegex(DeclarationRefused, member),
            ):
                verified(REVIEW, key=KEYS[VERIFIER], **{member: value})
        self.assertEqual(
            verified(REVIEW, review_digest=DIGEST)["review_digest"], DIGEST
        )


if __name__ == "__main__":
    unittest.main()
