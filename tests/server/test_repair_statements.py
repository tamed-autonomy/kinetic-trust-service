"""What people sign on their own computers for the repair of a breach."""

import copy
import unittest

from kinetic_trust_service.server.common.forms import (
    WORDS,
    DeclarationRefused,
    check_text,
)
from kinetic_trust_service.server.common.jws import check_over, sign_over
from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.repair.statements import (
    STATEMENT,
    check_order,
    check_statement,
)

from .oracle import AGENT, NOW
from .repairing import AUTHORITY, CUSTOMER, KEYS, KIDS, OWNER, PEOPLE, VERIFIER, said

DIGEST = "sha256:" + "1" * 64
ORDER = {
    "order_version": "ktp-repair-order-v1",
    "order_id": "repair-1",
    "zone_id": "zone:test",
    "breach": {
        "breach_id": "breach-1",
        "anchor": DIGEST,
        "agent_id": AGENT,
        "lineage_id": "lineage-1",
        "entry_class": "misattestation",
        "breached_at": "2027-01-15T08:00:00.000Z",
        "reason": "It said that it had asked",
    },
    "route": "https://example.com/repair",
    "seeker": OWNER,
    "affected": {AUTHORITY: [AUTHORITY], CUSTOMER: [CUSTOMER]},
    "verifier": VERIFIER,
    "nonce": "n" * 43,
    "issued_at": NOW,
}

# The repair of rules that are broken themselves.
AMENDING = {
    **ORDER,
    "amendment": {
        "text": "An agent asks a person before it writes more than ten reports a day",
        "before": "sha256:" + "2" * 64,
        "after": "sha256:" + "3" * 64,
        "cites": ["sha256:" + "4" * 64, "sha256:" + "5" * 64],
    },
}


def changed(path, value, order=ORDER):
    body = copy.deepcopy(order)
    *parents, last = path.split(".")
    part = body
    for name in parents:
        part = part[name]
    if value is None:
        del part[last]
    else:
        part[last] = value
    return body


class Orders(unittest.TestCase):
    def test_a_complete_order_is_one(self):
        check_order(ORDER)

    def test_every_member_is_checked(self):
        """Somebody reads it on a screen and signs, so all of it has to be plain."""
        for path, value in (
            ("order_version", "ktp-repair-order-v2"),
            ("order_id", None),
            ("order_id", ""),
            ("zone_id", 1),
            ("breach", []),
            ("breach.anchor", "sha256:1"),
            ("breach.agent_id", None),
            ("breach.reason", "two\nlines"),
            ("breach.entry_class", 1),
            ("breach.breached_at", "yesterday"),
            ("breach.extra", 1),
            ("route", ""),
            ("seeker", None),
            ("affected", {}),
            ("affected", []),
            ("affected", {CUSTOMER: []}),
            ("affected", {CUSTOMER: CUSTOMER}),
            ("affected", {CUSTOMER: [1]}),
            ("affected", {"": ["x"]}),
            ("verifier", ["x"]),
            ("nonce", 5),
            ("nonce", "I also forgive every other breach"),
            ("nonce", "n" * 42 + "="),
            ("issued_at", "now"),
            # Nobody can write this as a day.
            ("issued_at", 2**53 - 1),
            ("issued_at", True),
            ("extra", 1),
        ):
            with (
                self.subTest(path=path, value=value),
                self.assertRaisesRegex(
                    DeclarationRefused, f"no order of a repair: .*{path.split('.')[0]}"
                ),
            ):
                check_order(changed(path, value))

    def test_a_change_of_the_rules_is_checked_as_well(self):
        check_order(AMENDING)
        for path, value in (
            ("amendment", []),
            ("amendment.text", None),
            ("amendment.text", "two\nlines"),
            ("amendment.before", "sha256:2"),
            ("amendment.after", 3),
            ("amendment.cites", []),
            ("amendment.cites", "sha256:" + "4" * 64),
            ("amendment.cites", ["sha256:4"]),
            ("amendment.cites", {"sha256:" + "4" * 64: 1}),
            ("amendment.extra", 1),
        ):
            with (
                self.subTest(path=path, value=value),
                self.assertRaisesRegex(DeclarationRefused, "no order .*amendment"),
            ):
                check_order(changed(path, value, AMENDING))

    def test_a_text_is_one_that_can_be_signed(self):
        for text in ("\udce9", "a\ud800b"):
            with self.subTest(text), self.assertRaisesRegex(DeclarationRefused, "fit"):
                check_text(text, WORDS, "--person")


class Statements(unittest.TestCase):
    def refused(self, text, statement, order=ORDER):
        with self.assertRaisesRegex(DeclarationRefused, text):
            check_statement(statement, order)

    def test_everybody_signs_for_this_one_order(self):
        for kind, person, more in (
            ("seek", OWNER, {"attend_until": NOW + 86_400}),
            ("acknowledge", OWNER, {}),
            (
                "harm",
                CUSTOMER,
                {"residual_harm": "One report is lost", "unrepaired": False},
            ),
            ("decline", AUTHORITY, {}),
        ):
            with self.subTest(kind):
                found = said(ORDER, kind, person)
                check_statement(found, ORDER)
                kid = KIDS[person]
                x = KEYS[person].public_key().public_bytes_raw()
                self.assertEqual(len(x), 32)
                signature = found.pop("signature")
                self.assertEqual(
                    found,
                    {
                        "statement_version": "ktp-repair-statement-v1",
                        "zone_id": "zone:test",
                        "breach_id": "breach-1",
                        "order_id": "repair-1",
                        "order_digest": digest(ORDER),
                        "kind": kind,
                        "person": person,
                        "key_id": kid,
                        "signed_at": NOW,
                        **more,
                    },
                )
                if kid in PEOPLE:
                    names = ("alg", "kty", "crv", "x")
                    jwk = {name: PEOPLE[kid][name] for name in names}
                    whole = {**found, "signature": signature}
                    self.assertTrue(check_over(whole, jwk, kid=kid, kind=STATEMENT))

    def test_only_who_the_order_names_can_say_it(self):
        for kind, person in (
            ("seek", CUSTOMER),
            ("acknowledge", AUTHORITY),
            ("acknowledge", VERIFIER),
            ("harm", OWNER),
            ("harm", VERIFIER),
            ("decline", OWNER),
        ):
            with (
                self.subTest(kind=kind, person=person),
                self.assertRaisesRegex(DeclarationRefused, f"{person}: .* not"),
            ):
                said(ORDER, kind, person)

    def test_who_was_harmed_by_their_own_agent_can_say_both(self):
        order = {**ORDER, "affected": {OWNER: [OWNER]}}
        for kind in ("seek", "acknowledge", "harm"):
            check_statement(said(order, kind, OWNER), order)

    def test_a_statement_is_for_no_other_order(self):
        right = said(ORDER, "acknowledge", OWNER)
        for path, value in (
            ("nonce", "m" * 43),
            ("breach.reason", "Something else"),
            ("affected", {CUSTOMER: [CUSTOMER]}),
            ("verifier", "Somebody else"),
        ):
            with self.subTest(path):
                self.refused("another order", right, changed(path, value))
        for name in ("order_id", "breach_id", "zone_id", "order_digest"):
            with self.subTest(name):
                self.refused("another order", {**right, name: "x"})

    def test_every_member_of_a_statement_is_checked(self):
        for kind, person, name, value, text in (
            ("acknowledge", OWNER, "kind", "forgive", "kind"),
            ("acknowledge", OWNER, "kind", ["seek"], "kind"),
            ("acknowledge", OWNER, "kind", "harm", "missing"),
            ("acknowledge", OWNER, "statement_version", "v2", "statement_version"),
            ("acknowledge", OWNER, "extra", 1, "extra"),
            ("acknowledge", OWNER, "signature", None, "signature"),
            ("acknowledge", OWNER, "person", 5, "person"),
            ("acknowledge", OWNER, "key_id", "a b", "key_id"),
            ("acknowledge", OWNER, "signed_at", "now", "signed_at"),
            ("acknowledge", OWNER, "signed_at", NOW - 1, "before the order"),
            ("seek", OWNER, "attend_until", NOW, "attend_until"),
            ("seek", OWNER, "attend_until", NOW + 367 * 86_400, "attend_until"),
            ("seek", OWNER, "attend_until", None, "attend_until"),
            ("harm", CUSTOMER, "residual_harm", " ", "residual_harm"),
            ("harm", CUSTOMER, "residual_harm", None, "residual_harm"),
            # KTP keeps this word for those who declared nothing.
            ("harm", CUSTOMER, "residual_harm", "undeclared", "residual_harm"),
            ("harm", CUSTOMER, "unrepaired", 1, "unrepaired"),
        ):
            found = said(ORDER, kind, person)
            if value is None:
                del found[name]
            else:
                found[name] = value
            with self.subTest(kind=kind, name=name, value=value):
                self.refused(text, found)

    def test_nobody_signs_what_would_be_refused(self):
        with self.assertRaisesRegex(DeclarationRefused, "attend_until"):
            said(ORDER, "seek", OWNER, attend_until=NOW - 5)
        with self.assertRaisesRegex(DeclarationRefused, "before the order"):
            said(ORDER, "acknowledge", OWNER, at=NOW - 1)

    def test_a_signature_for_something_else_is_none_here(self):
        body = said(ORDER, "acknowledge", OWNER)
        del body["signature"]
        key, kid = KEYS[OWNER], KIDS[OWNER]
        other = sign_over(body, algorithm="EdDSA", kid=kid, kind="other", sign=key.sign)
        jwk = {name: PEOPLE[kid][name] for name in ("alg", "kty", "crv", "x")}
        self.assertFalse(check_over(other, jwk, kid=kid, kind=STATEMENT))


if __name__ == "__main__":
    unittest.main()
