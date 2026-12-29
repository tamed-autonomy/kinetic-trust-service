"""Orders for the repair of a breach, and what the people in it said."""

import json
import unittest

from kinetic_trust_service.server.common.people import read_people
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.rules import digest

from .oracle import AGENT, NOW, OPERATOR, OTHER
from .repairing import (
    AUTHORITY,
    CUSTOMER,
    CUSTOMER_ENTRY,
    KEYS,
    KIDS,
    OWNER,
    PEOPLE,
    VERIFIER,
    said,
)
from .test_oracle_breaches import AWAY, DAY, ENTRY, BreachCase
from .zone import person_key

HASH = "sha256:" + "a" * 64
YEAR_2026 = {"not_before": "2026-01-01T00:00:00Z", "not_after": "2026-12-31T00:00:00Z"}


class RepairCase(BreachCase):
    def setUp(self):
        super().setUp()
        self.people = read_people(PEOPLE)
        self.open()
        self.repairs = self.knowledge.repairs
        self.breach = self.enter(affected=[AUTHORITY, CUSTOMER])

    def open(self, rules=None):
        super().open(rules)
        self.repairs = self.knowledge.repairs

    def confirm(self, record_hash=HASH):
        """Let the recorder confirm every record that waits."""
        with self.store.write() as db:
            for record in self.records():
                self.knowledge.breaches.confirmed(db, record["record_id"], record_hash)

    def order(self, *, breach=None, verifier=VERIFIER, confirmed=True):
        if confirmed:
            self.confirm()
        body = {"breach_id": breach or self.breach, "verifier": verifier}
        return self.repairs.order(body, by=OPERATOR)

    def add_key(self, entry=CUSTOMER_ENTRY, *, kid=KIDS[CUSTOMER], breach=None):
        body = {"breach_id": breach or self.breach, "key": {kid: entry}}
        self.repairs.add_key(body, by=OPERATOR)

    def say(self, order, kind, person, **more):
        """Hand in what somebody signs now."""
        at = more.pop("at", self.now // 1000)
        signed = said(order, kind, person, at=at, **more)
        self.repairs.enter(signed, by=OPERATOR)
        return signed

    def state(self, breach=None):
        return self.listed(breach)["repair"]

    def listed(self, breach=None):
        name = breach or self.breach
        (found,) = (b for b in self.repairs.listed() if b["breach_id"] == name)
        return found


class FromBefore(BreachCase):
    """A database with a breach from before there were repairs."""

    UPGRADES = BreachCase.UPGRADES[:-1]

    def test_an_older_breach_stays_open_and_can_only_be_entered_again(self):
        details = {
            "terminator": OWNER,
            "affected": [OTHER, CUSTOMER],
            "reason": "It said that it had asked",
        }
        with self.store.write() as db:
            db.execute(
                """INSERT INTO breaches (breach_id, anchor, agent_id, lineage_id,
                       entry_class, breached_at, entered_at, standing, body)
                   VALUES ('breach-1', ?, ?, 'lineage-1', ?, ?, ?, 40.0, ?)""",
                (HASH, AGENT, ENTRY, self.now, self.now, json.dumps(details)),
            )
        self.UPGRADES = BreachCase.UPGRADES
        self.open()
        (found,) = self.knowledge.repairs.listed()
        self.assertEqual(found["parties"], {OTHER: [OTHER], CUSTOMER: [CUSTOMER]})
        self.assertIsNone(found["anchor"])
        self.assertFalse(self.repair().reentry_eligible)
        body = {"breach_id": "breach-1", "verifier": VERIFIER}
        order = self.knowledge.repairs.order
        self.refused(409, "Flight Recorder", order, body, by=OPERATOR)


class Ordering(RepairCase):
    def test_an_order_says_everything_that_people_sign_for(self):
        order = self.order()
        self.assertRegex(order.pop("order_id"), r"\Arepair-[0-9a-f-]{36}\Z")
        self.assertRegex(order.pop("nonce"), r"\A[A-Za-z0-9_-]{43}\Z")
        self.assertEqual(
            order,
            {
                "order_version": "ktp-repair-order-v1",
                "zone_id": "zone:test",
                "breach": {
                    "breach_id": self.breach,
                    # KTP-REPAIR: the hash of the record of the breach.
                    "anchor": HASH,
                    "agent_id": AGENT,
                    "lineage_id": "lineage-1",
                    "entry_class": ENTRY,
                    "breached_at": write_time(self.now),
                    "reason": "It wrote another report than it had asked for",
                },
                "route": "https://example.com/repair",
                "seeker": OWNER,
                "affected": {AUTHORITY: [AUTHORITY], CUSTOMER: [CUSTOMER]},
                "verifier": VERIFIER,
                "issued_at": NOW,
            },
        )

    def test_an_order_is_recorded(self):
        order = self.order()
        record = self.records()[-1]
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(
            record["content"],
            {
                "event": "repair_ordered",
                "by": OPERATOR,
                "order": order,
                "absence": None,
            },
        )

    def test_a_breach_needs_its_place_in_the_chain_first(self):
        self.refused(409, "Flight Recorder", self.order, confirmed=False)
        self.order()

    def test_the_owner_of_an_agent_that_was_harmed_takes_part_for_it(self):
        """KTP-REPAIR: the terminator of its lineage attends in its place."""
        breach = self.enter(affected=[OTHER, "team-others", CUSTOMER])
        order = self.order(breach=breach)
        self.assertEqual(
            order["affected"],
            {"team-others": [OTHER, "team-others"], CUSTOMER: [CUSTOMER]},
        )

    def test_the_verifier_is_none_of_the_parties(self):
        # A key alone is not enough.
        entries = {**PEOPLE, "key-8": person_key("Somebody", 8)[1]}
        self.people = read_people(entries)
        self.open()
        self.confirm()
        for verifier in ("Nobody", "Somebody"):
            with self.subTest(verifier):
                self.refused(
                    400,
                    f"no key of {verifier} counts",
                    self.order,
                    verifier=verifier,
                    confirmed=False,
                )
        entries = {kid: {**entry, "verifies": True} for kid, entry in PEOPLE.items()}
        self.people = read_people(entries)
        self.open()
        for verifier in (OWNER, AUTHORITY):
            with self.subTest(verifier):
                self.refused(
                    400,
                    f"{verifier} takes part",
                    self.order,
                    verifier=verifier,
                    confirmed=False,
                )

    def test_every_key_has_to_count_now(self):
        for person, text in (
            (OWNER, "no key of team-reports counts"),
            (VERIFIER, "no key of Verifier Ltd counts"),
        ):
            with self.subTest(person):
                kid = KIDS[person]
                self.people = read_people({**PEOPLE, kid: {**PEOPLE[kid], **YEAR_2026}})
                self.open()
                self.confirm()
                self.refused(400, text, self.order, confirmed=False)

    def test_only_a_known_breach_is_repaired(self):
        self.confirm()
        self.refused(
            404, "no such breach", self.order, breach="breach-1", confirmed=False
        )
        for body, status, text in (
            ({}, 400, "is missing"),
            ({"breach_id": self.breach}, 400, "verifier is missing"),
            ({"breach_id": 5, "verifier": VERIFIER}, 404, "no such breach"),
            ({"breach_id": self.breach, "verifier": ""}, 400, "verifier"),
        ):
            with self.subTest(body):
                self.refused(status, text, self.repairs.order, body, by=OPERATOR)

    def test_a_new_order_ends_the_one_before(self):
        first = self.order()
        self.say(first, "seek", OWNER)
        second = self.order()
        self.assertNotEqual(first["nonce"], second["nonce"])
        self.assertIsNone(self.state()["seek"])
        self.refused(409, "no open order", self.say, first, "acknowledge", OWNER)

    def test_who_asked_and_did_not_come_owes_another_breach(self):
        """KTP-REPAIR, Seeking Is an Act. A new order would let everybody forget it."""
        order = self.order()
        self.say(order, "seek", OWNER, attend_until=NOW + 100)
        self.now += 100_000
        self.assertFalse(self.state()["absent"])
        self.order()
        order = self.order()
        self.say(order, "seek", OWNER, attend_until=NOW + 200)
        self.now += 101_000
        self.assertTrue(self.state()["absent"])
        self.refused(409, AWAY, self.order, confirmed=False)
        # Another one of these, from before, is not it.
        self.enter(entry_class=AWAY, late=10_000)
        self.refused(409, AWAY, self.order, confirmed=False)
        self.enter(OTHER, entry_class=AWAY)
        self.enter()
        self.refused(409, AWAY, self.order, confirmed=False)
        self.enter(entry_class=AWAY)
        self.order()

    def test_one_breach_is_not_enough_for_two_times_away(self):
        other = self.enter(affected=[CUSTOMER])
        for breach in (self.breach, other):
            order = self.order(breach=breach)
            self.say(order, "seek", OWNER, attend_until=NOW + 100)
        self.now += 101_000
        self.enter(entry_class=AWAY)
        self.order()
        self.refused(409, AWAY, self.order, breach=other, confirmed=False)
        self.enter(entry_class=AWAY)
        self.order(breach=other)

    def test_the_new_order_is_recorded_with_the_breach_of_being_away(self):
        order = self.order()
        self.say(order, "seek", OWNER, attend_until=NOW + 100)
        self.now += 101_000
        away = self.enter(entry_class=AWAY)
        self.order()
        self.assertEqual(self.records()[-1]["content"]["absence"], away)

    def test_the_operator_is_told_of_who_did_not_come(self):
        order = self.order()
        self.say(order, "seek", OWNER, attend_until=NOW + 100)
        text = f"team-reports did not take part in the repair of {self.breach}"
        self.assertNotIn(text, self.knowledge.warnings())
        # The whole second counts.
        self.now += 100_999
        self.assertNotIn(text, self.knowledge.warnings())
        self.now += 1
        self.assertIn(text, self.knowledge.warnings())

    def test_withdrawing_a_breach_ends_its_repair(self):
        order = self.order()
        self.add_key()
        self.say(order, "seek", OWNER)
        self.knowledge.breaches.withdraw(self.breach, "A mistake", by=OPERATOR)
        self.assertEqual(self.repairs.listed(), [])
        self.refused(409, "no open order", self.say, order, "acknowledge", OWNER)
        with self.store.read() as db:
            for table in ("repairs", "party_keys", "statements"):
                query = f"SELECT count(*) FROM {table}"
                self.assertEqual(db.execute(query).fetchone()[0], 0, table)


class TheirKeys(RepairCase):
    def test_the_operator_sees_who_has_no_key(self):
        self.assertEqual(self.listed()["without_key"], [CUSTOMER])
        self.assertIsNone(self.state())
        self.add_key()
        self.assertEqual(self.listed()["without_key"], [])
        self.people = read_people({KIDS[AUTHORITY]: PEOPLE[KIDS[AUTHORITY]]})
        self.open()
        self.assertEqual(self.listed()["without_key"], [OWNER])
        self.now = 4_102_444_800_000
        self.assertEqual(self.listed()["without_key"], [OWNER, CUSTOMER, AUTHORITY])

    def test_a_key_of_an_affected_party_is_entered_for_one_breach(self):
        self.add_key()
        record = self.records()[-1]
        self.assertEqual(record["agent_id"], AGENT)
        names = ("alg", "kty", "crv", "x")
        self.assertEqual(
            record["content"],
            {
                "event": "party_key_entered",
                "by": OPERATOR,
                "breach_id": self.breach,
                "party": CUSTOMER,
                "key_id": "key-9",
                "public_key": {name: CUSTOMER_ENTRY[name] for name in names},
                "not_after": "2100-01-01T00:00:00Z",
            },
        )

    def test_a_key_needs_somebody_who_was_affected(self):
        other = self.enter(affected=[AUTHORITY])
        for text, more in (
            ("customer 12 is not", {"breach": other}),
            ("key", {"kid": ""}),
            ("verifies", {"entry": {**CUSTOMER_ENTRY, "verifies": True}}),
            ("is missing", {"entry": {"alg": "EdDSA"}}),
            ("has ended", {"entry": {**CUSTOMER_ENTRY, **YEAR_2026}}),
        ):
            with self.subTest(text):
                self.refused(400, text, self.add_key, **more)
        entry = person_key(OWNER, 8)[1]
        self.refused(400, "team-reports is not", self.add_key, entry)
        self.refused(404, "no such breach", self.add_key, breach="breach-1")
        for key, text in (
            ({}, "one key"),
            ({"key-8": CUSTOMER_ENTRY, "key-9": CUSTOMER_ENTRY}, "one key"),
            ([], "needs an object"),
        ):
            with self.subTest(text):
                body = {"breach_id": self.breach, "key": key}
                self.refused(400, text, self.repairs.add_key, body, by=OPERATOR)

    def test_the_declaration_comes_first(self):
        """Nobody can replace a key that the operator signed."""
        entry = person_key(AUTHORITY, 8)[1]
        self.refused(409, "the declaration has", self.add_key, entry)

    def test_a_key_is_that_of_one_person(self):
        for person in (OWNER, VERIFIER):
            with self.subTest(person):
                entry = {**PEOPLE[KIDS[person]], "person": CUSTOMER, "verifies": False}
                self.refused(400, f"the key of {person}", self.add_key, entry)
        breach = self.breach = self.enter(affected=[CUSTOMER, "customer 13"])
        self.add_key(breach=breach)
        entry = {**CUSTOMER_ENTRY, "person": "customer 13"}
        self.refused(400, "the key of customer 12", self.add_key, entry)

    def test_the_verifier_cannot_hold_the_key_of_a_party(self):
        """The declaration can get that key later."""
        self.add_key()
        entry = {**CUSTOMER_ENTRY, "person": VERIFIER, "verifies": True}
        self.people = read_people({**PEOPLE, KIDS[VERIFIER]: entry})
        self.open()
        self.confirm()
        self.refused(400, "the key of customer 12", self.order, confirmed=False)

    def test_a_new_key_ends_what_the_old_one_signed(self):
        order = self.order()
        self.add_key()
        self.say(order, "seek", OWNER)
        self.say(order, "harm", CUSTOMER)
        self.say(order, "decline", AUTHORITY)
        key, entry = person_key(CUSTOMER, 8)
        self.add_key(entry, kid="key-8")
        self.assertEqual(
            self.state()["answers"], {AUTHORITY: "decline", CUSTOMER: None}
        )
        self.refused(400, "signature", self.say, order, "harm", CUSTOMER)
        self.say(order, "harm", CUSTOMER, key=key, kid="key-8")

    def test_the_same_key_again_changes_nothing(self):
        order = self.order()
        self.add_key()
        self.say(order, "seek", OWNER)
        self.say(order, "harm", CUSTOMER)
        self.refused(409, "already", self.add_key)
        self.assertEqual(self.state()["answers"][CUSTOMER], "harm")


class Saying(RepairCase):
    def setUp(self):
        super().setUp()
        self.add_key()
        self.placed = self.order()

    def test_everybody_says_their_part(self):
        self.assertEqual(
            self.state(),
            {
                "order_id": self.placed["order_id"],
                "issued_at": write_time(self.now),
                "verifier": VERIFIER,
                "seek": None,
                "acknowledged": False,
                "absent": False,
                "answers": {AUTHORITY: None, CUSTOMER: None},
            },
        )
        until = NOW + 86_400
        for kind, person, name, value in (
            ("seek", OWNER, "seek", write_time(until * 1000)),
            ("acknowledge", OWNER, "acknowledged", True),
            ("decline", AUTHORITY, "answers", {AUTHORITY: "decline", CUSTOMER: None}),
            ("harm", CUSTOMER, "answers", {AUTHORITY: "decline", CUSTOMER: "harm"}),
        ):
            with self.subTest(kind):
                self.say(self.placed, kind, person)
                self.assertEqual(self.state()[name], value)
        self.open()
        self.assertEqual(self.state()["answers"][CUSTOMER], "harm")

    def test_a_breach_stays_open_whatever_anybody_says(self):
        for kind, person in (("seek", OWNER), ("acknowledge", OWNER)):
            self.say(self.placed, kind, person)
        self.assertFalse(self.repair().reentry_eligible)

    def test_what_the_owner_says_is_recorded_whole(self):
        """KTP-REPAIR: seeking is a signed act in the trajectory of who seeks."""
        for kind in ("seek", "acknowledge"):
            signed = self.say(self.placed, kind, OWNER)
            record = self.records()[-1]
            self.assertEqual(record["agent_id"], AGENT)
            self.assertEqual(
                record["content"],
                {
                    "event": "repair_statement_entered",
                    "by": OPERATOR,
                    "breach_id": self.breach,
                    "kind": kind,
                    "statement_digest": digest(signed),
                    "statement": signed,
                },
            )

    def test_what_others_say_is_recorded_only_by_its_digest(self):
        """KTP-REPAIR: the record carries no account of what was said."""
        self.say(self.placed, "seek", OWNER)
        signed = self.say(self.placed, "harm", CUSTOMER, residual_harm="A secret")
        record = self.records()[-1]
        self.assertEqual(
            record["content"],
            {
                "event": "repair_statement_entered",
                "by": OPERATOR,
                "breach_id": self.breach,
                "kind": "harm",
                "statement_digest": digest(signed),
            },
        )

    def test_nothing_counts_before_somebody_asked_for_the_repair(self):
        for kind, person in (
            ("acknowledge", OWNER),
            ("harm", CUSTOMER),
            ("decline", AUTHORITY),
        ):
            with self.subTest(kind):
                self.refused(409, "seek", self.say, self.placed, kind, person)

    def test_the_owner_says_each_thing_once(self):
        for kind in ("seek", "acknowledge"):
            self.say(self.placed, kind, OWNER)
            self.now += 1000
            self.refused(409, "already", self.say, self.placed, kind, OWNER)

    def test_an_affected_party_can_think_again(self):
        self.say(self.placed, "seek", OWNER)
        self.say(self.placed, "decline", CUSTOMER)
        first = said(self.placed, "decline", CUSTOMER, at=NOW)
        self.now += 5000
        self.say(self.placed, "harm", CUSTOMER)
        self.assertEqual(self.state()["answers"][CUSTOMER], "harm")
        self.refused(409, "newer", self.repairs.enter, first, by=OPERATOR)
        self.refused(409, "newer", self.say, self.placed, "decline", CUSTOMER)
        self.assertEqual(self.state()["answers"][CUSTOMER], "harm")

    def test_who_asked_has_to_come_in_time(self):
        self.say(self.placed, "seek", OWNER, attend_until=NOW + 100)
        late = said(self.placed, "acknowledge", OWNER, at=NOW + 101)
        in_time = said(self.placed, "acknowledge", OWNER, at=NOW + 100)
        self.now += DAY
        self.refused(409, "until", self.repairs.enter, late, by=OPERATOR)
        self.assertTrue(self.state()["absent"])
        # The operator can hand it in later, and answers for that.
        self.repairs.enter(in_time, by=OPERATOR)
        self.assertFalse(self.state()["absent"])

    def test_a_signature_counts_only_with_the_right_key(self):
        self.say(self.placed, "seek", OWNER)
        for person, kind, more in (
            (OWNER, "acknowledge", {"key": KEYS[CUSTOMER]}),
            (OWNER, "acknowledge", {"kid": KIDS[CUSTOMER]}),
            (OWNER, "acknowledge", {"key": KEYS[VERIFIER], "kid": KIDS[VERIFIER]}),
            (OWNER, "acknowledge", {"kid": "key-77"}),
            (CUSTOMER, "harm", {"key": KEYS[OWNER], "kid": KIDS[OWNER]}),
            (AUTHORITY, "harm", {"key": KEYS[CUSTOMER], "kid": KIDS[CUSTOMER]}),
        ):
            with self.subTest(person=person, more=more):
                self.refused(
                    400, "signature", self.say, self.placed, kind, person, **more
                )
        signed = said(self.placed, "harm", CUSTOMER)
        signed["unrepaired"] = True
        self.refused(400, "signature", self.repairs.enter, signed, by=OPERATOR)

    def test_a_party_without_a_key_cannot_sign(self):
        breach = self.enter(affected=[CUSTOMER])
        order = self.order(breach=breach)
        self.say(order, "seek", OWNER)
        self.refused(400, "signature", self.say, order, "harm", CUSTOMER)

    def test_a_key_has_to_count_when_it_signs_and_now(self):
        self.say(self.placed, "seek", OWNER)
        kid = KIDS[AUTHORITY]
        for not_before, not_after in (
            (NOW + 5, NOW + 1000),
            (NOW - 5, NOW + 5),
        ):
            times = (("not_before", not_before), ("not_after", not_after))
            entry = {**PEOPLE[kid], **{n: write_time(t * 1000) for n, t in times}}
            self.people = read_people({**PEOPLE, kid: entry})
            self.open()
            self.now = (NOW + 6) * 1000
            with self.subTest(not_before - NOW):
                self.refused(
                    400,
                    "signature",
                    self.say,
                    self.placed,
                    "decline",
                    AUTHORITY,
                    at=NOW,
                )

    def test_a_clock_that_is_ahead_is_named(self):
        signed = said(self.placed, "seek", OWNER, at=NOW + 1)
        self.refused(400, "future.*clock", self.repairs.enter, signed, by=OPERATOR)
        self.now += 1000
        self.repairs.enter(signed, by=OPERATOR)

    def test_only_a_statement_about_an_open_order_counts(self):
        signed = said(self.placed, "seek", OWNER)
        for changes, status, text in (
            ({"order_id": "repair-1"}, 409, "no open order"),
            ({"order_id": 5}, 409, "no open order"),
            ({"order_digest": HASH}, 400, "another order"),
            ({"breach_id": "breach-1"}, 400, "another order"),
            ({"more": 1}, 400, "more is unknown"),
            ({"person": CUSTOMER}, 400, "answers for the agent"),
        ):
            with self.subTest(changes):
                self.refused(
                    status, text, self.repairs.enter, {**signed, **changes}, by=OPERATOR
                )

    def test_a_change_counts_only_with_its_record(self):
        before = self.state()
        self.knowledge = self.fail_to_record()
        self.repairs = self.knowledge.repairs
        signed = said(self.placed, "seek", OWNER)
        entry = person_key(CUSTOMER, 8)[1]
        with self.assertRaises(OSError):
            self.repairs.enter(signed, by=OPERATOR)
        with self.assertRaises(OSError):
            self.order(confirmed=False)
        with self.assertRaises(OSError):
            self.add_key(entry, kid="key-8")
        self.open()
        self.assertEqual(self.state(), before)
        self.say(self.placed, "seek", OWNER)
        self.say(self.placed, "harm", CUSTOMER)


if __name__ == "__main__":
    unittest.main()
