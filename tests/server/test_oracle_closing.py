"""How a repaired breach closes, and what it still costs afterwards."""

import json
import unittest
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import patch

from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.oracle import account, closing, costs
from kinetic_trust_service.server.oracle.assessor import sign_order
from kinetic_trust_service.server.oracle.costs import wire_standing
from kinetic_trust_service.server.repair.review import (
    LARGEST_REVIEW,
    LARGEST_STATEMENT,
)

from .oracle import AGENT, OPERATOR, OTHER
from .repairing import (
    AUTHORITY,
    CUSTOMER,
    CUSTOMER_ENTRY,
    KIDS,
    OWNER,
    PEOPLE,
    VERIFIER,
    verified,
)
from .test_oracle_breaches import AWAY, DAY, ENTRY
from .test_oracle_repairs import RepairCase
from .test_rules import changed
from .zone import ASSESSOR, REPORT, person_key

HASH = "sha256:" + "a" * 64
THIRD = "agent:guarantor:7gen:optimized:0000000c"
OTHERS = person_key("team-others", 5)
THEIR_KEY = {"key": OTHERS[0], "kid": "key-5"}
UNREPAIRED = {"unrepaired": True}


class ClosingCase(RepairCase):
    def setUp(self):
        super().setUp()
        self.standing = self.written()
        self.hashes = 0

    def confirm(self, record_hash=None):
        """Let the recorder confirm every record that waits, each with its own hash."""
        with self.store.write() as db:
            rows = db.execute("SELECT number, raw FROM outbox ORDER BY number")
            for number, raw in rows.fetchall():
                self.hashes += 1
                name = json.loads(raw)["record_id"]
                found = record_hash or f"sha256:{self.hashes:064x}"
                for hear in self.knowledge.hears:
                    hear(db, name, found)
                db.execute("DELETE FROM outbox WHERE number = ?", (number,))

    def took_part(self, *answers, breach=None, **more):
        """Bring a repair so far that somebody can verify it."""
        order = self.order(breach=breach, **more)
        self.say(order, "seek", order["seeker"], attend_until=self.now // 1000 + 9)
        self.say(order, "acknowledge", order["seeker"])
        for kind, person, more in answers:
            self.say(order, kind, person, **more)
        return order

    def verify(self, breach=None, *, at=None, **more):
        review = self.repairs.review(breach or self.breach)
        signed = verified(review, at=at or self.now // 1000, **more)
        return self.repairs.enter(signed, by=OPERATOR)[0]

    def close(self, breach=None, *, harm=None, confirmed=True):
        """Go the whole way for a breach that harmed only the zone."""
        order = self.took_part(("harm", AUTHORITY, harm or {}), breach=breach)
        self.verify(breach)
        if confirmed:
            self.confirm()
        return order

    def others_repair(self, breach, *, harmed):
        """Go the whole way for a breach of the agent of the others."""
        order = self.order(breach=breach)
        until = self.now // 1000 + 9
        self.say(order, "seek", "team-others", attend_until=until, **THEIR_KEY)
        self.say(order, "acknowledge", "team-others", **THEIR_KEY)
        self.say(order, "harm", harmed)
        self.verify(breach)
        self.confirm()

    def reduced(self, *parts, standing=None):
        """Return the standing after these reductions, as a record can have it."""
        found = Decimal(str(standing or self.standing))
        for part in parts:
            found *= 1 - Decimal(part)
        return wire_standing(found)


class OnlyTheZone(ClosingCase):
    """A breach that harmed nobody but the zone itself."""

    def setUp(self):
        super().setUp()
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)
        self.breach = self.enter()

    def test_a_breach_closes_when_its_record_is_in_the_chain(self):
        self.close(confirmed=False)
        self.now += 5000
        self.assertFalse(self.repair().reentry_eligible)
        self.assertIsNone(self.listed()["closed"])
        self.assertTrue(self.listed()["repair"]["verified"])
        self.confirm()
        self.open()
        found = self.repair()
        self.assertTrue(found.reentry_eligible)
        self.assertEqual(float(found.standing_ceiling), self.reduced(".25"))
        # Only a readiness test from after that counts.
        self.assertEqual(found.readiness_after, self.now // 1000)
        _, sources = self.sources()
        standing = sources.standing(evaluated_at=self.now // 1000).base.base_trust
        self.assertEqual(float(standing), self.reduced(".25"))
        self.assertEqual(
            self.knowledge.shown(AGENT)["current_e_base"], self.reduced(".25")
        )

    def test_the_record_has_what_ktp_wants(self):
        self.confirm()
        anchor = self.listed()["anchor"]
        order = self.close(confirmed=False)
        *_, verification, record = self.records()
        self.assertEqual(record["record_type"], "reconciliation")
        self.assertEqual(record["agent_id"], AGENT)
        content = record["content"]
        signed = content.pop("verifier")
        self.assertEqual(signed["person"], VERIFIER)
        self.assertEqual(signed["independent_of"], [OWNER, AUTHORITY])
        self.assertEqual(
            content,
            {
                "event": "breach_reconciled",
                "by": OPERATOR,
                "breach_id": self.breach,
                "breach_anchor": anchor,
                "order_id": order["order_id"],
                "lineage_id": "lineage-1",
                "parties": [OWNER, AUTHORITY],
                "acknowledged_by": OWNER,
                "residual_harm": {AUTHORITY: "One report is lost"},
                "unrepaired": [],
                "route_followed": False,
                "open_to": [AUTHORITY],
                "standing_at_breach": self.standing,
                "delta": 0.25,
                "ceiling": self.reduced(".25"),
            },
        )
        self.assertEqual(verification["content"]["kind"], "verify")
        self.assertEqual(verification["content"]["statement_digest"], digest(signed))

    def test_what_the_oracle_tells_has_no_names(self):
        """It goes into the record of every decision, so it needs only who is equal."""
        self.close(harm={"residual_harm": "The list of our customers"})
        (entry,) = self.evidence().breaches
        written = json.dumps([entry, self.evidence().ledger])
        for text in (OWNER, AUTHORITY, VERIFIER, "customers"):
            self.assertNotIn(text, written)
        self.assertEqual(entry["breaching_terminator"], "party-1")
        self.assertEqual(entry["required_parties"], ["party-1", "party-2"])
        facts = entry["record_facts"]
        self.assertEqual(facts["residual_harm"], "declared")
        self.assertEqual(facts["verifier"], "verifier")

    def test_nobody_can_close_it_twice_or_change_it(self):
        order = self.close(confirmed=False)
        for confirmed in (False, True):
            if confirmed:
                self.confirm()
            with self.subTest(confirmed=confirmed):
                self.refused(409, "closed", self.repairs.review, self.breach)
                self.refused(409, "closed", self.order, confirmed=False)
                self.refused(409, "closed", self.order, confirmed=False, replace=False)
                for kind, person in (
                    ("seek", OWNER),
                    ("acknowledge", OWNER),
                    ("decline", AUTHORITY),
                ):
                    self.refused(409, "closed", self.say, order, kind, person)

    def test_a_later_breach_costs_at_least_as_much(self):
        """KTP-REPAIR: with everything that the repair has added."""
        self.close(harm=UNREPAIRED)
        self.assertEqual(
            float(self.repair().standing_ceiling), self.reduced(".25", ".2")
        )
        self.now += 5000
        second = self.enter()
        first = self.reduced(".4")
        self.assertEqual(self.evidence().breaches[1]["previous_delta"], 0.4)
        self.assertEqual(self.evidence().breaches[1]["standing_at_breach"], first)
        found = self.repair()
        self.assertFalse(found.reentry_eligible)
        self.assertEqual(
            float(found.standing_ceiling), self.reduced(".4", standing=first)
        )
        self.close(second)
        found = self.repair()
        self.assertTrue(found.reentry_eligible)
        self.assertEqual(
            float(found.standing_ceiling), self.reduced(".4", standing=first)
        )

    def test_a_repair_changes_no_breach_from_before_it(self):
        self.now += 5000
        second = self.enter()
        self.now += 5000
        self.close(harm=UNREPAIRED)
        first, later = self.evidence().breaches
        self.assertIsNotNone(first["record_facts"])
        self.assertEqual(later["previous_delta"], 0.25)
        self.assertEqual(later["standing_at_breach"], self.reduced(".25"))
        self.assertFalse(self.repair().reentry_eligible)
        self.close(second)
        self.assertTrue(self.repair().reentry_eligible)

    def test_a_cheaper_rule_lifts_no_ceiling(self):
        """KTP-REPAIR: only acts after the record lift it, and that is none."""
        self.close(harm=UNREPAIRED)
        for name, cost in (("delta", 0.1), ("unrepaired_raise", 0.01)):
            rules = changed(f"repair/classes/{ENTRY}/{name}", cost)
            with self.subTest(name):
                self.open(rules)
                ceiling = float(self.repair().standing_ceiling)
                self.assertLessEqual(ceiling, self.reduced(".4"))
                self.assertAlmostEqual(ceiling, self.reduced(".4"), places=9)
                self.assertTrue(self.repair().reentry_eligible)

    def test_a_breach_of_the_same_second_as_a_repair(self):
        """Library counts in seconds, so the more expensive reading has to hold."""
        self.close(harm=UNREPAIRED)
        self.now += 999 - self.now % 1000
        self.enter()
        self.assertEqual(self.evidence().breaches[1]["previous_delta"], 0.4)
        self.assertFalse(self.repair().reentry_eligible)

    def test_a_closed_breach_can_still_turn_out_to_be_a_mistake(self):
        self.close()
        self.knowledge.breaches.withdraw(self.breach, "Another agent", by=OPERATOR)
        self.assertIsNone(self.repair().standing_ceiling)
        self.assertEqual(self.repairs.listed(), [])

    def test_a_change_counts_only_with_its_record(self):
        self.took_part(("harm", AUTHORITY, {}))
        signed = verified(self.repairs.review(self.breach), at=self.now // 1000)
        broken = self.fail_to_record()
        with self.assertRaises(OSError):
            broken.repairs.enter(signed, by=OPERATOR)
        self.confirm()
        self.assertFalse(self.repair().reentry_eligible)
        self.repairs.enter(signed, by=OPERATOR)
        self.confirm()
        self.assertTrue(self.repair().reentry_eligible)


class Judging(ClosingCase):
    def test_library_has_the_last_word(self):
        """It sees the names of everybody, and nothing is stored if it says no."""
        self.breach = self.enter()
        self.took_part(("harm", AUTHORITY, {}))
        before = self.records()
        refused = SimpleNamespace(record_valid=False, reason="REPAIR_ANYTHING")
        with patch.object(closing, "project", return_value=refused) as project:
            self.refused(409, "REPAIR_ANYTHING", self.verify)
        (facts,) = project.call_args.args
        self.assertEqual(facts["verifier"], VERIFIER)
        self.assertEqual(facts["oracle"], self.owner)
        self.assertEqual(facts["required_parties"], [OWNER, AUTHORITY])
        self.assertEqual(self.records(), before)
        self.assertFalse(self.listed()["repair"]["verified"])


class TheVerifier(ClosingCase):
    def test_nothing_can_be_verified_before_its_time(self):
        order = self.order()
        self.add_key()
        self.refused(409, "has not asked", self.repairs.review, self.breach)
        self.say(order, "seek", OWNER)
        self.refused(409, "acknowledged", self.repairs.review, self.breach)
        self.say(order, "acknowledge", OWNER)
        self.repairs.review(self.breach)
        self.refused(404, "breach", self.repairs.review, "breach-1")

    def test_a_breach_without_an_order_has_nothing_to_verify(self):
        self.refused(409, "no order", self.repairs.review, self.breach)

    def test_a_verifier_signed_for_everything_that_there_is(self):
        self.add_key()
        order = self.took_part(("harm", CUSTOMER, {}), ("harm", AUTHORITY, {}))
        signed = verified(self.repairs.review(self.breach), at=self.now // 1000)
        self.now += 1000
        self.say(order, "harm", CUSTOMER, unrepaired=True)
        enter = self.repairs.enter
        self.refused(409, "review", enter, signed, by=OPERATOR)
        self.verify()

    def test_the_review_names_the_keys_that_the_operator_entered(self):
        self.add_key()
        self.took_part(("harm", CUSTOMER, {}), ("harm", AUTHORITY, {}))
        found = {
            entry["signed"]["person"]: entry["entered_for_this_breach"]
            for entry in self.repairs.review(self.breach)["statements"]
        }
        self.assertEqual(found, {OWNER: False, AUTHORITY: False, CUSTOMER: True})

    def test_independence_counts_at_the_date_of_the_record(self):
        """KTP-REPAIR. A day is this package's choice."""
        self.add_key()
        self.took_part(("harm", CUSTOMER, {}), ("harm", AUTHORITY, {}))
        signed = verified(self.repairs.review(self.breach), at=self.now // 1000)
        self.now += DAY + 1000
        self.refused(409, "24 hours", self.repairs.enter, signed, by=OPERATOR)
        self.now -= 1000
        self.repairs.enter(signed, by=OPERATOR)

    def test_only_a_key_that_may_verify_counts(self):
        self.add_key()
        self.took_part(("harm", CUSTOMER, {}), ("harm", AUTHORITY, {}))
        signed = verified(self.repairs.review(self.breach), at=self.now // 1000)
        kid = KIDS[VERIFIER]
        ended = {"not_after": "2026-01-02T00:00:00Z"}
        for change in ({"verifies": False}, ended):
            with self.subTest(change):
                self.declare((kid, {**PEOPLE[kid], **change}))
                self.refused(400, "counts now", self.repairs.enter, signed, by=OPERATOR)
        self.declare()
        self.repairs.enter(signed, by=OPERATOR)

    def test_another_key_of_the_verifier_does_not_count(self):
        self.add_key()
        self.took_part(("harm", CUSTOMER, {}), ("harm", AUTHORITY, {}))
        key, entry = person_key(VERIFIER, 7)
        self.declare(("key-7", entry))
        other = {"key": key, "kid": "key-7"}
        self.refused(400, "a key that counts", self.verify, **other)

    def test_a_verifier_who_became_a_party_since_cannot_verify(self):
        self.add_key()
        self.took_part(("harm", CUSTOMER, {}), ("harm", AUTHORITY, {}))
        signed = verified(self.repairs.review(self.breach), at=self.now // 1000)
        change = {"metadata": {"owner": VERIFIER}}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.refused(400, "takes part", self.repairs.enter, signed, by=OPERATOR)

    def test_a_statement_whose_key_was_replaced_does_not_count(self):
        self.add_key()
        self.took_part(("harm", CUSTOMER, {}), ("harm", AUTHORITY, {}))
        self.add_key(person_key(CUSTOMER, 8)[1], kid="key-8")
        people = [
            entry["signed"]["person"]
            for entry in self.repairs.review(self.breach)["statements"]
        ]
        self.assertNotIn(CUSTOMER, people)
        self.refused(409, "route", self.verify)
        self.verify(route_followed=True)
        content = self.records()[-1]["content"]
        self.assertEqual(content["residual_harm"][CUSTOMER], "undeclared")


class TheHarm(ClosingCase):
    def answers(self, zone=None, customer=None):
        self.add_key()
        self.took_part(
            ("harm", AUTHORITY, zone or {}), ("harm", CUSTOMER, customer or {})
        )

    def ceiling(self):
        return float(self.repair().standing_ceiling)

    def test_harm_that_is_not_repaired_costs_more(self):
        self.answers(customer=UNREPAIRED)
        self.verify()
        self.assertEqual(self.records()[-1]["content"]["unrepaired"], [CUSTOMER])
        self.confirm()
        self.assertEqual(self.ceiling(), self.reduced(".4"))

    def test_harm_that_nobody_can_repair_costs_nothing_more(self):
        """KTP's official cases say so: BR04b and BR16."""
        self.answers(customer={"residual_harm": "unrepairable"})
        self.verify()
        self.confirm()
        self.assertEqual(self.ceiling(), self.reduced(".25"))
        facts = self.evidence().breaches[0]["record_facts"]
        self.assertEqual(facts["residual_harm"], "unrepairable")

    def test_who_does_not_take_part_stops_no_repair(self):
        """KTP-REPAIR: if the route was followed. It is no veto, and no closing."""
        for number, answers in enumerate(((), (("decline", CUSTOMER, {}),))):
            with self.subTest(answers=answers):
                if number:
                    self.breach = self.enter(affected=[AUTHORITY, CUSTOMER])
                self.add_key()
                self.took_part(("harm", AUTHORITY, {}), *answers)
                text = f"{CUSTOMER}.*https://example.com/repair"
                self.refused(409, text, self.verify)
                self.verify(route_followed=True)
                content = self.records()[-1]["content"]
                self.assertEqual(content["residual_harm"][CUSTOMER], "undeclared")
                self.assertIn(CUSTOMER, content["open_to"])
                self.assertIs(content["route_followed"], True)
                self.confirm()
                self.assertTrue(self.repair().reentry_eligible)
                facts = self.evidence().breaches[number]["record_facts"]
                self.assertEqual(facts["residual_harm"], "undeclared")
                self.assertEqual(facts["declined_parties"], ["party-2"])
        # Nobody has to answer for a person who does not come.
        self.assertEqual(len(self.repairs.listed()), 2)


class TheLargestRepair(ClosingCase):
    def test_a_repair_with_many_people_has_room(self):
        self.repair_with([f"{number:02} {'x' * 200}" for number in range(100)])

    def test_a_repair_with_long_names_has_room(self):
        long = "\U0001f9ea" * 990
        self.repair_with([f"{number} {long}" for number in range(8)])

    def repair_with(self, people):
        """Whatever people write, their words must not stop the repair."""
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)
        self.breach = self.enter(affected=people)
        order = self.order()
        self.say(order, "seek", OWNER)
        self.say(order, "acknowledge", OWNER)
        for number, person in enumerate(people):
            key, entry = person_key(person, number + 20)
            kid = f"key-{number + 20}"
            self.add_key(entry, kid=kid)
            # Nothing else that somebody can type takes as much in a file.
            harm = {"residual_harm": "\U0001f9ea" * 1000, **UNREPAIRED}
            self.say(order, "harm", person, key=key, kid=kid, **harm)
        review = self.repairs.review(self.breach)
        # As the operator gets it, and as the verifier has to read it.
        self.assertLess(len(json.dumps(review, indent=2)), LARGEST_REVIEW)
        signed = verified(review, at=self.now // 1000)
        self.assertLess(len(json.dumps(signed)), LARGEST_STATEMENT)
        self.repairs.enter(signed, by=OPERATOR)
        self.confirm()
        self.assertTrue(self.repair().reentry_eligible)

    def test_a_breach_with_longer_names_is_refused(self):
        people = [f"{number:02} {'x' * 500}" for number in range(100)]
        self.refused(400, "names together are too long", self.enter, affected=people)


class AnAgentWasHarmed(ClosingCase):
    """KTP-REPAIR: who answers for it has to take part."""

    def setUp(self):
        super().setUp()
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)
        self.declare(("key-5", OTHERS[1]))
        self.register(
            agent_id=THIRD,
            lineage_id="lineage-2",
            metadata={"name": "x", "purpose": "x", "owner": "team-others"},
        )
        self.breach = self.enter(affected=[OTHER, THIRD, AUTHORITY])

    def test_not_to_take_part_is_another_breach(self):
        declines = ("decline", "team-others", THEIR_KEY)
        for number, answers in enumerate(((), (declines,))):
            with self.subTest(answers=answers):
                if number:
                    self.breach = self.enter(affected=[OTHER, THIRD, AUTHORITY])
                before = {each["breach_id"] for each in self.repairs.listed()}
                self.took_part(("harm", AUTHORITY, {}), *answers)
                self.verify(route_followed=True)
                self.now += 1000
                # One for the lineage, and not one for each of its agents.
                (new,) = (
                    each
                    for each in self.repairs.listed()
                    if each["breach_id"] not in before
                )
                self.assertEqual(new["agent_id"], OTHER)
                self.assertEqual(new["lineage_id"], "lineage-2")
                self.assertEqual(new["entry_class"], AWAY)
                self.assertEqual(new["terminator"], "team-others")
                self.assertEqual(new["affected"], [OWNER])
                # The operator finds the breach by the order. The agent cannot.
                order = self.listed(self.breach)["repair"]["order_id"]
                self.assertIn(f"as the order {order} wanted", new["reason"])
                self.assertNotIn(self.breach, new["reason"])
                self.assertIn("breach_entered", self.events())
                self.confirm()
                self.assertTrue(self.repair().reentry_eligible)
                self.assertFalse(self.repair(OTHER).reentry_eligible)
                self.assertFalse(self.repair(THIRD).reentry_eligible)
                self.close_again(new["breach_id"])
                self.assertTrue(self.repair(OTHER).reentry_eligible)

    def close_again(self, breach):
        """The further breach can be repaired as well."""
        self.now += 1000
        self.others_repair(breach, harmed=OWNER)

    def test_who_answers_for_both_agents_was_there(self):
        """They acknowledged the breach. So their silence about the harm to their own
        other agent is no absence."""
        change = {"metadata": {"owner": OWNER}}
        for agent in (OTHER, THIRD):
            self.knowledge.agents.change(agent, change, by=OPERATOR)
        for answers in ((), (("decline", OWNER, {}),)):
            with self.subTest(answers=answers):
                self.now += 1000
                self.breach = self.enter(affected=[OTHER, AUTHORITY])
                self.took_part(("harm", AUTHORITY, {}), *answers)
                self.assertEqual(self.knowledge.repairs.warnings(), [])
                self.assertEqual(self.verify(route_followed=True), [])
                self.confirm()
                self.assertTrue(self.repair(OTHER).reentry_eligible)

    def test_the_duty_is_that_of_the_time_of_the_breach(self):
        """Another owner or another lineage since then does not change who had it."""
        change = {"metadata": {"owner": "team-new"}}
        self.now += 5000
        self.knowledge.agents.change(OTHER, change, by=OPERATOR)
        self.took_part(("harm", AUTHORITY, {}))
        (name,) = self.verify(route_followed=True)
        self.assertEqual(self.listed(name)["terminator"], "team-others")

    def test_the_operator_hears_which_breaches_are_new(self):
        declines = ("decline", "team-others", THEIR_KEY)
        self.took_part(("harm", AUTHORITY, {}), declines)
        (text,) = self.knowledge.repairs.warnings()
        self.assertIn("team-others", text)
        review = self.repairs.review(self.breach)
        signed = verified(review, at=self.now // 1000, route_followed=True)
        found, dearer = self.repairs.enter(signed, by=OPERATOR)
        self.assertEqual(len(found), 1)
        self.assertRegex(found[0], r"\Abreach-")
        self.assertIs(dearer, True)
        # Nobody has to do anything about it any more.
        self.assertEqual(self.knowledge.repairs.warnings(), [])

    def test_who_takes_part_has_broken_nothing(self):
        said = ("harm", "team-others", THEIR_KEY)
        self.took_part(("harm", AUTHORITY, {}), said)
        self.assertEqual(self.verify(route_followed=True), [])
        self.confirm()
        self.assertTrue(self.repair(OTHER).reentry_eligible)

    def test_that_breach_does_not_excuse_who_asked_for_another_repair(self):
        """Each breach of not taking part stands for one missed appointment."""
        first, self.breach = self.breach, self.enter(OTHER)
        order = self.order()
        until = self.now // 1000 + 1
        self.say(order, "seek", "team-others", attend_until=until, **THEIR_KEY)
        self.now += 5000
        self.took_part(("harm", AUTHORITY, {}), breach=first)
        self.assertEqual(len(self.verify(first, route_followed=True)), 1)
        self.refused(409, AWAY, self.order, confirmed=False)
        self.enter(OTHER, entry_class=AWAY)
        self.order()


class Amending(ClosingCase):
    """KTP-REPAIR: the record stays open to everybody whom the breach affected."""

    def setUp(self):
        super().setUp()
        self.add_key()
        self.placed = self.took_part(("harm", AUTHORITY, {}))
        self.verify(route_followed=True)
        self.now += 5000

    def ceiling(self):
        return float(self.repair().standing_ceiling)

    def test_who_comes_later_changes_the_record_and_not_the_cost(self):
        """KTP's official case BR19."""
        self.confirm()
        anchor = self.listed()["closed"]["anchor"]
        self.say(self.placed, "harm", CUSTOMER)
        statement, record = self.records()[-2:]
        self.assertEqual(statement["content"]["event"], "repair_statement_entered")
        self.assertEqual(record["record_type"], "reconciliation")
        self.assertEqual(
            record["content"],
            {
                "event": "reconciliation_amended",
                "by": OPERATOR,
                "breach_id": self.breach,
                "breach_anchor": self.listed()["anchor"],
                "amends": anchor,
                "party": CUSTOMER,
                "residual_harm": "One report is lost",
                "unrepaired": False,
                "delta": 0.25,
                "ceiling": self.reduced(".25"),
            },
        )
        self.assertEqual(self.ceiling(), self.reduced(".25"))
        facts = self.evidence().breaches[0]["record_facts"]
        self.assertEqual(facts["residual_harm"], "declared")
        self.assertEqual(facts["declined_parties"], [])
        self.assertTrue(self.repair().reentry_eligible)

    def test_harm_that_shows_later_costs_more_at_once(self):
        """It stops nobody: the readiness test from after the repair still counts."""
        self.confirm()
        closed = self.repair().readiness_after
        self.now += 5000
        self.say(self.placed, "harm", CUSTOMER, unrepaired=True)
        self.assertIs(self.dearer, True)
        found = self.repair()
        self.assertTrue(found.reentry_eligible)
        self.assertEqual(found.readiness_after, closed)
        self.assertEqual(self.ceiling(), self.reduced(".4"))

    def test_who_says_later_that_nothing_remains_raises_no_cost(self):
        self.confirm()
        self.say(self.placed, "harm", CUSTOMER)
        self.assertIs(self.dearer, False)
        self.assertEqual(self.ceiling(), self.reduced(".25"))

    def test_nothing_that_somebody_says_later_costs_less(self):
        self.confirm()
        self.say(self.placed, "harm", CUSTOMER, unrepaired=True)
        self.now += 5000
        self.say(self.placed, "harm", CUSTOMER)
        self.assertIs(self.dearer, False)
        self.say(self.placed, "harm", AUTHORITY)
        self.assertEqual(self.ceiling(), self.reduced(".4"))
        self.assertEqual(self.records()[-1]["content"]["delta"], 0.4)

    def raised(self):
        """Return in which seconds harm was raised, as Library hears of them."""
        self.open()
        name = "compose_ambient_ledger"
        with patch.object(account, name, wraps=getattr(account, name)) as compose:
            self.ambient()
        (breach,) = compose.call_args.args[1]
        return breach.repair.raised

    def test_every_party_can_raise_the_harm(self):
        """Who says the same again raises nothing, and none of them hides another."""
        self.confirm()
        self.assertEqual(self.raised(), ())
        times = []
        for party, unrepaired, raises in (
            (CUSTOMER, False, False),
            (CUSTOMER, True, True),
            (CUSTOMER, True, False),
            (AUTHORITY, True, True),
            (CUSTOMER, True, False),
            (AUTHORITY, False, False),
            (AUTHORITY, True, True),
        ):
            self.now += 5000
            self.say(self.placed, "harm", party, unrepaired=unrepaired)
            times += [self.now // 1000] * raises
            with self.subTest(party=party, unrepaired=unrepaired, times=len(times)):
                self.assertEqual(self.raised(), tuple(times))

    def test_an_older_repair_can_be_amended_too(self):
        """It does not say yet for whom harm remains."""
        self.confirm()
        with self.store.write() as db:
            db.execute("UPDATE reconciled SET facts = json_remove(facts, '$.remains')")
        self.say(self.placed, "harm", CUSTOMER, unrepaired=True)
        self.assertEqual(self.raised(), (self.now // 1000,))

    def test_harm_from_before_the_record_is_not_raised_again(self):
        self.confirm()
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)
        self.breach = self.enter()
        placed = self.close(harm=UNREPAIRED)
        self.now += 5000
        self.say(placed, "harm", AUTHORITY, unrepaired=True)
        self.assertEqual(self.raised(), ())

    def test_the_same_harm_under_cheaper_rules_costs_as_much_as_before(self):
        self.confirm()
        self.say(self.placed, "harm", CUSTOMER, unrepaired=True)
        self.open(changed(f"repair/classes/{ENTRY}/unrepaired_raise", 0.01))
        self.now += 5000
        self.say(self.placed, "harm", CUSTOMER, unrepaired=True)
        self.assertIs(self.dearer, False)
        self.assertEqual(self.ceiling(), self.reduced(".4"))

    def test_a_record_that_is_not_in_the_chain_cannot_be_amended(self):
        say = self.say
        self.refused(409, "Flight Recorder", say, self.placed, "harm", CUSTOMER)
        self.confirm()
        say(self.placed, "harm", CUSTOMER)

    def test_a_statement_that_did_not_count_then_does_not_count_later(self):
        """The customer has another key since, and has said nothing with it."""
        self.confirm()
        self.breach = self.enter(affected=[AUTHORITY, CUSTOMER])
        self.add_key()
        placed = self.took_part(
            ("harm", AUTHORITY, {}),
            ("harm", CUSTOMER, {"residual_harm": "unrepairable", "unrepaired": True}),
        )
        self.add_key(person_key(CUSTOMER, 8)[1], kid="key-8")
        self.verify(route_followed=True)
        self.confirm()
        self.now += 5000
        self.say(placed, "harm", AUTHORITY)
        facts = self.evidence().breaches[1]["record_facts"]
        self.assertIs(facts["unrepaired_declared"], False)
        self.assertEqual(facts["residual_harm"], "undeclared")

    def test_a_later_key_can_amend(self):
        self.confirm()
        key, entry = person_key(CUSTOMER, 8)
        self.add_key(entry, kid="key-8")
        self.refused(400, "signature", self.say, self.placed, "harm", CUSTOMER)
        self.say(self.placed, "harm", CUSTOMER, key=key, kid="key-8")

    def test_the_time_of_a_statement_still_counts(self):
        self.confirm()
        self.say(self.placed, "harm", CUSTOMER)
        self.refused(409, "newer", self.say, self.placed, "harm", CUSTOMER)


class OtherRules(ClosingCase):
    """KTP-REPAIR: only later acts lift a ceiling. No declaration does."""

    def setUp(self):
        super().setUp()
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)
        self.breach = self.enter()

    def declared(self, *path_and_values):
        """Start with each of these values. Return the ceilings after each start."""
        path, *values = path_and_values
        found = []
        for value in values:
            self.now += 5000
            self.open(changed(f"repair/classes/{ENTRY}/{path}", value))
            found.append(self.repair().standing_ceiling)
            shown = self.listed()["closed"]
            if shown is not None:
                self.assertEqual(shown["ceiling"], float(found[-1]))
        return found

    def test_what_was_applied_once_stays(self):
        first, higher, again = self.declared("delta", 0.25, 0.5, 0.25)
        self.assertLess(higher, first)
        self.assertEqual(again, higher)
        self.close()
        self.assertEqual(self.declared("delta", 0.1, 0.25), [higher] * 2)
        self.now += 5000
        self.breach = self.enter()
        # The next breach never costs less than the one before.
        self.assertEqual(self.evidence().breaches[-1]["previous_delta"], 0.5)

    def test_so_does_what_was_added_for_harm_that_remains(self):
        self.close(harm=UNREPAIRED)
        first, higher, again = self.declared("unrepaired_raise", 0.15, 0.5, 0.15)
        self.assertLess(higher, first)
        self.assertEqual(again, higher)

    def test_another_kind_of_breach_has_values_of_its_own(self):
        self.close(harm=UNREPAIRED)
        before = self.repair().standing_ceiling
        for name in ("delta", "unrepaired_raise"):
            self.now += 5000
            self.open(changed(f"repair/classes/{AWAY}/{name}", 0.9))
            self.open()
            self.assertEqual(self.repair().standing_ceiling, before)

    def test_a_breach_from_before_shares_were_kept_gets_one(self):
        with self.store.write() as db:
            db.execute("UPDATE breaches SET delta = NULL")
        first, again = self.declared("delta", 0.25, 0.1)
        self.assertEqual(first, again)


class AnotherLineage(ClosingCase):
    """KTP-REPAIR: a repeated breach of a lineage never costs less than before."""

    def test_an_agent_brings_its_costs_with_it(self):
        self.took_part(("harm", AUTHORITY, UNREPAIRED))
        self.verify(route_followed=True)
        self.confirm()
        self.now += 5000
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.register(lineage_id="lineage-2")
        self.close(self.enter())
        self.now += 5000
        lowered = self.repair(AGENT).standing_ceiling
        # The first breach was none of this lineage. The second one is.
        self.assertEqual(self.repair(OTHER).standing_ceiling, lowered)
        self.enter(OTHER)
        (_, second, third) = self.repairs.listed()
        found = self.evidence(OTHER).breaches
        self.assertEqual([each["previous_delta"] for each in found], [0.4, 0.4])
        self.assertEqual(found[0]["standing_at_breach"], self.reduced(".4"))
        self.assertEqual(second["closed"]["ceiling"], float(lowered))
        self.assertIsNone(third["closed"])
        for agent, number in ((AGENT, 3), (OTHER, 2)):
            self.assertEqual(len(self.evidence(agent).breaches), number)

    def move(self, agent, lineage):
        self.knowledge.agents.remove(agent, by=OPERATOR)
        self.register(agent_id=agent, lineage_id=lineage)

    def test_a_breach_costs_the_same_whoever_asks(self):
        """Here AGENT comes from lineage-1 to OTHER, and OTHER goes on to THIRD."""
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)
        alone = "agent:guarantor:7gen:optimized:0000000d"
        self.register(agent_id=THIRD, lineage_id="lineage-3")
        self.register(agent_id=alone, lineage_id="lineage-4")
        self.close(self.enter(THIRD))
        costly = self.enter()
        self.took_part(("harm", AUTHORITY, UNREPAIRED), breach=costly)
        self.verify(costly, route_followed=True)
        self.confirm()
        for agent, following in ((AGENT, "lineage-2"), (OTHER, "lineage-3")):
            self.move(agent, following)
            for each in (AGENT, OTHER) if agent == AGENT else (OTHER,):
                self.now += 5000
                self.enter(each)
        self.now += 5000
        self.enter(alone)
        self.now += 5000
        last = self.enter(THIRD)
        breaches = self.knowledge.breaches
        with self.store.read() as db:
            found = breaches.all_costs(db)
            for name, cost in found.items():
                self.assertEqual(breaches.cost(db, name), cost)
            lineages = {
                **{AGENT: "lineage-2", OTHER: "lineage-3", THIRD: "lineage-3"},
                alone: "lineage-4",
            }
            for agent, ceiling in breaches.ceilings(db, lineages).items():
                with self.subTest(agent=agent):
                    lowered = [
                        cost.ceiling
                        for cost in found.values()
                        if cost.breach.agent == agent
                        or cost.breach.lineage == lineages[agent]
                    ]
                    self.assertEqual(ceiling, min(lowered))
                    found_alone = breaches.limit(db, agent, lineages[agent])
                    self.assertEqual(found_alone[1], ceiling)
        self.assertEqual(found[last].entry["previous_delta"], 0.4)
        self.assertEqual(self.evidence(alone).breaches[0]["previous_delta"], 0)

    def test_the_status_knows_what_an_agent_and_its_lineage_lost(self):
        self.took_part(("harm", AUTHORITY, UNREPAIRED))
        self.verify(route_followed=True)
        self.confirm()
        self.knowledge.agents.remove(OTHER, by=OPERATOR)
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        # One new agent of the old lineage, or the old one in a new lineage.
        for agent, lineage in ((THIRD, "lineage-1"), (AGENT, "lineage-3")):
            with self.subTest(agent=agent):
                self.register(agent_id=agent, lineage_id=lineage)
                (found,) = {
                    float(each.rpartition(" ")[2])
                    for each in self.knowledge.warnings()
                    if "the highest standing is" in each
                }
                expected = self.repair(agent).standing_ceiling
                self.assertAlmostEqual(found, float(expected), delta=0.1)
                self.knowledge.agents.remove(agent, by=OPERATOR)


class ManyAgents(ClosingCase):
    def test_one_look_at_all_breaches_judges_each_one_once(self):
        """Otherwise the list and the status page take minutes in a large zone."""
        for number in range(30):
            name = f"agent:guarantor:7gen:optimized:000001{number:02x}"
            self.register(agent_id=name)
            self.enter(name)
        judge = costs.project_breach_ceiling
        for look in (self.repairs.listed, self.knowledge.warnings):
            with (
                self.subTest(look=look.__name__),
                patch.object(
                    costs, "project_breach_ceiling", side_effect=judge
                ) as judged,
            ):
                look()
                # The warnings list the breaches as well.
                self.assertLessEqual(judged.call_count, 2 * 31)


class TestedBefore(ClosingCase):
    """KTP-REPAIR: evidence from before a repair does not bring an agent back."""

    def order_test(self, agent):
        body = {"agent_id": agent, "operation": REPORT, "assessor": "assessor-1"}
        return self.knowledge.assessments.begin(body, by=OPERATOR)

    def test_no_test_from_before_a_repair_counts_and_none_that_was_begun(self):
        name = "agent:guarantor:7gen:optimized:0000000d"
        self.register(agent_id=name)
        ordered = [self.order_test(agent) for agent in (AGENT, name, OTHER)]
        self.took_part(("harm", AUTHORITY, {}))
        self.verify(route_followed=True)
        self.assertEqual(len(self.knowledge.assessments.listed()), 3)
        self.confirm()
        (left,) = self.knowledge.assessments.listed()
        self.assertEqual(left["agent_id"], OTHER)
        checks = {
            name: (self.now // 1000, HASH) for name in ("rollback", "permissions")
        }
        self.now += 5000
        for order in ordered[:2]:
            signed = sign_order(
                order,
                checks,
                key=ASSESSOR,
                kid="assessor-key-1",
                now=self.now // 1000,
            )
            self.refused(
                409,
                "no open order",
                self.knowledge.assessments.enter,
                signed,
                by=OPERATOR,
            )

    def test_neither_does_one_of_an_agent_that_has_moved(self):
        self.took_part(("harm", AUTHORITY, {}))
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.register(lineage_id="lineage-3")
        self.order_test(AGENT)
        self.verify(route_followed=True)
        self.confirm()
        self.assertEqual(self.knowledge.assessments.listed(), [])


class Forgetting(ClosingCase):
    """KTP-REPAIR: what people said can go, and the breach stays closed."""

    def test_names_go_and_the_cost_stays(self):
        self.add_key()
        placed = self.took_part(("harm", AUTHORITY, {}), ("harm", CUSTOMER, UNREPAIRED))
        self.verify()
        self.confirm()
        before, breaches = self.repair(), self.evidence().breaches
        self.now += 365 * DAY
        self.knowledge.closings.forget()
        self.assertIn(CUSTOMER, self.stored())
        self.now += 1000
        self.store.untidy = False
        self.knowledge.closings.forget()
        # So the file gets written anew.
        self.assertTrue(self.store.untidy)
        for text in (OWNER, CUSTOMER, "One report is lost", CUSTOMER_ENTRY["x"]):
            self.assertNotIn(text, self.stored())
        self.open()
        self.assertEqual(self.evidence().breaches, breaches)
        self.assertEqual(self.repair().standing_ceiling, before.standing_ceiling)
        self.assertTrue(self.repair().reentry_eligible)
        self.refused(409, "no open order", self.say, placed, "harm", CUSTOMER)
        listed = self.listed()
        self.assertEqual(listed["without_key"], [])
        for name in ("repair", "reason", "terminator"):
            self.assertIsNone(listed[name])
        self.knowledge.closings.forget()
        self.assertEqual(self.evidence().breaches, breaches)

    def test_an_open_breach_is_never_forgotten(self):
        self.now += 5000 * DAY
        self.knowledge.closings.forget()
        self.assertIn(CUSTOMER, self.stored())
        self.assertFalse(self.repair().reentry_eligible)

    def stored(self):
        """Return everything about breaches in the database."""
        tables = ("breaches", "reconciled", "repairs", "statements", "party_keys")
        with self.store.read() as db:
            return json.dumps(
                [db.execute(f"SELECT * FROM {name}").fetchall() for name in tables]
            )


if __name__ == "__main__":
    unittest.main()
