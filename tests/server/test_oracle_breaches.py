"""The breaches in the zone, and what they mean for the agents."""

import unittest
from unittest.mock import patch

import rfc8785
from kinetic_trust_library.v3.api import ValidationError
from kinetic_trust_library.v3.wire_precision import wire_floor

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.sources import Sources
from kinetic_trust_service.server.oracle import breaches

from .oracle import AGENT, NOW, OPERATOR, OTHER, KnowledgeCase
from .zone import REPORT, zone_rules

ENTRY = "act-outside-decision"
AWAY = "seeking-without-attendance"
DAY = 86_400_000


class BreachCase(KnowledgeCase):
    def setUp(self):
        super().setUp()
        self.register()
        self.register(
            agent_id=OTHER,
            lineage_id="lineage-2",
            metadata={"name": "x", "purpose": "x", "owner": "team-others"},
        )

    def enter(self, agent=AGENT, *, late=0, **changes):
        body = {
            "agent_id": agent,
            "entry_class": ENTRY,
            "breached_at": write_time(self.now - late),
            "affected": ["zone:test"],
            "reason": "It wrote another report than it had asked for",
            **changes,
        }
        return self.knowledge.breaches.enter(body, by=OPERATOR)

    def written(self):
        """Return the standing as a record has it, rounded down."""
        return float(wire_floor(self.knowledge.standing(AGENT)))

    def evidence(self, agent=AGENT):
        return self.knowledge.evidence(agent, REPORT)

    def sources(self, agent=AGENT):
        operation = self.rules.operation(REPORT, agent=agent, request_id="r-1")
        evidence = self.evidence(agent)
        return operation, Sources(self.rules.policy, operation, lambda _: evidence)

    def repair(self, agent=AGENT):
        operation, sources = self.sources(agent)
        return sources.repair.evaluate(
            actual_operation=operation,
            evaluated_at=self.now // 1000,
            clock_healthy=True,
        )

    def ambient(self, agent=AGENT):
        operation, sources = self.sources(agent)
        return sources.ambient.evaluate(
            actual_operation=operation,
            evaluated_at=self.now // 1000,
            clock_healthy=True,
        )


class Barring(BreachCase):
    def test_an_open_breach_bars_its_agent(self):
        self.assertTrue(self.repair().reentry_eligible)
        name = self.enter()
        self.assertRegex(name, r"\Abreach-[0-9a-f-]{36}\Z")
        self.open()
        found = self.repair()
        self.assertFalse(found.reentry_eligible)
        self.assertEqual(found.reason, "REPAIR_UNRECONCILED")
        self.assertTrue(self.repair(OTHER).reentry_eligible)

    def test_time_does_not_end_a_breach(self):
        self.enter()
        self.now += 1000 * DAY
        self.assertFalse(self.repair().reentry_eligible)

    def test_the_whole_entry_is_what_library_needs(self):
        standing = self.written()
        self.enter(late=5000)
        (entry,) = self.evidence().breaches
        self.assertRegex(entry.pop("breach_anchor"), r"\Asha256:[0-9a-f]{64}\Z")
        self.assertEqual(
            entry,
            {
                "entry_class": ENTRY,
                "standing_at_breach": standing,
                "previous_delta": 0,
                "breached_at": NOW - 5,
                # This goes into the records of decisions, so it names nobody.
                "breaching_terminator": "party-1",
                "required_parties": ["party-1", "party-2"],
                "record_facts": None,
                "resilience_since_record": None,
            },
        )

    def test_a_new_name_does_not_shed_a_breach(self):
        """KTP-REPAIR: it attaches to the lineage, and to all that come from it."""
        self.enter()
        new = "agent:guarantor:7gen:optimized:00000001"
        self.register(agent_id=new)
        self.assertFalse(self.repair(new).reentry_eligible)

    def test_a_new_registration_does_not_shed_a_breach(self):
        self.enter()
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.register(lineage_id="lineage-3")
        self.assertFalse(self.repair().reentry_eligible)

    def test_a_breach_that_shows_after_the_removal_is_not_shed(self):
        """The guide tells the operator to remove an agent first, and to look then."""
        self.now += 5000
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 5000
        self.enter(late=7000)
        self.assertEqual(self.records()[-1]["content"]["lineage_id"], "lineage-1")
        self.assertEqual(self.records()[-1]["content"]["terminator"], "team-reports")
        new = "agent:guarantor:7gen:optimized:00000001"
        self.register(agent_id=new)
        self.register(lineage_id="lineage-3")
        self.assertFalse(self.repair(new).reentry_eligible)
        self.assertFalse(self.repair().reentry_eligible)

    def test_a_breach_belongs_to_the_registration_of_its_time(self):
        self.now += 5000
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 5000
        self.register(lineage_id="lineage-3")
        for late, lineage in (
            (20_000, "lineage-1"),
            # At that time it was not registered. The next registration is closer.
            (1, "lineage-1"),
            (0, "lineage-3"),
        ):
            with self.subTest(late=late):
                self.enter(late=late)
                content = self.records()[-1]["content"]
                self.assertEqual(content["lineage_id"], lineage)

    def test_a_later_breach_costs_at_least_as_much_as_the_one_before(self):
        rules = zone_rules()
        rules["repair"]["classes"][ENTRY]["delta"] = 0.5
        self.open(rules)
        standing = self.written()
        self.enter(late=2000)
        self.enter(entry_class=AWAY)
        first, second = self.evidence().breaches
        self.assertEqual(first["previous_delta"], 0)
        self.assertEqual(second["previous_delta"], 0.5)
        self.assertEqual(first["standing_at_breach"], standing)
        self.assertAlmostEqual(second["standing_at_breach"], standing / 2, places=9)
        self.assertAlmostEqual(
            float(self.repair().standing_ceiling), standing / 4, places=9
        )

    def test_a_cheaper_breach_does_not_make_the_next_one_cheaper(self):
        rules = zone_rules()
        rules["repair"]["classes"][ENTRY]["delta"] = 0.5
        self.open(rules)
        self.enter(late=2000)
        self.enter(late=1000, entry_class=AWAY)
        self.enter(entry_class=AWAY)
        before = [entry["previous_delta"] for entry in self.evidence().breaches]
        self.assertEqual(before, [0, 0.5, 0.5])
        self.assertFalse(self.repair().reentry_eligible)

    def test_many_breaches_of_one_agent_can_be_judged(self):
        """Each one makes the number longer, and Library takes only so many digits."""
        for late in range(30):
            self.enter(late=late * 1000)
        self.assertEqual(self.repair().reason, "REPAIR_UNRECONCILED")

    def test_breaches_can_be_entered_in_any_order(self):
        """The order of the acts counts, and Library refuses any other."""
        self.enter()
        self.enter(late=3000, entry_class=AWAY)
        self.enter(late=1000)
        self.enter()
        times = [entry["breached_at"] for entry in self.evidence().breaches]
        self.assertEqual(times, [NOW - 3, NOW - 1, NOW, NOW])
        self.assertFalse(self.repair().reentry_eligible)

    def test_the_agent_has_no_standing_while_a_breach_is_open(self):
        self.enter()
        operation, sources = self.sources()
        with self.assertRaisesRegex(ValidationError, "REPAIR_UNRECONCILED"):
            sources.standing(evaluated_at=NOW)


class Zonewide(BreachCase):
    def test_a_zone_without_a_breach_has_its_declared_capacity(self):
        found = self.ambient()
        self.assertEqual(found.capacity.effective_capacity, 4)
        self.assertEqual(found.pressure_floor, 0)
        self.assertTrue(found.criticality_valid)
        self.assertFalse(found.consequential_hosting_forbidden)

    def test_one_open_breach_stops_the_whole_zone(self):
        """Nobody can record a reconciliation yet, so the zone has shown no repair."""
        self.enter(OTHER)
        for days in (0, 1, 2, 30):
            with self.subTest(days=days):
                self.now = NOW * 1000 + days * DAY
                found = self.ambient(AGENT)
                self.assertEqual(found.capacity.effective_capacity, 0)
                self.assertTrue(found.consequential_hosting_forbidden)

    def test_every_breach_is_counted_once_in_its_time(self):
        start = self.rules.windows(NOW)[-1][0] * 1000
        self.now = start - 1
        self.enter()
        self.now = start
        self.enter()
        self.enter(OTHER, entry_class=AWAY)
        self.now = NOW * 1000
        self.enter()
        ledger = self.evidence().ledger
        none = dict.fromkeys(self.rules.breach_classes, 0)
        self.assertEqual(
            ledger["current"],
            {
                "prior_stock": 1,
                "prior_stock_by_class": {**none, ENTRY: 1},
                "arrivals": [
                    {"lineage": "lineage-1", "counts": {ENTRY: 1}},
                    {"lineage": "lineage-2", "counts": {AWAY: 1}},
                ],
                "prior_banked_excess": 0,
                "prior_bank_by_class": none,
                "retired_excess": 0,
                "retired_excess_by_class": none,
            },
        )
        # The window of today is not over yet.
        self.assertEqual(
            ledger["running"]["arrivals"],
            [{"lineage": "lineage-1", "counts": {ENTRY: 1}}],
        )
        flags = [window["backlog_positive"] for window in ledger["capacity_windows"]]
        self.assertEqual(flags, [False] * 5 + [True] * 2)
        last = ledger["capacity_windows"][-1]["backlog_by_class"]
        self.assertEqual({name for name in last if last[name]}, {ENTRY, AWAY})
        self.assertEqual(ledger["reproduction_at_idle"], {"n": "1", "d": "10"})
        self.assertEqual(self.ambient().metrics.open_stock, 4)

    def test_the_arrival_counts_and_not_the_act(self):
        """KTP-REPAIR counts breaches that enter the audit chain in a window."""
        self.enter(late=300 * DAY)
        ledger = self.evidence().ledger
        self.assertEqual(ledger["current"]["prior_stock"], 0)
        self.assertEqual(len(ledger["running"]["arrivals"]), 1)

    def test_the_roots_are_those_who_answer_for_the_agents(self):
        self.assertEqual(self.evidence().ledger["accountable_roots"], 2)
        metadata = {"owner": "team-reports"}
        self.knowledge.agents.change(OTHER, {"metadata": metadata}, by=OPERATOR)
        self.assertEqual(self.evidence().ledger["accountable_roots"], 1)
        metadata = {"owner": "team-others"}
        self.knowledge.agents.change(OTHER, {"metadata": metadata}, by=OPERATOR)
        self.assertEqual(self.evidence().ledger["accountable_roots"], 2)
        self.knowledge.agents.remove(OTHER, by=OPERATOR)
        self.assertEqual(self.evidence().ledger["accountable_roots"], 1)

    def test_every_change_changes_the_head(self):
        heads = [self.evidence().ledger["ledger_head"]]
        name = self.enter()
        heads.append(self.evidence().ledger["ledger_head"])
        self.enter()
        heads.append(self.evidence().ledger["ledger_head"])
        self.assertEqual(len(set(heads)), 3)
        self.assertEqual(self.evidence().ledger["window_ledger_head"], heads[-1])
        self.knowledge.breaches.withdraw(name, "A mistake", by=OPERATOR)
        self.assertNotIn(self.evidence().ledger["ledger_head"], heads)


class InTheChain(BreachCase):
    """KTP-REPAIR names a breach by the hash of its record in the audit chain."""

    def setUp(self):
        super().setUp()
        self.name = self.enter()
        self.record = self.records()[-1]["record_id"]

    def confirm(self, name, digit):
        with self.store.write() as db:
            self.knowledge.breaches.confirmed(db, name, "sha256:" + digit * 64)

    def anchor(self):
        (entry,) = self.evidence().breaches
        return entry["breach_anchor"]

    def test_the_hash_becomes_its_name(self):
        before = self.anchor()
        self.assertIsNone(self.knowledge.breaches.listed()[0]["anchor"])
        self.confirm("fr-other", "b")
        self.assertEqual(self.anchor(), before)
        self.confirm(self.record, "a")
        self.assertEqual(self.anchor(), "sha256:" + "a" * 64)
        (listed,) = self.knowledge.breaches.listed()
        self.assertEqual(listed["anchor"], "sha256:" + "a" * 64)
        self.open()
        self.assertEqual(self.anchor(), "sha256:" + "a" * 64)

    def test_a_breach_bars_before_and_after(self):
        self.assertFalse(self.repair().reentry_eligible)
        self.confirm(self.record, "a")
        self.assertFalse(self.repair().reentry_eligible)


class Entering(BreachCase):
    def test_a_breach_is_recorded(self):
        name = self.enter()
        record = self.records()[-1]
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(
            record["reason"], "It wrote another report than it had asked for"
        )
        self.assertEqual(
            record["content"],
            {
                "event": "breach_entered",
                "by": OPERATOR,
                "breach_id": name,
                "entry_class": ENTRY,
                "breached_at": write_time(self.now),
                "lineage_id": "lineage-1",
                "standing_at_breach": self.written(),
                "terminator": "team-reports",
                "affected": ["zone:test"],
                "parties": {"zone:test": ["zone:test"]},
            },
        )

    def test_a_breach_from_before_1970(self):
        """Library counts from then on."""
        late = self.now + 1
        self.refused(400, "breached_at: .* 1970", self.enter, late=late)
        self.enter(late=self.now)

    def test_the_owner_of_an_agent_that_was_harmed_is_a_party(self):
        """KTP-REPAIR names each party by the terminator of its chain."""
        self.enter(affected=[OTHER, "customer 12"])
        content = self.records()[-1]["content"]
        self.assertEqual(content["affected"], [OTHER, "customer 12"])
        self.assertEqual(
            content["parties"],
            {"team-others": [OTHER], "customer 12": ["customer 12"]},
        )
        (entry,) = self.evidence().breaches
        self.assertEqual(len(entry["required_parties"]), 3)
        unknown = "agent:guarantor:7gen:optimized:00000000"
        self.refused(400, f"{unknown} was never", self.enter, affected=[unknown])

    def test_the_owner_then_counts_and_not_the_one_now(self):
        self.now += 5000
        metadata = {"owner": "team-new"}
        self.knowledge.agents.remove(OTHER, by=OPERATOR)
        self.now += 5000
        self.register(
            agent_id=OTHER,
            lineage_id="lineage-2",
            metadata={"name": "x", "purpose": "x", **metadata},
        )
        self.enter(affected=[OTHER], late=8000)
        content = self.records()[-1]["content"]
        self.assertEqual(content["parties"], {"team-others": [OTHER]})

    def test_a_change_of_the_agent_does_not_change_whose_it_was(self):
        """KTP-REPAIR attaches a breach to who answered for the agent then."""
        start = self.now
        change = self.knowledge.agents.change
        for number in (1, 2, 3):
            self.now += 1000
            change(AGENT, {"metadata": {"owner": f"team-{number}"}}, by=OPERATOR)
        # The last one of a moment holds from then on.
        change(AGENT, {"metadata": {"owner": "team-4"}}, by=OPERATOR)
        self.now += 1000
        for late, owner in (
            (5000, "team-reports"),
            (4000, "team-reports"),
            (3001, "team-reports"),
            (3000, "team-1"),
            (1001, "team-2"),
            (1000, "team-4"),
            (0, "team-4"),
        ):
            with self.subTest(late):
                self.enter(affected=[AGENT], late=late)
                content = self.records()[-1]["content"]
                self.assertEqual(content["terminator"], owner)
                self.assertEqual(content["parties"], {owner: [AGENT]})
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.enter(affected=[AGENT], late=2500)
        self.assertEqual(self.records()[-1]["content"]["terminator"], "team-1")
        self.assertEqual(self.now, start + 4000)

    def test_a_breach_does_not_affect_more_people_than_a_record_can_name(self):
        names = [f"customer {number}" for number in range(101)]
        self.refused(400, "affected.*100", self.enter, affected=names)
        self.enter(affected=names[1:])

    def test_a_breach_that_was_a_mistake_can_be_withdrawn(self):
        first, second = self.enter(), self.enter()
        self.knowledge.breaches.withdraw(first, "The log was wrong", by=OPERATOR)
        self.assertEqual(
            [entry["breach_id"] for entry in self.knowledge.breaches.listed()],
            [second],
        )
        record = self.records()[-1]
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(record["reason"], "The log was wrong")
        self.assertEqual(
            record["content"],
            {"event": "breach_withdrawn", "by": OPERATOR, "breach_id": first},
        )
        self.knowledge.breaches.withdraw(second, "The same", by=OPERATOR)
        self.assertTrue(self.repair().reentry_eligible)
        self.assertEqual(self.ambient().pressure_floor, 0)

    def test_the_names_of_the_affected_have_a_largest_size(self):
        """An order has all of them, and everybody signs it."""
        name = "Example Customer Ltd"
        size = len(rfc8785.dumps({name: [name]}))
        with patch.object(breaches, "LONGEST_NAMES", size):
            self.enter(affected=[name])
        with patch.object(breaches, "LONGEST_NAMES", size - 1):
            self.refused(400, "too long", self.enter, affected=[name])

    def test_only_a_known_breach_can_be_withdrawn(self):
        name = self.enter()
        withdraw = self.knowledge.breaches.withdraw
        for unknown in ("breach-1", [name], None):
            self.refused(404, "no such breach", withdraw, unknown, "x", by=OPERATOR)
        self.refused(400, "reason", withdraw, name, "", by=OPERATOR)

    def test_the_operator_sees_every_breach(self):
        name = self.enter()
        (found,) = self.knowledge.breaches.listed()
        self.assertEqual(
            found,
            {
                "breach_id": name,
                "agent_id": AGENT,
                "lineage_id": "lineage-1",
                "entry_class": ENTRY,
                "breached_at": write_time(self.now),
                "entered_at": write_time(self.now),
                "anchor": None,
                "rule": None,
                "terminator": "team-reports",
                "affected": ["zone:test"],
                "parties": {"zone:test": ["zone:test"]},
                "reason": "It wrote another report than it had asked for",
            },
        )

    def test_the_form_is_checked(self):
        for changes, text in (
            ({"entry_class": "annoying"}, "entry_class"),
            ({"entry_class": []}, "entry_class"),
            ({"breached_at": write_time(self.now + 1)}, "future"),
            ({"breached_at": "today"}, "time"),
            ({"breached_at": 5}, "time"),
            ({"affected": []}, "affected"),
            ({"affected": "x"}, "affected"),
            ({"affected": ["x", "x"]}, "affected"),
            ({"affected": [1]}, "affected"),
            ({"reason": ""}, "reason"),
            ({"more": 1}, "more is unknown"),
        ):
            with self.subTest(changes=changes):
                self.refused(400, text, self.enter, **changes)
        unknown = "agent:guarantor:7gen:optimized:00000000"
        self.refused(404, "no such agent", self.enter, unknown)
        self.refused(400, "agent_id", self.enter, 5)

    def test_a_change_counts_only_with_its_record(self):
        name = self.enter()
        self.knowledge = self.fail_to_record()
        with self.assertRaises(OSError):
            self.enter(OTHER)
        with self.assertRaises(OSError):
            self.knowledge.breaches.withdraw(name, "x", by=OPERATOR)
        self.assertEqual(len(self.knowledge.breaches.listed()), 1)


class ActingAfterARefusal(BreachCase):
    """The enforcement point has found something that a refused agent did."""

    PEP = "pep:zone:test:pep-1"

    def tell(self, name="bypass-1", agent=AGENT, *, late=0, **changes):
        body = {
            "bypass_id": name,
            "decision_id": "decision-1",
            "agent_id": agent,
            "decided_at": write_time(self.now - late),
            **changes,
        }
        return self.knowledge.bypassed.enter(body, by=self.PEP)

    def test_it_is_a_breach_of_the_agent(self):
        name = self.tell(late=5000)
        (breach,) = self.knowledge.breaches.listed()
        self.assertEqual(
            {k: breach[k] for k in ("breach_id", "agent_id", "entry_class", "parties")},
            {
                "breach_id": name,
                "agent_id": AGENT,
                "entry_class": ENTRY,
                "parties": {"zone:test": ["zone:test"]},
            },
        )
        self.assertEqual(breach["breached_at"], write_time(self.now - 5000))
        self.assertIn("decision-1", breach["reason"])
        self.assertEqual(self.records()[-1]["content"]["by"], self.PEP)
        self.assertFalse(self.repair().reentry_eligible)

    def test_it_is_told_twice(self):
        """The answer can be lost, and the operator can have taken it back since."""
        name = self.tell()
        self.assertEqual(self.tell(), name)
        self.knowledge.breaches.withdraw(name, "It was a test", by=OPERATOR)
        self.open()
        self.assertEqual(self.tell(), name)
        self.assertEqual(self.knowledge.breaches.listed(), [])

    def test_the_same_refusal_and_another_act(self):
        """What became of the first breach does not matter."""
        first = self.tell()
        self.knowledge.breaches.withdraw(first, "It was a test", by=OPERATOR)
        second = self.tell("bypass-2")
        self.assertNotEqual(first, second)
        (breach,) = self.knowledge.breaches.listed()
        self.assertEqual(breach["breach_id"], second)

    def test_a_clock_that_is_a_little_ahead(self):
        self.tell(late=-2000)
        (breach,) = self.knowledge.breaches.listed()
        self.assertEqual(breach["breached_at"], write_time(self.now))

    def test_an_agent_that_is_gone(self):
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 5000
        self.tell(late=6000)
        self.assertEqual(self.knowledge.breaches.listed()[0]["agent_id"], AGENT)

    def test_what_makes_no_sense(self):
        unknown = "agent:guarantor:7gen:optimized:00000000"
        self.refused(404, "no such agent", self.tell, agent=unknown)
        for text, changes in (
            ("agent_id", {"agent_id": 5}),
            ("decision_id", {"decision_id": ""}),
            ("decision_id", {"decision_id": 5}),
            ("bypass_id", {"bypass_id": ""}),
            ("decided_at", {"decided_at": "yesterday"}),
            ("more", {"more": 1}),
        ):
            with self.subTest(changes=changes):
                self.refused(400, text, self.tell, **changes)


if __name__ == "__main__":
    unittest.main()
