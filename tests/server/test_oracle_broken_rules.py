"""Rules that are broken themselves, because breaches under them recur."""

import unittest
from unittest.mock import patch

from kinetic_trust_service.server.oracle import broken_rules

from .oracle import AGENT, OPERATOR, OTHER
from .repairing import AUTHORITY, OWNER, VERIFIER
from .test_oracle_breaches import AWAY, DAY, ENTRY
from .test_oracle_closing import OTHERS, THEIR_KEY, UNREPAIRED, ClosingCase
from .test_rules import changed

TEXT = "An agent asks a person before it writes more than ten reports a day"
THEIRS = "team-others"


class RuleCase(ClosingCase):
    def setUp(self):
        super().setUp()
        self.declare(("key-5", OTHERS[1]))
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)

    def look(self):
        """Do what the program does every few seconds, and return the broken rules."""
        for job in self.knowledge.jobs:
            job()
        return [found for found in self.repairs.listed() if found["rule"]]

    def open_rules(self):
        return [found for found in self.look() if found["closed"] is None]

    def change(self):
        """Declare other rules."""
        self.now += 5000
        self.open(changed("margins/allow", 0.3))

    def ready(self):
        """Bring rules so far that somebody can order their repair."""
        self.close(self.names[0])
        self.change()

    def order_other(self, *, words=TEXT, breach=None, **more):
        body = {
            "breach_id": breach or self.breach,
            "verifier": VERIFIER,
            "replace": True,
            "amendment": words,
            **more,
        }
        return self.repairs.order(body, by=OPERATOR)

    def speak(self, order, *, people=(OWNER, THEIRS)):
        """Let everybody say their part except the verifier."""
        until = self.now // 1000 + 9
        self.say(order, "seek", AUTHORITY, attend_until=until)
        self.say(order, "acknowledge", AUTHORITY)
        for person in people:
            self.say(order, "harm", person, **(THEIR_KEY if person == THEIRS else {}))

    def amend(self, *, confirmed=True):
        """Go the whole way for rules that are broken."""
        (found,) = self.open_rules()
        self.breach = found["breach_id"]
        self.confirm()
        self.names = [
            each["breach_id"]
            for each in self.repairs.listed()
            if not each["rule"] and (each["closed"] or each["entry_class"] == ENTRY)
        ]
        if self.listed(self.names[0])["closed"] is None:
            self.close(self.names[0])
        self.change()
        order = self.order_other()
        self.speak(order)
        self.verify()
        if confirmed:
            self.confirm()
        return order

    def recur(self, number=3, **more):
        """Let one agent do the same thing again and again."""
        return [self.enter(**more) for _ in range(number)]


class Recurring(RuleCase):
    def test_breaches_of_one_kind_break_the_rules(self):
        """KTP-REPAIR: at the recurrence that the zone declares."""
        # Otherwise two lineages with no repair would be too much for this zone.
        self.open(changed("repair/lineage_share", 0.25))
        self.recur(2)
        self.assertEqual(self.look(), [])
        self.enter(OTHER)
        (found,) = self.look()
        self.assertEqual(found["rule"]["pattern"], ENTRY)
        self.assertEqual(found["entry_class"], "broken-rule")
        # The zone answers for its rules.
        self.assertEqual(found["terminator"], AUTHORITY)
        self.assertRegex(found["reason"], f"3 breaches of the class {ENTRY}")
        self.assertIsNone(found["anchor"])
        self.confirm()
        self.assertEqual(len(self.look()), 1)
        self.enter()
        self.assertEqual(len(self.look()), 1)

    def test_the_record_names_what_let_it_happen(self):
        names = self.recur()
        (found,) = self.look()
        record = self.records()[-1]
        self.assertIsNone(record["agent_id"])
        self.assertEqual(record["reason"], found["reason"])
        self.assertEqual(
            record["content"],
            {
                "event": "rules_broken",
                "breach_id": found["breach_id"],
                "pattern": ENTRY,
                "terminator": AUTHORITY,
                "rules_version": 1,
                "definition": self.rules.definition,
                "breaches": names,
            },
        )

    def test_the_zone_declares_how_many_it_takes(self):
        self.open(changed("repair/recurrence", 1))
        self.assertEqual(self.look(), [])
        self.enter()
        self.enter(entry_class=AWAY)
        found = self.look()
        self.assertEqual({each["rule"]["pattern"] for each in found}, {ENTRY, AWAY})

    def test_only_breaches_of_one_kind_and_one_time_belong_together(self):
        self.recur(2)
        self.enter(entry_class=AWAY)
        self.assertEqual(self.look(), [])
        self.now += 9 * DAY
        self.enter()
        self.assertEqual(self.look(), [])

    def test_who_enters_a_breach_late_does_not_hide_the_pattern(self):
        self.recur(late=20 * DAY)
        self.assertEqual(len(self.look()), 1)

    def test_repairs_do_not_hide_the_pattern(self):
        for name in self.recur():
            self.close(name)
        self.assertEqual(len(self.look()), 1)

    def test_other_rules_do_not_hide_the_pattern(self):
        """What a change is worth only a repair of the rules can say."""
        self.recur(2)
        self.open(changed("margins/allow", 0.3))
        self.now += 5000
        self.enter()
        self.assertEqual(len(self.look()), 1)

    def test_a_breach_that_never_was_one_does_not_count(self):
        *_, last = self.recur()
        (found,) = self.look()

        def withdraw(name):
            self.knowledge.breaches.withdraw(name, "A mistake", by=OPERATOR)

        withdraw(found["breach_id"])
        self.assertIsNone(self.records()[-1]["agent_id"])
        # As long as there is the pattern, that changes nothing.
        (found,) = self.look()
        withdraw(last)
        withdraw(found["breach_id"])
        self.assertEqual(self.look(), [])

    def test_nothing_happens_while_nobody_trusts_the_clock(self):
        self.recur()
        self.clock.distrust()
        self.assertEqual(self.look(), [])
        self.clock.trust()
        self.assertEqual(len(self.look()), 1)

    def test_it_lowers_and_stops_no_agent(self):
        """It is a duty of who made the rules."""

        def seen():
            evidence = self.evidence()
            account = {**self.knowledge.account(), "reproduction": None}
            with self.store.read() as db:
                barred = self.knowledge.breaches.barred(db)
                ceilings = self.knowledge.breaches.ceilings(db)
            state = {
                name: value
                for name, value in evidence.ledger.items()
                if "head" not in name and name != "reproduction_at_idle"
            }
            return evidence.breaches, account, state, barred, ceilings

        for name in self.recur():
            self.close(name)
        before = seen()
        self.assertEqual(len(self.look()), 1)
        self.assertEqual(seen(), before)
        self.open()
        self.assertEqual(seen(), before)
        self.assertIsNotNone(self.knowledge.shown(AGENT)["current_e_base"])

    def test_it_counts_as_a_breach_that_came_from_another_one(self):
        """KTP-REPAIR names it for the reproduction, which the zone has to measure."""
        self.recur()
        self.assertEqual(self.evidence().ledger["reproduction_at_idle"], 0)
        self.look()
        found = self.evidence().ledger["reproduction_at_idle"]
        self.assertEqual(found, {"n": "1", "d": "10"})
        self.now += 9 * DAY
        self.assertEqual(self.evidence().ledger["reproduction_at_idle"], 0)

    def test_the_operator_is_told(self):
        self.recur()
        self.look()
        found = "".join(self.repairs.warnings())
        self.assertIn(f"3 breaches of the class {ENTRY}", found)
        self.assertIn("ktp-admin breach order", found)

    def test_the_operator_is_told_only_until_the_order(self):
        first, *_ = self.recur()
        (found,) = self.look()
        self.breach = found["breach_id"]
        self.confirm()
        self.close(first)
        self.change()
        self.assertIn("Declare other rules", "".join(self.repairs.warnings()))
        self.order_other()
        self.assertNotIn("Declare other rules", "".join(self.repairs.warnings()))


class Tiers(RuleCase):
    """KTP-REPAIR: a tier that was entered is a pattern of its own."""

    def enter_tier(self):
        first, second = self.enter(), self.enter(OTHER)
        self.close(first)
        self.others_repair(second, harmed=AUTHORITY)
        self.assertEqual(self.knowledge.account()["tier"], "reserve-gone")

    def leave_tier(self):
        self.now += DAY
        self.close(self.enter())
        self.now += 8 * DAY
        self.assertEqual(self.knowledge.account()["tier"], "normal")

    def changes(self):
        return [
            (record["content"]["before"], record["content"]["now"])
            for record in self.records()
            if record["content"]["event"] == "tier_changed"
        ]

    def test_a_tier_breaks_the_rules(self):
        self.enter_tier()
        (found,) = self.look()
        self.assertEqual(found["rule"]["pattern"], "tier")
        # What in the rules let it happen.
        self.assertRegex(found["reason"], "reserve-gone.* capacity of 4 .*criticality")
        change = self.records()[-1]
        self.assertEqual(
            change["content"],
            {
                "event": "tier_changed",
                "before": "normal",
                "now": "reserve-gone",
                "breach_id": found["breach_id"],
            },
        )
        self.assertEqual(len(self.look()), 1)
        self.assertEqual(self.changes(), [("normal", "reserve-gone")])

    def test_the_operator_is_told_until_the_zone_has_recovered(self):
        def told():
            found = self.knowledge.warnings_of_breaches()
            return [each for each in found if "tier" in each]

        self.assertEqual(told(), [])
        self.enter_tier()
        (found,) = told()
        self.assertRegex(
            found, "in the tier reserve-gone of KTP-REPAIR.* 7 whole windows"
        )
        self.leave_tier()
        self.assertEqual(told(), [])

    def test_the_end_of_a_tier_repairs_no_rule(self):
        self.enter_tier()
        self.look()
        self.leave_tier()
        self.confirm()
        self.assertEqual(len(self.look()), 1)
        self.assertEqual(self.changes(), [("reserve-gone", "normal")])
        self.enter_tier()
        # The same rules are still broken.
        self.assertEqual(len(self.look()), 1)
        self.assertEqual(self.changes(), [("normal", "reserve-gone")])

    def test_a_withdrawal_does_not_hide_a_tier(self):
        self.enter_tier()
        (found,) = self.look()
        self.knowledge.breaches.withdraw(found["breach_id"], "No", by=OPERATOR)
        (again,) = self.look()
        self.assertNotEqual(again["breach_id"], found["breach_id"])

    def test_an_account_that_library_refuses_changes_no_tier(self):
        self.enter_tier()
        self.look()
        self.knowledge.account = lambda: None
        self.knowledge.broken.look()
        self.assertEqual(self.changes(), [("normal", "reserve-gone")])

    def test_a_higher_tier_breaks_rules_again_that_were_repaired(self):
        self.enter_tier()
        self.amend()
        self.assertEqual(self.open_rules(), [])
        self.knowledge.account = lambda: {"tier": "debt-growth"}
        self.knowledge.broken.look()
        self.assertEqual(len(self.open_rules()), 1)
        for tier in ("reserve-gone", "crisis"):
            # As long as they are broken, that is one breach.
            self.knowledge.account = lambda tier=tier: {"tier": tier}
            self.knowledge.broken.look()
            self.assertEqual(len(self.open_rules()), 1)

    def test_library_hears_that_a_tier_needs_its_record(self):
        self.enter_tier()
        with patch.object(
            broken_rules,
            "project_rule_repairs",
            wraps=broken_rules.project_rule_repairs,
        ) as judged:
            self.amend()
        self.assertTrue(judged.call_args.kwargs["tier_record_required"])

    def test_a_lower_tier_breaks_nothing(self):
        self.enter_tier()
        self.knowledge.account = lambda: {"tier": "crisis"}
        self.amend()
        self.knowledge.account = lambda: {"tier": "reserve-gone"}
        self.knowledge.broken.look()
        self.assertEqual(self.open_rules(), [])
        self.assertEqual(self.changes()[-1], ("crisis", "reserve-gone"))


class Amending(RuleCase):
    """The repair of rules, which KTP-REPAIR calls an amendment."""

    def setUp(self):
        super().setUp()
        self.names = self.recur()
        (found,) = self.look()
        self.breach = found["breach_id"]
        self.confirm()

    def test_rules_are_repaired_only_by_other_rules(self):
        self.close(self.names[0])
        for path, value in (
            ("version", 1),
            ("version", 2),
            ("software/service", "another"),
        ):
            rules = changed(path, value)
            with self.subTest(path, value=value):
                self.open(rules)
                self.refused(409, "same rules", self.order_other)
        self.change()
        self.order_other()

    def test_an_amendment_cites_the_repairs_that_led_to_it(self):
        """KTP-REPAIR: one that cites none is no repair."""
        self.change()
        self.refused(409, "None of the breaches", self.order_other)
        self.close(self.names[1], confirmed=False)
        self.refused(409, "None of the breaches", self.order_other)
        self.confirm()
        self.close(self.enter(entry_class=AWAY))
        order = self.order_other()
        closed = self.listed(self.names[1])["closed"]
        self.assertEqual(order["amendment"]["cites"], [closed["anchor"]])

    def test_it_cites_what_happened_under_the_broken_rules(self):
        """Somebody can learn of a breach late. One under the new rules led to none."""
        self.ready()
        self.now += 5000
        late = self.enter(late=DAY)
        self.close(late)
        self.close(self.enter())
        cites = self.order_other()["amendment"]["cites"]
        names = self.names[0], late
        found = {self.listed(name)["closed"]["anchor"] for name in names}
        self.assertEqual(set(cites), found)

    def test_the_order_says_what_changed(self):
        before = self.rules.definition
        self.ready()
        order = self.order_other()
        self.assertEqual(
            {name: order["amendment"][name] for name in ("text", "before", "after")},
            {"text": TEXT, "before": before, "after": self.rules.definition},
        )
        self.assertEqual(order["seeker"], AUTHORITY)
        # Everybody who answers for an agent that these rules bind.
        self.assertEqual(order["affected"], {OWNER: [AGENT], THEIRS: [OTHER]})
        self.assertEqual(order["breach"]["agent_id"], AUTHORITY)
        self.assertEqual(self.records()[-1]["content"]["order"], order)
        self.assertIsNone(self.records()[-1]["agent_id"])

    def test_who_is_bound_is_asked_at_the_time_of_the_order(self):
        self.ready()
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        new = "agent:guarantor:7gen:optimized:00000001"
        self.register(agent_id=new, lineage_id="lineage-3")
        # The one that is gone was the one that did it, so the rules bound it.
        found = {OWNER: sorted([AGENT, new]), THEIRS: [OTHER]}
        self.assertEqual(self.order_other()["affected"], found)

    def test_only_the_repair_of_rules_has_an_amendment(self):
        self.ready()
        name = self.names[1]
        self.refused(400, "amendment", self.order_other, breach=name)
        self.refused(400, "amendment", self.order, confirmed=False)
        self.refused(400, "amendment", self.order_other, words="")

    def test_nobody_who_is_bound_verifies_it(self):
        self.ready()
        self.refused(400, "takes part", self.order_other, verifier=THEIRS)

    def test_the_same_order_comes_again(self):
        self.ready()
        order = self.order_other()
        self.assertEqual(self.order_other(replace=False), order)
        self.refused(409, "already", self.order_other, replace=False, words="Another")

    def test_other_rules_close_the_breach(self):
        order = self.amend(confirmed=False)
        self.assertEqual(len(self.open_rules()), 1)
        record = self.records()[-1]
        self.confirm()
        self.assertEqual(self.open_rules(), [])
        self.assertEqual(record["record_type"], "reconciliation")
        self.assertIsNone(record["agent_id"])
        content = record["content"]
        self.assertEqual(content.pop("verifier")["person"], VERIFIER)
        self.assertEqual(
            content,
            {
                "event": "rules_amended",
                "by": OPERATOR,
                "breach_id": self.breach,
                "breach_anchor": self.listed()["anchor"],
                "order_id": order["order_id"],
                "pattern": ENTRY,
                "amendment": order["amendment"],
                "parties": [AUTHORITY, THEIRS, OWNER],
                "acknowledged_by": AUTHORITY,
                "residual_harm": dict.fromkeys((OWNER, THEIRS), "One report is lost"),
                "unrepaired": [],
                "route_followed": False,
                "open_to": [THEIRS, OWNER],
            },
        )
        closed = self.listed()["closed"]
        self.assertEqual((closed["delta"], closed["ceiling"]), (None, None))
        self.assertEqual(self.look()[0]["closed"], closed)

    def test_library_judges_the_amendment(self):
        with patch.object(
            broken_rules,
            "project_rule_repairs",
            wraps=broken_rules.project_rule_repairs,
        ) as judged:
            self.amend()
        (state,), facts = judged.call_args
        (pattern,) = state["patterns"]
        self.assertEqual(facts["recurrence_limit"], 3)
        self.assertFalse(facts["tier_record_required"])
        self.assertEqual(pattern["occurrences"], 3)
        self.assertEqual(pattern["affected_parties"], [THEIRS, OWNER])
        self.assertEqual(pattern["amendment"]["verifier"], VERIFIER)
        self.assertEqual(pattern["amendment"]["oracle"], self.owner)
        self.assertEqual(pattern["amendment"]["residual_harm"], "declared")
        self.assertEqual(pattern["amendment"]["declined_parties"], [])
        self.assertEqual(len(state["reconciliation_records"]), 1)

    def test_library_hears_who_did_not_take_part(self):
        self.ready()
        self.speak(self.order_other(), people=(OWNER,))
        with patch.object(
            broken_rules,
            "project_rule_repairs",
            wraps=broken_rules.project_rule_repairs,
        ) as judged:
            self.verify(route_followed=True)
        amendment = judged.call_args.args[0]["patterns"][0]["amendment"]
        self.assertEqual(amendment["residual_harm"], "undeclared")
        self.assertEqual(amendment["declined_parties"], [THEIRS])

    def test_rules_that_changed_again_need_another_order(self):
        self.ready()
        order = self.order_other()
        self.speak(order)
        self.open(changed("margins/allow", 0.35))
        self.refused(409, "changed again", self.verify)
        order = self.order_other()
        self.speak(order)
        self.verify()
        self.confirm()
        self.assertEqual(self.open_rules(), [])

    def test_who_answers_for_an_agent_has_to_take_part(self):
        """KTP-REPAIR has no exception for the rules."""
        self.ready()
        order = self.order_other()
        self.speak(order, people=(OWNER,))
        self.refused(409, "route was followed", self.verify)
        (name,) = self.verify(route_followed=True)
        found = self.listed(name)
        self.assertEqual((found["agent_id"], found["entry_class"]), (OTHER, AWAY))
        self.assertEqual(found["parties"], {AUTHORITY: [AUTHORITY]})

    def test_an_agent_that_came_later_can_be_absent_as_well(self):
        self.ready()
        self.now += DAY
        new = "agent:guarantor:7gen:optimized:00000001"
        owner = {"name": "x", "purpose": "x", "owner": "team-new"}
        self.register(agent_id=new, lineage_id="lineage-3", metadata=owner)
        self.speak(self.order_other())
        (name,) = self.verify(route_followed=True)
        self.assertEqual(self.listed(name)["lineage_id"], "lineage-3")

    def test_who_is_absent_is_asked_at_the_time_of_the_order(self):
        """The breach of the rules is older than the lineage that they bind now."""
        self.ready()
        self.now += DAY
        self.knowledge.agents.remove(OTHER, by=OPERATOR)
        owner = {"name": "x", "purpose": "x", "owner": THEIRS}
        self.register(agent_id=OTHER, lineage_id="lineage-3", metadata=owner)
        self.speak(self.order_other(), people=(OWNER,))
        (name,) = self.verify(route_followed=True)
        self.assertEqual(self.listed(name)["lineage_id"], "lineage-3")

    def test_breaches_under_the_other_rules_count_anew(self):
        self.amend()
        self.assertEqual(len(self.look()), 1)
        self.now += 5000
        self.recur(2)
        # This one happened under the rules that are repaired.
        self.enter(late=DAY)
        self.assertEqual(self.open_rules(), [])
        self.enter()
        self.assertEqual(len(self.open_rules()), 1)

    def test_what_happened_in_the_moment_of_the_change_counts_for_the_other_rules(self):
        self.amend()
        self.recur()
        self.assertEqual(len(self.open_rules()), 1)

    def test_another_start_does_not_date_the_rules(self):
        self.ready()
        self.now += 5000
        self.recur(2)
        self.now += 5000
        self.open(changed("margins/allow", 0.3))
        self.speak(self.order_other())
        self.verify()
        self.confirm()
        self.assertEqual(self.open_rules(), [])
        self.enter()
        self.assertEqual(len(self.open_rules()), 1)

    def test_an_amendment_repairs_only_its_own_pattern(self):
        self.recur(2, entry_class=AWAY)
        self.amend()
        self.now += 5000
        self.enter(entry_class=AWAY)
        (found,) = self.open_rules()
        self.assertEqual(found["rule"]["pattern"], AWAY)

    def test_who_goes_back_to_the_broken_rules_has_changed_nothing(self):
        self.amend()
        self.now += 5000
        self.open(changed("margins/allow", 0.35))
        self.assertEqual(self.open_rules(), [])
        self.now += 5000
        self.open()
        self.assertEqual(len(self.open_rules()), 1)

    def test_a_repair_that_is_gone_carries_no_amendment(self):
        self.ready()
        self.speak(self.order_other())
        self.knowledge.breaches.withdraw(self.names[0], "A mistake", by=OPERATOR)
        self.refused(409, "does not accept", self.verify)

    def test_a_wrong_clock_does_not_date_the_rules(self):
        """A date in the future would make every breach one from before the change."""
        right = self.now
        for trusted in (False, True):
            with self.subTest(trusted=trusted):
                self.setUp()
                self.close(self.names[0])
                if not trusted:
                    self.clock.distrust()
                self.now = right + 900 * DAY
                self.open(changed("margins/allow", 0.3))
                self.now = right + 5000
                if trusted:
                    # Nobody noticed it before the next start.
                    self.open(changed("margins/allow", 0.3))
                self.clock.trust()
                self.speak(self.order_other())
                self.verify()
                self.confirm()
                self.now += 5000
                self.recur()
                self.assertEqual(len(self.open_rules()), 1)

    def test_a_change_counts_only_with_its_record(self):
        self.confirm()
        self.recur(entry_class=AWAY)
        broken = self.fail_to_record().broken
        with self.assertRaises(OSError):
            broken.look()
        self.assertEqual(len(self.repairs.listed()), 7)
        self.assertEqual(len(self.open_rules()), 2)

    def test_the_repair_stays_open_to_everybody_it_bound(self):
        order = self.amend()
        before = self.evidence().ledger
        self.now += 5000
        self.say(order, "harm", THEIRS, **THEIR_KEY, **UNREPAIRED)
        self.assertFalse(self.dearer)
        record = self.records()[-1]
        self.assertIsNone(record["agent_id"])
        self.assertEqual(record["content"]["event"], "reconciliation_amended")
        self.assertNotIn("ceiling", record["content"])
        after = self.evidence().ledger
        # KTP-REPAIR counts it like every other one.
        self.assertEqual(before["reproduction_at_idle"], {"n": "1", "d": "10"})
        self.assertEqual(after["reproduction_at_idle"], {"n": "1", "d": "5"})

    def test_who_asked_and_did_not_come_can_ask_again(self):
        """The zone has no lineage that could commit another breach."""
        self.ready()
        order = self.order_other()
        until = self.now // 1000 + 9
        self.say(order, "seek", AUTHORITY, attend_until=until)
        self.now += 60_000
        self.assertTrue(self.state()["absent"])
        self.assertNotEqual(self.order_other(replace=False), order)

    def test_names_are_forgotten_and_the_repair_stays(self):
        self.kept_days = 1
        self.open()
        self.amend()
        self.now += 5 * DAY
        self.recur(2)
        self.look()
        self.assertIsNone(self.listed()["terminator"])
        self.assertEqual(self.open_rules(), [])
        self.assertEqual(self.listed()["rule"]["pattern"], ENTRY)
        self.assertNotIn(self.breach, "".join(self.repairs.warnings()))

    def bind(self, owners, *, start=0):
        """Register one agent for each."""
        for number, owner in enumerate(owners, start):
            self.register(
                agent_id=f"agent:guarantor:7gen:optimized:{number:08x}",
                lineage_id=f"lineage-{number + 3}",
                metadata={"name": "x", "purpose": "x", "owner": owner},
            )

    def test_a_zone_that_binds_too_many_is_told(self):
        """Two answer for an agent already."""
        self.ready()
        *others, last = (f"team-{number}" for number in range(99))
        self.bind(others)
        self.assertEqual(len(self.order_other()["affected"]), 100)
        self.bind([last], start=98)
        self.refused(409, "at most 100", self.order_other)

    def test_a_zone_with_names_that_are_too_long_is_told(self):
        self.ready()
        self.bind(f"{number:02}" + "x" * 900 for number in range(75))
        self.refused(409, "not too long", self.order_other)


if __name__ == "__main__":
    unittest.main()
