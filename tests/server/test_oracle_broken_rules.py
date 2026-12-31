"""Rules that are broken themselves, because breaches under them recur."""

import json
import unittest
from contextlib import closing
from unittest.mock import patch

import rfc8785
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.oracle import broken_rules
from kinetic_trust_service.server.oracle.broken_rules import BrokenRules
from kinetic_trust_service.server.oracle.evidence import AMENDING_TABLES
from kinetic_trust_service.server.repair.review import LARGEST_STATEMENT

from .oracle import AGENT, NOW, OPERATOR, OTHER
from .repairing import AUTHORITY, OWNER, VERIFIER, verified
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

    def led_to(self, name):
        """Return which breaches led to one of the rules."""
        with self.store.read() as db:
            return self.knowledge.broken.led_to(db, name)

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
        self.assertRegex(found["reason"], f"^The rules let 3 .* the class {ENTRY}")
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
                "count": 3,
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

    def test_each_breach_counts_for_the_rules_of_its_time(self):
        """KTP-REPAIR: a rule is broken if a pattern recurs under it."""
        before, definition = self.recur(2), self.rules.definition
        self.now += 5000
        first = self.now - 1
        self.open(changed("margins/allow", 0.3))
        # The first moment of the other rules is one of theirs.
        self.enter()
        self.now += 5000
        self.enter()
        self.assertEqual(self.look(), [])
        late = self.enter(late=self.now - first)
        (found,) = self.look()
        self.assertEqual(found["rule"]["definition"], definition)
        self.assertEqual(self.led_to(found["breach_id"]), [*before, late])
        self.assertEqual(len(self.look()), 1)

    def test_that_the_rules_of_now_are_broken_does_not_hide_that_of_earlier_ones(self):
        before, definition = self.now, self.rules.definition
        self.change()
        self.recur()
        self.assertEqual(len(self.look()), 1)
        self.recur(late=self.now - before)
        found = [each["rule"]["definition"] for each in self.look()]
        self.assertEqual(found, [self.rules.definition, definition])

    def test_breaches_that_show_late_break_the_rules_of_their_time(self):
        """Other rules came meanwhile. They are the repair, if somebody verifies that."""
        definition, gone = self.rules.definition, "agent:guarantor:7gen:optimized:0"
        gone = f"{gone}0000001"
        more = {"name": "x", "purpose": "x"}
        self.register(
            agent_id=gone, lineage_id="lineage-3", metadata={**more, "owner": THEIRS}
        )
        self.now += 5000
        early = self.now
        self.now += DAY
        self.knowledge.agents.remove(gone, by=OPERATOR)
        self.change()
        self.now += DAY
        self.register(
            agent_id=gone,
            lineage_id="lineage-4",
            metadata={**more, "owner": "team-new"},
        )
        self.names = [self.enter(late=self.now - early) for _ in range(3)]
        (found,) = self.open_rules()
        self.assertEqual(found["rule"]["definition"], definition)
        self.assertRegex(found["reason"], f"Earlier rules let 3 .* {ENTRY}")
        content = self.records()[-1]["content"]
        self.assertEqual(
            (content["definition"], content["rules_version"]), (definition, None)
        )
        warning = "".join(self.repairs.warnings())
        self.assertIn("ktp-admin breach order", warning)
        self.assertNotIn("Declare other rules", warning)
        self.breach = found["breach_id"]
        self.confirm()
        self.close(self.names[0])
        order = self.order_other()
        # Whom those rules bound after they were broken, and nobody else.
        self.assertEqual(order["affected"], {OWNER: [AGENT], THEIRS: [gone, OTHER]})
        self.speak(order)
        self.verify()
        self.confirm()
        self.assertEqual(self.open_rules(), [])

    def test_the_time_that_counts_has_an_exact_start(self):
        """It is the first moment of the oldest window that counts."""
        for late, number in ((-1, 1), (0, 0)):
            with self.subTest(late=late):
                self.setUp()
                self.now += DAY - self.now % DAY
                first = self.now
                self.enter()
                self.now += 5000
                self.recur(2)
                self.now = first + 8 * DAY + late
                self.assertEqual(len(self.look()), number)

    def test_a_breach_that_never_was_one_does_not_count(self):
        *_, last = self.recur()
        (found,) = self.look()

        def withdraw(name):
            self.knowledge.breaches.withdraw(name, "A mistake", by=OPERATOR)

        # As long as there is the pattern, the rules stay broken. One that came later
        # belongs to it as well.
        self.refused(409, "Withdraw .* first", withdraw, found["breach_id"])
        withdraw(self.enter())
        later = self.enter()
        withdraw(last)
        self.refused(409, "Withdraw .* first", withdraw, found["breach_id"])
        withdraw(later)
        withdraw(found["breach_id"])
        self.assertIsNone(self.records()[-1]["agent_id"])
        self.assertEqual(self.look(), [])

    def test_time_does_not_make_the_rules_whole(self):
        self.recur()
        (found,) = self.look()
        self.now += 60 * DAY
        self.refused(
            *(409, "Withdraw .* first"),
            *(self.knowledge.breaches.withdraw, found["breach_id"], "It is over"),
            by=OPERATOR,
        )
        self.assertEqual(len(self.open_rules()), 1)

    def test_the_record_names_no_more_than_fit(self):
        with patch.object(broken_rules, "MOST_NAMED", 2):
            names = self.recur()
            self.look()
        content = self.records()[-1]["content"]
        self.assertEqual((content["breaches"], content["count"]), (names[1:], 3))

    def test_nothing_happens_while_nobody_trusts_the_clock(self):
        self.recur()
        self.clock.distrust()
        self.assertEqual(self.look(), [])
        self.clock.trust()
        self.assertEqual(len(self.look()), 1)

    def test_a_clock_that_was_ahead_changes_nothing_about_whose_a_breach_is(self):
        """What happened under the other rules then stays theirs."""
        right = self.now
        self.now += 300 * DAY
        self.open(changed("margins/allow", 0.3))
        names = self.recur(2)
        self.now = right + 5000
        self.open(changed("margins/allow", 0.3))
        names.append(self.enter())
        (found,) = self.look()
        self.assertEqual(found["rule"]["definition"], self.rules.definition)
        self.assertEqual(self.led_to(found["breach_id"]), names)

    def test_a_clock_that_was_ahead_does_not_leave_the_old_rules_in_force(self):
        right = self.now
        self.now += 300 * DAY
        self.open(changed("margins/allow", 0.3))
        self.now = right + 5000
        self.open(changed("margins/allow", 0.3))
        self.recur()
        (found,) = self.look()
        self.assertEqual(found["rule"]["definition"], self.rules.definition)

    def test_a_clock_that_was_ahead_moves_no_blame(self):
        """What led to a breach of the rules belongs to those, whatever its date is."""
        right = self.now
        self.now += 300 * DAY
        self.recur()
        (found,) = self.look()
        self.change()
        self.now = right + 5000
        self.open(changed("margins/allow", 0.3))
        self.assertEqual(len(self.look()), 1)
        self.now += 5000
        self.open()
        (again,) = self.look()
        self.assertEqual(again["breach_id"], found["breach_id"])

    def test_a_clock_that_was_ahead_keeps_the_order_of_breaches_and_rules(self):
        """Each breach stays one of the rules under which it happened."""
        other, third = changed("margins/allow", 0.3), changed("margins/allow", 0.35)
        for before, meanwhile, last in (
            # The rules changed while the clock was ahead, after the breaches,
            (None, other, other),
            # only with the start that made it right,
            (None, None, other),
            # or before the breaches and after them.
            (other, third, third),
        ):
            with self.subTest(before=before is None, meanwhile=meanwhile is None):
                self.setUp()
                right = self.now
                self.now += 300 * DAY
                for rules, number in ((before, 2), (meanwhile, 0)):
                    if rules is not None:
                        self.open(rules)
                        self.now += 5000
                    self.recur(number)
                    self.now += 5000
                self.now = right + 5000
                self.open(last)
                self.now += DAY
                self.enter()
                self.assertEqual(self.look(), [])
                self.recur(2)
                (found,) = self.look()
                self.assertEqual(found["rule"]["definition"], self.rules.definition)
                self.assertEqual(len(self.led_to(found["breach_id"])), 3)

    def test_rules_count_from_the_first_moment_that_somebody_trusts(self):
        """With time servers, a program that starts knows only when it stopped."""
        friday, definition = self.now, self.rules.definition
        self.clock.distrust()
        self.now += 3 * DAY
        self.open(changed("margins/allow", 0.3))
        self.clock.trust()
        self.look()
        self.now += DAY
        self.recur(late=self.now - friday - DAY)
        (found,) = self.look()
        self.assertEqual(found["rule"]["definition"], definition)

    def test_how_many_it_takes_follows_from_the_rules_of_that_time(self):
        """KTP-REPAIR: at the recurrence that the published profile declares."""
        self.open(changed("repair/recurrence", 5))
        before, definition = self.now, self.rules.definition
        self.recur(4)
        self.now += 5000
        self.open(changed("repair/recurrence", 2))
        self.assertEqual(self.look(), [])
        self.enter(late=self.now - before)
        (found,) = self.look()
        self.assertEqual(found["rule"]["definition"], definition)
        self.assertEqual(found["rule"]["needed"], 5)
        self.now += 5000
        self.recur(2)
        self.assertEqual(len(self.look()), 2)

    def test_it_lowers_no_agent_and_bars_none(self):
        """It is a duty of who made the rules."""

        def seen():
            evidence = self.evidence()
            account = {**self.knowledge.account(), "reproduction": None}
            with self.store.read() as db:
                barred = self.knowledge.breaches.barred(db)
                lineages = {AGENT: "lineage-1", OTHER: "lineage-2"}
                ceilings = self.knowledge.breaches.ceilings(db, lineages)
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

    def test_too_many_broken_rules_stop_every_agent(self):
        """KTP-REPAIR counts them in the reproduction, for which a zone declares its
        criticality. If that is too low for it, no agent can act."""
        self.open(changed("repair/criticality", 1.4))
        for name in self.recur():
            self.close(name)
        self.assertFalse(self.knowledge.account()["reproduction_too_high"])
        self.look()
        self.assertTrue(self.knowledge.account()["reproduction_too_high"])
        found = "".join(self.knowledge.warnings_of_breaches())
        self.assertRegex(found, "broken rules, so every action is refused")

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
        self.assertIn("Declare other rules", found)
        self.assertIn("ktp-admin breach order", found)

    def test_the_operator_is_told_until_the_repair(self):
        first, *_ = self.recur()
        (found,) = self.look()
        self.breach = found["breach_id"]
        self.confirm()
        self.close(first)
        self.change()
        self.assertIn("ktp-admin breach order", "".join(self.repairs.warnings()))
        order = self.order_other()
        self.now += 200 * DAY
        found = "".join(self.repairs.warnings())
        self.assertNotIn("Declare other rules", found)
        self.assertRegex(found, f"3 breaches of the class {ENTRY}.*not finished")
        order = self.order_other()
        self.speak(order)
        self.verify()
        self.confirm()
        self.assertNotIn("not finished", "".join(self.repairs.warnings()))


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

        def withdraw(name):
            self.knowledge.breaches.withdraw(name, "No", by=OPERATOR)

        self.refused(409, "Withdraw .* first", withdraw, found["breach_id"])
        later = self.enter(entry_class=AWAY)
        first, second, _ = self.led_to(found["breach_id"])
        # Nobody can say which of them made the difference.
        withdraw(first)
        self.refused(409, "Withdraw .* first", withdraw, found["breach_id"])
        withdraw(second)
        # The zone is still in a tier, with this one behind it.
        self.refused(409, "Withdraw .* first", withdraw, found["breach_id"])
        self.tier("normal")
        self.assertIn(later, self.led_to(found["breach_id"]))
        withdraw(found["breach_id"])
        self.assertEqual(self.open_rules(), [])

    def test_a_tier_names_nothing_from_long_before(self):
        self.close(self.enter())
        self.now += 30 * DAY
        self.look()
        names = [self.enter(), self.enter(OTHER)]
        self.tier("reserve-gone")
        (found,) = self.open_rules()
        self.assertEqual(self.led_to(found["breach_id"]), names)

    def test_who_left_before_a_tier_is_not_asked(self):
        """The zone was in none yet, even if it had breaches already."""
        gone = "agent:guarantor:7gen:optimized:00000001"
        more = {"name": "x", "purpose": "x", "owner": "team-gone"}
        self.register(agent_id=gone, lineage_id="lineage-3", metadata=more)
        first = self.enter()
        self.now += 5000
        self.knowledge.agents.remove(gone, by=OPERATOR)
        self.now += 5000
        self.enter(OTHER)
        (found,) = self.open_rules()
        self.breach = found["breach_id"]
        self.confirm()
        self.close(first)
        self.change()
        self.assertEqual(
            self.order_other()["affected"], {OWNER: [AGENT], THEIRS: [OTHER]}
        )

    def test_a_tier_that_nobody_saw_for_long_names_what_is_behind_it(self):
        """The clock can have been wrong until then, or the program did not run."""
        names = [self.enter(), self.enter(OTHER)]
        self.now += 30 * DAY
        self.assertEqual(self.knowledge.account()["tier"], "reserve-gone")
        (found,) = self.open_rules()
        self.assertEqual(self.led_to(found["breach_id"]), names)
        self.assertRegex(found["reason"], "reserve-gone, after 2 breaches")

    def test_one_more_breach_does_not_hide_what_is_behind_it(self):
        names = [self.enter(), self.enter(OTHER)]
        self.now += 30 * DAY
        names.append(self.enter())
        (found,) = self.open_rules()
        self.assertEqual(self.led_to(found["breach_id"]), names)

    def test_what_is_behind_it_has_an_exact_start(self):
        """It is the first moment of the oldest window that counted at the last look."""
        for late, number in ((-1, 3), (0, 2)):
            with self.subTest(late=late):
                self.setUp()
                self.now += DAY - self.now % DAY
                first = self.now
                names = [self.enter()]
                self.now = first + 8 * DAY + late
                self.look()
                names += [self.enter(), self.enter(OTHER)]
                self.tier("reserve-gone")
                (found,) = (
                    each for each in self.open_rules() if each["rule"]["needed"] == 1
                )
                self.assertEqual(self.led_to(found["breach_id"]), names[-number:])

    def test_a_look_without_an_account_sees_no_tier(self):
        """Library can refuse it for a long time."""
        names = [self.enter(), self.enter(OTHER)]
        account, self.knowledge.account = self.knowledge.account, lambda: None
        self.now += 30 * DAY
        self.look()
        self.knowledge.account = account
        names.append(self.enter())
        (found,) = self.open_rules()
        self.assertEqual(self.led_to(found["breach_id"]), names)

    def test_a_pattern_in_a_tier_does_not_change_the_tier(self):
        def seen():
            with self.store.read() as db:
                return db.execute("SELECT tier FROM seen_tier").fetchall()

        self.enter_tier()
        self.look()
        before = seen()
        self.assertEqual(len(before), 1)
        self.recur()
        self.assertEqual(len(self.open_rules()), 2)
        self.assertEqual(seen(), before)

    def test_nor_does_a_start_after_a_long_time(self):
        """It can have stopped before anybody looked, more than once. It has stored the
        time of its clock then, but nobody saw the tier."""
        before = self.enter()
        self.close(before)
        self.now += 30 * DAY
        self.look()
        names = [self.enter(), self.enter(OTHER)]
        self.now += 30 * DAY
        for _ in range(2):
            self.open()
            self.store.raise_floor("clock", self.now // 1000)
        names.append(self.enter())
        (found,) = self.open_rules()
        self.assertEqual(self.led_to(found["breach_id"]), names)

    def test_a_look_is_stored_once_for_each_window(self):
        """The Oracle looks every few seconds."""
        look = self.knowledge.broken.look
        look()
        self.now += 5000
        with patch.object(self.store, "write", side_effect=AssertionError):
            look()
        self.now += DAY
        before = self.last_look()
        look()
        self.assertEqual((before, self.last_look()), (NOW * 1000, self.now))

    def last_look(self):
        with self.store.read() as db:
            return db.execute("SELECT seen_at FROM last_look").fetchone()[0]

    def test_an_upgrade_knows_when_the_program_ran_the_last_time(self):
        """There were no tiers before that, so only that can tell."""
        older = self.UPGRADES[: self.UPGRADES.index(AMENDING_TABLES)]
        for clock, seen in ((None, 0), (NOW, NOW * 1000)):
            path = self.path.with_name(f"older-{clock}.db")
            Store.create(path, owner=self.owner, upgrades=older)
            with closing(Store(path, owner=self.owner, upgrades=older)) as store:
                if clock is not None:
                    store.raise_floor("clock", clock)
            store = Store(path, owner=self.owner, upgrades=self.UPGRADES)
            with closing(store), store.read() as db:
                found = db.execute("SELECT seen_at FROM last_look").fetchall()
            self.assertEqual(found, [(seen,)])

    def tier(self, name):
        """Let Library say in which tier the zone is."""
        self.knowledge.account = lambda: {"tier": name}
        self.knowledge.broken.look()

    def test_a_tier_that_comes_after_a_repair_can_be_repaired(self):
        """It can begin at the end of a window. Then all that led to it happened before
        the rules changed, and it is the first thing that is wrong with the new ones."""
        self.enter_tier()
        self.amend()
        self.tier("crisis")
        (found,) = self.open_rules()
        self.assertEqual(found["rule"]["definition"], self.rules.definition)
        self.assertRegex(found["reason"], "crisis, after 2 breaches")
        self.breach = found["breach_id"]
        self.confirm()
        self.open(changed("margins/allow", 0.35))
        self.assertEqual(len(self.order_other()["amendment"]["cites"]), 2)

    def test_a_higher_tier_names_what_led_to_the_lower_one(self):
        self.enter_tier()
        (first,) = self.look()
        names = self.led_to(first["breach_id"])
        self.change()
        self.now += 30 * DAY
        self.assertEqual(self.knowledge.account()["tier"], "reserve-gone")
        names.append(self.enter())
        self.tier("debt-growth")
        _, second = self.open_rules()
        self.assertEqual(self.led_to(second["breach_id"]), names)

    def test_a_tier_under_other_rules_breaks_those(self):
        """The old rules are not repaired yet. The other ones have let it get worse."""
        self.enter_tier()
        (first,) = self.look()
        self.change()
        self.tier("debt-growth")
        found = self.open_rules()
        self.assertEqual(
            [each["rule"]["definition"] for each in found],
            [first["rule"]["definition"], self.rules.definition],
        )

    def test_who_goes_back_in_a_tier_has_changed_nothing(self):
        self.enter_tier()
        self.amend()
        self.now += 20 * DAY
        self.tier("reserve-gone")
        self.assertEqual(self.open_rules(), [])
        self.open()
        self.tier("reserve-gone")
        (found,) = self.open_rules()
        self.assertEqual(found["rule"]["definition"], self.rules.definition)
        self.assertEqual(len(self.led_to(found["breach_id"])), 2)
        self.tier("reserve-gone")
        self.assertEqual(len(self.open_rules()), 1)
        self.assertEqual(self.changes(), [])

    def test_who_goes_back_after_a_tier_can_keep_the_rules(self):
        self.enter_tier()
        self.amend()
        self.tier("normal")
        self.open()
        with patch.object(self.store, "write", side_effect=AssertionError):
            self.tier("normal")
        self.tier("reserve-gone")
        self.assertEqual(len(self.open_rules()), 1)
        self.assertEqual(self.changes()[-1], ("normal", "reserve-gone"))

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

    def test_a_tier_that_goes_on_is_written_down_once(self):
        self.enter_tier()
        self.look()
        self.tier("crisis")
        with patch.object(self.store, "write", side_effect=AssertionError):
            self.tier("crisis")
        self.assertEqual(
            self.changes(), [("normal", "reserve-gone"), ("reserve-gone", "crisis")]
        )

    def test_a_breach_during_a_tier_belongs_to_it(self):
        self.enter_tier()
        (found,) = self.look()
        before = self.led_to(found["breach_id"])
        late = self.enter(entry_class=AWAY)
        self.assertEqual(self.led_to(found["breach_id"]), [*before, late])

    def test_what_led_to_a_tier_can_still_be_a_pattern_of_its_own(self):
        """Two breaches were no pattern of their class yet. A third one makes it one."""
        self.enter_tier()
        self.look()
        definition = self.rules.definition
        self.enter()
        found = [each["rule"] for each in self.open_rules()]
        self.assertIn({"pattern": ENTRY, "definition": definition, "needed": 3}, found)

    def test_that_is_so_as_well_if_the_third_one_shows_after_a_change(self):
        self.enter_tier()
        self.look()
        before, definition = self.now, self.rules.definition
        self.change()
        self.enter(late=self.now - before)
        found = [each["rule"] for each in self.open_rules()]
        self.assertIn({"pattern": ENTRY, "definition": definition, "needed": 3}, found)

    def test_rules_that_a_tier_has_broken_repair_no_other_ones(self):
        self.enter_tier()
        self.amend()
        self.tier("crisis")
        (found,) = self.open_rules()
        self.breach = found["breach_id"]
        self.confirm()
        self.open()
        # Nobody has looked yet whether this tier goes on.
        self.refused(409, "broken in the same way", self.order_other)
        self.open(changed("margins/allow", 0.35))
        self.order_other()

    def test_rules_that_a_tier_has_broken_can_repair_another_pattern(self):
        """That the tier breaks them again is a breach of its own."""
        self.enter_tier()
        self.amend()
        self.now += 5000
        names = self.recur()
        (self.breach,) = (
            each["breach_id"]
            for each in self.open_rules()
            if each["rule"]["pattern"] == ENTRY
        )
        self.confirm()
        self.close(names[0])
        self.tier("reserve-gone")
        self.now += 5000
        self.open()
        self.assertEqual(
            self.order_other()["amendment"]["after"], self.rules.definition
        )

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

    def test_everybody_is_asked_whom_the_broken_rules_bound(self):
        """KTP-REPAIR: those are the lineages. Who came only after the change is none,
        and nobody gets out of it by leaving before."""
        self.close(self.names[0])
        numbers = range(1, 6)
        early, short, twin, late, brief = (
            f"agent:guarantor:7gen:optimized:{number:08x}" for number in numbers
        )

        def register(agent, owner, lineage):
            more = {"name": "x", "purpose": "x", "owner": owner}
            self.register(agent_id=agent, lineage_id=lineage, metadata=more)
            self.now += 5000

        register(short, "team-short", "lineage-3")
        register(twin, "team-short", "lineage-3")
        for agent in (short, twin, OTHER):
            self.knowledge.agents.remove(agent, by=OPERATOR)
        self.change()
        # Two that came in the moment of the change, and one of them has left again.
        for number in (6, 7):
            new = f"agent:guarantor:7gen:optimized:{number:08x}"
            named = {"name": "x", "purpose": "x", "owner": "team-then"}
            self.register(agent_id=new, lineage_id=f"lineage-{number}", metadata=named)
        self.now += 5000
        self.knowledge.agents.remove(new, by=OPERATOR)
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        register(late, "team-late", "lineage-4")
        register(brief, "team-brief", "lineage-5")
        self.knowledge.agents.remove(brief, by=OPERATOR)
        self.assertEqual(
            self.order_other()["affected"],
            # One agent stands for its lineage.
            {OWNER: [AGENT], THEIRS: [OTHER], "team-short": [short]},
        )

    def test_everybody_is_asked_if_the_rules_change_in_the_same_moment(self):
        """A clock that is not sure can date the change even before that."""
        self.close(self.names[0])
        self.open(changed("margins/allow", 0.3))
        self.assertEqual(
            self.order_other()["affected"], {OWNER: [AGENT], THEIRS: [OTHER]}
        )

    def test_who_left_before_the_rules_were_broken_is_not_asked(self):
        """Nor is who left in the moment in which they were."""
        self.setUp()
        gone = "agent:guarantor:7gen:optimized:00000001"
        more = {"name": "x", "purpose": "x", "owner": "team-gone"}
        self.knowledge.breaches.withdraw(self.names[0], "A mistake", by=OPERATOR)
        self.knowledge.breaches.withdraw(self.breach, "A mistake", by=OPERATOR)
        self.register(agent_id=gone, lineage_id="lineage-3", metadata=more)
        self.now += 5000
        self.knowledge.agents.remove(gone, by=OPERATOR)
        self.names = [*self.names[1:], self.enter()]
        (found,) = self.open_rules()
        self.breach = found["breach_id"]
        self.confirm()
        self.ready()
        self.assertEqual(
            self.order_other()["affected"], {OWNER: [AGENT], THEIRS: [OTHER]}
        )

    def member(self, number, owner, lineage):
        """Register another agent, and return its name."""
        name = f"agent:guarantor:7gen:optimized:{number:08x}"
        more = {"name": "x", "purpose": "x", "owner": owner}
        self.register(agent_id=name, lineage_id=lineage, metadata=more)
        return name

    def begin(self):
        """Start again without any breach."""
        for breach in (*self.names, self.breach):
            self.knowledge.breaches.withdraw(breach, "A mistake", by=OPERATOR)

    def broken(self, pattern=ENTRY):
        """Take the open breach of the rules by a pattern as that of this test."""
        (found,) = (
            each for each in self.open_rules() if each["rule"]["pattern"] == pattern
        )
        self.breach = found["breach_id"]
        self.confirm()

    def test_a_clock_that_was_ahead_changes_nothing_about_who_is_asked(self):
        """Who came, left or changed keeps the order with the breaches and the rules."""
        self.begin()
        gone = self.member(1, "team-gone", "lineage-3")
        given = self.member(2, "team-before", "lineage-4")
        self.now += 5000
        right = self.now
        self.now += 300 * DAY
        self.names = [*self.recur(2), self.enter(given)]
        self.look()
        self.now += DAY
        self.knowledge.agents.remove(gone, by=OPERATOR)
        self.now += DAY
        other = changed("margins/allow", 0.3)
        self.open(other)
        self.now += DAY
        self.member(3, "team-new", "lineage-5")
        after = {"metadata": {"owner": "team-after"}}
        self.knowledge.agents.change(given, after, by=OPERATOR)
        self.now = right + 5000
        self.open(other)
        self.broken()
        self.close(self.names[0])
        self.now += DAY
        order = self.order_other()
        asked = {OWNER, THEIRS, "team-gone", "team-before"}
        self.assertEqual({*order["affected"]}, asked)
        self.speak(order)
        absent = [self.listed(name) for name in self.verify(route_followed=True)]
        self.assertEqual(
            {(each["terminator"], each["lineage_id"]) for each in absent},
            {("team-gone", "lineage-3"), ("team-before", "lineage-4")},
        )

    def test_who_is_forgotten_since_is_asked(self):
        """The registration of their agent still says who answered for it."""
        self.kept_days = 1
        self.open()
        self.close(self.names[0])
        self.now += 5000
        self.change()
        self.now += 5 * DAY
        self.look()
        self.assertIsNone(self.listed(self.names[0])["terminator"])
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.assertEqual({*self.order_other()["affected"]}, {OWNER, THEIRS})

    def test_who_was_absent_is_asked_and_not_only_who_has_the_agent_now(self):
        """That breach is entered now, for a time in which the agent was theirs."""
        self.begin()
        agents = [self.member(each, THEIRS, f"lineage-{each}") for each in (3, 4)]
        self.now += 5000
        self.names = self.recur()
        self.broken()
        self.ready()
        self.now += 5000
        for agent in agents:
            after = {"metadata": {"owner": "team-two"}}
            self.knowledge.agents.change(agent, after, by=OPERATOR)
        self.now += 5000
        self.speak(self.order_other(), people=(OWNER,))
        absent = self.verify(route_followed=True)
        self.confirm()
        self.assertEqual(len(absent), 3)
        self.broken(AWAY)
        self.others_repair(absent[0], harmed=AUTHORITY)
        self.now += 5000
        self.open(changed("margins/allow", 0.35))
        order = self.order_other()
        self.assertEqual(order["affected"][THEIRS], [*agents, OTHER])
        self.assertEqual(order["affected"]["team-two"], agents)
        self.speak(order, people=(OWNER,))
        again = [self.listed(name) for name in self.verify(route_followed=True)]
        self.assertEqual(
            {(each["terminator"], each["lineage_id"]) for each in again},
            # One breach is enough for a lineage.
            {(THEIRS, f"lineage-{number}") for number in (2, 3, 4)},
        )

    def test_who_left_before_the_zone_went_back_is_not_asked_again(self):
        """The broken rules did not bind them the second time."""
        self.begin()
        gone = self.member(1, "team-gone", "lineage-3")
        self.now += 5000
        self.names = self.recur()
        self.broken()
        self.close(self.names[0])
        self.change()
        order = self.order_other()
        self.assertIn("team-gone", order["affected"])
        self.speak(order)
        self.verify(route_followed=True)
        self.confirm()
        self.now += DAY
        self.knowledge.agents.remove(gone, by=OPERATOR)
        self.now += DAY
        self.open()
        self.broken()
        self.now += DAY
        self.member(2, "team-new", "lineage-4")
        self.now += 5000
        self.open(changed("margins/allow", 0.35))
        self.assertEqual({*self.order_other()["affected"]}, {OWNER, THEIRS, "team-new"})

    def test_rules_that_were_never_broken_need_no_repair(self):
        """Too few breaches are left. Nobody knows then whom to ask."""
        self.ready()
        order = self.order_other()
        self.speak(order)
        self.knowledge.breaches.withdraw(self.names[2], "A mistake", by=OPERATOR)
        self.refused(409, "Withdraw", self.order_other)
        self.refused(409, "Withdraw", self.verify)
        self.knowledge.breaches.withdraw(self.breach, "A mistake", by=OPERATOR)
        self.assertEqual(self.open_rules(), [])

    def test_the_rules_are_broken_with_the_last_breach_by_its_date(self):
        """It does not matter in which order the operator hears of them."""
        self.begin()
        gone = self.member(1, "team-gone", "lineage-3")
        first = self.now
        self.now += 5000
        self.knowledge.agents.remove(gone, by=OPERATOR)
        self.now += 5000
        self.names = [self.enter(), *self.recur(2, late=self.now - first)]
        self.broken()
        self.ready()
        self.assertEqual({*self.order_other()["affected"]}, {OWNER, THEIRS})

    def test_whom_the_rules_bound_is_worked_out_once_for_everybody(self):
        for number in range(1, 5):
            self.member(number, f"team-{number}", f"lineage-{number + 2}")
        self.ready()
        self.speak(self.order_other())
        bound = BrokenRules.bound
        with patch.object(BrokenRules, "bound", autospec=True, side_effect=bound) as it:
            self.assertEqual(len(self.verify(route_followed=True)), 4)
        self.assertLessEqual(it.call_count, 2)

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

    def test_rules_that_are_broken_since_the_order_repair_nothing(self):
        self.ready()
        self.speak(self.order_other())
        self.now += 5000
        self.recur()
        self.refused(409, "broken in the same way", self.verify)

    def test_who_was_bound_since_the_order_needs_another_one(self):
        """The zone went back to the broken rules for a while."""
        self.ready()
        self.speak(self.order_other())
        self.now += DAY
        self.open()
        more = {"name": "x", "purpose": "x", "owner": "team-new"}
        new = "agent:guarantor:7gen:optimized:00000001"
        self.register(agent_id=new, lineage_id="lineage-3", metadata=more)
        # It has the same owner and the same lineage as one that was asked.
        twin = "agent:guarantor:7gen:optimized:00000002"
        more = {**more, "owner": THEIRS}
        self.register(agent_id=twin, lineage_id="lineage-2", metadata=more)
        self.change()
        self.refused(409, "more .* since", self.verify)
        order = self.order_other()
        self.assertEqual({*order["affected"]}, {OWNER, THEIRS, "team-new"})

    def test_a_twin_changes_nothing_about_an_order(self):
        """One agent stands for a lineage. If it then shows that the rules were broken
        earlier, when there was another one of it, this is still who was asked."""
        for breach in (self.names[0], self.breach):
            self.knowledge.breaches.withdraw(breach, "A mistake", by=OPERATOR)
        twin = "agent:guarantor:7gen:optimized:00000002"
        more = {"name": "x", "purpose": "x", "owner": THEIRS}
        self.register(agent_id=twin, lineage_id="lineage-2", metadata=more)
        self.now += 5000
        early = self.now
        self.now += 5000
        self.knowledge.agents.remove(twin, by=OPERATOR)
        self.names = [*self.names[1:], self.enter()]
        (found,) = self.open_rules()
        self.breach = found["breach_id"]
        self.confirm()
        self.ready()
        order = self.order_other()
        self.assertEqual(order["affected"], {OWNER: [AGENT], THEIRS: [OTHER]})
        self.speak(order, people=(OWNER,))
        self.enter(late=self.now - early)
        (name,) = self.verify(route_followed=True)
        self.assertEqual(self.listed(name)["agent_id"], OTHER)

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

    def test_who_is_absent_answers_for_the_lineage_of_that_time(self):
        """KTP-REPAIR: the breach is one of their own lineage, and not of whoever has the
        agent now."""
        for lineage, owner in (("lineage-3", THEIRS), ("lineage-3", OWNER)):
            with self.subTest(owner=owner):
                self.setUp()
                self.ready()
                self.now += DAY
                self.knowledge.agents.remove(OTHER, by=OPERATOR)
                more = {"name": "x", "purpose": "x", "owner": owner}
                self.register(agent_id=OTHER, lineage_id=lineage, metadata=more)
                self.speak(self.order_other(), people=(OWNER,))
                (name,) = self.verify(route_followed=True)
                found = self.listed(name)
                self.assertEqual(
                    (found["lineage_id"], found["terminator"]), ("lineage-2", THEIRS)
                )

    def test_who_gave_an_agent_away_is_absent_only_for_their_own_time(self):
        """Then the rules bound two people for it, and each of them takes part."""
        self.now += 5000
        self.knowledge.agents.remove(OTHER, by=OPERATOR)
        more = {"name": "x", "purpose": "x", "owner": OWNER}
        self.register(agent_id=OTHER, lineage_id="lineage-3", metadata=more)
        self.ready()
        order = self.order_other()
        self.assertEqual(order["affected"], {OWNER: [AGENT, OTHER], THEIRS: [OTHER]})
        self.speak(order, people=(OWNER,))
        (name,) = self.verify(route_followed=True)
        self.assertEqual(self.listed(name)["lineage_id"], "lineage-2")

    def test_who_is_not_bound_after_all_is_not_absent(self):
        """The breach that they answered for never happened, and their agent was gone."""
        self.knowledge.breaches.withdraw(self.names[0], "A mistake", by=OPERATOR)
        self.knowledge.breaches.withdraw(self.breach, "A mistake", by=OPERATOR)
        mistake = self.enter(OTHER)
        self.knowledge.agents.remove(OTHER, by=OPERATOR)
        self.now += 5000
        self.names = [*self.names[1:], self.enter(), mistake]
        # Two lineages without a repair are a tier as well.
        found, _ = self.open_rules()
        self.assertEqual(found["rule"]["pattern"], ENTRY)
        self.breach = found["breach_id"]
        self.confirm()
        self.ready()
        order = self.order_other()
        self.assertEqual(order["affected"], {OWNER: [AGENT], THEIRS: [OTHER]})
        self.knowledge.breaches.withdraw(mistake, "A mistake", by=OPERATOR)
        self.speak(order, people=(OWNER,))
        self.refused(409, "new one", self.verify, route_followed=True)
        order = self.order_other()
        self.assertEqual(order["affected"], {OWNER: [AGENT]})
        self.speak(order, people=(OWNER,))
        self.verify()
        self.confirm()
        self.assertIsNotNone(self.listed()["closed"])

    def test_breaches_under_the_other_rules_count_anew(self):
        before = self.now
        self.amend()
        self.assertEqual(len(self.look()), 1)
        self.now += 5000
        self.recur(2)
        # These happened under the rules that are repaired, or even before those.
        self.enter(late=self.now - before)
        self.enter(late=DAY)
        self.enter(late=DAY)
        self.assertEqual(self.open_rules(), [])
        self.enter()
        self.assertEqual(len(self.open_rules()), 1)

    def test_what_happened_in_the_moment_of_the_change_counts_for_the_other_rules(self):
        self.amend()
        self.recur()
        self.assertEqual(len(self.open_rules()), 1)

    def test_another_start_does_not_date_the_rules(self):
        def dates():
            with self.store.read() as db:
                return db.execute("SELECT since FROM definitions").fetchall()

        before = dates()
        self.now += 5000
        self.open()
        self.assertEqual(dates(), before)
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
        before, definition = self.now, self.rules.definition
        self.amend()
        self.now += 5000
        self.enter(entry_class=AWAY)
        self.assertEqual(self.open_rules(), [])
        self.enter(entry_class=AWAY, late=self.now - before)
        (found,) = self.open_rules()
        self.assertEqual(found["rule"]["pattern"], AWAY)
        self.assertEqual(found["rule"]["definition"], definition)

    def test_who_goes_back_to_the_broken_rules_has_changed_nothing(self):
        self.amend()
        self.now += 5000
        self.open(changed("margins/allow", 0.35))
        self.assertEqual(self.open_rules(), [])
        self.now += 5000
        self.open()
        self.assertEqual(len(self.open_rules()), 1)

    def test_who_went_back_can_still_repair_the_rules(self):
        """What led to a breach of the rules stays with it, whatever is declared later."""
        self.amend()
        self.now += 5000
        self.open()
        (found,) = self.open_rules()
        self.breach = found["breach_id"]
        self.confirm()
        self.now += DAY
        self.open(changed("margins/allow", 0.35))
        order = self.order_other()
        closed = self.listed(self.names[0])["closed"]
        self.assertEqual(order["amendment"]["cites"], [closed["anchor"]])
        self.speak(order)
        self.verify()
        self.confirm()
        self.assertEqual(self.open_rules(), [])

    def test_late_breaches_under_former_rules_do_not_stop_a_repair(self):
        """They break those, and not the ones that somebody declares now."""
        before = self.now
        self.knowledge.breaches.withdraw(self.names[0], "A mistake", by=OPERATOR)
        self.knowledge.breaches.withdraw(self.breach, "A mistake", by=OPERATOR)
        self.change()
        self.now += 5000
        self.names = self.recur()
        (found,) = self.open_rules()
        self.breach = found["breach_id"]
        self.confirm()
        self.close(self.names[0])
        self.now += 5000
        self.enter(late=self.now - before)
        self.open(changed("margins/allow", 0.35))
        # Even before anybody looked.
        self.order_other()
        self.assertEqual(len(self.open_rules()), 2)
        self.order_other()

    def test_a_breach_after_the_repair_does_not_belong_to_what_was_repaired(self):
        """Not even if the rules changed twice in one moment."""
        self.amend()
        self.open()
        (found,) = self.open_rules()
        new = self.enter()
        self.assertNotIn(new, self.led_to(self.breach))
        self.assertIn(new, self.led_to(found["breach_id"]))

    def test_a_repair_without_its_record_leaves_the_rules_broken(self):
        self.amend(confirmed=False)
        self.now += 5000
        self.open()
        (found,) = self.open_rules()
        self.assertEqual(found["breach_id"], self.breach)

    def test_the_broken_rules_repair_no_other_ones(self):
        self.amend()
        self.now += 5000
        second = self.recur()
        (found,) = self.open_rules()
        self.breach = found["breach_id"]
        self.confirm()
        self.open(changed("margins/allow", 0.35))
        # The repairs behind the first change say nothing about these breaches.
        self.refused(409, "None of the breaches", self.order_other)
        self.now += 5000
        self.close(second[0])
        self.open()
        # Those were broken in the same way, even before anybody looked again.
        for _ in range(2):
            self.refused(409, "broken in the same way", self.order_other)
            self.assertEqual(len(self.open_rules()), 2)
        # A long time later they can be good enough again.
        self.now += 5000
        self.open(changed("margins/allow", 0.35))
        order = self.order_other()
        closed = self.listed(second[0])["closed"]
        self.assertEqual(order["amendment"]["cites"], [closed["anchor"]])

    def test_each_breach_belongs_to_the_rules_of_its_time(self):
        """The old rules are not repaired yet, and the other ones are broken as well."""
        self.change()
        self.now += 5000
        new = self.recur(2)
        self.assertEqual(len(self.open_rules()), 1)
        new.append(self.enter())
        late = self.enter(late=DAY)
        old, other = self.open_rules()
        self.assertEqual(self.led_to(old["breach_id"]), [*self.names, late])
        self.assertEqual(self.led_to(other["breach_id"]), new)
        self.assertEqual(other["rule"]["definition"], self.rules.definition)

    def test_an_amendment_names_no_more_repairs_than_fit(self):
        for later in (5000, 0):
            with self.subTest(later=later):
                self.setUp()
                self.name_no_more(later)

    def name_no_more(self, later):
        for name in self.names:
            self.close(name)
            self.now += later
        self.change()
        with patch.object(broken_rules, "MOST_NAMED", 2):
            order = self.order_other()
            newest = {self.listed(n)["closed"]["anchor"] for n in self.names[1:]}
            self.assertEqual(set(order["amendment"]["cites"]), newest)
            self.speak(order)
            # Another repair since the order changes nothing about it.
            self.verify()
        self.confirm()
        self.assertEqual(self.open_rules(), [])

    def test_a_repair_that_is_gone_carries_no_amendment(self):
        self.enter()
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

    def test_a_clock_that_was_ahead_during_the_repair_does_not_date_the_rules(self):
        """Without time servers, nobody else notices it."""
        right = self.now
        for confirmed in (True, False):
            with self.subTest(confirmed=confirmed):
                self.setUp()
                self.close(self.names[0])
                self.now = right + 300 * DAY
                self.change()
                self.speak(self.order_other())
                self.verify()
                if confirmed:
                    self.confirm()
                self.now = right + 5000
                self.open(changed("margins/allow", 0.3))
                self.confirm()
                self.look()
                self.check_dates()
                self.now += 5000
                self.recur()
                self.assertEqual(len(self.open_rules()), 1)

    def test_a_clock_that_was_ahead_does_not_date_the_agents(self):
        """Whom the rules bound follows from when each agent was registered."""
        new, gone, changed_then = (
            f"agent:guarantor:7gen:optimized:0000000{number}" for number in range(1, 4)
        )
        more = {"name": "x", "purpose": "x"}

        def register(agent, owner, lineage):
            named = {**more, "owner": owner}
            self.register(agent_id=agent, lineage_id=lineage, metadata=named)

        for breach in (self.names[0], self.breach):
            self.knowledge.breaches.withdraw(breach, "A mistake", by=OPERATOR)
        register(gone, "team-gone", "lineage-3")
        register(changed_then, "team-before", "lineage-5")
        self.now += 5000
        right = self.now
        self.now += 300 * DAY
        self.knowledge.agents.remove(gone, by=OPERATOR)
        register(new, "team-new", "lineage-4")
        self.knowledge.agents.change(
            changed_then, {"metadata": {"owner": "team-after"}}, by=OPERATOR
        )
        self.now = right + 5000
        self.open()
        corrected = self.records()[-1]["content"]
        self.assertEqual(corrected["event"], "times_corrected")
        self.assertEqual(corrected["agents"], [new, gone, changed_then])
        self.now += DAY
        self.assertEqual(self.look(), [])
        self.assertEqual(self.records()[-1]["content"], corrected)
        self.names = [*self.names[1:], self.enter()]
        (found,) = self.open_rules()
        self.breach = found["breach_id"]
        self.confirm()
        self.ready()
        self.assertEqual(
            {*self.order_other()["affected"]}, {OWNER, THEIRS, "team-new", "team-after"}
        )

    def check_dates(self):
        """Nothing about the rules is dated later than now."""
        with self.store.read() as db:
            facts = db.execute("SELECT facts FROM reconciled").fetchall()
            dates = db.execute("SELECT max(since) FROM definitions").fetchone()
        for (raw,) in facts:
            self.assertLessEqual(json.loads(raw).get("since", 0), self.now)
        self.assertLessEqual(dates[0], self.now)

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
        for number in (98, 99):
            with self.subTest(number):
                self.setUp()
                self.bind(f"team-{each}" for each in range(number))
                self.ready()
                if number == 98:
                    self.assertEqual(len(self.order_other()["affected"]), 100)
                else:
                    self.refused(409, "101 people.* at most 100", self.order_other)

    def test_the_longest_names_of_an_order_still_fit(self):
        """A person signs them all again, and the record has them twice."""
        room = broken_rules.LONGEST_NAMES // 70 - 60
        self.bind(f"{number:02}".ljust(room, "x") for number in range(70))
        self.ready()
        order = self.order_other()
        self.assertGreater(len(rfc8785.dumps(order["affected"])), 60_000)
        self.speak(order)
        review = self.repairs.review(self.breach)
        signed = verified(review, at=self.now // 1000, route_followed=True)
        self.assertLess(len(rfc8785.dumps(signed)), LARGEST_STATEMENT)
        self.repairs.enter(signed, by=OPERATOR)
        self.confirm()
        self.assertIsNotNone(self.listed()["closed"])

    def test_a_zone_with_too_many_lineages_is_told(self):
        self.bind([OWNER] * 5)
        self.ready()
        order = self.order_other()
        self.assertEqual(len(order["affected"][OWNER]), 6)
        size = len(rfc8785.dumps(order["affected"]))
        with patch.object(broken_rules, "LONGEST_NAMES", size):
            self.order_other()
        with patch.object(broken_rules, "LONGEST_NAMES", size - 1):
            self.refused(409, "bound 7 lineages.* too long", self.order_other)


if __name__ == "__main__":
    unittest.main()
