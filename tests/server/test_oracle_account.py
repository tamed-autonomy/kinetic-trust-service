"""The zone's own account of its breaches and repairs, and what the operator sees."""

import unittest
from contextlib import contextmanager
from fractions import Fraction
from unittest.mock import MagicMock, patch

from kinetic_trust_library import ValidationError

from kinetic_trust_service.server.oracle import account as account_module

from .oracle import OPERATOR, OTHER
from .repairing import AUTHORITY, CUSTOMER
from .test_oracle_breaches import AWAY, DAY
from .test_oracle_closing import OTHERS, UNREPAIRED, ClosingCase
from .test_rules import changed


class TheZone(ClosingCase):
    """What repairs mean for everybody else in the zone."""

    def setUp(self):
        super().setUp()
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)

    def test_a_repair_opens_the_zone_again_at_once(self):
        self.breach = self.enter()
        self.assertTrue(self.ambient(OTHER).consequential_hosting_forbidden)
        self.now += 5000
        self.close()
        found = self.ambient(OTHER)
        self.assertFalse(found.consequential_hosting_forbidden)
        self.assertEqual(found.metrics.open_stock, 0)
        self.assertEqual(found.capacity.effective_capacity, 1)
        self.assertEqual(found.pressure_floor, 0)

    def test_the_next_breach_stops_only_its_lineage(self):
        """The zone has shown that it can repair one."""
        self.breach = self.enter()
        self.close()
        self.now += 5000
        self.enter()
        found = self.ambient(OTHER)
        self.assertEqual(found.metrics.open_stock, 1)
        self.assertFalse(found.consequential_hosting_forbidden)
        self.assertFalse(self.repair().reentry_eligible)

    def test_a_repair_that_never_comes_stops_the_zone_again(self):
        """What the zone showed counts for as long as the rules look at repairs."""
        self.breach = self.enter()
        self.close()
        self.now += 5000
        self.enter()
        self.now += 9 * DAY
        self.assertTrue(self.ambient(OTHER).consequential_hosting_forbidden)

    def two_lineages(self, rules=None):
        """Let two lineages breach, and repair both."""
        self.declare(("key-5", OTHERS[1]))
        self.open(rules)
        first, second = self.enter(), self.enter(OTHER)
        self.close(first)
        self.others_repair(second, harmed=AUTHORITY)

    def test_time_does_not_clear_an_excess(self):
        """KTP-REPAIR: a lull does not. Only more repairs do."""
        self.two_lineages()
        for days in (0, 1, 30):
            with self.subTest(days=days):
                self.now += days * DAY
                self.assertEqual(self.ambient().metrics.banked_excess, 1)
                self.assertEqual(float(self.ambient().pressure_floor), 0.4)
        self.close(self.enter())
        self.now += DAY
        self.assertEqual(self.ambient().metrics.banked_excess, 0)
        self.assertEqual(self.ambient().pressure_floor, 0)

    def tier(self):
        return self.knowledge.account()["tier"]

    def recovered(self, days, rules=None):
        """Repair what is left of the excess, and return whether the zone has recovered
        after so many whole days."""
        self.two_lineages(rules)
        self.assertEqual(self.tier(), "reserve-gone")
        self.now += DAY
        self.placed = self.close(self.enter())
        # A repair counts from the next window on, and that one is not over yet.
        self.now += DAY
        yield
        self.now += days * DAY
        yield self.tier() == "normal"

    def test_a_tier_ends_only_when_the_zone_has_recovered(self):
        """KTP-REPAIR wants that for the whole time that the rules look at."""
        self.assertEqual(self.tier(), "normal")
        for days, expected in ((6, False), (7, True)):
            with self.subTest(days=days):
                *_, found = self.recovered(days)
                self.assertIs(found, expected)
                self.now += 30 * DAY

    def test_a_repair_that_is_said_to_be_none_delays_the_recovery(self):
        for limit, expected in ((1, False), (2, True)):
            with self.subTest(limit=limit):
                rules = changed("repair/recovery/raised", limit)
                steps = self.recovered(7, rules)
                next(steps)
                self.say(self.placed, "harm", AUTHORITY, **UNREPAIRED)
                self.assertIs(next(steps), expected)
                self.now += 30 * DAY

    def test_another_rule_does_not_clear_an_excess(self):
        self.two_lineages()
        self.now += 5 * DAY
        # With this one there would never have been any.
        self.open(changed("repair/criticality", 1.01))
        self.assertEqual(self.ambient().metrics.banked_excess, 1)
        self.now += DAY
        self.open(changed("repair/criticality", 1.01))
        self.assertEqual(self.ambient().metrics.banked_excess, 1)

    def test_only_another_rule_about_repairs_is_kept(self):
        def kept():
            with self.store.read() as db:
                query = "SELECT count(*) FROM ambient_profiles"
                return db.execute(query).fetchone()[0]

        self.assertEqual(kept(), 1)
        self.now += 5000
        self.open(changed("version", 2))
        self.assertEqual(kept(), 1)
        self.evidence()
        self.now += 5000
        # Twice in one second.
        for criticality, number in ((3, 2), (4, 2), (4, 2)):
            self.open(changed("repair/criticality", criticality))
            self.assertEqual(kept(), number)
            self.evidence()

    def test_every_change_counts_at_once(self):
        """The Oracle calculates the account once, and again after each change."""

        def begin():
            self.breach = self.enter()

        def close():
            self.placed = self.close(confirmed=False)

        def amend():
            self.now += 1000
            self.say(self.placed, "harm", AUTHORITY, unrepaired=True)

        def withdraw():
            self.knowledge.breaches.withdraw(self.breach, "A mistake", by=OPERATOR)

        def wait():
            self.now += DAY

        compose = account_module.compose_ambient_ledger
        with patch.object(
            account_module, "compose_ambient_ledger", side_effect=compose
        ) as compose:
            for name, change, stock in (
                ("nothing yet", lambda: None, 0),
                ("a breach", begin, 1),
                ("a record that waits", close, 1),
                ("its place in the chain", self.confirm, 0),
                ("an amendment", amend, 0),
                ("a withdrawal", withdraw, 0),
                ("another day", wait, 0),
            ):
                with self.subTest(name):
                    change()
                    before = compose.call_count
                    ledger = self.evidence().ledger
                    self.assertEqual(self.ambient().metrics.open_stock, stock)
                    self.now += 1000
                    self.assertEqual(self.evidence(OTHER).ledger, ledger)
                    self.assertEqual(compose.call_count, before + 1)

    def test_the_roots_count_at_once_as_well(self):
        self.assertEqual(self.evidence().ledger["accountable_roots"], 2)
        self.knowledge.agents.remove(OTHER, by=OPERATOR)
        self.assertEqual(self.evidence().ledger["accountable_roots"], 1)

    def test_every_change_changes_the_head(self):
        heads = [self.evidence().ledger["ledger_head"]]

        def add():
            heads.append(self.evidence().ledger["ledger_head"])

        self.breach = self.enter()
        add()
        placed = self.close()
        add()
        self.now += 1000
        self.say(placed, "harm", AUTHORITY, unrepaired=True)
        add()
        self.assertEqual(len(set(heads)), 4)
        self.assertEqual(self.evidence().ledger["window_ledger_head"], heads[-1])

    def reproduction(self):
        return self.evidence().ledger["reproduction_at_idle"]

    def test_repairs_that_bring_breaches_are_counted(self):
        """KTP-REPAIR names what counts: not taking part, and harm that shows later."""
        placed = [self.close(self.enter()) for _ in range(3)]
        self.assertEqual(self.reproduction(), 0)
        self.now += 5000
        self.say(placed[0], "harm", AUTHORITY)
        self.assertEqual(self.reproduction(), 0)
        for text in ("It shows", "The same harm once more is no other one"):
            self.now += 5000
            more = {"residual_harm": text, **UNREPAIRED}
            self.say(placed[0], "harm", AUTHORITY, **more)
            # One says little about a zone with few breaches.
            self.assertEqual(self.reproduction(), {"n": "1", "d": "10"})
        self.close(self.enter(entry_class=AWAY))
        self.assertEqual(self.reproduction(), {"n": "1", "d": "5"})
        self.assertTrue(self.ambient().criticality_valid)
        self.say(placed[1], "harm", AUTHORITY, **UNREPAIRED)
        self.assertEqual(self.reproduction(), {"n": "3", "d": "10"})
        self.assertFalse(self.ambient().criticality_valid)
        self.assertTrue(self.knowledge.account()["reproduction_too_high"])
        (found,) = self.knowledge.warnings_of_breaches()
        self.assertIn("criticality", found)
        # KTP-REPAIR: the zone can ask more of itself.
        self.open(changed("repair/criticality", 3))
        self.assertTrue(self.ambient().criticality_valid)
        # What counts is the time in which the rules look at repairs.
        self.now += 9 * DAY
        self.assertEqual(self.reproduction(), 0)

    def test_the_time_that_counts_for_that_has_an_exact_start(self):
        """It is the first moment of the oldest window."""
        for late, found in ((-1, {"n": "1", "d": "5"}), (0, 0)):
            with self.subTest(late=late):
                self.setUp()
                placed = self.close(self.enter())
                self.now += DAY - self.now % DAY
                first = self.now
                self.enter(entry_class=AWAY)
                self.say(placed, "harm", AUTHORITY, **UNREPAIRED)
                self.now = first + 8 * DAY + late
                self.assertEqual(self.reproduction(), found)

    def test_many_breaches_are_compared_with_their_number(self):
        for _ in range(11):
            self.enter()
        self.enter(entry_class=AWAY)
        self.assertEqual(self.reproduction(), {"n": "1", "d": "12"})
        # The operator never sees a number that looks better than it is.
        shown = Fraction(str(self.knowledge.account()["reproduction"]))
        self.assertGreater(shown, Fraction(1, 12))
        self.assertAlmostEqual(float(shown), 1 / 12)

    def test_more_than_all_is_all(self):
        """Harm can show long after the breaches of a repair."""
        placed = [self.close(self.enter()) for _ in range(11)]
        self.now += 9 * DAY
        for order in placed:
            self.say(order, "harm", AUTHORITY, **UNREPAIRED)
        self.assertEqual(self.reproduction(), {"n": "1", "d": "1"})
        self.assertTrue(self.knowledge.account()["reproduction_too_high"])

    def test_who_rests_does_not_show_what_the_zone_can_do(self):
        """KTP-REPAIR: a second record within the interval closes its breach, and does
        not count for the capacity."""
        for seconds, capacity in ((0, 2), (3600, 1)):
            with self.subTest(seconds=seconds):
                if seconds:
                    self.now += 30 * DAY
                self.open(changed("repair/rest_seconds", seconds))
                for _ in range(2):
                    self.close(self.enter())
                    self.now += 5000
                found = self.ambient()
                self.assertEqual(found.metrics.open_stock, 0)
                self.assertEqual(found.capacity.effective_capacity, capacity)

    def test_everybody_rests_alone(self):
        self.two_lineages(changed("repair/rest_seconds", 3600))
        self.assertEqual(self.ambient().capacity.effective_capacity, 2)

    def test_who_rests_is_not_forgotten(self):
        self.kept_days = 1
        rules = changed("repair/rest_seconds", 3 * DAY // 1000)
        rules["repair"]["window_seconds"] = 100 * DAY // 1000
        self.open(rules)
        self.close(self.enter())
        self.now += 2 * DAY
        self.knowledge.closings.forget()
        self.close(self.enter())
        self.assertEqual(self.ambient().capacity.effective_capacity, 1)


class Showing(ClosingCase):
    def finish(self):
        self.add_key()
        self.took_part(("harm", AUTHORITY, {}))
        self.verify(route_followed=True)
        self.confirm()

    def test_the_operator_sees_which_breaches_are_closed(self):
        self.assertIsNone(self.listed()["closed"])
        self.finish()
        closed = self.listed()["closed"]
        self.assertRegex(closed.pop("anchor"), r"\Asha256:[0-9a-f]{64}\Z")
        self.assertEqual(
            closed,
            {
                "at": "2027-01-15T08:00:00.000Z",
                "delta": 0.25,
                "ceiling": self.reduced(".25"),
            },
        )
        self.assertIsNone(self.listed()["repair"]["answers"][CUSTOMER])

    def test_the_account_of_the_zone(self):
        found = self.knowledge.account()
        self.assertEqual(found["open"], 1)
        self.assertEqual(found["change_of_open"], 1)
        self.assertEqual(found["capacity"], 0)
        self.assertIs(found["stopped"], True)
        self.assertIsNone(found["index"])
        self.finish()
        self.assertEqual(
            self.knowledge.account(),
            {
                "open": 0,
                "change_of_open": 0,
                "capacity": 1,
                "index": 1,
                "excess": 0,
                "tier": "normal",
                "pressure": 0,
                "stopped": False,
                "beyond_capacity": False,
                "reproduction": 0,
                "reproduction_too_high": False,
            },
        )

    def test_an_account_that_library_refuses_is_said(self):
        """Every action is refused then. The operator has to know why."""
        text = "Library refuses the account"
        self.assertNotIn(text, "".join(self.knowledge.warnings()))
        sources = MagicMock()
        sources.ambient.evaluate.side_effect = ValidationError("too large")
        with patch.object(self.knowledge, "_sources", return_value=(None, sources)):
            self.assertIsNone(self.knowledge.account())
            (found,) = self.knowledge.warnings_of_breaches()
        self.assertIn(text, found)

    def test_a_breach_that_comes_meanwhile_is_not_from_the_future(self):
        """Library refuses an account of what has not happened yet."""
        self.now += 999 - self.now % 1000
        read = self.store.read

        @contextmanager
        def late():
            self.now += 1
            self.enter()
            with read() as db:
                yield db

        with patch.object(self.store, "read", late):
            self.assertIsNotNone(self.knowledge.account())

    def test_an_account_that_nobody_can_add_up_ends_no_program(self):
        """The Oracle looks at it every few seconds, and stops with a job that fails."""
        module = "kinetic_trust_service.server.oracle.account"
        self.enter()
        with patch(
            f"{module}.compose_ambient_ledger", side_effect=ValidationError("too large")
        ):
            self.assertIsNone(self.knowledge.account())
            for job in self.knowledge.jobs:
                job()
            with self.assertRaises(ValidationError):
                self.evidence()

    def test_warnings_name_only_what_somebody_has_to_do(self):
        text = "an open breach stops the whole zone"
        self.assertEqual(self.knowledge.warnings_of_breaches(), [text])
        self.assertIn(text, self.knowledge.warnings())
        self.finish()
        self.assertEqual(self.knowledge.warnings_of_breaches(), [])
        self.now += DAY
        self.enter()
        (found,) = self.knowledge.warnings_of_breaches()
        self.assertEqual(found, "an open breach stops the agents of lineage-1")
        self.breach = self.repairs.listed()[-1]["breach_id"]
        self.close(confirmed=False)
        self.assertEqual(self.knowledge.warnings_of_breaches(), [found])
        self.confirm()
        self.assertEqual(self.knowledge.warnings_of_breaches(), [])

    def test_more_breaches_than_repairs_are_a_warning_of_their_own(self):
        """KTP-REPAIR: say that they exceed the capacity, and how the stock changes."""
        self.finish()
        self.now += DAY
        for agent in (OTHER, OTHER, None):
            self.enter(*([agent] if agent else []))
        self.register(
            agent_id="agent:guarantor:7gen:optimized:0000000d", lineage_id="l-3"
        )
        self.enter("agent:guarantor:7gen:optimized:0000000d")
        found = self.knowledge.warnings_of_breaches()
        self.assertTrue(self.knowledge.account()["beyond_capacity"])
        (exceeded,) = [each for each in found if "faster" in each]
        self.assertIn("in one window: +4", exceeded)
        (pressure,) = [each for each in found if "pressure" in each]
        self.assertRegex(pressure, "0[.][0-9]+")

    def test_what_nobody_can_do_counts_the_ceilings(self):
        """After its repair an agent stays below, until its later acts count."""
        self.knowledge.agents.remove(OTHER, by=OPERATOR)
        self.finish()
        found = [each for each in self.knowledge.warnings() if "no agent can" in each]
        lowered = int(self.reduced(".25") * 10) / 10
        for each in found:
            self.assertIn(f"the highest standing is {lowered}", each)
        self.assertTrue(found)


if __name__ == "__main__":
    unittest.main()
