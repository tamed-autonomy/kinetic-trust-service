"""What a wrong clock can do to the breaches of a zone: nothing that lasts."""

import unittest
from unittest.mock import patch

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.oracle import dates

from .oracle import DAY, OPERATOR, OTHER
from .repairing import AUTHORITY, CUSTOMER, OWNER
from .test_oracle_closing import OTHERS, UNREPAIRED, ClosingCase
from .test_rules import changed

YEAR = 365 * DAY


class WrongClockCase(ClosingCase):
    def wrong(self, ahead):
        """Let the clock jump, so that the program does not trust it any more."""
        self.right = self.now
        self.clock.distrust()
        self.now += ahead

    def set_right(self, later=5000):
        self.now = self.right + later
        self.clock.trust()

    def work(self):
        """Do what the program does every few seconds."""
        for job in self.knowledge.jobs:
            job()

    def times(self):
        """Return every time that the Oracle has stored for a breach."""
        with self.store.read() as db:
            query = """SELECT b.breached_at, b.entered_at, r.anchored_at, h.raised_at
                       FROM breaches AS b LEFT JOIN reconciled AS r USING (breach_id)
                       LEFT JOIN harm_raised AS h USING (breach_id)"""
            return [time for row in db.execute(query) for time in row if time]

    def profiles(self):
        with self.store.read() as db:
            return db.execute("SELECT since, number FROM ambient_profiles").fetchall()


class Storing(WrongClockCase):
    def test_a_program_that_starts_with_a_wrong_clock_does_no_harm(self):
        for ahead in (10 * DAY, YEAR, -YEAR):
            with self.subTest(ahead=ahead):
                self.wrong(ahead)
                for criticality in (3, 4, 2.5):
                    self.open(changed("repair/criticality", criticality))
                self.set_right()
                self.assertTrue(self.knowledge.account()["stopped"])
                self.assertTrue(self.ambient().consequential_hosting_forbidden)
                self.open(changed("repair/criticality", 2))
                self.assertTrue(self.knowledge.account()["stopped"])

    def test_such_a_start_does_not_clear_an_excess(self):
        self.declare(("key-5", OTHERS[1]))
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)
        first, second = self.enter(), self.enter(OTHER)
        self.close(first)
        self.others_repair(second, harmed=AUTHORITY)
        self.now += 2 * DAY
        self.assertEqual(self.ambient().metrics.banked_excess, 1)
        self.wrong(-YEAR)
        self.open(changed("repair/criticality", 1.01))
        self.set_right()
        self.assertEqual(self.ambient().metrics.banked_excess, 1)

    def test_a_repair_that_is_confirmed_meanwhile_counts(self):
        """The recorder answers whenever it can, and then forgets the question."""
        self.took_part(("harm", AUTHORITY, {}))
        self.verify(route_followed=True)
        self.now += 5000
        self.wrong(20 * DAY)
        self.confirm()
        self.set_right()
        self.assertLessEqual(max(self.times()), self.now)
        self.assertFalse(self.knowledge.account()["stopped"])
        self.assertTrue(self.repair().reentry_eligible)

    def test_no_repair_is_from_before_its_breach(self):
        """What the program remembers of the time can be a few seconds old."""
        self.took_part(("harm", AUTHORITY, {}))
        self.verify(route_followed=True)
        self.wrong(-YEAR)
        self.clock.distrust(self.right - 60_000)
        self.confirm()
        self.set_right()
        self.assertTrue(self.repair().reentry_eligible)

    def test_after_the_clock_was_set_back_nothing_is_in_the_future(self):
        """Without time servers a wrong clock can look right for a while."""
        self.declare(("key-5", OTHERS[1]))
        right = self.now
        self.now += 20 * DAY
        self.took_part(("harm", AUTHORITY, {}))
        self.verify(route_followed=True)
        self.confirm()
        self.open(changed("repair/criticality", 3))
        self.enter(OTHER)
        self.now = right + 5000
        self.open(changed("repair/criticality", 3))
        self.work()
        self.assertLessEqual(max(self.times()), self.now)
        self.assertLessEqual(max(self.profiles())[0], self.now // 1000)
        found = self.knowledge.account()
        self.assertEqual((found["open"], found["stopped"]), (1, False))
        self.assertTrue(self.repair().reentry_eligible)
        self.assertFalse(self.repair(OTHER).reentry_eligible)
        (record,) = (
            record["content"]
            for record in self.records()
            if record["content"]["event"] == "times_corrected"
        )
        self.assertEqual(len(record["breaches"]), 2)
        # Once is enough.
        self.work()
        self.assertEqual(self.events().count("times_corrected"), 1)

    def test_harm_that_was_raised_in_the_future_was_raised_now(self):
        order = self.took_part(("harm", AUTHORITY, {}))
        self.verify(route_followed=True)
        self.confirm()
        right = self.now
        self.now += DAY
        self.say(order, "harm", AUTHORITY, **UNREPAIRED)
        self.now = right + 5000
        self.assertGreater(max(self.times()), self.now)
        self.open()
        self.assertLessEqual(max(self.times()), self.now)
        self.assertIsNotNone(self.knowledge.account())

    def test_what_an_agent_was_in_the_future_keeps_its_order(self):
        """Each registration stays, because a breach can belong to it. One from just
        before now makes room, and only then. What was longer than a second becomes
        one."""
        for later, change in ((0, -4000), (3000, -1000), (3001, 0)):
            with self.subTest(later=later):
                self.setUp()
                self.keep_order(later, change)

    def keep_order(self, later, moved):
        def change(owner):
            changes = {"metadata": {"owner": owner}}
            self.knowledge.agents.change(OTHER, changes, by=OPERATOR)
            self.now += 5000

        def dates():
            with self.store.read() as db:
                query = """SELECT json_extract(body, '$.metadata.owner'), registered_at,
                               until FROM former_agents ORDER BY registered_at"""
                former = db.execute(query).fetchall()
                query = "SELECT registered_at, since FROM agents WHERE agent_id = ?"
                return former, db.execute(query, (OTHER,)).fetchone()

        first = self.now
        self.now += 5000
        right = self.now
        change("team-0")
        self.now += YEAR
        for owner in ("team-1", "team-2", "team-3"):
            change(owner)
        self.now = now = right + later
        # Library sees only seconds, so each date keeps its place in its second.
        last = now - 1 - (now - 1 - right) % 1000
        self.open()
        former, present = dates()
        self.assertEqual(
            former,
            [
                ("team-others", first, right + moved),
                ("team-0", right + moved, last - 2000),
                ("team-1", last - 2000, last - 1000),
                ("team-2", last - 1000, last),
            ],
        )
        self.assertEqual(present, (first, last))
        self.now += 5000
        self.open()
        self.assertEqual(dates(), (former, present))

    def test_two_changes_in_one_second(self):
        """They stay in one second, and each keeps its place in it."""
        right = self.now
        self.now += YEAR + 200
        for owner in ("team-1", "team-2"):
            changes = {"metadata": {"owner": owner}}
            self.knowledge.agents.change(OTHER, changes, by=OPERATOR)
            self.now += 300
        self.now = right + 5000
        self.open()
        with self.store.read() as db:
            query = "SELECT registered_at, until FROM former_agents ORDER BY until"
            former = db.execute(query).fetchall()
        self.assertEqual(former[1], (right + 4200, right + 4500))
        self.assertEqual(former[0][1], right + 4200)

    def test_the_record_names_only_what_was_in_the_future(self):
        self.now += 5000
        right = self.now
        near = self.enter()
        self.now += YEAR
        late = self.enter()
        self.now = right
        self.open()
        content = self.records()[-1]["content"]
        self.assertEqual(
            content,
            {
                "event": "times_corrected",
                "breaches": [late],
                "agents": [],
                "attestations": [],
                "acts": [],
                "count": {"breaches": 1, "agents": 0, "attestations": 0, "acts": 0},
            },
        )
        self.assertNotIn(near, content["breaches"])
        self.assertLess(max(self.times()), right)

    def test_the_record_names_no_more_than_fit(self):
        """Otherwise the program could not start any more."""
        right = self.now
        self.now += YEAR
        names = [self.enter() for _ in range(3)]
        self.now = right + 5000
        with patch.object(dates, "MOST_NAMED", 2):
            self.open()
        content = self.records()[-1]["content"]
        self.assertEqual(content["breaches"], sorted(names)[:2])
        self.assertEqual(content["count"]["breaches"], 3)
        self.assertLess(max(self.times()), self.now)

    def test_who_asks_in_that_moment_changes_no_account(self):
        """Somebody can still read what was there before, and store it afterwards."""
        self.declare(("key-5", OTHERS[1]))
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)
        first, second = self.enter(), self.enter(OTHER)
        self.close(first)
        self.others_repair(second, harmed=AUTHORITY)
        self.now += 2 * DAY
        self.wrong(5000)
        self.open(changed("repair/criticality", 1.01))
        account = self.knowledge._account
        with self.store.read() as db:
            before = account.ledger(db, now=self.now, owners=())
            self.set_right()
            self.assertEqual(account.ledger(db, now=self.now, owners=()), before)
        self.assertEqual(self.ambient().metrics.banked_excess, 1)

    def test_that_is_done_once(self):
        self.open()
        with patch.object(self.store, "write", side_effect=AssertionError):
            self.knowledge.settle()

    def test_the_present_registration_has_no_date_in_the_future(self):
        """An older version did not keep until when the one before it counted."""
        right = self.now
        self.now += YEAR
        changes = {"metadata": {"owner": "team-1"}}
        self.knowledge.agents.change(OTHER, changes, by=OPERATOR)
        with self.store.write() as db:
            db.execute("UPDATE former_agents SET until = NULL")
        self.now = right + 5000
        self.open()
        with self.store.read() as db:
            query = "SELECT since FROM agents WHERE agent_id = ?"
            (since,) = db.execute(query, (OTHER,)).fetchone()
        self.assertEqual(since, self.now - 1000)

    def test_the_order_is_right_before_anything_new_comes(self):
        """With time servers, a program that starts trusts its clock only later."""
        right = self.now
        self.now += YEAR

        def change(owner):
            changes = {"metadata": {"owner": owner}}
            self.knowledge.agents.change(OTHER, changes, by=OPERATOR)

        change("team-1")
        self.now = right + 5000
        self.clock.distrust()
        self.open()
        self.clock.trust()
        self.now += 5000
        at = self.now
        change("team-2")
        self.now += 5000
        name = self.enter(OTHER, late=self.now - at)
        self.assertEqual(self.listed(name)["terminator"], "team-2")

    def test_who_was_registered_in_the_future_can_be_removed_before_anybody_looks(self):
        new = "agent:guarantor:7gen:optimized:00000001"
        right = self.now
        self.now += YEAR
        self.register(agent_id=new, lineage_id="lineage-3")
        self.knowledge.agents.remove(new, by=OPERATOR)
        self.now = right + 5000
        self.open()
        with self.store.read() as db:
            query = "SELECT registered_at, until FROM former_agents"
            (found,) = db.execute(query).fetchall()
        self.assertEqual(found, (self.now - 1000, self.now - 1000))

    def test_nobody_amends_a_repair_before_it_was_anchored(self):
        """Library would refuse such an account, and every action with it."""
        order = self.took_part(("harm", AUTHORITY, {}))
        self.now += 60_000
        self.verify(route_followed=True)
        self.confirm()
        self.now -= 50_000
        self.open()
        self.say(order, "harm", AUTHORITY, **UNREPAIRED)
        for wait in (5000, 60_000):
            self.now += wait
            self.work()
            self.assertIsNotNone(self.knowledge.account())

    def test_only_a_trusted_clock_corrects_anything(self):
        before = self.times()
        self.wrong(-YEAR)
        self.open()
        self.work()
        self.assertEqual(self.times(), before)
        self.set_right()
        self.work()
        self.assertEqual(self.times(), before)
        self.assertNotIn("times_corrected", self.events())


class Forgetting(WrongClockCase):
    """KTP-REPAIR keeps the record open to those whom the breach affected."""

    def setUp(self):
        super().setUp()
        self.placed = self.took_part(("harm", AUTHORITY, {}))
        self.verify(route_followed=True)
        self.confirm()
        self.work()

    def is_known(self):
        self.work()
        return self.listed()["terminator"] == OWNER

    def test_nothing_is_forgotten_by_a_wrong_clock(self):
        """A few days too early are too early as well."""
        self.now += 350 * DAY
        self.assertTrue(self.is_known())
        self.wrong(20 * DAY)
        self.assertTrue(self.is_known())
        self.set_right()
        self.add_key()
        self.say(self.placed, "harm", CUSTOMER, **UNREPAIRED)

    def test_after_a_long_pause_somebody_has_to_confirm_the_date(self):
        """A program that starts a year ahead cannot know that."""
        self.clock.sure = False
        self.now += 30 * DAY
        self.assertTrue(self.is_known())
        self.assertEqual(self.knowledge.calendar.warnings(), [])
        self.now += 400 * DAY
        self.open()
        self.assertTrue(self.is_known())
        (found,) = self.knowledge.calendar.warnings()
        self.assertIn("nothing is deleted", found)
        self.assertIn(found, self.knowledge.warnings())
        self.refused(400, "date", self.knowledge.confirm, "2020-01-01", by=OPERATOR)
        self.assertTrue(self.is_known())
        self.knowledge.confirm(write_time(self.now)[:10], by=OPERATOR)
        self.assertEqual(self.records()[-1]["content"]["event"], "date_confirmed")
        self.assertEqual(self.knowledge.calendar.warnings(), [])
        self.assertFalse(self.is_known())

    def test_time_servers_are_enough(self):
        self.now += 400 * DAY
        self.assertFalse(self.is_known())


if __name__ == "__main__":
    unittest.main()
