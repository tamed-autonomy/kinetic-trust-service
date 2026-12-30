"""How much one agent can have recorded in a day, at both programs."""

import unittest

from kinetic_trust_service.server.common import daily
from kinetic_trust_service.server.common.daily import Daily
from kinetic_trust_service.server.common.refusal import Refusal

from .enforcing import EnforcingCase
from .issuing import IssuingCase
from .oracle import AGENT, NOW, OTHER

DAY = 86_400
# The clock of these tests begins at this second of its day.
BEGUN = NOW % DAY


class DailyCase(IssuingCase):
    daily_requests = 3

    def use(self, agent=AGENT, times=1):
        for _ in range(times):
            self.daily.admit(agent)
            with self.store.write() as db:
                self.daily.count(db, agent)

    def stopped(self, function, *arguments, **more):
        """It is too much for today. Return what the agent hears."""
        with self.assertRaises(Refusal) as caught:
            function(*arguments, **more)
        refusal = caught.exception
        self.assertEqual((refusal.status, refusal.code), (429, "RATE_LIMITED"))
        self.assertIn("today", refusal.message)
        return refusal

    def said(self, event):
        return [r for r in self.records() if r["content"]["event"] == event]


class Counting(DailyCase):
    def test_an_agent_has_only_so_many(self):
        self.use(times=3)
        self.assertEqual(self.said("daily_limit_reached"), [])
        refusal = self.stopped(self.daily.admit, AGENT)
        self.assertEqual(refusal.headers, {"Retry-After": str(DAY - BEGUN)})
        (record,) = self.said("daily_limit_reached")
        self.assertEqual(record["record_type"], "system_event")
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(
            record["content"],
            {"event": "daily_limit_reached", "day": "2027-01-15", "limit": 3},
        )
        self.use(OTHER, times=3)

    def test_the_rest_leaves_nothing_behind(self):
        """Or it would fill the disk all the same."""
        self.use(times=3)
        self.stopped(self.daily.admit, AGENT)
        before = self.records()
        for _ in range(5):
            self.stopped(self.daily.admit, AGENT)
        self.assertEqual(self.records(), before)

    def test_the_next_day(self):
        self.use(times=3)
        for _ in range(4):
            self.stopped(self.daily.admit, AGENT)
        self.now += (DAY - BEGUN) * 1000 - 1
        refusal = self.stopped(self.daily.admit, AGENT)
        self.assertEqual(refusal.headers, {"Retry-After": "1"})
        self.daily.close()
        self.assertEqual(self.said("requests_not_recorded"), [])
        self.now += 1
        self.use(times=3)
        self.stopped(self.daily.admit, AGENT)
        for _ in range(2):
            self.daily.close()
        (record,) = self.said("requests_not_recorded")
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(
            record["content"],
            {
                "event": "requests_not_recorded",
                "day": "2027-01-15",
                "limit": 3,
                "refused": 5,
            },
        )
        self.assertEqual(len(self.said("daily_limit_reached")), 2)

    def test_nothing_to_say_about_who_kept_to_it(self):
        self.use(times=3)
        self.now += DAY * 1000
        before = self.records()
        self.daily.close()
        self.assertEqual(self.records(), before)
        with self.store.read() as db:
            self.assertEqual(db.execute("SELECT * FROM daily").fetchall(), [])

    def test_a_day_that_has_not_come(self):
        """The clock was wrong. When that day comes, nothing of it is used up."""
        self.now += DAY * 1000
        self.use(times=3)
        self.stopped(self.daily.admit, AGENT)
        self.now -= DAY * 1000
        self.use(times=3)
        self.daily.close()
        self.assertEqual(len(self.said("requests_not_recorded")), 1)
        self.stopped(self.daily.admit, AGENT)
        self.now += DAY * 1000
        self.use(times=3)

    def test_a_clock_that_nobody_trusts_ends_no_day(self):
        """Otherwise an agent has its number again when the clock is right again."""
        self.use(times=3)
        self.stopped(self.daily.admit, AGENT)
        self.now += DAY * 1000
        self.clock.distrust()
        self.daily.close()
        self.now -= DAY * 1000
        self.clock.trust()
        self.daily.close()
        self.stopped(self.daily.admit, AGENT)
        self.assertEqual(len(self.said("daily_limit_reached")), 1)
        self.assertEqual(self.said("requests_not_recorded"), [])

    def test_a_restart_changes_nothing(self):
        self.use(times=3)
        self.open()
        self.stopped(self.daily.admit, AGENT)

    def test_nothing_counts_without_its_record(self):
        self.use(times=3)

        def fail(db, record):
            raise OSError

        broken = Daily(self.store, 3, put=fail, clock=self.clock)
        with self.assertRaises(OSError):
            broken.admit(AGENT)
        self.stopped(self.daily.admit, AGENT)
        self.assertEqual(len(self.said("daily_limit_reached")), 1)
        self.now += DAY * 1000
        with self.assertRaises(OSError):
            broken.close()
        self.daily.close()
        self.assertEqual(len(self.said("requests_not_recorded")), 1)

    def test_the_day_can_end_at_any_moment(self):
        """Then another turn has closed it, and the request belongs to the next one."""
        self.use(times=3)
        real = self.daily._is_used_up

        def look(*arguments):
            found = real(*arguments)
            with self.store.write() as db:
                db.execute("DELETE FROM daily")
            return found

        self.daily._is_used_up = look
        self.daily.admit(AGENT)

    def test_the_operator_sees_who_it_is(self):
        self.use(times=3)
        self.assertEqual(self.daily.warnings(), [])
        self.stopped(self.daily.admit, AGENT)
        (warning,) = self.daily.warnings()
        self.assertIn(AGENT, warning)
        self.assertIn("3 requests", warning)
        self.now += DAY * 1000
        self.assertEqual(self.daily.warnings(), [])


class AskingForProofs(DailyCase):
    def test_a_proof_and_a_refusal_count(self):
        self.issue()
        self.answer(state="veto")
        with self.assertRaises(Refusal) as caught:
            self.issue()
        self.assertEqual(caught.exception.code, "AUTHZ_SOUL_VETO")
        self.now += 1000
        self.answer()
        name = self.issue()["proof_id"]
        before = len(self.records())
        self.stopped(self.issue)
        self.stopped(self.proofs.refresh, AGENT, name)
        self.assertEqual(len(self.records()), before + 1)

    def test_what_leaves_no_record_does_not_count(self):
        for _ in range(4):
            self.refused(404, "no such agent", self.issue, OTHER)
            self.refused(400, "action", self.issue, AGENT, "urn:x")
        self.issue()


class AskingForActions(EnforcingCase):
    daily_actions = 3

    def test_every_decision_counts(self):
        self.assertEqual(self.send().status, 200)
        self.assertEqual(self.send(self.without("x-trust-proof")).status, 401)
        self.assertEqual(self.send(request_id="request-2").status, 200)
        with self.assertRaises(Refusal) as caught:
            self.send(request_id="request-3")
        self.assertEqual(caught.exception.status, 429)
        self.assertGreater(int(caught.exception.headers["Retry-After"]), 1)
        self.assertEqual(self.written(), ["request-1", "request-2"])
        self.assertEqual(len(self.decisions()), 3)
        self.assertEqual(self.sent()[-1]["content"]["event"], "daily_limit_reached")

    def test_another_one_goes_on(self):
        self.send(self.without("x-trust-proof"))
        with self.pep_store.write() as db:
            db.execute("UPDATE daily SET recorded = 3")
            db.execute("UPDATE daily SET agent_id = ?", (OTHER,))
        self.assertEqual(self.send().status, 200)


class Days(unittest.TestCase):
    def test_a_day_ends_at_midnight_in_utc(self):
        midnight = 1_784_332_800_000
        self.assertEqual(daily.day_of(midnight - 1), "2026-07-17")
        self.assertEqual(daily.day_of(midnight), "2026-07-18")


if __name__ == "__main__":
    unittest.main()
