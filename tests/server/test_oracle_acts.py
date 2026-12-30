"""What agents really did, as the enforcement point tells it, and what that earns."""

import base64
import json
import unittest
from decimal import Decimal
from itertools import pairwise
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256
from kinetic_trust_library.v3._jws_keys import public_key

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.oracle.acts import ACT
from kinetic_trust_service.server.oracle.histories import (
    HISTORY_TABLES,
    highest,
    registration,
    told,
)

from .issuing import IssuingCase
from .oracle import AGENT, DAY, OPERATOR, OTHER, crisis, digest
from .test_rules import changed
from .zone import REPORT

# R is then 0.341. The agent of these tests can still act.
STRESS = {"drift": 1, "stability": 0}
WEEK = 7 * DAY


class ActsCase(IssuingCase):
    def setUp(self):
        super().setUp()
        self.number = self.hashes = 0

    @property
    def acts(self):
        return self.knowledge.acts

    def done(self, *, agent=AGENT, **changes):
        """Let an agent act, and return what the enforcement point tells about it."""
        self.number += 1
        request = f"request-{self.number}"
        proof = self.issue(agent=agent)
        facts = self.ask(proof, agent_id=agent, request_id=request)
        return {
            "decision_id": f"decision-{self.number}",
            "agent_id": agent,
            "request_id": request,
            "decided_at": write_time(self.now),
            "facts_taken_at": facts["taken_at"],
            "record_hash": digest(7),
            **changes,
        }

    def tell(self, *acts):
        self.acts.enter({"acts": list(acts)}, keys=self.keys)

    def confirm(self):
        """Let the recorder confirm every record that waits."""
        with self.store.write() as db:
            rows = db.execute("SELECT number, raw FROM outbox ORDER BY number")
            for number, raw in rows.fetchall():
                self.hashes += 1
                name = json.loads(raw)["record_id"]
                for hear in self.knowledge.hears:
                    hear(db, name, f"sha256:{self.hashes:064x}")
                db.execute("DELETE FROM outbox WHERE number = ?", (number,))

    def act(self, *, seconds=1, **more):
        """Do all of that, and return the name of the decision."""
        act = self.done(**more)
        self.tell(act)
        self.confirm()
        self.pass_time(seconds, **STRESS)
        return act["decision_id"]

    def history(self, agent=AGENT):
        """Return how many transactions and which total Library gets."""
        found = self.knowledge.evidence(agent, REPORT).agent
        return found["trajectory_length"], found["resilience_total"]

    def total(self, acts, score, friction="0.95"):
        return {"acts": acts, "score": score, "maximum_friction": friction}

    def attested(self):
        return [r for r in self.records() if r["record_type"] == "attestation"]


class Counting(ActsCase):
    def test_an_act_is_a_transaction(self):
        self.assertEqual(self.history(), (20000, self.total(500, "4500")))
        self.tell(self.done(), self.done())
        self.assertEqual(self.history(), (20002, self.total(500, "4500")))
        self.tell(self.done())
        self.open()
        self.report()
        self.assertEqual(self.history()[0], 20003)
        # Under normal conditions it earns nothing, and there is nothing to record.
        self.assertEqual(self.attested(), [])

    def test_the_same_act_counts_once(self):
        """The enforcement point asks again if it did not hear the answer."""
        act = self.done()
        self.tell(act)
        self.tell(act)
        self.tell(self.done(), act)
        self.assertEqual(self.history()[0], 20002)

    def test_each_agent_has_its_own_acts(self):
        self.register(agent_id=OTHER, transaction_count=5)
        self.assess(agent_id=OTHER)
        self.tell(self.done(), self.done(agent=OTHER), self.done())
        self.assertEqual(self.history()[0], 20002)
        self.assertEqual(self.history(OTHER)[0], 6)

    def test_a_new_registration_begins_anew(self):
        """The operator says again what the agent has done before."""
        before = self.done()
        self.tell(before)
        self.pass_time(1)
        late = self.done()
        self.pass_time(1)
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.tell(late)
        self.pass_time(1)
        self.register(transaction_count=7)
        self.assertEqual(self.history()[0], 7)
        # The second time nobody knows any more for which registration it was measured.
        self.tell(*({**late, "decision_id": f"decision-{n}"} for n in (8, 9)), before)
        self.assertEqual(self.history()[0], 7)
        self.pass_time(1)
        self.assess()
        self.tell(self.done())
        self.assertEqual(self.history()[0], 8)

    def test_a_change_of_the_agent_keeps_its_acts(self):
        self.tell(self.done())
        self.pass_time(1)
        change = {"metadata": {"name": "Another name"}}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.tell(self.done())
        self.assertEqual(self.history()[0], 20002)

    def test_there_is_a_largest_number(self):
        change = {"transaction_count": 2**53 - 1}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.tell(self.done())
        self.assertEqual(self.history()[0], 2**53 - 1)
        self.assertIsNotNone(self.knowledge.standing(AGENT))

    def test_what_has_no_right_form(self):
        act = self.done()
        wrong = [
            {**act, "other": 1},
            *({**act, name: 5} for name in act),
            *({**act, name: ""} for name in act),
            {**act, "record_hash": "sha256:1"},
            {**act, "decided_at": "today"},
            {**act, "facts_taken_at": "1969-12-31T23:59:59.000Z"},
            5,
        ]
        for value in wrong:
            with self.subTest(value=value):
                body = {"acts": [self.done(), value]}
                self.refused(400, ".", self.acts.enter, body, keys=self.keys)
        for body in ({}, {"acts": 5}, {"acts": []}, {"acts": [act] * 101}):
            self.refused(400, "acts", self.acts.enter, body, keys=self.keys)
        self.assertEqual(self.history()[0], 20000)
        self.tell(*[act] * 100)


class Earning(ActsCase):
    def setUp(self):
        super().setUp()
        self.pass_time(1, **STRESS)

    def test_an_act_under_stress_earns(self):
        act = self.done()
        self.now += 100
        self.tell(act)
        record = self.last()
        self.assertEqual(record["agent_id"], AGENT)
        content = record["content"]
        self.assertEqual(content["event"], "act_attested")
        self.assertEqual(content["decision_id"], act["decision_id"])
        signed = content["attestation"]
        self.assertRegex(signed["attestation_id"], r"\Aact-[0-9a-f-]{36}\Z")
        self.assertEqual(
            {
                name: value
                for name, value in signed.items()
                if name not in ("attestation_id", "oracle_signature")
            },
            {
                "agent_id": AGENT,
                "transaction_ref": digest(7),
                "friction": 0.341,
                "friction_category": "ELEVATED",
                "action_risk": 0.2,
                "outcome": "success",
                "timestamp": write_time(self.now),
            },
        )

    def test_it_counts_once_its_record_is_in_the_chain(self):
        self.tell(self.done())
        self.assertEqual(self.history(), (20001, self.total(500, "4500")))
        self.confirm()
        self.assertEqual(self.history(), (20001, self.total(501, "4500.2")))
        self.pass_time(1, **STRESS)
        self.tell(self.done(), self.done())
        self.confirm()
        self.open()
        self.report()
        self.assertEqual(self.history(), (20003, self.total(503, "4500.6")))

    def test_what_it_earns_raises_the_standing(self):
        change = {"resilience_history": []}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        before = self.knowledge.standing(AGENT)
        shown = self.knowledge.shown(AGENT)["current_e_base"]
        with self.store.write() as db:
            act = {"friction": 0.6, "action_risk": 1, "outcome": "success"}
            act["friction_category"] = "HIGH"
            self.acts.remember(db, AGENT, "request-1", self.now, act)
        self.tell(self.told("request-1"))
        self.confirm()
        self.assertGreater(self.knowledge.standing(AGENT), before)
        self.assertGreater(self.knowledge.shown(AGENT)["current_e_base"], shown)

    def told(self, request):
        return {
            "decision_id": f"decision-of-{request}",
            "agent_id": AGENT,
            "request_id": request,
            "decided_at": write_time(self.now),
            "facts_taken_at": write_time(self.now),
            "record_hash": digest(7),
        }

    def test_the_oracle_signs_all_of_it(self):
        self.tell(self.done())
        signed = self.last()["content"]["attestation"]
        head, body, signature = signed.pop("oracle_signature").split(".")
        kid = self.keys.current(ACT).kid
        read = [json.loads(base64.urlsafe_b64decode(f"{x}==")) for x in (head, body)]
        kind = "ktp-act-attestation-v1"
        self.assertEqual(read, [{"alg": "ES256", "kid": kid, "typ": kind}, signed])
        raw = base64.urlsafe_b64decode(f"{signature}==")
        pair = [int.from_bytes(half) for half in (raw[:32], raw[32:])]
        public_key(self.keys.current(ACT).jwk).verify(
            encode_dss_signature(*pair), f"{head}.{body}".encode(), ECDSA(SHA256())
        )

    def test_only_what_this_oracle_has_measured_counts(self):
        """The word of the enforcement point is that it was done, and nothing more."""
        for name, value in (
            ("request_id", "request-of-somebody"),
            ("facts_taken_at", write_time(self.now - 1)),
        ):
            self.tell(self.done(**{name: value}))
        self.confirm()
        self.assertEqual(self.history(), (20002, self.total(500, "4500")))
        self.assertEqual(self.attested(), [])

    def test_one_measurement_earns_once(self):
        act = self.done()
        self.tell(act, {**act, "decision_id": "decision-other"})
        self.confirm()
        self.assertEqual(self.history(), (20002, self.total(501, "4500.2")))

    def test_a_request_that_was_measured_more_than_once(self):
        """It is one request, whatever the enforcement point says about it."""
        first = self.done()
        proof = self.issue()
        self.pass_time(1, **STRESS)
        self.ask(proof, agent_id=AGENT, request_id=first["request_id"])
        self.assertEqual(self.noted(), 2)
        again = {**first, "facts_taken_at": write_time(self.now)}
        self.tell(first, {**again, "decision_id": "decision-other"})
        self.confirm()
        self.assertEqual(self.history(), (20002, self.total(501, "4500.2")))
        self.assertEqual(self.noted(), 0)

    def test_the_other_clock_is_behind(self):
        """Only the clock of this program says whether the agent was registered."""
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 1000
        self.register()
        self.assess()
        self.tell(self.done(decided_at=write_time(self.now - 9000)))
        self.confirm()
        self.assertEqual(self.history()[0], 20001)
        with self.store.read() as db:
            self.assertEqual(self.acts.then(db, AGENT, self.now - 1).transactions, 0)
            self.assertEqual(self.acts.then(db, AGENT, self.now).transactions, 1)

    def test_a_second_receipt_changes_nothing(self):
        act = self.done()
        self.tell(act)
        (record,) = self.attested()
        self.confirm()
        with self.store.write() as db:
            self.acts.confirmed(db, record["record_id"], digest(8))
        self.assertEqual(self.history(), (20001, self.total(501, "4500.2")))

    def test_what_nobody_permitted_earns_nothing(self):
        """Without a test of readiness, or with a proof that has ended."""
        proof = self.issue()
        self.suspend_test()
        self.assertIsNone(self.ask(proof)["readiness"])
        self.assertEqual(self.noted(), 0)

    def test_stress_that_not_every_sensor_shows(self):
        """The value 1 stands in for what nobody measured. That is no achievement."""
        proof = self.issue()
        self.now += 6000
        self.report(**{**STRESS, "anomaly": None})
        self.assertIsNotNone(self.ask(proof)["readiness"])
        self.assertEqual(self.noted(), 0)

    def test_so_little_risk_that_it_is_none(self):
        self.open(changed(f"actions/{REPORT}/demand", 1e-20))
        self.answer()
        self.assess()
        self.pass_time(1, **STRESS)
        self.assertIsNotNone(self.ask(self.issue())["readiness"])
        self.assertEqual(self.noted(), 0)

    def noted(self):
        with self.store.read() as db:
            query = "SELECT count(act) FROM measurements"
            return db.execute(query).fetchone()[0]

    def test_the_first_request_under_stress(self):
        """The score fell so far that this is recorded, and the stress counts too."""
        self.pass_time(1)
        proof = self.issue()
        before = len(self.records())
        self.pass_time(1, **STRESS)
        self.assertIsNotNone(self.ask(proof)["readiness"])
        self.assertGreater(len(self.records()), before)
        self.assertEqual(self.noted(), 1)

    def test_a_restart_loses_no_measurement(self):
        act = self.done()
        self.open()
        self.tell(act)
        self.confirm()
        self.assertEqual(self.history(), (20001, self.total(501, "4500.2")))

    def test_measurements_are_forgotten_after_a_week(self):
        act = self.done()
        self.assertEqual(self.noted(), 1)
        self.now += WEEK - 1
        self.acts.forget()
        self.assertEqual(self.noted(), 1)
        self.now += 2
        self.clock.distrust()
        self.acts.forget()
        self.assertEqual(self.noted(), 1)
        self.clock.trust()
        self.acts.forget()
        self.assertEqual(self.noted(), 0)
        self.tell(act)
        self.assertEqual(self.attested(), [])

    def test_nothing_counts_without_its_record(self):
        act = self.done()
        broken = self.fail_to_record()
        with self.assertRaises(OSError):
            broken.acts.enter({"acts": [act]}, keys=self.keys)
        self.assertEqual(self.history()[0], 20000)
        self.tell(act)
        self.assertEqual(len(self.attested()), 1)

    def test_nothing_counts_without_a_key(self):
        act = self.done()
        self.clock.distrust()
        self.refused(503, "sign", self.acts.enter, {"acts": [act]}, keys=self.keys)
        self.clock.trust()
        self.assertEqual(self.history()[0], 20000)
        self.tell(act)
        self.assertEqual(len(self.attested()), 1)

    def test_nothing_counts_before_the_first_key(self):
        act = self.done()
        with patch.object(self.keys, "current", return_value=None):
            self.refused(503, "sign", self.acts.enter, {"acts": [act]}, keys=self.keys)
        self.assertEqual(self.history()[0], 20000)

    def test_a_key_that_was_just_revoked_signs_nothing(self):
        act = self.done()
        with self.store.write() as db:
            db.execute("UPDATE signing_keys SET sealed = NULL")
        self.refused(503, "sign", self.acts.enter, {"acts": [act]}, keys=self.keys)

    def test_the_moment_of_an_act_is_never_in_the_future(self):
        """The clock of the other computer can be a little ahead."""
        self.tell(self.done(decided_at=write_time(self.now + 5)))
        with self.store.read() as db:
            found = db.execute("SELECT decided_at FROM acts").fetchone()[0]
        self.assertEqual(found, self.now)


class Highest(ActsCase):
    """The most that an agent ever had, whatever somebody says later."""

    def highest(self, moment=None):
        with self.store.read() as db:
            return highest(db, AGENT, self.now if moment is None else moment)

    def say(self, count):
        acts = [crisis(number) for number in range(count)]
        self.now += 1000
        change = {"resilience_history": acts}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)

    def test_it_never_falls(self):
        begin = self.now
        self.assertEqual(self.highest(), self.said(500))
        self.pass_time(1, **STRESS)
        self.act()
        most = self.highest()
        self.assertEqual(most.score, self.said(500).score + Decimal("0.2"))
        self.say(3)
        self.say(2)
        self.assertEqual(self.highest(), most)
        self.assertEqual(self.highest(begin), self.said(500))
        self.assertEqual(self.highest(begin - 1).acts, 0)
        self.now += 1000
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.assertEqual(self.highest(self.now + 5), most)
        self.now += 1000
        self.register(resilience_history=[])
        self.assertEqual(self.highest(), most)

    def test_the_clock_goes_back_before_a_change(self):
        self.now += 1000
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 1000
        self.register(resilience_history=[])
        self.now -= 2500
        self.say(400)
        self.say(3)
        self.now -= 2500
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now -= 2500
        self.register(resilience_history=[])
        self.assertEqual(self.highest(self.now + 9000), self.said(500))
        rows = self.columns()
        self.assertEqual([row[-1] is None for row in rows], [False] * 4 + [True])
        for (_, start, *_, until), (_, following, *_) in pairwise(rows):
            self.assertLessEqual(start, until)
            self.assertLessEqual(until, following)

    def said(self, count):
        return told({"resilience_history": [crisis(each) for each in range(count)]})

    def test_what_counts_after_an_update(self):
        """The registrations of an older version get what they need."""
        for count in (400, 3):
            self.say(count)
        before = self.columns()
        self.assertEqual([len(row) for row in before], [6] * 3)
        with self.store.write() as db:
            for table in ("agents", "former_agents"):
                db.execute(f"UPDATE {table} SET history = 0, told = NULL, most = NULL")
            HISTORY_TABLES[-1](db)
        after = self.columns()
        self.assertEqual([row[3:] for row in after], [row[3:] for row in before])
        self.assertEqual(self.highest(), self.said(500))
        with self.store.read() as db:
            self.assertGreater(registration(db, AGENT).history, before[-1][2])

    def columns(self):
        with self.store.read() as db:
            return db.execute(
                """SELECT agent_id, registered_at AS start, history, told, most, until
                   FROM former_agents
                   UNION ALL SELECT agent_id, coalesce(since, registered_at), history,
                                    told, most, NULL
                   FROM agents ORDER BY 2"""
            ).fetchall()


class Then(ActsCase):
    """A breach lowers the standing that the agent had when it happened."""

    def setUp(self):
        super().setUp()
        change = {"resilience_history": [], "transaction_count": 998}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.pass_time(1, **STRESS)

    def then(self, moment):
        with self.store.read() as db:
            return self.knowledge.acts.then(db, AGENT, moment)

    def tell_of(self, *moments):
        """Tell of acts under stress that nobody has to be able to do."""
        for moment in moments:
            self.number += 1
            request = f"request-{self.number}"
            act = {"friction": 0.6, "friction_category": "HIGH"}
            act |= {"action_risk": 0.5, "outcome": "success"}
            with self.store.write() as db:
                self.acts.remember(db, AGENT, request, moment, act)
            self.tell(
                {
                    "decision_id": f"decision-{self.number}",
                    "agent_id": AGENT,
                    "request_id": request,
                    "decided_at": write_time(moment),
                    "facts_taken_at": write_time(moment),
                    "record_hash": digest(7),
                }
            )
        self.confirm()

    def test_the_acts_up_to_a_moment(self):
        first = self.now
        self.now += 5000
        self.tell_of(first, first + 1000, first + 1000, first + 3000)
        for moment, count in (
            (first - 1, 0),
            (first, 1),
            (first + 999, 1),
            (first + 1000, 3),
            (first + 2999, 3),
            (first + 3000, 4),
            (self.now, 4),
        ):
            with self.subTest(moment=moment - first):
                found = self.then(moment)
                self.assertEqual(found.transactions, count)
                self.assertEqual(found.total.acts, count)
                self.assertEqual(found.total.score, count)

    def test_a_clock_that_went_back_a_little(self):
        first = self.now
        self.now += 5000
        self.tell_of(first + 2, first + 1)
        self.assertEqual(self.then(first + 1).transactions, 0)
        self.assertEqual(self.then(first + 2).transactions, 2)
        self.assertEqual(self.history(), (1000, self.total(2, "2", "0.6")))

    def test_those_of_a_former_registration(self):
        first = self.now
        self.tell_of(first)
        self.now += 1000
        change = {"metadata": {"name": "Another name"}}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.now += 1000
        self.tell_of(self.now)
        self.now += 1000
        removed = self.now
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 1000
        self.register()
        self.now += 1000
        self.tell_of(self.now)
        for moment, count in (
            (first, 1),
            (first + 1000, 1),
            (first + 2000, 2),
            (removed, 2),
            (removed + 999, 0),
            (removed + 1000, 0),
            (self.now, 1),
        ):
            with self.subTest(moment=moment - first):
                self.assertEqual(self.then(moment).transactions, count)

    def test_the_moment_of_a_registration_belongs_to_it(self):
        """So does the moment of its end, unless the next one begins then."""
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 1000
        begun = self.now
        self.register()
        for number in range(2):
            # Both are in the moment of the registration.
            change = {"metadata": {"name": f"Name {number}"}}
            self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.tell_of(self.now)
        first = self.history_at(begun)
        self.now += 1000
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        for moment, count in ((begun - 1, 0), (begun, 1), (self.now, 1)):
            with self.subTest(moment=moment - begun):
                self.assertEqual(self.then(moment).transactions, count)
        self.assertEqual(self.then(self.now + 1).transactions, 0)
        self.register()
        self.assertEqual(self.history_at(self.now - 1), first)
        self.assertEqual(self.history_at(self.now), first + 1)
        self.assertEqual(self.then(self.now).transactions, 0)
        self.assertEqual(self.then(self.now - 1).transactions, 1)

    def history_at(self, moment):
        with self.store.read() as db:
            return registration(db, AGENT, moment).history

    def test_nobody_knows_the_agent(self):
        with self.store.read() as db:
            found = self.knowledge.acts.now(db, OTHER)
        self.assertEqual((found.transactions, found.total.acts), (0, 0))

    def test_a_breach_lowers_what_there_was(self):
        """The thousandth act lets a standing rise above 50."""
        history = [
            {
                "attestation_id": f"act-{number}",
                "friction": 0.95,
                "friction_category": "CRISIS",
                "action_risk": 1,
                "outcome": "success",
            }
            for number in range(500)
        ]
        change = {"resilience_history": history}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        first = self.now
        self.now += 5000
        before = self.standing_at(first)
        self.tell_of(first + 1000, first + 2000)
        self.assertEqual(self.standing_at(first), before)
        self.assertGreater(self.standing_at(first + 1000), before)
        self.assertGreater(self.standing_at(self.now), self.standing_at(first + 1000))
        self.assertEqual(self.standing_at(self.now), self.knowledge.standing(AGENT))
        name = self.knowledge.breaches.enter(
            {
                "agent_id": AGENT,
                "entry_class": "act-outside-decision",
                "breached_at": write_time(first),
                "affected": ["zone:test"],
                "reason": "It acted without asking",
            },
            by=OPERATOR,
        )
        with self.store.read() as db:
            query = "SELECT standing FROM breaches WHERE breach_id = ?"
            (found,) = db.execute(query, (name,)).fetchone()
        self.assertAlmostEqual(found, float(before), places=6)

    def standing_at(self, moment):
        with self.store.read() as db:
            agent = self.knowledge.agents.find_then(db, AGENT, moment)
            return self.knowledge._standing_then(db, agent, moment)


if __name__ == "__main__":
    unittest.main()
