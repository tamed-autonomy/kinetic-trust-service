"""What the operator sees of the acts of an agent, and how one is taken back."""

import unittest
from decimal import Decimal
from unittest.mock import patch

from kinetic_trust_library.v3.api import software_resilience_act

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.oracle import corrections, histories
from kinetic_trust_service.server.oracle.costs import wire_standing
from kinetic_trust_service.server.oracle.histories import (
    earned,
    highest,
    registration,
)

from .oracle import AGENT, OPERATOR, OTHER, crisis
from .test_oracle_acts import STRESS, ActsCase
from .test_oracle_lifts import LiftingCase

WHY = "Its report was not true"


class CorrectionCase(ActsCase):
    def shown(self, agent=AGENT):
        return self.knowledge.corrections.shown(agent)

    def correct(self, decision, reason=WHY):
        body = {"decision_id": decision, "reason": reason}
        return self.knowledge.corrections.enter(body, by=OPERATOR)


class Showing(CorrectionCase):
    def test_what_the_operator_said_and_what_was_done_here(self):
        self.assertEqual(
            self.shown(),
            {
                "agent_id": AGENT,
                "told": {"transactions": 20000, "acts": 500, "score": "4500"},
                "observed": {"transactions": 0, "acts": 0, "score": "0"},
                "resilience": 36.533090129384,
                "latest": [],
            },
        )
        quiet = self.act()
        first = self.act()
        at = self.now - 1000
        waiting = self.done()
        self.tell(waiting)
        shown = self.shown()
        self.assertEqual(
            shown["observed"], {"transactions": 3, "acts": 1, "score": "0.2"}
        )
        self.assertGreater(shown["resilience"], 36.533090129384)
        self.assertEqual(
            shown["latest"],
            [
                {
                    "decision_id": waiting["decision_id"],
                    "decided_at": waiting["decided_at"],
                    "friction": 0.341,
                    "friction_category": "ELEVATED",
                    "action_risk": 0.2,
                    "counts": False,
                    "corrected_at": None,
                },
                {
                    "decision_id": first,
                    "decided_at": write_time(at),
                    "friction": 0.341,
                    "friction_category": "ELEVATED",
                    "action_risk": 0.2,
                    "counts": True,
                    "corrected_at": None,
                },
                {
                    "decision_id": quiet,
                    "decided_at": write_time(at - 1000),
                    "friction": None,
                    "friction_category": None,
                    "action_risk": None,
                    "counts": True,
                    "corrected_at": None,
                },
            ],
        )

    def test_only_the_latest_ones_of_this_registration(self):
        names = [self.act() for _ in range(5)]
        with patch.object(corrections, "_SHOWN", 3):
            found = [act["decision_id"] for act in self.shown()["latest"]]
        self.assertEqual(found, names[:1:-1])
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 1000
        self.register()
        self.assertEqual(self.shown()["latest"], [])

    def test_two_acts_of_one_moment(self):
        names = [act["decision_id"] for act in (self.done(), self.done())]
        self.number = 0
        self.tell(self.done(), self.done())
        latest = [act["decision_id"] for act in self.shown()["latest"]]
        self.assertEqual(latest, names[::-1])

    def test_a_stranger(self):
        self.refused(404, "no such agent", self.shown, OTHER)


class Correcting(CorrectionCase):
    def setUp(self):
        super().setUp()
        self.pass_time(1, **STRESS)

    def test_an_act_is_taken_back(self):
        names = [self.act() for _ in range(3)]
        self.assertEqual(self.history(), (20003, self.total(503, "4500.6")))
        self.assertEqual(self.correct(names[1]), AGENT)
        self.assertEqual(self.history(), (20002, self.total(502, "4500.4")))
        record = self.last()
        self.assertEqual(record["record_type"], "system_event")
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(record["reason"], WHY)
        with self.store.read() as db:
            query = "SELECT record_id FROM acts WHERE decision_id = ?"
            (attested,) = db.execute(query, (names[1],)).fetchone()
        self.assertEqual(
            record["content"],
            {
                "event": "act_corrected",
                "by": OPERATOR,
                "decision_id": names[1],
                "attestation": attested,
                "breaches": {},
            },
        )
        # Its name stays, with what was wrong.
        shown = {act["decision_id"]: act for act in self.shown()["latest"]}
        self.assertEqual(shown[names[1]]["corrected_at"], write_time(self.now))
        self.assertIs(shown[names[1]]["counts"], False)
        self.assertIsNone(shown[names[0]]["corrected_at"])
        # Later acts count as before.
        self.act()
        self.assertEqual(self.history(), (20003, self.total(503, "4500.6")))

    def test_any_of_them(self):
        """Whichever it is, the others make the same history as without it."""
        for each in range(4):
            with self.subTest(each=each):
                self.doCleanups()
                self.setUp()
                self.pass_time(1)
                names = [self.act()]
                names += [self.act() for _ in range(3)]
                self.correct(names[each])
                earned = 3 if each == 0 else 2
                score = f"4500.{2 * earned}"
                self.assertEqual(
                    self.history(), (20003, self.total(500 + earned, score))
                )

    def test_the_greatest_stress_goes_with_its_act(self):
        change = {"resilience_history": []}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        query, names = "SELECT act FROM acts WHERE decision_id = ?", []
        with self.store.write() as db:
            for number, friction, category in (
                (1, 0.6, "HIGH"),
                (2, 0.95, "CRISIS"),
                (3, 0.4, "ELEVATED"),
            ):
                names.append(f"decision-{number}")
                act = {"friction": friction, "friction_category": category}
                act |= {"action_risk": 0.5, "outcome": "success"}
                self.acts.remember(db, AGENT, f"request-{number}", self.now, act)
        for number, name in enumerate(names, 1):
            self.tell(self.told(f"request-{number}", name))
        self.confirm()
        self.assertEqual(self.history()[1], self.total(3, "6.5"))
        self.correct(names[1])
        self.assertEqual(self.history()[1], self.total(2, "1.5", "0.6"))
        self.correct(names[0])
        self.assertEqual(self.history()[1], self.total(1, "0.5", "0.4"))
        with self.store.read() as db:
            ((act,),) = db.execute(query, (names[1],)).fetchall()
        self.assertIn("CRISIS", act)

    def told(self, request, decision):
        at = write_time(self.now)
        return {
            **{"decision_id": decision, "agent_id": AGENT, "request_id": request},
            **{"decided_at": at, "facts_taken_at": at},
            "record_hash": "sha256:" + "7" * 64,
        }

    def test_before_its_receipt(self):
        """What comes later than the correction cannot bring it back."""
        act, other = self.done(), self.done()
        self.tell(act, other)
        self.correct(act["decision_id"])
        self.assertEqual(self.history(), (20001, self.total(500, "4500")))
        self.confirm()
        self.assertEqual(self.history(), (20001, self.total(501, "4500.2")))
        self.tell(act)
        self.confirm()
        self.assertEqual(self.history(), (20001, self.total(501, "4500.2")))

    def test_the_most_that_it_ever_had(self):
        """What was taken back before its receipt never belonged to that."""
        act = self.done()
        self.tell(act)
        self.correct(act["decision_id"])
        self.confirm()
        with self.store.read() as db:
            self.assertEqual(highest(db, AGENT, self.now).acts, 500)

    def test_one_that_has_earned_nothing(self):
        self.pass_time(1)
        act = self.done()
        self.tell(act)
        self.correct(act["decision_id"])
        self.assertEqual(self.history(), (20000, self.total(500, "4500")))
        self.assertIsNone(self.last()["content"]["attestation"])
        (shown,) = self.shown()["latest"]
        self.assertIs(shown["counts"], False)

    def test_one_that_has_earned_nothing_before_one_that_has(self):
        """Each one is taken from the history once."""
        self.pass_time(1)
        quiet = self.act()
        names = [self.act(), self.act()]
        self.correct(names[0])
        self.assertEqual(self.history(), (20002, self.total(501, "4500.2")))
        self.correct(quiet)
        self.assertEqual(self.history(), (20001, self.total(501, "4500.2")))

    def test_only_once(self):
        name = self.act()
        self.correct(name)
        self.refused(409, "already", self.correct, name)
        self.assertEqual(self.history()[0], 20000)

    def test_what_is_not_known(self):
        self.refused(404, "no such act", self.correct, "decision-of-nobody")
        name = self.act()
        for reason in ("", "x" * 1001, 5, None):
            self.refused(400, "reason", self.correct, name, reason)
        for decision in ("", 5, None, "x" * 1001):
            self.refused(400, "decision_id", self.correct, decision)
        enter = self.knowledge.corrections.enter
        self.refused(400, "reason", enter, {"decision_id": name}, by=OPERATOR)

    def test_only_its_own_agent_loses_anything(self):
        self.register(agent_id=OTHER, transaction_count=5)
        self.assess(agent_id=OTHER)
        name, _ = self.act(), self.act(agent=OTHER)
        before = self.history(OTHER)
        self.correct(name)
        self.assertEqual(self.history(OTHER), before)

    def test_every_proof_ends(self):
        name = self.act()
        proof = self.issue()
        self.correct(name)
        self.assertIs(self.ask(proof)["proof"]["revoked"], True)

    def test_nothing_changes_without_its_record(self):
        name = self.act()
        before = self.history()
        broken = self.fail_to_record()
        with self.assertRaises(OSError):
            body = {"decision_id": name, "reason": WHY}
            broken.corrections.enter(body, by=OPERATOR)
        self.assertEqual(self.history(), before)

    def test_one_of_a_former_registration(self):
        """It counts for nothing any more, but maybe for a breach of that time."""
        name = self.act()
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 1000
        self.correct(name)
        self.register()
        self.assertEqual(self.history()[0], 20000)

    def test_there_can_be_many_later_ones(self):
        """Nobody writes any of them again."""
        name = self.act()
        with self.store.write() as db:
            db.execute(
                """WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n
                                           WHERE i < 3000)
                   INSERT INTO acts (decision_id, history, decided_at, transactions,
                                     record_id, act, total)
                   SELECT 'many-' || i, history, decided_at, transactions + i,
                          'record-' || i, act,
                          json_object('acts', i + 1, 'maximum_friction', '0.341',
                                      'score', printf('%d.%d', (i + 1) / 5,
                                                      (i + 1) % 5 * 2))
                   FROM acts, n WHERE decision_id = ?""",
                (name,),
            )
            db.execute(
                """UPDATE acts SET total = replace(total, '.0"', '"')
                   WHERE decision_id LIKE 'many-%'"""
            )
            changes = db.total_changes
        self.assertEqual(self.history(), (23001, self.total(3501, "5100.2")))
        self.correct(name)
        self.assertEqual(self.history(), (23000, self.total(3500, "5100")))
        self.correct("many-7")
        self.assertEqual(self.history(), (22999, self.total(3499, "5099.8")))
        with self.store.write() as db:
            self.assertLess(db.total_changes - changes, 20)

    def test_there_can_be_many_that_were_none(self):
        """Nobody adds them up again for each decision, and any order is right."""
        names, left = [self.act() for _ in range(12)], 12
        for each in (5, 2, 11, 0, 1, 7):
            self.correct(names[each])
            left -= 1
            score = f"{4500 + Decimal(left) / 5:f}".removesuffix(".0")
            with patch.object(histories, "add", wraps=histories.add) as added:
                self.assertEqual(
                    self.history(), (20000 + left, self.total(500 + left, score))
                )
            # Those are for the greatest stress.
            self.assertLessEqual(added.call_count, 2)
        with self.store.read() as db:
            for number, name in enumerate(names):
                known = len(names[: number + 1]) - sum(
                    each <= number for each in (5, 2, 11, 0, 1, 7)
                )
                act = self.acts.find(db, name)
                history = registration(db, AGENT).history
                self.assertEqual(earned(db, history, act.number).acts, known)


class TheWorst(LiftingCase):
    """A standing has a ceiling for each kind of stress that an agent has never had."""

    correct = CorrectionCase.correct

    def add_acts(self, *frictions):
        """Let the agent act under this much stress. Return the names of the acts."""
        names = []
        for friction in frictions:
            act = software_resilience_act(
                "one", friction=Decimal(friction), action_risk=50
            )
            (told,) = self.acts_of(count=1, act=act)
            self.tell(told)
            names.append(told["decision_id"])
        self.confirm()
        return names

    def worst(self):
        with self.store.read() as db:
            return str(self.acts.now(db, AGENT).total.maximum_friction)

    def test_the_first_act_of_the_worst_kind_that_is_left(self):
        names = self.add_acts("0.4", "0.6", "0.75", "0.89", "0.95", "0.99", "0.45")
        self.assertEqual(self.worst(), "0.99")
        for name, left in (
            (names[0], "0.95"),
            (names[4], "0.99"),
            (names[5], "0.75"),
            (names[2], "0.89"),
            (names[3], "0.6"),
            (names[1], "0.45"),
            (names[6], "0"),
        ):
            self.correct(name)
            self.assertEqual(self.worst(), left)
        self.assertEqual(self.history(), (20000, self.total(500, "4500")))

    def test_none_of_those_that_came_later(self):
        first, second, *_ = names = self.add_acts("0.4", "0.45", "0.95")
        self.correct(first)
        self.tell(*self.acts_of(count=1))
        with self.store.read() as db:
            number = self.acts.find(db, second).number
            history = registration(db, AGENT).history
            self.assertEqual(str(earned(db, history, number).maximum_friction), "0.45")
        self.correct(names[2])
        # The last one waits for its receipt.
        self.assertEqual(self.worst(), "0.45")
        self.confirm()
        self.assertEqual(self.worst(), "0.95")

    def test_it_was_not_there_before(self):
        """Library refuses a history in which the stress gets less."""
        (first,) = self.add_acts("0.6")
        self.now += 1000
        self.repaired()
        self.add_acts("0.4", "0.95")
        ceiling = self.ceiling()
        self.correct(first)
        self.assertLessEqual(self.ceiling(), ceiling)


class AfterABreach(LiftingCase):
    """An act that was none has lifted no ceiling, and gave no standing to lose."""

    correct = CorrectionCase.correct

    def test_a_ceiling_goes_down_again(self):
        self.repaired()
        ceiling = self.ceiling()
        self.earn(count=2)
        lifted = self.ceiling()
        self.earn(count=1)
        self.correct(f"decision-{self.number}")
        self.assertEqual(self.ceiling(), lifted)
        self.correct(f"decision-{self.number - 1}")
        self.correct(f"decision-{self.number - 2}")
        self.assertEqual(self.ceiling(), ceiling)

    def test_an_act_from_before_the_repair(self):
        """The later ones would add more to a shorter history."""
        change = {"resilience_history": []}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.now += 1000
        self.earn(count=1)
        first = f"decision-{self.number}"
        self.now += 1000
        name = self.break_rules()
        self.earn(count=20)
        self.now += 1000
        self.close(name)
        self.now += 5000
        self.earn(count=100)
        ceiling = self.ceiling()
        shown = self.knowledge.shown(AGENT)["current_e_base"]
        for decision in (first, *(f"decision-{2 + number}" for number in range(20))):
            self.correct(decision)
            self.assertLessEqual(self.ceiling(), ceiling)
            self.assertLessEqual(self.knowledge.shown(AGENT)["current_e_base"], shown)

    def test_a_later_breach_costs_more(self):
        self.earn(count=10)
        self.now += 1000
        name = self.break_rules()
        breach = self.standing_of(name)
        self.now += 1000
        self.earn(count=5)
        self.correct("decision-1")
        lower = self.standing_of(name)
        self.assertLess(lower, breach)
        content = self.records()[-1]["content"]
        self.assertEqual(content["breaches"], {name: lower})
        with self.store.read() as db:
            agent = self.knowledge.agents.find(db, AGENT)
            at = self.now - 1000
            then = self.knowledge._standing_then(db, agent, at)
        self.assertEqual(lower, wire_standing(then))
        (entry,) = self.knowledge.evidence(AGENT, "urn:x").breaches
        self.assertEqual(entry["standing_at_breach"], lower)
        # One from after the breach has no part in that.
        self.correct(f"decision-{self.number}")
        self.assertEqual(self.standing_of(name), lower)
        self.assertEqual(self.records()[-1]["content"]["breaches"], {})

    def standing_of(self, name):
        with self.store.read() as db:
            query = "SELECT standing FROM breaches WHERE breach_id = ?"
            return db.execute(query, (name,)).fetchone()[0]

    def test_a_breach_never_costs_less(self):
        """The operator says now that the agent had done more before."""
        self.earn(count=10)
        self.now += 1000
        name = self.break_rules()
        with self.store.write() as db:
            db.execute("UPDATE breaches SET standing = 7")
        self.correct("decision-1")
        self.assertEqual(self.standing_of(name), 7)
        self.assertEqual(self.records()[-1]["content"]["breaches"], {})

    def test_an_act_that_earned_nothing(self):
        """The breach stays as it was, so the record does not name it."""
        act = self.done()
        self.tell(act)
        self.now += 1000
        name = self.break_rules()
        before = self.standing_of(name)
        self.correct(act["decision_id"])
        self.assertEqual(self.standing_of(name), before)
        self.assertEqual(self.records()[-1]["content"]["breaches"], {})

    def test_a_breach_in_the_moment_of_the_act(self):
        """The act counted for it, so without the act it costs more."""
        self.earn(count=1)
        name = self.break_rules()
        before = self.standing_of(name)
        self.correct("decision-1")
        self.assertLess(self.standing_of(name), before)

    def test_the_breach_of_another_agent(self):
        self.register(agent_id=OTHER)
        self.earn(count=1)
        self.now += 1000
        name = self.break_rules(OTHER)
        before = self.standing_of(name)
        self.correct("decision-1")
        self.assertEqual(self.standing_of(name), before)

    def test_a_breach_from_before_the_act(self):
        name = self.break_rules()
        before = self.standing_of(name)
        self.now += 1000
        self.earn(count=1)
        change = {"resilience_history": [crisis(number) for number in range(400)]}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.correct("decision-1")
        self.assertEqual(self.standing_of(name), before)


if __name__ == "__main__":
    unittest.main()
