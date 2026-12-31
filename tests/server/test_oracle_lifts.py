"""What acts after a repair give back of the standing that a breach has taken."""

import random
import unittest
from decimal import Decimal
from functools import partial
from math import log10

from kinetic_trust_library.v3.api import software_resilience_act

from kinetic_trust_service.server.common.people import read_people
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.sources import Sources
from kinetic_trust_service.server.oracle.acts import known_until
from kinetic_trust_service.server.oracle.evidence import REPAIRED
from kinetic_trust_service.server.oracle.histories import FOREVER
from kinetic_trust_service.server.oracle.lifts import Lifts

from .oracle import AGENT, DAY, OPERATOR, OTHER, crisis, digest
from .repairing import AUTHORITY, PEOPLE
from .test_oracle_acts import ActsCase
from .test_oracle_closing import ClosingCase
from .test_oracle_proofs import parts
from .test_rules import changed
from .zone import REPORT

ENTRY = "act-outside-decision"
# As much as one act can earn: ten points for the greatest stress.
GREATEST = software_resilience_act("one", friction=Decimal("0.95"), action_risk=100)
NEW = tuple(f"agent:guarantor:7gen:optimized:{name}" for name in ("aaaa1", "bbbb2"))


class LiftingCase(ActsCase):
    # The agent can still act after a breach.
    usual_rules = changed(f"repair/classes/{ENTRY}/delta", 0.1)
    people = read_people(PEOPLE)
    say, took_part = ClosingCase.say, ClosingCase.took_part
    verify, close = ClosingCase.verify, ClosingCase.close

    def order(self, **more):
        """Order a repair, or a test of readiness."""
        return (ClosingCase if "breach" in more else ActsCase).order(self, **more)

    def start_with(self, count):
        """Register the NEW agents with a short history. They never had a longer one."""
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        for agent in NEW:
            history = [crisis(number) for number in range(count)]
            self.register(agent_id=agent, resilience_history=history)
        self.now += 5000

    @property
    def repairs(self):
        return self.knowledge.repairs

    def break_rules(self, agent=AGENT, *, late=0):
        body = {
            "agent_id": agent,
            "entry_class": ENTRY,
            "breached_at": write_time(self.now - late),
            "affected": ["zone:test"],
            "reason": "It wrote another report than it had asked for",
        }
        return self.knowledge.breaches.enter(body, by=OPERATOR)

    def repaired(self, agent=AGENT):
        """Let an agent break something, and repair it."""
        name = self.break_rules(agent)
        self.close(name)
        self.now += 5000
        return name

    def acts_of(self, agent=AGENT, count=10, *, late=0, act=GREATEST):
        """Return acts under the greatest stress, as if the agent could do them."""
        act = {k: v for k, v in act.items() if k != "attestation_id"}
        at, found = self.now - late, []
        with self.store.write() as db:
            for _ in range(count):
                self.number += 1
                self.acts.remember(db, agent, f"r-{self.number}", at, act)
                found.append(
                    {
                        "decision_id": f"decision-{self.number}",
                        "agent_id": agent,
                        "request_id": f"r-{self.number}",
                        "decided_at": write_time(at),
                        "facts_taken_at": write_time(at),
                        "record_hash": digest(7),
                    }
                )
        return found

    def earn(self, agent=AGENT, count=10, *, late=0):
        self.tell(*self.acts_of(agent, count, late=late))
        self.confirm()

    def ceiling(self, agent=AGENT):
        """Return the ceiling as the evidence has it. What the Oracle says about every
        agent at once is the same. ``judged`` is what Library makes of the breaches by
        itself, and that is never lower."""
        with self.store.read() as db:
            lineage = self.knowledge.agents.find(db, agent)["lineage_id"]
            _, found = self.knowledge.breaches.limit(db, agent, lineage)
            every = self.knowledge.breaches.ceilings(db, {agent: lineage})
        operation = self.rules.operation(REPORT, agent=agent, request_id="r-1")
        evidence = self.knowledge.evidence(agent, REPORT)
        self.assertEqual(evidence.agent["additional_ceilings"], {REPAIRED: found})
        judged = self.sources(agent).repair.evaluate(
            actual_operation=operation,
            evaluated_at=self.now // 1000,
            clock_healthy=True,
        )
        self.assertEqual(every, {agent: found})
        self.judged = float(judged.standing_ceiling)
        self.assertLessEqual(found, self.judged)
        return found

    def sources(self, agent):
        operation = self.rules.operation(REPORT, agent=agent, request_id="r-1")
        evidence = self.knowledge.evidence(agent, REPORT)
        return Sources(self.rules.policy, operation, lambda _: evidence)

    def found(self, agent):
        """Return the ceiling, and the standing at each breach."""
        entries = self.knowledge.evidence(agent, REPORT).breaches
        standings = [entry["standing_at_breach"] for entry in entries]
        return self.ceiling(agent), standings

    def standing(self, agent=AGENT):
        """Return what the standing would be without any breach."""
        return float(self.knowledge.standing(agent))


class AfterARepair(LiftingCase):
    def test_the_clock_is_set_right_later(self):
        """What was in one second stays in one, and what was not does not come there."""
        for phase in (100, 800):
            for apart in (300, 1000):
                with self.subTest(phase=phase, apart=apart):
                    self.setUp()
                    self.start_with(2)
                    self.now += DAY + 1000 - self.now % 1000 + phase
                    self.close(self.break_rules(NEW[0]))
                    self.earn(NEW[0], count=60)
                    self.now += apart
                    self.break_rules(NEW[0])
                    self.now += 350
                    before = self.found(NEW[0])
                    self.now -= DAY
                    self.open()
                    self.assertEqual(self.found(NEW[0]), before)

    def test_many_acts_in_a_short_time_push_nothing_far_back(self):
        """They need no more seconds than they had."""
        name = self.break_rules()
        self.now += 60_000 + DAY
        acts = []
        for _ in range(100):
            acts += self.acts_of(count=1)
            self.now += 20
        self.tell(*acts)
        self.confirm()

        def breached_at():
            with self.store.read() as db:
                query = "SELECT breached_at FROM breaches WHERE breach_id = ?"
                return db.execute(query, (name,)).fetchone()[0]

        before = breached_at()
        self.now -= DAY
        self.open()
        self.assertEqual(breached_at(), before)

    def test_the_clock_goes_back_before_the_receipt_of_the_repair(self):
        """The agent had the longest history before that, whatever the clock says."""
        for counts, removed, agent in (
            ((400, 2), False, NEW[0]),
            ((400,), False, NEW[1]),
            ((400,), True, NEW[1]),
        ):
            with self.subTest(counts=counts, removed=removed):
                found = [self.goes_back(b, counts, removed, agent) for b in (0, 900)]
                self.assertEqual(*found)

    def goes_back(self, back, counts, removed, agent):
        """Return what 100 acts lift the ceiling to, if the clock goes back this much."""
        self.setUp()
        self.start_with(2)
        name = self.break_rules(NEW[0])
        self.took_part(("harm", AUTHORITY, {}), breach=name)
        self.verify(name)
        self.now += 5000
        for count in counts:
            said = [crisis(number, action_risk=1) for number in range(count)]
            changes = {"resilience_history": said}
            self.knowledge.agents.change(NEW[0], changes, by=OPERATOR)
            self.now += 100
        if removed:
            self.knowledge.agents.remove(NEW[0], by=OPERATOR)
        self.now -= back
        self.confirm()
        self.now += 5000
        self.earn(agent, count=100)
        return self.ceiling(agent)

    def test_an_act_with_less_stress_is_taken_back(self):
        """Library compares the greatest stress before the repair and after it."""
        self.start_with(0)
        for friction in ("0.91", "0.99"):
            self.under(friction)
        self.repaired(NEW[0])
        before = self.ceiling(NEW[0])
        (first,), _ = self.under("0.95"), self.under("0.95")
        self.assertGreater(self.ceiling(NEW[0]), before)
        self.knowledge.corrections.enter(
            {"decision_id": first["decision_id"], "reason": "It was none"}, by=OPERATOR
        )
        self.assertGreater(self.ceiling(NEW[0]), before)

    def under(self, friction):
        """Do one act under this stress, and return what the Oracle was told."""
        act = software_resilience_act(
            "x", friction=Decimal(friction), action_risk=Decimal(50)
        )
        acts = self.acts_of(NEW[0], count=1, act=act)
        self.tell(*acts)
        self.confirm()
        self.now += 2000
        return acts

    def test_the_clock_was_set_back_after_a_registration(self):
        """It is known for which registration an act was measured, whatever the time."""
        self.start_with(3)
        self.earn(NEW[0], count=2, late=6000)
        self.assertEqual(self.history(NEW[0])[1]["acts"], 5)

    def test_nobody_knows_for_which_registration_it_was_done(self):
        """The clock was ahead then, so its time says that it was the present one."""
        self.start_with(0)
        self.now += DAY
        (late,) = self.acts_of(NEW[0], count=1)
        self.now -= DAY
        self.open()
        self.knowledge.agents.remove(NEW[0], by=OPERATOR)
        self.now += 1000
        self.register(agent_id=NEW[0], resilience_history=[], transaction_count=7)
        with self.store.write() as db:
            db.execute("DELETE FROM measurements")
        self.tell(late)
        self.assertEqual(self.history(NEW[0])[0], 7)

    def test_an_act_whose_measurement_is_gone(self):
        """It is a transaction all the same, but it earns nothing."""
        self.earn(count=1)
        self.repaired()
        before, (count, total) = self.ceiling(), self.history()
        acts = self.acts_of(count=1)
        with self.store.write() as db:
            db.execute("DELETE FROM measurements")
        self.tell(*acts)
        self.confirm()
        self.assertEqual(self.history(), (count + 1, total))
        self.assertEqual(self.ceiling(), before)

    def test_an_act_lifts_the_ceiling_as_much_as_a_standing(self):
        self.repaired()
        ceiling, standing = self.ceiling(), self.standing()
        self.assertAlmostEqual(ceiling, standing * 0.9, places=9)
        self.earn()
        gained = self.standing() - standing
        self.assertGreater(gained, 0.05)
        self.assertAlmostEqual(self.ceiling() - ceiling, gained, places=9)
        self.assertAlmostEqual(self.judged, self.ceiling(), places=9)
        self.earn(count=5)
        gained = self.standing() - standing
        self.assertAlmostEqual(self.ceiling() - ceiling, gained, places=9)
        shown = self.knowledge.shown(AGENT)["current_e_base"]
        self.assertEqual(shown, self.ceiling())
        # It is the same after the program was started again.
        self.open()
        self.assertEqual(self.ceiling(), shown)

    def test_library_takes_it_for_a_whole_decision(self):
        self.repaired()
        self.report()
        self.assess()
        before = parts(self.issue()["jws"])[1]["ktp"]["e_trust"]
        self.pass_time(1)
        self.earn()
        proof = self.issue()
        self.assertGreater(parts(proof["jws"])[1]["ktp"]["e_trust"], before)
        self.ask(proof)

    def test_an_act_from_before_the_repair_lifts_nothing(self):
        self.earn()
        name = self.break_rules()
        self.now += 5000
        # The agent is barred. But something can have been on its way.
        self.earn()
        late = self.acts_of()
        self.close(name)
        self.now += 5000
        ceiling = self.ceiling()
        self.tell(*late)
        self.confirm()
        self.assertEqual(self.ceiling(), ceiling)
        self.earn()
        self.assertGreater(self.ceiling(), ceiling)

    def test_an_act_that_was_told_before_the_repair_lifts_nothing(self):
        """Whatever the clocks say. Its attestation can still be on its way."""
        name = self.break_rules()
        self.took_part(("harm", "zone:test", {}), breach=name)
        self.verify(name)
        self.now += 60_000
        self.tell(*self.acts_of())
        self.now -= 60_000
        self.confirm()
        self.now += 90_000
        ceiling = self.ceiling()
        self.assertAlmostEqual(ceiling, self.lowered(0.1), places=9)
        self.earn()
        self.assertGreater(self.ceiling(), ceiling)

    def lowered(self, delta):
        with self.store.read() as db:
            ((standing,),) = db.execute("SELECT standing FROM breaches").fetchall()
        return standing * (1 - delta)

    def test_an_act_in_the_moment_of_the_repair(self):
        """What the Oracle did first counts, and no clock."""
        name = self.break_rules()
        self.now += 5000
        before = self.acts_of()
        self.close(name)
        ceiling = self.ceiling()
        after = self.acts_of()
        self.tell(*before)
        self.confirm()
        self.assertEqual(self.ceiling(), ceiling)
        self.tell(*after)
        self.confirm()
        self.assertGreater(self.ceiling(), ceiling)

    def test_acts_that_are_told_in_another_order(self):
        """The agent never gets more than for those from after the repair."""
        name = self.break_rules()
        self.now += 5000
        before = self.acts_of(count=100)
        self.close(name)
        self.now += 5000
        ceiling = self.ceiling()
        after = self.acts_of(count=9)
        self.tell(*after[:3])
        self.confirm()
        lifted = self.ceiling()
        self.assertGreater(lifted, ceiling)
        self.tell(*before)
        self.confirm()
        self.assertLessEqual(self.ceiling(), lifted)
        self.tell(*after[3:])
        self.confirm()
        self.assertGreater(self.ceiling(), ceiling)

    def test_the_clock_of_the_enforcement_point_is_ahead(self):
        for ahead in (3000, DAY):
            with self.subTest(ahead=ahead):
                late = write_time(self.now + ahead)
                acts = [{**act, "decided_at": late} for act in self.acts_of(count=100)]
                self.now += 100
                self.repaired()
                ceiling = self.ceiling()
                self.now += 60_000
                self.tell(*acts)
                self.confirm()
                self.assertEqual(self.ceiling(), ceiling)

    def test_the_clock_goes_back_a_little_after_the_repair(self):
        name = self.break_rules()
        self.now += 5000 - self.now % 1000 + 500
        self.close(name)
        self.now -= 300
        ceiling, standing = self.ceiling(), self.standing()
        self.earn()
        gained = self.standing() - standing
        self.assertAlmostEqual(self.ceiling() - ceiling, gained, places=9)

    def test_it_counts_from_its_receipt_on(self):
        self.repaired()
        ceiling = self.ceiling()
        self.tell(*self.acts_of())
        self.assertEqual(self.ceiling(), ceiling)
        self.confirm()
        self.assertGreater(self.ceiling(), ceiling)

    def test_nothing_lifts_the_ceiling_of_an_open_breach(self):
        self.break_rules()
        self.now += 5000
        ceiling = self.ceiling()
        self.earn()
        self.assertEqual(self.ceiling(), ceiling)

    def test_what_the_operator_says_lifts_nothing(self):
        self.repaired()
        ceiling = self.ceiling()
        for risk in (1, 0.1):
            with self.subTest(risk=risk):
                acts = [crisis(number, action_risk=risk) for number in range(500)]
                change = {"resilience_history": acts}
                self.knowledge.agents.change(AGENT, change, by=OPERATOR)
                self.now += 5000
                self.assertEqual(self.ceiling(), ceiling)

    def lifted(self, agent=AGENT):
        """Return the ceiling after a repair and a hundred acts, and before the acts."""
        before = self.ceiling(agent)
        self.earn(agent, 100)
        self.now += 5000
        lifted = self.ceiling(agent)
        self.assertGreater(lifted, before)
        return lifted, before

    def test_another_word_of_the_operator_lifts_nothing(self):
        """The same acts would add much more to a shorter history."""
        self.repaired()
        lifted, _ = self.lifted()
        for count in (400, 100, 11, 0, 500):
            with self.subTest(count=count):
                acts = [crisis(number) for number in range(count)]
                change = {"resilience_history": acts}
                self.knowledge.agents.change(AGENT, change, by=OPERATOR)
                self.now += 5000
                self.assertLessEqual(self.ceiling(), lifted)
                self.assertGreaterEqual(self.judged, lifted)

    def test_neither_does_one_from_before_the_repair(self):
        name = self.break_rules()
        self.now += 5000
        change = {"resilience_history": []}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.now += 5000
        self.close(name)
        self.now += 5000
        lifted, before = self.lifted()
        self.assertLess(lifted - before, 1)

    def test_nor_a_new_registration_or_another_name(self):
        """KTP-REPAIR attaches a breach to the lineage, so that neither sheds it."""
        self.repaired()
        self.register(agent_id=OTHER, resilience_history=[])
        lifted, before = self.lifted()
        self.assertLess(lifted - before, 1)
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 5000
        self.register(resilience_history=[])
        self.now += 5000
        for agent in (AGENT, OTHER):
            with self.subTest(agent):
                self.assertEqual(self.ceiling(agent), before)
                again, _ = self.lifted(agent)
                self.assertLessEqual(again, lifted)

    def test_a_longer_history_of_another_agent(self):
        """An agent of the lineage counts with its own one if that is longer."""
        change = {"resilience_history": [crisis(number) for number in range(5)]}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.register(agent_id=OTHER)
        self.now += 5000
        self.repaired()
        lifted, before = self.lifted(OTHER)
        self.assertLess(lifted - before, 1)
        change = {"resilience_history": []}
        self.knowledge.agents.change(OTHER, change, by=OPERATOR)
        self.assertEqual(self.ceiling(OTHER), lifted)

    def test_a_new_registration_begins_anew(self):
        self.repaired()
        ceiling = self.ceiling()
        self.earn()
        lifted = self.ceiling()
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 5000
        self.register()
        self.assertEqual(self.ceiling(), ceiling)
        self.now += 5000
        self.earn()
        self.assertEqual(self.ceiling(), lifted)

    def test_each_agent_of_a_lineage_earns_for_itself(self):
        self.repaired()
        self.register(agent_id=OTHER)
        ceiling = self.ceiling()
        self.assertEqual(self.ceiling(OTHER), ceiling)
        self.earn(OTHER)
        self.assertEqual(self.ceiling(), ceiling)
        self.assertGreater(self.ceiling(OTHER), ceiling)

    def test_no_ceiling_is_above_everything(self):
        rules = changed(f"repair/classes/{ENTRY}/delta", 0.1)
        self.open(rules)
        self.repaired()
        self.earn(count=100)
        self.assertLessEqual(self.ceiling(), 100)


class AnotherBreach(LiftingCase):
    def known(self, agent=AGENT):
        return self.knowledge.evidence(agent, REPORT).breaches

    def test_it_takes_its_part_of_the_lifted_ceiling(self):
        self.repaired()
        self.earn()
        lifted = self.ceiling()
        self.now += 5000
        self.break_rules()
        record = self.records()[-1]
        self.assertEqual(record["content"]["standing_at_breach"], lifted)
        self.assertEqual(self.known()[1]["standing_at_breach"], lifted)
        self.assertAlmostEqual(self.ceiling(), lifted * 0.9, places=9)
        # What it does afterwards does not change what it had then.
        self.now += 5000
        self.earn()
        self.assertEqual(self.known()[1]["standing_at_breach"], lifted)

    def test_each_repair_has_its_own_acts(self):
        """The lowest ceiling counts, and that is always the last one."""
        first, _ = self.repair_and_earn()
        self.now += 5000
        second, standing = self.repair_and_earn()
        self.assertLess(second, first)
        gained = self.standing() - standing
        self.assertAlmostEqual(self.ceiling() - second, gained, places=9)
        before = [entry["resilience_since_record"]["before"] for entry in self.known()]
        self.assertEqual([total["acts"] for total in before], [500, 510])

    def repair_and_earn(self):
        """Return the ceiling and the standing from right after the repair."""
        self.repaired()
        found = self.ceiling(), self.standing()
        self.earn()
        return found

    def test_the_first_one_is_repaired_after_the_second(self):
        """Until then nothing has lifted anything."""
        first = self.break_rules()
        self.now += 5000
        self.earn()
        low = self.ceiling()
        second = self.break_rules()
        self.assertEqual(self.known()[1]["standing_at_breach"], low)
        self.now += 5000
        for name in (first, second):
            self.close(name)
            self.now += 5000
        self.assertEqual(self.known()[1]["standing_at_breach"], low)
        ceiling = self.ceiling()
        self.earn()
        self.assertGreater(self.ceiling(), ceiling)

    def test_a_breach_that_somebody_enters_late(self):
        """It counts from when it was done. Later acts had lifted nothing then."""
        self.repaired()
        ceiling = self.ceiling()
        self.now += 5000
        self.earn()
        self.now += 5000
        self.break_rules(late=8000)
        self.assertEqual(self.known()[1]["standing_at_breach"], ceiling)

    def test_a_breach_from_between_another_one_and_its_repair(self):
        """The first one was still open then, whatever its repair left behind."""
        self.earn()
        first = self.break_rules()
        open_ceiling = self.ceiling()
        self.now += 9000
        self.close(first, harm={"unrepaired": True})
        self.now += 5000
        self.assertLess(self.ceiling(), open_ceiling)
        for late in (10_000, 5000 + 1000):
            with self.subTest(late=late):
                name = self.break_rules(late=late)
                self.assertEqual(self.standing_at(name), open_ceiling)
                self.knowledge.breaches.withdraw(name, "It was not so", by=OPERATOR)
        name = self.break_rules(late=5000)
        self.assertEqual(self.standing_at(name), self.ceiling_of_first())

    def standing_at(self, name):
        with self.store.read() as db:
            cost = self.knowledge.breaches.all_costs(db)[name]
        return cost.entry["standing_at_breach"]

    def test_a_breach_in_the_second_of_a_repair(self):
        """What the agent did later in this second lifted nothing for that breach."""
        self.earn(count=1)
        first = self.break_rules()
        self.now += 5000 - self.now % 1000
        self.close(first)
        ceiling = self.ceiling()
        self.now += 900
        self.earn()
        self.now += 5000
        name = self.break_rules(late=5000 + 800)
        self.assertEqual(self.standing_at(name), ceiling)

    def test_an_earlier_act_that_the_oracle_hears_of_later(self):
        """The breach stays as it was entered."""
        self.repaired()
        self.earn()
        self.now += 5000
        known, late = self.acts_of(), self.acts_of()
        self.tell(*known)
        self.now += 5000
        name = self.break_rules()
        before, ceiling = self.standing_at(name), self.ceiling()
        self.confirm()
        self.tell(*late)
        self.confirm()
        self.assertEqual(self.standing_at(name), before)
        self.assertEqual(self.ceiling(), ceiling)

    def test_what_the_operator_said_at_the_time_of_a_breach(self):
        """What is said later has no part in what was lifted then."""
        self.repaired()
        self.earn()
        self.now += 1000
        name = self.break_rules()
        before = self.standing_at(name)
        self.now += 1000
        change = {"resilience_history": [crisis(number) for number in range(5)]}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.assertEqual(self.standing_at(name), before)

    def test_nobody_was_registered_then(self):
        """The operator can enter what an agent did before that, and after it."""
        self.earn()
        early = self.now - DAY
        name = self.break_rules(late=DAY)
        with self.store.read() as db:
            self.assertEqual(known_until(db, AGENT, early), 0)
            query = "SELECT known_until FROM breaches WHERE breach_id = ?"
            self.assertEqual(db.execute(query, (name,)).fetchone(), (0,))
        self.now += 1000
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        with self.store.read() as db:
            for moment, earned in (
                (early, False),
                (self.now, True),
                (self.now + 1, False),
            ):
                with self.subTest(moment=moment - self.now):
                    lifts = Lifts(self.rules, db)
                    self.assertIs(lifts.has_earned(AGENT, moment, FOREVER), earned)

    def test_an_agent_leaves_its_lineage(self):
        """What it does then costs nothing for those that it was with."""
        self.register(agent_id=OTHER)
        self.break_rules()
        self.now += 1000
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now += 1000
        self.register(lineage_id="lineage:new")
        self.now += 1000
        self.break_rules()
        self.assertEqual(len(self.known()), 2)
        self.assertEqual(len(self.known(OTHER)), 1)

    def test_another_agent_of_the_lineage_breaks_something(self):
        """It has its own acts, so it may have a higher ceiling than the first one."""
        self.repaired()
        self.register(agent_id=OTHER)
        self.now += 5000
        self.earn(OTHER)
        lifted = self.ceiling(OTHER)
        self.now += 5000
        self.break_rules(OTHER)
        self.assertGreater(lifted, self.ceiling_of_first())
        self.assertEqual(self.known()[1]["standing_at_breach"], lifted)
        self.assertEqual(self.known(OTHER)[1]["standing_at_breach"], lifted)

    def test_another_agent_that_has_done_nothing_since(self):
        """What the first one got back is no limit for it, and it still has to pay."""
        self.start_with(2)
        busy, other = NEW
        self.repaired(busy)
        self.earn(busy, 100)
        self.repaired(busy)
        ceiling = self.ceiling(other)
        self.assertGreater(self.ceiling(busy), ceiling)
        self.break_rules(other)
        self.assertEqual(self.known(other)[2]["standing_at_breach"], ceiling)
        for agent in NEW:
            self.assertAlmostEqual(self.ceiling(agent), ceiling * 0.9, places=9)

    def test_everything_in_one_second(self):
        """Library takes the breach with the lower standing for the later one then."""
        self.start_with(2)
        self.now += 1000 - self.now % 1000
        for _ in range(2):
            self.close(self.break_rules(NEW[0]))
            self.now += 1
            self.earn(NEW[0], 100)
        first, second = self.known(NEW[0])
        self.assertEqual(first["standing_at_breach"], second["standing_at_breach"])
        self.assertGreater(self.ceiling(NEW[0]), second["standing_at_breach"])

    def ceiling_of_first(self):
        with self.store.read() as db:
            first, _ = self.knowledge.breaches.all_costs(db).values()
        return first.ceiling

    def test_what_the_operator_repairs_can_be_withdrawn(self):
        """Then the later one follows from what was there without it."""
        name = self.break_rules()
        self.now += 5000
        self.break_rules()
        self.knowledge.breaches.withdraw(name, "It was not so", by=OPERATOR)
        (entry,) = self.known()
        self.assertAlmostEqual(entry["standing_at_breach"], self.standing(), places=9)


class WrongClock(LiftingCase):
    """Without time servers a clock can be far ahead, until somebody sets it right."""

    def set_right(self, ahead):
        self.now -= ahead
        self.open()
        self.now += 1000

    def done(self, moment, agent=AGENT):
        with self.store.read() as db:
            return self.acts.then(db, agent, moment).transactions

    def test_an_agent_that_was_registered_then(self):
        self.now += DAY
        self.register(agent_id=OTHER)
        self.now += 1000
        self.earn(OTHER, 3)
        before = self.history(OTHER)
        self.assertEqual(before[0], 20003)
        self.set_right(DAY)
        self.assertEqual(self.history(OTHER), before)
        self.assertEqual(self.done(self.now, OTHER), 3)
        record = self.records()[-1]["content"]
        self.assertEqual(record["event"], "times_corrected")
        self.assertEqual(record["count"]["acts"], 3)
        self.assertEqual(len(record["acts"]), 3)

    def test_acts_from_then_that_come_after_a_repair(self):
        self.now += DAY
        late = self.acts_of(count=100)
        self.set_right(DAY)
        self.repaired()
        ceiling = self.ceiling()
        self.now += 60_000
        self.tell(*late)
        self.confirm()
        self.assertEqual(self.ceiling(), ceiling)

    def test_acts_of_a_former_registration(self):
        """What the Oracle measured for it says that. No date does."""
        for ahead, later in ((0, 0), (DAY, 5000), (0, 5000), (DAY, 0)):
            with self.subTest(ahead=ahead, later=later):
                self.now += ahead
                acts = self.acts_of(count=50)
                if ahead:
                    self.set_right(ahead)
                self.now += later
                self.knowledge.agents.remove(AGENT, by=OPERATOR)
                self.now += later
                self.register(transaction_count=7)
                before = self.history()
                self.tell(*acts)
                self.confirm()
                self.assertEqual(self.history(), before)
                self.now += 5000

    def test_what_was_lifted_then(self):
        """Everything keeps its order, also in the seconds that Library sees."""
        for count in (500, 2):
            with self.subTest(count=count):
                if count == 2:
                    self.setUp()
                    self.start_with(2)
                agent = AGENT if count == 500 else NEW[0]
                self.now += DAY
                for _ in range(3):
                    self.repaired(agent)
                    self.earn(agent, 30)
                    self.now += 5000
                before = self.found(agent)
                self.set_right(DAY)
                self.assertEqual(self.found(agent), before)

    def test_acts_that_were_done_then(self):
        """The later ones do not get their date, and all keep their order."""
        self.earn(count=1)
        self.now += 5000
        ahead = self.now
        self.now += 100 * DAY
        self.earn(count=2)
        self.set_right(self.now - ahead)
        begin = self.now
        self.earn(count=1)
        for moment, count in ((begin - 2001, 1), (begin - 2000, 3), (begin, 4)):
            with self.subTest(moment=moment - begin):
                self.assertEqual(self.done(moment), count)
        name = self.break_rules()
        self.close(name)
        self.now += 5000
        ceiling = self.ceiling()
        self.earn()
        self.assertGreater(self.ceiling(), ceiling)


class ByHand(LiftingCase):
    """Some agents of one lineage do anything in any order. A calculation of its own
    finds the same ceilings."""

    agents = AGENT, OTHER

    def setUp(self):
        super().setUp()
        self.register(agent_id=OTHER)
        self.begin(500)

    def begin(self, count):
        """Each agent has done so much, as the operator says, and nothing else yet."""
        self.before = count
        self.earned = {agent: [] for agent in self.agents}
        self.broken = {}

    def count(self, agent, end):
        return sum(count for at, count in self.earned[agent] if at <= end)

    def gain(self, agent, other, begin, end):
        """Return how much resilience the acts between two moments are, after the longer
        one of two histories."""

        def resilience(acts):
            return min(70, 10 * log10(1 + 9 * self.before + 10 * acts))

        before = max(self.count(agent, begin), self.count(other, begin))
        since = self.count(agent, end) - self.count(agent, begin)
        return resilience(before + since) - resilience(before)

    def by_hand(self, agent, moment, breaches):
        """Return the lowest ceiling of an agent at a moment, if there is one."""
        found = []
        for standing, repaired_at, other in breaches:
            ceiling = standing * 0.9
            if repaired_at is not None and repaired_at <= moment:
                ceiling += self.gain(agent, other, repaired_at, moment)
            found.append(ceiling)
        return min(100, *found) if found else None

    def do_something(self, chance):
        agent = chance.choice(self.agents)
        left = [name for name, (_, at, _) in self.broken.items() if at is None]
        what = chance.choice(("break", "repair", "repair", "earn", "earn", "earn"))
        if what == "break":
            ceiling = self.by_hand(agent, self.now, self.broken.values())
            standing = self.standing(agent)
            if ceiling is not None:
                standing = min(standing, ceiling)
            self.broken[self.break_rules(agent)] = standing, None, agent
        elif what == "earn":
            count = chance.randint(1, 40)
            self.earn(agent, count)
            self.earned[agent].append((self.now, count))
        elif left:
            name = chance.choice(left)
            self.close(name)
            standing, _, other = self.broken[name]
            self.broken[name] = standing, self.now, other

    def test_any_order(self):
        for seed in range(25):
            with self.subTest(seed=seed):
                self.setUp()
                chance = random.Random(seed)
                for _ in range(12):
                    self.do_something(chance)
                    for agent in self.agents:
                        expected = self.by_hand(agent, self.now, self.broken.values())
                        if expected is not None:
                            found = self.ceiling(agent)
                            self.assertAlmostEqual(found, expected, places=6)
                    self.now += 1000 * chance.randint(1, 9)


class WithShortHistories(ByHand):
    """The same acts lift a ceiling much more."""

    agents = NEW

    def setUp(self):
        super().setUp()
        self.start_with(2)
        self.begin(2)


class NeverMore(ByHand):
    """Neither the operator nor a correction gives anything back."""

    test_any_order = None

    def say_else(self, agent, chance):
        """Let the operator say something else about an agent."""
        acts = [crisis(number) for number in range(chance.randint(0, 40) ** 2 % 501)]
        change = {"resilience_history": acts}
        if chance.random() < 0.3:
            self.knowledge.agents.remove(agent, by=OPERATOR)
            self.now += chance.choice((0, 1000))
            self.register(agent_id=agent, **change)
        else:
            self.knowledge.agents.change(agent, change, by=OPERATOR)

    def correct(self, chance):
        with self.store.read() as db:
            query = "SELECT decision_id FROM acts WHERE corrected_at IS NULL"
            names = [name for (name,) in db.execute(query)]
        for name in chance.sample(names, min(len(names), chance.randint(1, 20))):
            body = {"decision_id": name, "reason": "It was none"}
            self.knowledge.corrections.enter(body, by=OPERATOR)

    def test_whatever_somebody_says(self):
        for seed in range(25):
            with self.subTest(seed=seed):
                self.setUp()
                chance = random.Random(seed)
                highest = {}
                for _ in range(12):
                    if self.broken and chance.random() < 0.5:
                        agent = chance.choice(self.agents)
                        chance.choice((self.correct, partial(self.say_else, agent)))(
                            chance
                        )
                        for agent, most in highest.items():
                            self.assertLessEqual(self.ceiling(agent), most)
                    else:
                        count = len(self.broken)
                        self.do_something(chance)
                        if len(self.broken) > count:
                            highest = {}
                        if self.broken:
                            highest = {
                                agent: max(self.ceiling(agent), highest.get(agent, 0))
                                for agent in self.agents
                            }
                    self.now += 1000 * chance.randint(1, 9)


if __name__ == "__main__":
    unittest.main()
