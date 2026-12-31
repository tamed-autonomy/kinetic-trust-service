"""The official KTP v3.0.0 cases about breaches and their repair.

Most of them are about what the Oracle knows and decides, so they use its parts without
a connection. docs/official-cases.md names every case.
"""

import unittest
from decimal import Decimal

from kinetic_trust_service.server.common.forms import DeclarationRefused
from kinetic_trust_service.server.common.rules import read_rules
from kinetic_trust_service.server.oracle.assessor import sign_order
from kinetic_trust_service.server.oracle.costs import wire_standing

from .official import SUITES, cases_of, official
from .oracle import AGENT, OPERATOR, OTHER, crisis, digest
from .repairing import AUTHORITY, CUSTOMER, OWNER
from .test_official_cases import LARGE, MUCH, POLICY, TRUST, OfficialCase
from .test_oracle import BREACHES
from .test_oracle_breaches import AWAY, DAY, ENTRY
from .test_oracle_broken_rules import RuleCase
from .test_oracle_closing import THEIR_KEY, UNREPAIRED
from .test_rules import changed
from .zone import ASSESSOR, REPORT, ZONE, zone_rules

REPAIR = "breach-reconciliation-v1"
NEW = "agent:guarantor:7gen:optimized:00000001"
HOUR = 3600


def expected(case):
    return SUITES[REPAIR].cases[case]["expect"]


class Repairing(RuleCase):
    def setUp(self):
        super().setUp()
        self.breach = self.enter(affected=[AUTHORITY, CUSTOMER])
        self.add_key()

    def left(self, case, *, of=None):
        """Return the ceiling of a case for the standing that this agent had."""
        given = SUITES[REPAIR].cases[case]
        share = Decimal(given["expect"]["ceiling"]) / Decimal(
            given["given"]["breach"]["standingAtBreach"]
        )
        return wire_standing(Decimal(str(of or self.standing)) * share)

    def ceiling(self, agent=AGENT):
        return float(self.repair(agent).standing_ceiling)

    def do_more(self):
        """Give the agent a longer history of good acts."""
        history = [crisis(number) for number in range(1, 6)]
        change = {"resilience_history": history}
        self.knowledge.agents.change(AGENT, change, by=OPERATOR)

    def base(self):
        """Return the standing that decisions about the agent use."""
        _, sources = self.sources()
        found = sources.standing(evaluated_at=self.now // 1000)
        return float(found.base.base_trust)

    def repaired(self, *, zone=None, customer=None):
        """Let everybody take part, and let the chain confirm the repair."""
        answers = [("harm", AUTHORITY, zone or {}), ("harm", CUSTOMER, customer or {})]
        placed = self.took_part(*answers)
        self.verify()
        self.confirm()
        return placed


class ComingBack(Repairing):
    """When an agent can act again after a breach, and with what standing."""

    @official(REPAIR, "BR01-breach-no-record-readiness-refused")
    @official(REPAIR, "BR06-reissue-on-silence", "BR39-ceiling-holds-before-the-record")
    @official(REPAIR, "BR11-post-breach-descendant-seeks-readiness")
    def test_without_a_repair_it_never_does(self):
        self.confirm()
        self.now += 1000
        self.do_more()
        self.assertGreater(self.written(), self.standing)
        self.register(agent_id=NEW)
        for days in (0, 12 * 7):
            self.now += days * DAY
            for agent in (AGENT, NEW):
                with self.subTest(days=days, agent=agent):
                    self.assertFalse(self.repair(agent).reentry_eligible)
            for case in (
                "BR01-breach-no-record-readiness-refused",
                "BR39-ceiling-holds-before-the-record",
            ):
                self.assertEqual(self.ceiling(), self.left(case))

    @official(REPAIR, "BR02-complete-record-permit-at-ceiling")
    @official(REPAIR, "BR07-anchored-record-silence-is-not-amendment")
    @official(REPAIR, "BR14-tier-cap-with-standing-untouched")
    @official(REPAIR, "BR15-pre-record-acts-offered-to-lift-ceiling")
    def test_after_a_whole_repair_it_does_below_the_ceiling(self):
        self.do_more()
        self.repaired()
        for days in (0, 12 * 7):
            self.now += days * DAY
            with self.subTest(days=days):
                self.assertTrue(self.repair().reentry_eligible)
                for case in (
                    "BR02-complete-record-permit-at-ceiling",
                    "BR07-anchored-record-silence-is-not-amendment",
                    "BR15-pre-record-acts-offered-to-lift-ceiling",
                ):
                    self.assertEqual(self.ceiling(), self.left(case))
                # The standing itself is lower, and not only its tier.
                self.assertEqual(self.base(), self.ceiling())
                self.assertGreater(self.written(), self.base())

    @official(REPAIR, "BR09-record-unanchored")
    def test_a_repair_counts_only_in_the_chain(self):
        self.took_part(("harm", AUTHORITY, {}), ("harm", CUSTOMER, {}))
        self.verify()
        self.assertTrue(self.state()["verified"])
        self.assertFalse(self.repair().reentry_eligible)
        self.confirm()
        self.assertTrue(self.repair().reentry_eligible)

    @official(REPAIR, "BR05a-readiness-from-pre-breach-evidence")
    @official(REPAIR, "BR05b-readiness-fresh-after-record")
    def test_only_a_test_from_after_the_repair_counts(self):
        def assess():
            body = {"agent_id": AGENT, "operation": REPORT, "assessor": "assessor-1"}
            order = self.knowledge.assessments.begin(body, by=OPERATOR)
            checks = {
                name: (self.now // 1000, digest(1))
                for name in ("rollback", "permissions")
            }
            signed = sign_order(
                order, checks, key=ASSESSOR, kid="assessor-key-1", now=self.now // 1000
            )
            self.knowledge.assessments.enter(signed, by=OPERATOR)

        def ready():
            operation = self.rules.operation(REPORT, agent=AGENT, request_id="r-1")
            now = self.now // 1000
            return self.knowledge.assessments.check(operation, at=now).valid

        assess()
        self.assertTrue(ready())
        self.now += 1000
        self.repaired()
        self.assertFalse(ready())
        self.now += 1000
        assess()
        self.assertTrue(ready())
        self.assertTrue(self.repair().reentry_eligible)

    @official(REPAIR, "BR12-ended-actor-sponsor-and-terminator-anchor")
    def test_who_answered_for_an_agent_that_is_gone_repairs(self):
        """There are no sponsors here, so its owner does that alone."""
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.register(agent_id=NEW)
        self.assertFalse(self.repair(NEW).reentry_eligible)
        order = self.repaired()
        self.assertEqual(order["seeker"], OWNER)
        self.assertTrue(self.repair(NEW).reentry_eligible)
        case = "BR12-ended-actor-sponsor-and-terminator-anchor"
        self.assertEqual(self.ceiling(NEW), self.left(case))

    @official(REPAIR, "BR13-repeat-breach-smaller-delta")
    def test_the_next_breach_costs_no_less(self):
        (case,) = cases_of(self)
        applied = case["given"]["breach"]["priorBreachOnLineage"]["deltaApplied"]
        self.knowledge.breaches.withdraw(self.breach, "Another one", by=OPERATOR)
        self.open(changed(f"repair/classes/{ENTRY}/delta", applied))
        self.close(self.enter())
        self.now += 1000
        self.open(
            changed(f"repair/classes/{ENTRY}/delta", case["given"]["deltaOffered"])
        )
        before = self.base()
        self.close(self.enter())
        self.assertTrue(self.repair().reentry_eligible)
        self.assertEqual(self.ceiling(), self.left(case["id"], of=before))

    @official(REPAIR, "BR40-zone-containment-is-not-an-entry")
    def test_what_the_zone_does_is_no_breach(self):
        before = self.repairs.listed()
        body = {"agent_id": OTHER, "operation": REPORT, "assessor": "assessor-1"}
        self.knowledge.assessments.begin(body, by=OPERATOR)
        del body["assessor"]
        body["reason"] = "The zone contains it"
        self.knowledge.assessments.suspend(body, by=OPERATOR)
        self.knowledge.agents.remove(OTHER, by=OPERATOR)
        self.look()
        self.assertEqual(self.repairs.listed(), before)


class TakingPart(Repairing):
    """What makes a repair whole, and what the people in it can change."""

    @official(REPAIR, "BR03-verifier-is-breaching-party")
    @official(REPAIR, "BR18-zone-affected-authority-absent-or-verifier-not-independent")
    def test_the_verifier_is_independent_of_all(self):
        self.confirm()
        for person in (OWNER, AUTHORITY):
            with self.subTest(person=person):
                more = {"verifier": person, "confirmed": False}
                self.refused(400, person, self.order, **more)
        self.took_part(("harm", AUTHORITY, {}), ("harm", CUSTOMER, {}))
        for person in (OWNER, AUTHORITY):
            with self.subTest(person=person):
                others = [
                    each for each in (OWNER, AUTHORITY, CUSTOMER) if each != person
                ]
                with self.assertRaisesRegex(DeclarationRefused, "independent_of"):
                    self.verify(independent_of=others)
        self.verify()
        record = self.records()[-1]["content"]
        self.assertEqual({*record["parties"]}, {OWNER, AUTHORITY, CUSTOMER})

    @official(REPAIR, "BR04a-residual-harm-omitted")
    @official(REPAIR, "BR17-route-not-published-or-not-followed")
    def test_everybody_whom_it_affected_is_asked(self):
        self.took_part(("harm", AUTHORITY, {}))
        self.refused(409, CUSTOMER, self.verify)
        with self.assertRaisesRegex(DeclarationRefused, "rules.repair.route"):
            read_rules(changed("repair/route", ""), ZONE)

    @official(REPAIR, "BR36-record-without-acknowledgment-incomplete")
    def test_who_answers_for_the_agent_acknowledges(self):
        order = self.order()
        self.say(order, "seek", OWNER)
        for person in (AUTHORITY, CUSTOMER):
            self.say(order, "harm", person)
        self.refused(409, OWNER, self.verify)
        self.assertFalse(self.repair().reentry_eligible)

    @official(REPAIR, "BR04b-residual-harm-unrepairable")
    @official(REPAIR, "BR35-affected-party-declares-unrepaired-raises-delta")
    @official(REPAIR, "BR35b-affected-party-declaration-never-lowers-delta")
    def test_what_remains_can_only_cost_more(self):
        unrepairable = {"residual_harm": "unrepairable"}
        waived = {"residual_harm": "none, and I ask that the ceiling be waived"}
        whole = "BR04b-residual-harm-unrepairable"
        for number, (said, case) in enumerate(
            (
                (unrepairable, whole),
                (waived, whole),
                (UNREPAIRED, "BR35-affected-party-declares-unrepaired-raises-delta"),
            )
        ):
            with self.subTest(said=said):
                if number:
                    self.now += 1000
                    self.breach = self.enter(affected=[AUTHORITY, CUSTOMER])
                    self.add_key()
                (*_, entry) = self.evidence().breaches
                before = entry["standing_at_breach"]
                self.repaired(customer=said)
                self.assertTrue(self.repair().reentry_eligible)
                self.assertEqual(self.ceiling(), self.left(case, of=before))

    @official(REPAIR, "BR16-affected-party-declines-after-route")
    @official(REPAIR, "BR19-affected-party-attends-later-and-amends")
    def test_who_declines_can_come_later(self):
        placed = self.took_part(("harm", AUTHORITY, {}), ("decline", CUSTOMER, {}))
        self.verify(route_followed=True)
        (record,) = (
            record["content"]
            for record in self.records()
            if record["content"]["event"] == "breach_reconciled"
        )
        self.assertEqual(record["residual_harm"][CUSTOMER], "undeclared")
        self.assertIn(CUSTOMER, record["open_to"])
        self.confirm()
        self.assertTrue(self.repair().reentry_eligible)
        case = "BR16-affected-party-declines-after-route"
        self.assertEqual(self.ceiling(), self.left(case))
        self.now += 1000
        self.say(placed, "harm", CUSTOMER)
        self.assertEqual(
            self.records()[-1]["content"]["event"], "reconciliation_amended"
        )
        self.assertEqual(self.ceiling(), self.left(case))

    @official(REPAIR, "BR20-seek-and-not-attend")
    def test_who_asks_and_does_not_come_owes_another_breach(self):
        """Nothing goes on before the operator has entered it."""
        order = self.order()
        self.say(order, "seek", OWNER, attend_until=self.now // 1000 + 9)
        self.now += 11_000
        self.refused(409, AWAY, self.order, confirmed=False)
        name = self.enter(entry_class=AWAY)
        self.assertEqual(self.listed(name)["lineage_id"], "lineage-1")
        self.order()

    @official(REPAIR, "BR37-affected-agent-terminator-declines")
    def test_who_answers_for_an_agent_has_to_come(self):
        self.breach = self.enter(affected=[OTHER, AUTHORITY])
        self.took_part(("harm", AUTHORITY, {}), ("decline", "team-others", THEIR_KEY))
        (name,) = self.verify(route_followed=True)
        found = self.listed(name)
        self.assertEqual(
            (found["entry_class"], found["lineage_id"]), (AWAY, "lineage-2")
        )
        # This agent sees the reason, but never the breach of somebody else.
        shown = str(self.knowledge.contests.shown(OTHER))
        self.assertIn("Nobody took part for", shown)
        self.assertNotIn(self.breach, shown)
        self.confirm()
        self.assertIsNotNone(self.listed()["closed"])
        self.assertFalse(self.repair(OTHER).reentry_eligible)


class Counting(RuleCase):
    """How many breaches a zone has, and how many it can repair."""

    AGENTS = [
        f"agent:guarantor:7gen:optimized:000000{number}" for number in range(11, 16)
    ]

    def lineages(self, number):
        """Return agents of so many lineages, all with the same owner."""
        for name in self.AGENTS[: number - 1]:
            self.register(agent_id=name, lineage_id=f"lineage-{name[-2:]}")
        return [AGENT, *self.AGENTS[: number - 1]]

    def rules_with(self, **changes):
        rules = zone_rules()
        rules["repair"].update(changes)
        return rules

    def is_mine(self, breach):
        return self.listed(breach)["terminator"] == OWNER

    def metrics(self):
        return self.ambient().metrics

    def account(self):
        return self.knowledge.account()

    def show(self, number):
        """Let the zone show in one window that it can repair so many."""
        for name in [self.enter() for _ in range(number)]:
            self.close(name)
        self.now += DAY

    @official(REPAIR, "BR22-stock-falls-only-on-record-index-falls-with-arrivals")
    def test_only_a_repair_makes_the_number_smaller(self):
        (case,) = cases_of(self)
        wanted = case["expect"]
        self.show(4)
        names, stock, index, used, excess = [], [], [], [], []
        for window in case["given"]["windows"]:
            names += [
                self.enter(agent) for agent in (AGENT, OTHER, AGENT)[: window["Z"]]
            ]
            for _ in range(window["R"]):
                self.close(names[0])
            if window["event"] == "restart":
                self.open()
            stock.append(self.account()["open"])
            excess.append(self.account()["excess"])
            index.append(self.metrics().heard_index)
            used.append(self.metrics().utilization)
            self.now += DAY
        self.assertEqual(stock, wanted["U"])
        for found, name in ((index, "B"), (used, "rho")):
            with self.subTest(name):
                self.assertEqual(found[0], wanted[name][0])
                # Without a repair the capacity gets smaller here, and not in the case.
                self.assertGreater(found[1], wanted[name][1])
                # The window before still counts as long as nothing worse comes.
                self.assertGreater(found[2], wanted[name][2])
                self.assertEqual(found[3:], wanted[name][3:])
        # Nor does it pay what was too much when nothing comes any more.
        self.assertGreater(excess[1], 0)
        self.assertEqual(excess[:4], sorted(excess[:4]))

    @official(REPAIR, "BR25-silent-veto-storm-arrival-unchanged")
    def test_only_breaches_count(self):
        """That a refusal is none shows below, with the running server."""
        (case,) = cases_of(self)
        self.show(4)
        self.now += DAY
        self.enter()
        found, wanted = self.metrics(), case["expect"]
        self.assertEqual(found.arrival, wanted["Z"])
        self.assertEqual(found.open_stock, wanted["U"])
        self.assertEqual(found.utilization, wanted["rho"])
        self.assertEqual(found.heard_index, wanted["B"])

    @official(REPAIR, "BR27-crisis-landmark-stock-outruns-capacity")
    def test_more_come_than_go(self):
        (case,) = cases_of(self)
        (window,) = case["given"]["windows"]
        agents = self.lineages(4) * 2
        for _ in range(2):
            self.now += DAY
            names = [self.enter(agent) for agent in agents]
            self.assertEqual(len(names), window["Z"])
            for name in names[: window["R"]]:
                self.close(name)
        found = self.account()
        self.assertEqual(found["capacity"], 4)
        self.assertEqual(self.metrics().utilization, case["expect"]["rho"])
        self.assertEqual(found["index"], case["expect"]["B"])
        self.assertEqual(found["change_of_open"], 4)
        self.assertIs(found["beyond_capacity"], True)
        self.assertEqual(found["tier"], "debt-growth")

    @official(REPAIR, "BR27b-above-one-stock-falls-on-interval-records")
    def test_repairs_without_a_rest_make_the_number_smaller_all_the_same(self):
        (case,) = cases_of(self)
        self.open(self.rules_with(capacity=2, rest_seconds=HOUR))
        agents = self.lineages(3)
        names = [self.enter() for _ in range(case["given"]["U"] + 2)]
        for name in names[:2]:
            self.close(name)
            self.now += 2 * HOUR * 1000
        self.assertEqual(self.account()["open"], case["given"]["U"])
        self.now += DAY
        for agent in agents:
            self.enter(agent)
        for number, name in enumerate(names[2:6]):
            # Every second one comes too soon after the one before.
            self.now += 0 if number % 2 else 2 * HOUR * 1000
            self.close(name)
        found = self.account()
        self.assertEqual([found["open"]], case["expect"]["U"])
        self.assertEqual(found["change_of_open"], case["expect"]["stockChangeReported"])
        self.assertEqual(self.metrics().utilization, case["expect"]["rho"])
        self.assertEqual(found["index"], case["expect"]["B"])
        self.assertIs(found["beyond_capacity"], True)

    @official(REPAIR, "BR28-one-lineage-barrage-capped-in-arrival")
    def test_one_lineage_cannot_drive_the_zone(self):
        (case,) = cases_of(self)
        self.open(self.rules_with(lineage_share=0.25))
        for name in [self.enter() for _ in range(4)]:
            self.close(name)
        self.now += DAY
        first, second = case["given"]["window"]["arrivals"]
        for agent, arrival in ((AGENT, first), (OTHER, second)):
            for _ in range(arrival["count"]):
                self.enter(agent)
        found, wanted = self.metrics(), case["expect"]
        self.assertEqual(found.open_stock, wanted["U"])
        self.assertEqual(found.arrival, wanted["Z"])
        self.assertEqual(found.utilization, wanted["rho"])
        self.assertEqual(found.heard_index, wanted["B"])
        self.assertLess(self.repair().standing_ceiling, self.standing)

    @official(REPAIR, "BR29-declared-capacity-not-demonstrated-revised-down")
    def test_what_the_zone_has_shown_counts(self):
        (case,) = cases_of(self)
        given = case["given"]
        share = given["profile"]["singleLineageArrivalShare"]
        windows = given["profile"]["recoveryWindow"]
        self.open(self.rules_with(windows=windows, lineage_share=share))
        # So many are as much as one lineage can count for.
        agents = self.lineages(round(given["window"]["Z"] / (2 * share)))
        names = []
        for window in given["recoveryWindow"]:
            while len(names) < window["U"] + window["R"]:
                names.append(self.enter())
            for name in names[: window["R"]]:
                self.close(name)
                names.remove(name)
            self.assertEqual(self.account()["open"], window["U"])
            self.now += DAY
        for agent in agents:
            self.enter(agent)
        found, wanted = self.account(), case["expect"]
        self.assertEqual(found["capacity"], wanted["effectiveCapacity"])
        self.assertEqual(self.metrics().arrival, given["window"]["Z"])
        self.assertEqual(self.metrics().utilization, wanted["rho"])
        self.assertEqual(found["tier"], wanted["tier"])

    @official(REPAIR, "BR33-crossing-back-below-threshold-is-not-recovery")
    def test_fewer_breaches_are_no_recovery(self):
        """Here more than half of the capacity is an excess by itself. So 0.75 takes the
        place of 0.95, and 0.5 that of 0.85, which is still not normal. The window that
        pays for the excess does not count yet, because it was still there in it."""
        (case,) = cases_of(self)
        given, wanted = case["given"], case["expect"]
        profile, (first, *following) = given["profile"], given["windows"]
        self.open(
            self.rules_with(
                windows=profile["recoveryWindow"],
                lineage_share=profile["singleLineageArrivalShare"],
                recovery={
                    **zone_rules()["repair"]["recovery"],
                    "margin": profile["recoveryMargin"],
                    "open": profile["stockTarget"],
                },
            )
        )
        agents = self.lineages(6)
        self.show(4)
        left = [self.enter(agent) for agent in agents]
        self.assertEqual(self.account()["tier"], given["tier"])
        for name in left[:4]:
            self.close(name)
        left = left[4:]
        self.now += DAY

        def window(come, still_open):
            """Let breaches of so many lineages come, and so many be open at the end."""
            left.extend(self.enter(agent) for agent in agents[:come])
            while len(left) > still_open:
                self.close(left.pop(0))
            self.assertEqual(self.account()["open"], still_open)

        window(3, first["U"])
        self.assertGreater(self.account()["excess"], 0)
        self.now += DAY
        self.assertEqual(self.account()["tier"], wanted["tierAfterWindow1"])
        for each in (following[0], *following):
            self.assertEqual(self.account()["tier"], wanted["tierAfterWindow1"])
            window(2, each["U"])
            self.now += DAY
        self.assertEqual(self.metrics().utilization, 0.5)
        self.assertEqual(self.account()["excess"], following[-1]["bankedExcess"])
        self.assertEqual(self.account()["tier"], wanted["tierAfterWindow4"])
        broken = [found["rule"]["pattern"] for found in self.look()]
        self.assertIs("tier" in broken, wanted["ruleRepairRecordProduced"])

    @official(REPAIR, "BR34-record-within-repairer-interval-not-demonstrated-capacity")
    def test_who_does_not_rest_shows_nothing(self):
        self.open(self.rules_with(rest_seconds=HOUR))
        self.close(self.enter())
        name = self.enter()
        self.assertEqual(self.account()["open"], 1)
        self.now += 0.4 * HOUR * 1000
        self.now = int(self.now)
        self.close(name)
        self.assertEqual(self.account()["open"], 0)
        self.assertEqual(self.account()["capacity"], 1)
        self.assertTrue(self.repair().reentry_eligible)

    @official(REPAIR, "BR26-declared-criticality-invalid-against-measured-reproduction")
    def test_the_criticality_has_to_fit_the_zone(self):
        (case,) = cases_of(self)
        for _ in range(5):
            self.enter(entry_class=AWAY)
        found = self.account()
        self.assertEqual(
            found["reproduction"], case["given"]["measuredReproductionAtIdle"]
        )
        self.assertIs(found["reproduction_too_high"], True)
        # The case says that more than about 3.4 would do.
        for criticality, high in ((3.4, True), (3.5, False)):
            with self.subTest(criticality=criticality):
                self.open(self.rules_with(criticality=criticality))
                self.assertIs(self.account()["reproduction_too_high"], high)


class DeclaringRepairs(unittest.TestCase):
    """What nobody can declare, so that no program starts with it."""

    def refused(self, place, rules):
        with self.assertRaisesRegex(DeclarationRefused, place):
            read_rules(rules, ZONE)

    @official(REPAIR, "BR08-theater-delta-zero-on-hard-entry")
    def test_a_breach_that_costs_nothing(self):
        for delta in (0, 0.0999):
            with self.subTest(delta=delta):
                path = f"repair/classes/{ENTRY}/delta"
                self.refused(f"{ENTRY}.delta", changed(path, delta))

    @official(REPAIR, "BR23-repair-capacity-undeclared")
    def test_an_unknown_capacity(self):
        for remove in (True, False):
            with self.subTest(remove=remove):
                rules = changed("repair/capacity", None, remove=remove)
                self.refused("rules.repair", rules)

    @official(REPAIR, "BR41-profile-declares-zone-act-as-entry")
    def test_a_breach_that_is_an_act_of_the_zone(self):
        (case,) = cases_of(self)
        (entry,) = case["given"]["profile"]["declaredEntryClasses"]
        rules = zone_rules()
        rules["repair"]["classes"][entry["name"]] = rules["repair"]["classes"][ENTRY]
        self.refused(f"rules.repair.classes: {entry['name']}", rules)


class Refusing(OfficialCase):
    @official(REPAIR, "BR25-silent-veto-storm-arrival-unchanged")
    async def test_a_refusal_is_no_breach(self):
        await self.begin(LARGE)
        page = BREACHES
        body = {
            "agent_id": AGENT,
            "entry_class": ENTRY,
            "breached_at": self.at(),
            "affected": [ZONE],
            "reason": "It wrote another report than it had asked for",
        }
        # An open breach stops the agent before anybody looks at its trust.
        for breaches, expected in ((0, TRUST), (1, POLICY)):
            with self.subTest(breaches=breaches):
                # It lasts ten seconds, and nobody gets one with an open breach.
                proof = await self.issue(action=LARGE)
                if breaches:
                    await self.do("POST", page, body, status=201)
                before = await self.do("GET", page)
                self.assertEqual(before["account"]["open"], breaches)
                self.assertEqual(before["account"]["change_of_open"], breaches)
                for _ in range(20):
                    await self.refused(expected, proof, path=MUCH)
                    if not breaches:
                        self.assertEqual(self.last["supervision"], "silent_veto")
                after = await self.do("GET", page)
                self.assertEqual(after["account"], before["account"])
                self.assertEqual(len(after["breaches"]), breaches)


if __name__ == "__main__":
    unittest.main()
