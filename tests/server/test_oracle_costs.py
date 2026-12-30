"""What the breaches of a lineage cost, against a calculation of its own."""

import random
import unittest
from fractions import Fraction
from itertools import pairwise

from kinetic_trust_library.v3.api import SoftwareResilienceTotal

from kinetic_trust_service.server.common.profiles import ZoneRules
from kinetic_trust_service.server.common.sources import Evidence, Sources
from kinetic_trust_service.server.oracle.costs import (
    Breached,
    costs,
    wire_share,
    wire_standing,
)

from .test_rules import body, changed
from .zone import AGENT, REPORT

NOW = 1_800_000_000
CLASSES = ("act-outside-decision", "misattestation", "seeking-without-attendance")


def digest(number):
    return f"sha256:{number:064x}"


def breach(number, *, at=0, closed=None, raised=None, **changes):
    """Return a breach of the second ``at``, maybe with its repair."""
    facts = {
        "parties": 2,
        "harm": {"2": "declared"},
        "raise": raised,
        "route_followed": False,
        **changes.pop("facts", {}),
    }
    return Breached(
        **{
            "name": f"breach-{number}",
            "agent": AGENT,
            "lineage": "lineage-1",
            "number": number,
            "entry_class": CLASSES[0],
            "breached_at": (NOW + at) * 1000,
            "standing": 60.0,
            "anchor": digest(number),
            "delta": 0.25,
            "known_until": 0,
            "parties": 2,
            "closed_at": None if closed is None else (NOW + closed) * 1000,
            "facts": None if closed is None else facts,
            **changes,
        }
    )


def since(cost):
    """Return what an agent earned after a repair that has done nothing here."""
    nothing = SoftwareResilienceTotal().record()
    return None if cost.is_open else {"before": nothing, "now": nothing}


def judged(rules, found, *, at=NOW + 10_000):
    """Let Library's own policy read these costs, as it does for each decision."""
    operation = rules.operation(REPORT, agent=AGENT, request_id="r-1")
    evidence = Evidence(
        taken_at=at * 1000,
        agent={},
        readings={},
        soul={},
        breaches=[
            {**cost.entry, "resilience_since_record": since(cost)} for cost in found
        ],
        ledger=None,
        obligations=[],
        roots=[],
    )
    sources = Sources(rules.policy, operation, lambda _: evidence)
    return sources.repair.evaluate(
        actual_operation=operation, evaluated_at=at, clock_healthy=True
    )


def by_hand(breaches, share, more):
    """Return the ceiling of each breach, from all of those before it."""
    known = []
    for each in sorted(breaches, key=lambda each: (each.breached_at, each.number)):
        second = each.breached_at // 1000
        before = [
            (delta, ceiling)
            if closed is not None and closed <= second
            else (first, lowered)
            for closed, delta, ceiling, first, lowered in known
        ]
        standing = min([Fraction(each.standing), *(ceiling for _, ceiling in before)])
        first = max([share, *(delta for delta, _ in before)])
        delta, closed = first, None
        if each.facts is not None:
            closed = each.closed_at // 1000
            if each.facts["raise"] is not None:
                delta = min(Fraction(1), first + more)
        known.append(
            (closed, delta, standing * (1 - delta), first, standing * (1 - first))
        )
    return [float(ceiling) for _, _, ceiling, _, _ in known]


def history(chance, *, raised=0.15, delta=0.25):
    """Return some breaches of one lineage. Many fall into the same second."""
    found = []
    for number in range(chance.randint(1, 9)):
        at = chance.randint(0, 12)
        closed = chance.choice((None, at, at + chance.randint(0, 12)))
        found.append(
            breach(
                number,
                at=at,
                closed=closed,
                raised=chance.choice((None, raised)),
                delta=delta,
                entry_class=chance.choice(CLASSES),
                standing=round(chance.uniform(0, 100), 6),
            )
        )
    return found


class Costing(unittest.TestCase):
    rules = ZoneRules(body())

    def test_library_accepts_every_history_and_finds_the_same(self):
        for seed in range(300):
            with self.subTest(seed=seed):
                breaches = history(random.Random(seed))
                found = list(costs(breaches, self.rules))
                expected = by_hand(breaches, Fraction("0.25"), Fraction("0.15"))
                for cost, ceiling in zip(found, expected, strict=True):
                    self.assertAlmostEqual(cost.ceiling, ceiling, places=9)
                whole = judged(self.rules, found)
                lowest = min(cost.ceiling for cost in found)
                self.assertAlmostEqual(float(whole.standing_ceiling), lowest, places=9)
                # What people see is never better than what counts.
                self.assertLessEqual(lowest, float(whole.standing_ceiling))
                is_open = any(each.facts is None for each in breaches)
                self.assertEqual(whole.reentry_eligible, not is_open)

    def test_no_history_gets_cheaper_by_cheaper_rules(self):
        cheap = changed(f"repair/classes/{CLASSES[0]}/delta", 0.1)
        for name in CLASSES:
            cheap["repair"]["classes"][name] = {"delta": 0.1, "unrepaired_raise": 0.01}
        cheap = ZoneRules(body(cheap))
        for seed in range(300):
            with self.subTest(seed=seed):
                breaches = history(random.Random(seed))
                before = [cost.ceiling for cost in costs(breaches, self.rules)]
                found = list(costs(breaches, cheap))
                for cost, ceiling in zip(found, before, strict=True):
                    self.assertLessEqual(cost.ceiling, ceiling + 1e-9)
                self.assertIsNotNone(judged(cheap, found).standing_ceiling)

    def test_no_rounding_makes_a_breach_cheaper(self):
        """A record has fewer digits than a calculation."""
        third = Fraction(1, 3)
        self.assertGreater(Fraction(str(wire_share(third))), third)
        self.assertLess(Fraction(str(wire_standing(100 * third))), 100 * third)

    def test_new_breaches_have_the_new_price(self):
        cheap = changed(f"repair/classes/{CLASSES[0]}/delta", 0.1)
        (cost,) = costs([breach(1, delta=0.1)], ZoneRules(body(cheap)))
        self.assertEqual(cost.delta, 0.1)
        self.assertEqual(cost.entry["previous_delta"], 0)

    def test_a_standing_cannot_lose_more_than_everything(self):
        rules = changed(f"repair/classes/{CLASSES[0]}/delta", 0.95)
        (cost,) = costs(
            [breach(1, closed=5, raised=0.15, delta=0.95)], ZoneRules(body(rules))
        )
        self.assertEqual((cost.delta, cost.ceiling), (1, 0))

    def test_a_repair_that_library_refuses_leaves_the_breach_open(self):
        facts = {"harm": {"2": "undeclared"}}
        (cost,) = costs([breach(1, closed=5, facts=facts)], self.rules)
        self.assertTrue(cost.is_open)
        followed = {**facts, "route_followed": True}
        (cost,) = costs([breach(1, closed=5, facts=followed)], self.rules)
        self.assertFalse(cost.is_open)

    def test_no_later_breach_has_a_higher_ceiling(self):
        breaches = [breach(n, at=n, closed=n + 1) for n in range(200)]
        found = list(costs(breaches, self.rules))
        self.assertEqual(len(found), 200)
        for one, following in pairwise(found):
            self.assertLessEqual(following.ceiling, one.ceiling)


if __name__ == "__main__":
    unittest.main()
