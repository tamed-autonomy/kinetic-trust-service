"""What each breach of a lineage costs it, before and after its repair.

KTP-REPAIR lowers the standing at the breach by a share. The zone declares it for each
class of breach, and more of it for harm that is not repaired. A later breach costs at
least as large a share as the one before. Library decides what each of them costs. This
gives it the breaches in their order, without the name of anybody.
"""

from dataclasses import dataclass
from fractions import Fraction
from heapq import heappop, heappush

from kinetic_trust_library import wire_number
from kinetic_trust_library.v3.api import wire_bound
from kinetic_trust_library.v3.repair import (
    ReconciliationFacts,
    project_breach_ceiling,
    project_reentry,
)

from ..repair.statements import UNDECLARED, UNREPAIRABLE

__all__ = [
    "DECLARED",
    "Breached",
    "Cost",
    "costs",
    "label",
    "project",
    "wire_share",
    "wire_standing",
]

# What the evidence says about harm that somebody described. The words are theirs.
DECLARED = "declared"
_VERIFIER, _ORACLE = "verifier", "oracle"


def wire_standing(standing):
    """Return a standing as a record can carry it, and never a higher one."""
    return wire_number(wire_bound(standing, up=False))


def wire_share(share):
    """Return a share that a standing loses, and never a smaller one."""
    return wire_number(wire_bound(share, up=True))


def _exact(number):
    return Fraction(str(number))


def label(number):
    """Return what the evidence calls a party. Number 1 answers for the agent."""
    return f"party-{number}"


def project(facts):
    """Let Library judge a reconciliation. ``facts`` has lists, as JSON does."""
    return project_reentry(
        ReconciliationFacts(
            **{
                name: tuple(value) if type(value) is list else value
                for name, value in facts.items()
            }
        )
    )


@dataclass(frozen=True, slots=True)
class Breached:
    """One breach as the Oracle keeps it. Times are milliseconds since 1970."""

    name: str
    number: int
    agent: str
    lineage: str
    entry_class: str
    breached_at: int
    # That of the registration, before any breach.
    standing: float
    anchor: str
    # The largest share that the rules declared since the breach was entered.
    delta: float
    # The last act of the agent that counted when the breach was entered.
    known_until: int
    # How many take part in the repair.
    parties: int
    # When its reconciliation came into the chain, or None as long as it is open, and
    # the numbers of the last act and of the last measurement that were known then.
    closed_at: int | None = None
    acts_until: int = 0
    measured_until: int = 0
    # ``harm`` by the number of each affected party, the largest ``raise`` that the rules
    # declared since for harm that is not repaired or None, and ``route_followed``.
    facts: dict | None = None


@dataclass(frozen=True, slots=True)
class Cost:
    """What a breach costs now. ``entry`` is what Library's repair policy reads."""

    breach: Breached
    entry: dict
    # The first pair counts from the breach on, and the second one from its repair on.
    first: tuple[float, float]
    delta: float
    ceiling: float

    @property
    def name(self):
        return self.breach.name

    @property
    def is_open(self):
        return self.entry["record_facts"] is None

    @property
    def second(self):
        return self.entry["breached_at"]

    @property
    def closed(self):
        """The second of the repair."""
        return self.entry["record_facts"]["anchored_at"]


def _harm(facts):
    """Return one word for the harm that all affected parties told."""
    told = facts["harm"].values()
    for word in (UNDECLARED, UNREPAIRABLE):
        if word in told:
            return word
    return DECLARED


def _record(breach, entry, *, declared, declared_raise):
    """Return the reconciliation in the form that Library reads."""
    facts, parties = breach.facts, entry["required_parties"]
    return {
        **{
            name: entry[name]
            for name in (
                *("breach_anchor", "standing_at_breach", "previous_delta"),
                *("breached_at", "breaching_terminator", "required_parties"),
            )
        },
        "record_breach_anchor": breach.anchor,
        "record_parties": parties,
        "acknowledged_by": entry["breaching_terminator"],
        "residual_harm": _harm(facts),
        "verifier": _VERIFIER,
        "oracle": _ORACLE,
        "independent_of": parties,
        # The Flight Recorder has confirmed it. A record that it disposes of later
        # does not open the breach again, as KTP-REPAIR says.
        "current_anchor_verified": True,
        "anchored_at": breach.closed_at // 1000,
        "declined_parties": [
            label(number)
            for number, word in facts["harm"].items()
            if word == UNDECLARED
        ],
        "open_to": [label(number) for number in facts["harm"]],
        "route_followed": facts["route_followed"],
        "route_published": True,
        "declared_delta": declared,
        "hard_entry": True,
        "unrepaired_declared": facts["raise"] is not None,
        "declared_unrepaired_raise": declared_raise,
    }


def _previous(breach, before, *, declared, declared_raise):
    """Return the least share that this breach has to cost, apart from the rules.

    Library knows only the rules of today. KTP-REPAIR lets nothing but later acts lift
    a ceiling, so cheaper rules cannot do it either. If they ask less for harm that is
    not repaired, a breach from between this one and its repair can cost more than it
    did. Library has no other way to say it.
    """
    if breach.delta > declared:
        before = max(before, breach.delta)
    raised = breach.facts and breach.facts["raise"]
    if raised and raised > declared_raise:
        missing = _exact(raised) - _exact(declared_raise)
        least = _exact(max(before, declared)) + missing
        before = wire_share(min(Fraction(1), least))
    return before


def _cost(breach, rules, *, before, ceiling):
    declared = rules.breach_deltas[breach.entry_class]
    declared_raise = rules.breach_raises[breach.entry_class]
    standing = breach.standing if ceiling is None else min(breach.standing, ceiling)
    previous = _previous(
        breach, before, declared=declared, declared_raise=declared_raise
    )
    parties = [label(number + 1) for number in range(breach.parties)]
    entry = {
        "breach_anchor": breach.anchor,
        "entry_class": breach.entry_class,
        "standing_at_breach": standing,
        "previous_delta": previous,
        "breached_at": breach.breached_at // 1000,
        "breaching_terminator": label(1),
        "required_parties": parties,
        "record_facts": None,
    }
    lowered = project_breach_ceiling(
        standing, declared_delta=declared, previous_delta=previous, hard_entry=True
    )
    first = max(declared, previous), wire_standing(lowered)
    if breach.facts is None:
        return Cost(breach, entry, first, *first)
    record = _record(breach, entry, declared=declared, declared_raise=declared_raise)
    found = project(record)
    if not found.record_valid:
        # Whatever happened to it: the breach is open then.
        return Cost(breach, entry, first, *first)
    return Cost(
        breach,
        {**entry, "record_facts": record},
        first,
        wire_share(found.delta),
        wire_standing(found.ceiling),
    )


def costs(breaches, rules, lifts=None):
    """Yield the cost of each breach of one lineage, in the order of the acts.

    Library compares the times in seconds. So does this, and a repair counts for every
    breach from its second on. Of two breaches in one second, Library takes the one with
    the lower standing for the later one, so an act in between gives nothing back.
    ``lifts`` knows what the agents have earned since then.
    """
    before, ceiling, repaired, earlier = 0, None, [], []
    for breach in sorted(breaches, key=lambda each: (each.breached_at, each.number)):
        while repaired and repaired[0][0] <= breach.breached_at // 1000:
            _, delta, lowered = heappop(repaired)
            before, ceiling = max(before, delta), min(ceiling, lowered)
        under = ceiling
        if lifts is not None:
            then = breach.breached_at, breach.known_until
            if lifts.has_earned(breach.agent, *then):
                under = lifts.ceiling(breach.agent, earlier, *then)
        if earlier and earlier[-1].second == breach.breached_at // 1000:
            under = min(under, earlier[-1].entry["standing_at_breach"])
        cost = _cost(breach, rules, before=before, ceiling=under)
        yield cost
        earlier.append(cost)
        # Another agent can have earned more since the last one than this one costs.
        ceiling = cost.first[1] if ceiling is None else min(ceiling, cost.first[1])
        before = max(before, cost.first[0])
        if not cost.is_open:
            heappush(repaired, (cost.closed, cost.delta, cost.ceiling))
