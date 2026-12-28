"""Everything that the Oracle knows, and the evidence that follows from it."""

from decimal import ROUND_DOWN, Decimal

from kinetic_trust_library.v3.api import classify_trust_tier

from ..common.sources import Evidence, Sources
from .agents import AGENT_TABLES, Agents
from .assessments import ASSESSMENT_TABLES, Assessments
from .breaches import BREACH_TABLES, Breaches, wire_standing
from .readings import Readings
from .soul import SOUL_TABLES, Soul
from .tiers import TIERS, required_tier

__all__ = ["KNOWLEDGE_TABLES", "Knowledge"]

KNOWLEDGE_TABLES = AGENT_TABLES + SOUL_TABLES + BREACH_TABLES + ASSESSMENT_TABLES


def _history(agent):
    """Return what Library needs to know about an agent for its standing."""
    return {
        "generation": agent["lineage"]["generation"],
        "identity_assurance_level": agent["assurance_level"],
        "trajectory_length": agent["transaction_count"],
        # The rules give the word of other agents no weight.
        "peer_score": 0,
        "additional_ceilings": {},
        "resilience_history": agent["resilience_history"],
    }


class Knowledge:
    """``put`` stores a record with a change, and ``now`` gives the milliseconds."""

    def __init__(self, rules, store, *, put, now):
        self._rules = rules
        self._store = store
        self._now = now
        shared = {"put": put, "now": now}
        self.agents = Agents(store, **shared, ended=Assessments.end_all)
        self.readings = Readings(rules, now=now)
        self.soul = Soul(rules, store, **shared)
        self.breaches = Breaches(
            rules,
            store,
            **shared,
            agent_of=self.agents.find,
            standing_of=self._standing,
        )
        self.assessments = Assessments(
            rules, store, **shared, agent_of=self.agents.find
        )

    def _standing(self, agent):
        """Return the standing that an agent would have without any breach."""
        now = self._now()
        # The standing is the same for every action.
        operation = self._rules.operation(
            next(iter(self._rules.actions)), agent=agent["agent_id"], request_id="none"
        )
        evidence = Evidence(
            taken_at=now,
            agent=_history(agent),
            readings={},
            soul={},
            breaches=[],
            ledger=None,
            obligations=[],
        )
        sources = Sources(self._rules.policy, operation, lambda _: evidence)
        return sources.standing(evaluated_at=now // 1000).base.base_trust

    def standing(self, agent):
        """Return it by the name of the agent, or None if nobody knows that one."""
        with self._store.read() as db:
            found = self.agents.find(db, agent)
        return found and self._standing(found)

    def shown(self, agent):
        """Return a registered agent with its standing, which is None after a breach."""
        found = self.agents.shown(agent)
        if found is None:
            return None
        with self._store.read() as db:
            barred = self.breaches.known(db, agent, found["lineage_id"])
        standing = None if barred else wire_standing(self._standing(found))
        return {**found, "current_e_base": standing}

    def warnings(self):
        """Say what keeps agents from acting, so that the operator can look."""
        found = []
        silent = [feed["feed"] for feed in self.readings.listed() if feed["silent"]]
        if silent:
            found.append(f"no current reading: {', '.join(silent)}")
        for framework, operation in self.soul.missing():
            found.append(f"no answer of {framework} about {operation}")
        if self.breaches.listed():
            found.append("an open breach stops the whole zone")
        return found + self._out_of_reach()

    def _out_of_reach(self):
        """Name the actions that no agent can do, however calm the zone is."""
        standings = [self._standing(agent) for agent in self.agents.listed()]
        if not standings:
            return []
        best = max(standings)
        # Cut, because a rounded one could look sufficient.
        shown = best.quantize(Decimal("0.1"), ROUND_DOWN)
        tier = TIERS.index(classify_trust_tier(best))
        found = []
        for name, action in self._rules.actions.items():
            needed = required_tier(action.action_class)
            if tier < TIERS.index(needed) or best < action.demand:
                found.append(
                    f"no agent can do {name}: it needs the tier {needed} and "
                    f"{action.demand} points, and the highest standing is {shown}"
                )
        return found

    def evidence(self, agent, operation):
        """Return all that is known now for one action, or None for a stranger."""
        with self._store.read() as db:
            found = self.agents.find(db, agent)
            if found is None:
                return None
            owners = self.agents.owners(db)
            readings = self.readings.newest()
            # After everything that it judges, so that nothing is from its future.
            now = self._now()
            return Evidence(
                taken_at=now,
                agent=_history(found),
                readings=readings,
                soul=self.soul.known(db, operation),
                breaches=self.breaches.known(db, agent, found["lineage_id"]),
                ledger=self.breaches.ledger(db, now=now, owners=owners),
                # No agent stands behind another one here.
                obligations=[],
            )
