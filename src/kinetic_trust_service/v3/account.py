"""What the local deployment can truthfully say about one action.

A value that was not established is None. It is never replaced by a guess.
"""

import json
from dataclasses import dataclass, field

from kinetic_trust_library.v3.soul import SoulGateState
from kinetic_trust_library.v3.wire_precision import wire_bound, wire_floor, wire_number

__all__ = ["Account", "Accounts", "classified_risk"]

_CONSTRAINT = ("constraint_type", "constraint_id", "authority")


@dataclass(frozen=True)
class Account:
    """The facts that a record or a reply may repeat about one action."""

    request_id: str
    agent: str
    action: str
    resource: str
    # A in the Zeroth Law, A <= E.
    action_risk: int | float | None = None
    # E in the proof, if this deployment verified who signed it.
    e_trust: int | float | None = None
    # E computed from live evidence for this decision.
    live_e_trust: int | float | None = None
    soul_clear: bool | None = None
    soul_constraints: list[dict] = field(default_factory=list)
    # Owed to the parties outside the zone if the action is denied.
    review_routes: list[dict] = field(default_factory=list)
    # Whether the deployment declares the hand-back.
    hand_back: bool = False


class Accounts:
    """Give an account of each attempt at one installed operation."""

    def __init__(self, operation, deployment, affected_outside):
        self._operation = operation
        self._hand_back = "hand_back" in deployment
        routes = {
            party["class"]: party["review_route"]
            for party in deployment.get("boundary", {}).get("affected_outside", ())
        }
        self._review_routes = [
            {"class": name, "review_route": routes.get(name)}
            for name in affected_outside
        ]

    def of(self, *, action_risk=None, claims=None, core=None):
        """Use only verified proof ``claims`` and this attempt's live ``core``."""
        capacity = None if core is None else core.capacity
        # Library still computes a bound when a measurement is missing. That bound
        # can only restrict. It is nobody's score.
        known = capacity is not None and capacity.capacity_known
        return Account(
            request_id=self._operation["request_id"],
            agent=self._operation["actor"],
            action=self._operation["operation"],
            resource=self._operation["resource"],
            action_risk=action_risk,
            e_trust=None if claims is None else claims["e_trust"],
            live_e_trust=(
                wire_number(wire_floor(capacity.decision_effective_trust))
                if known
                else None
            ),
            soul_clear=(
                None if core is None else core.soul.state is SoulGateState.CLEAR
            ),
            soul_constraints=_soul_constraints(core),
            review_routes=self._review_routes,
            hand_back=self._hand_back,
        )


def classified_risk(core):
    """Return A as the proof request would carry it, if it was classified."""
    demand = None if core is None else core.classified_demand
    return None if demand is None else wire_number(wire_bound(demand.demand, up=True))


def _soul_constraints(core):
    """Name each declared framework that did not answer that the action is clear."""
    assessment = None if core is None else core.soul_assessment
    if assessment is None:
        return []
    answers = {answer.framework: answer for answer in assessment.responses}
    constraints = []
    for framework in assessment.required_frameworks:
        answer = answers.get(framework)
        state = "absent" if answer is None else answer.state
        if state == "clear":
            continue
        claim = {} if answer is None else json.loads(answer.proof_claim_bytes or b"{}")
        constraints.append(
            {"framework": framework, "state": state}
            | {name: claim.get(name) for name in _CONSTRAINT}
        )
    return constraints
