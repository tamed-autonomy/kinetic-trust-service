"""What the local deployment can truthfully say about one action.

A value that was not established is None. It is never replaced by a guess.
"""

import json
from dataclasses import dataclass, field

from kinetic_trust_library.v3.soul import SoulGateState
from kinetic_trust_library.v3.wire_precision import (
    project_wire_trust,
    wire_bound,
    wire_number,
)

__all__ = ["Account", "Accounts", "classified_risk", "known"]

_CONSTRAINT = ("constraint_type", "constraint_id", "authority")


def known(value):
    """Return text that a record or a reply can repeat, or None.

    JSON can hold half of a surrogate pair, which no UTF-8 text can.
    """
    if type(value) is not str:
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return value


@dataclass(frozen=True)
class Account:
    """The facts that a record or a reply may repeat about one action."""

    request_id: str
    agent: str | None
    action: str | None
    resource: str | None
    # A in the Zeroth Law, A <= E.
    action_risk: int | float | None = None
    # The complete request that was classified with that risk.
    classified_request: bytes | None = None
    # E in the proof, if this deployment verified who signed it.
    e_trust: int | float | None = None
    # E computed from live evidence for this decision.
    live_e_trust: int | float | None = None
    # Whether the agent hibernates, by all its readings up to this one.
    hibernating: bool | None = None
    soul_clear: bool | None = None
    soul_constraints: list[dict] = field(default_factory=list)
    # Owed to the parties outside the zone if the action is denied.
    review_routes: list[dict] = field(default_factory=list)
    # Whether the deployment declares the hand-back.
    hand_back: bool = False


def _declared_routes(deployment):
    """Map each affected class to its review route, as far as they are readable."""
    boundary = deployment.get("boundary")
    parties = boundary.get("affected_outside") if type(boundary) is dict else None
    return {
        known(party.get("class")): known(party.get("review_route"))
        for party in (parties if type(parties) is list else ())
        if type(party) is dict
    }


class Accounts:
    """Give an account of each attempt at one installed operation.

    The profile can hold mistakes, which must not prevent the record of an attempt
    that they stop. Only the request ID has to be there.
    """

    def __init__(self, operation, deployment, affected_outside):
        self._facts = {
            "request_id": operation["request_id"],
            "agent": known(operation.get("actor")),
            "action": known(operation.get("operation")),
            "resource": known(operation.get("resource")),
        }
        deployment = deployment if type(deployment) is dict else {}
        self._deployment = deployment
        self._hand_back = "hand_back" in deployment
        routes = _declared_routes(deployment)
        self._review_routes = [
            {"class": name, "review_route": routes.get(name)}
            for name in affected_outside
        ]

    def reading(self, core):
        """Return E now, if it is known, and whether every Soul gate is clear."""
        # Library still computes a bound when a measurement is missing. That bound
        # can only restrict. It is nobody's score.
        measured = core.capacity is not None and core.capacity.capacity_known
        live_e_trust = self._live_e_trust(core) if measured else None
        return live_e_trust, core.soul.state is SoulGateState.CLEAR

    def of(
        self,
        *,
        action_risk=None,
        classified_request=None,
        claims=None,
        core=None,
        hibernating=None,
    ):
        """Use only verified proof ``claims`` and this attempt's live ``core``."""
        live_e_trust, soul_clear = (None, None) if core is None else self.reading(core)
        return Account(
            **self._facts,
            action_risk=action_risk,
            classified_request=classified_request,
            e_trust=None if claims is None else claims["e_trust"],
            live_e_trust=live_e_trust,
            hibernating=hibernating,
            soul_clear=soul_clear,
            soul_constraints=_soul_constraints(core),
            review_routes=self._review_routes,
            hand_back=self._hand_back,
        )

    def _live_e_trust(self, core):
        """Return E as a proof would carry it, so that equal evidence looks equal."""
        factors = self._deployment["risk_factors"].items()
        weights = {name: factor["weight"] for name, factor in factors}
        written = project_wire_trust(
            core.standing.base_trust, core.risk, weights=weights
        )
        return wire_number(written.effective_trust)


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
