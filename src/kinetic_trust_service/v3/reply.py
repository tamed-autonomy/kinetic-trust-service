"""The HTTP reply to a refused action, as KTP-ENFORCE and KTP-CORE describe it."""

from dataclasses import dataclass
from decimal import Decimal

import rfc8785
from kinetic_trust_library.v3.trust_tier import classify_trust_tier, tier_allows_action

__all__ = ["refusal_reply"]


@dataclass(frozen=True)
class _Kind:
    status: int
    error: str
    message: str
    remediation: str


_INVALID_PROOF = _Kind(
    401,
    "INVALID_TRUST_PROOF",
    "The Trust Proof is invalid, revoked or expired",
    "Request a new Trust Proof, and send the action again with a new request ID.",
)
_SOVEREIGNTY = _Kind(
    403,
    "SOVEREIGNTY_CONSTRAINT",
    "A sovereignty constraint stops this action",
    "Contact the authority behind the constraint. More trust does not lift it.",
)
_TIER = _Kind(
    403,
    "TIER_RESTRICTION",
    "The agent's trust tier does not permit this action",
    "Request an action that this tier permits, or wait until trust recovers.",
)
_TRUST = _Kind(
    403,
    "TRUST_INSUFFICIENT",
    "Current trust no longer supports an action of this risk",
    "Request an action with less risk, or wait until trust recovers.",
)
# The RFC has no code for the kinds below. This is its code for a check that the
# zone adds, and its status 403 does not invite the caller to repeat the action.
_UNSUPERVISED = _Kind(
    403,
    "POLICY_VIOLATION",
    "This action needs supervision that nobody provides here",
    "Request an action with less risk, or wait until trust recovers.",
)
_UNAVAILABLE = _Kind(
    403,
    "POLICY_VIOLATION",
    "Evidence that this action requires is unavailable",
    "Request a new evaluation later, with a new request ID.",
)
_POLICY = _Kind(
    403,
    "POLICY_VIOLATION",
    "The action does not meet this zone's requirements",
    "Check the request and its evidence, then request a new evaluation.",
)
_KINDS = {
    "RB_PROOF": _INVALID_PROOF,
    "RB_GATE": _SOVEREIGNTY,
    "SOVEREIGNTY_CONSTRAINT": _SOVEREIGNTY,
    "SOVEREIGNTY_UNDETERMINED": _SOVEREIGNTY,
    "SOFTWARE_TIER_RESTRICTED": _TRUST,
    "SOFTWARE_SUPERVISION_RAISED": _TRUST,
    "SUPERVISION_UNAVAILABLE": _UNSUPERVISED,
    "NATIVE_EVALUATION_RESTRICTED": _TRUST,
    "BOUNDARY_UNAVAILABLE": _UNAVAILABLE,
    "EVALUATION_ERROR": _UNAVAILABLE,
    "RB_REPLAY_STATE": _UNAVAILABLE,
    "READINESS_UNAVAILABLE": _UNAVAILABLE,
    "SOFTWARE_SOURCE_UNAVAILABLE": _UNAVAILABLE,
}


def _current_trust(account, *, proof_is_current):
    """Return the lower of the scores that bound this decision, if any was known."""
    scores = [account.live_e_trust]
    if proof_is_current:
        scores.append(account.e_trust)
    return min((score for score in scores if score is not None), default=None)


def refusal_reply(decision):
    """Return the status, headers and body for an action that was refused.

    The body never holds the internal reason, which is evidence for the record.
    """
    account = decision.account
    kind = _KINDS.get(decision.reason, _POLICY)
    trust = _current_trust(account, proof_is_current=kind is not _INVALID_PROOF)
    tier = None if trust is None else classify_trust_tier(Decimal(str(trust)))
    if decision.reason == "SOFTWARE_TIER_RESTRICTED" and (
        tier is None or not tier_allows_action(tier, account.action_class)
    ):
        # KTP-ENFORCE, Veto Evaluation Order: the tier comes before A <= E.
        kind = _TIER
    details = {
        "action": account.action,
        "tier": tier,
        "soul_clear": account.soul_clear,
        "remediation": kind.remediation,
    }
    # KTP hand-back, section 4.4: numbers may be withheld where it is declared.
    if not account.hand_back:
        details |= {
            "action_risk": account.action_risk,
            "e_trust": trust,
            # Library does not compute trust velocity. Null means unavailable.
            "de_dt": None,
        }
    headers = {"X-KTP-Veto": "true"}
    if kind is _SOVEREIGNTY:
        headers["X-KTP-Veto-Type"] = "sovereignty"
        details["constraints"] = account.soul_constraints
    body = {
        "error": kind.error,
        "message": kind.message,
        "details": details,
        "retry_after": None,
        "request_id": account.request_id,
    }
    return kind.status, headers, rfc8785.dumps(body)
