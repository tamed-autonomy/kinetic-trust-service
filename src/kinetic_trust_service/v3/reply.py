"""The HTTP reply to a refused action, as KTP-ENFORCE and KTP-CORE describe it."""

import json
from dataclasses import dataclass
from decimal import Decimal

import rfc8785
from kinetic_trust_library.v3.trust_tier import classify_trust_tier

__all__ = ["refusal_reply"]


@dataclass(frozen=True)
class _Kind:
    status: int
    error: str
    message: str
    remediation: str


_MISSING_PROOF = _Kind(
    401,
    "MISSING_TRUST_PROOF",
    "The request has no Trust Proof",
    "Request a Trust Proof, and send it with the action.",
)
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
_SUPERVISION = _Kind(
    403,
    "POLICY_VIOLATION",
    "This action now needs closer supervision than its evaluation allowed",
    "Request a new evaluation, which sets the supervision that applies now.",
)
_UNSUPERVISED = _Kind(
    403,
    "POLICY_VIOLATION",
    "This action needs supervision that nobody provides here",
    "Request an action with less risk, or wait until trust recovers.",
)
_BREACH = _Kind(
    403,
    "POLICY_VIOLATION",
    "The agent has a breach that nobody has reconciled",
    "Reconcile the breach through the zone's repair route, then request a new "
    "evaluation.",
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
    "TRUST_INSUFFICIENT": _TRUST,
    "SOFTWARE_TIER_RESTRICTED": _TIER,
    "SOFTWARE_SUPERVISION_RAISED": _SUPERVISION,
    "SUPERVISION_UNAVAILABLE": _UNSUPERVISED,
    "NATIVE_EVALUATION_RESTRICTED": _TRUST,
    "REPAIR_UNRECONCILED": _BREACH,
    "REPAIR_UNAVAILABLE": _UNAVAILABLE,
    "AMBIENT_UNAVAILABLE": _UNAVAILABLE,
    "AMBIENT_INPUT_UNAVAILABLE": _UNAVAILABLE,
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


def _asked_for(request_bytes):
    """Return the request ID and the action that the caller sent, if readable."""
    try:
        request = json.loads(request_bytes)
    except (ValueError, RecursionError):
        request = None
    if type(request) is not dict:
        return None, None
    values = request.get("request_id"), request.get("operation")
    return tuple(value if type(value) is str else None for value in values)


def refusal_reply(decision, request_bytes):
    """Return the status, headers and body for an action that was refused.

    ``request_bytes`` is what the caller sent. The caller gets an answer to that,
    even if it is a substitute for the action that the record names.

    The body never holds the internal reason, which is evidence for the record.
    """
    account = decision.account
    if decision.association.compact_proof:
        kind = _KINDS.get(decision.reason, _POLICY)
    else:
        kind = _MISSING_PROOF
    trust = _current_trust(account, proof_is_current=kind.status != 401)
    tier = None if trust is None else classify_trust_tier(Decimal(str(trust)))
    request_id, action = _asked_for(request_bytes)
    same = (request_id, action) == (account.request_id, account.action)
    details = {
        "action": action,
        "tier": tier,
        "soul_clear": account.soul_clear,
        "remediation": kind.remediation,
    }
    # KTP hand-back, section 4.4: numbers may be withheld where it is declared.
    if not account.hand_back:
        details |= {
            # Nobody classified the risk of another action.
            "action_risk": account.action_risk if same else None,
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
        "request_id": request_id,
    }
    return kind.status, headers, rfc8785.dumps(body)
