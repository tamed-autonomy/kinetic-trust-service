"""The HTTP reply to a refused action, as KTP-ENFORCE and KTP-CORE describe it."""

import json
from dataclasses import dataclass
from decimal import Decimal

from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.trust_tier import classify_trust_tier
from kinetic_trust_library.v3.wire_precision import wire_number

from .account import known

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
_HIBERNATION = _Kind(
    403,
    "TIER_RESTRICTION",
    "The agent hibernates, so it can only send a heartbeat",
    "Send heartbeats until trust has stayed at 24 or more for a minute.",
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
    "Request an action with less risk, or wait until trust recovers. If the operator "
    "asks for this supervision, only the operator can change that.",
)
_ALONE = _Kind(
    403,
    "POLICY_VIOLATION",
    "This action needs supervision, and nobody who can give it is there",
    "Send the action again with a new request ID when its supervisors look for "
    "questions, or request one with less risk.",
)
_ASKED = _Kind(
    403,
    "POLICY_VIOLATION",
    "This action needs somebody who agrees to it",
    "Once everybody has agreed who is named in supervision, send the same action again "
    "with the request ID that stands there.",
)
_DISAGREED = _Kind(
    403,
    "POLICY_VIOLATION",
    "Somebody who supervises this action does not agree to it",
    "Do not send the action again before you know why.",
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
_STOPPED = _Kind(
    403,
    "POLICY_VIOLATION",
    "The operator has stopped this action",
    "Ask the operator when it can be done again, and send it with a new request ID then.",
)
_TOO_LARGE = _Kind(
    403,
    "POLICY_VIOLATION",
    "This action is larger than it may be now",
    "Send less, with a new request ID. The zone's declaration has the largest sizes, and "
    "the operator can have set smaller ones.",
)
# KTP's software profile has KINETIC_CAPACITY_EXCEEDED for it.
_BUSY = _Kind(
    403,
    "POLICY_VIOLATION",
    "The system cannot take an action of this risk now",
    "Request an action with less risk, or send this one later with a new request ID.",
)
_COUNTED = _Kind(
    403,
    "POLICY_VIOLATION",
    "This request ID counted before",
    "Ask for its result. If the action was not done, send it with a new request ID.",
)
_NOT_NEXT = _Kind(
    403,
    "POLICY_VIOLATION",
    "This is not the next part of this report",
    "Send its parts one after the other. If an answer got lost, ask for the result of "
    "that request first.",
)
_OVER = _Kind(
    403,
    "POLICY_VIOLATION",
    "This report takes no more parts",
    "Ask for the results of its parts. If they are not there, too much time has passed "
    "or something has changed, and the report has to begin again with a new name.",
)
_UNFINISHED = _Kind(
    403,
    "POLICY_VIOLATION",
    "Too many reports of this agent are not finished",
    "Finish one of them, or wait until the time of one is over. Then send this again.",
)
_NO_ORACLE = _Kind(
    503,
    "ORACLE_UNAVAILABLE",
    "The zone's Oracle gives no current answer",
    "Send the action again later, with a new request ID.",
)
_KINDS = {
    "ORACLE_UNAVAILABLE": _NO_ORACLE,
    "FACTS_TOO_OLD": _NO_ORACLE,
    "ORACLE_SET_BACK": _NO_ORACLE,
    "RB_GATE": _SOVEREIGNTY,
    "SOVEREIGNTY_CONSTRAINT": _SOVEREIGNTY,
    "SOVEREIGNTY_UNDETERMINED": _SOVEREIGNTY,
    "TRUST_INSUFFICIENT": _TRUST,
    "SOFTWARE_TIER_RESTRICTED": _TIER,
    "SOFTWARE_HIBERNATING": _HIBERNATION,
    "SOFTWARE_SUPERVISION_RAISED": _SUPERVISION,
    "SUPERVISION_POLICY_REQUIRED": _UNSUPERVISED,
    "SUPERVISION_UNAVAILABLE": _UNSUPERVISED,
    "SUPERVISION_REFUSED": _DISAGREED,
    "NATIVE_EVALUATION_RESTRICTED": _TRUST,
    "REPAIR_UNRECONCILED": _BREACH,
    "REPAIR_UNAVAILABLE": _UNAVAILABLE,
    "AMBIENT_UNAVAILABLE": _UNAVAILABLE,
    "AMBIENT_INPUT_UNAVAILABLE": _UNAVAILABLE,
    "BOUNDARY_UNAVAILABLE": _UNAVAILABLE,
    "BYPASS_OPEN": _UNAVAILABLE,
    "RB_COLLISION": _COUNTED,
    "RB_REPLAY": _COUNTED,
    "REPORT_EXISTS": _COUNTED,
    "PART_UNEXPECTED": _NOT_NEXT,
    "REPORTS_UNFINISHED": _UNFINISHED,
    "REPORT_FINISHED": _OVER,
    "REPORT_DROPPED": _OVER,
    "EVALUATION_ERROR": _UNAVAILABLE,
    "RECORD_UNSIGNED": _UNAVAILABLE,
    "RB_REPLAY_STATE": _UNAVAILABLE,
    "READINESS_UNAVAILABLE": _UNAVAILABLE,
    "SOFTWARE_SOURCE_UNAVAILABLE": _UNAVAILABLE,
    "SOFTWARE_OBSERVATION_UNAVAILABLE": _UNAVAILABLE,
    "SOFTWARE_CONTROL_LATENCY": _UNAVAILABLE,
    "SOFTWARE_CONTROL_LATENCY_UNAVAILABLE": _UNAVAILABLE,
    "SOFTWARE_DECISION_MISSING": _UNAVAILABLE,
    "SOFTWARE_SIGNATURE_INVALID": _UNAVAILABLE,
    "SOFTWARE_CURRENT_BINDING_INVALID": _UNAVAILABLE,
    "SOFTWARE_RESTRICTED": _ALONE,
    "KINETIC_CAPACITY_EXCEEDED": _BUSY,
    "STOPPED_BY_OPERATOR": _STOPPED,
    "CONSTRAINTS_EXCEEDED": _TOO_LARGE,
    "HIBERNATION_UNAVAILABLE": _UNAVAILABLE,
}


def _current_trust(account, kind):
    """Return the score that bounded this decision, or None if nobody knows it.

    A proof holds the score at issuance. It can lower the live score, but it cannot
    replace one that was not measured. Only a sovereignty stop comes before any
    measurement, so its reply shows the score in the proof that was presented.
    """
    live = account.live_e_trust
    presented = None if kind.status == 401 else account.e_trust
    if live is None:
        return presented if kind is _SOVEREIGNTY else None
    return live if presented is None else min(live, presented)


def _asked_for(request_bytes):
    """Return the request ID and the action that the caller sent, if readable."""
    try:
        request = json.loads(request_bytes)
    except (ValueError, RecursionError):
        request = None
    if type(request) is not dict:
        return None, None
    return known(request.get("request_id")), known(request.get("operation"))


def refusal_reply(decision, request_bytes, *, asked=None):
    """Return the status, headers and body for an action that was refused.

    ``asked`` says who has to agree to it, until when, and to which request ID.

    ``request_bytes`` is what the caller sent. The caller gets an answer to that,
    even if it is a substitute for the action that the record names.

    The body never holds the internal reason, which is evidence for the record.
    """
    account = decision.account
    if not decision.association.compact_proof:
        kind = _MISSING_PROOF
    elif decision.proof_is_invalid:
        kind = _INVALID_PROOF
    elif asked is not None:
        kind = _ASKED
    else:
        kind = _KINDS.get(decision.reason, _POLICY)
    trust = _current_trust(account, kind)
    if trust is None or account.hibernating is None:
        tier = None
    elif account.hibernating:
        # The score can be higher than that while the agent recovers.
        tier = "hibernation"
    else:
        tier = classify_trust_tier(Decimal(str(trust)))
    velocity = None if trust is None else decision.trust_velocity
    request_id, action = _asked_for(request_bytes)
    details = {
        "action": action,
        "tier": tier,
        "soul_clear": account.soul_clear,
        "remediation": kind.remediation,
    }
    if asked is not None:
        details["supervision"] = asked
    # KTP hand-back, section 4.4: numbers may be withheld where it is declared.
    if not account.hand_back:
        details |= {
            # Nobody classified the risk of a request that differs in any way.
            "action_risk": (
                account.action_risk
                if request_bytes == account.classified_request
                else None
            ),
            "e_trust": trust,
            # Null means that no two scores show it.
            "de_dt": None if velocity is None else wire_number(velocity),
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
    return kind.status, headers, canonical_json(body)
