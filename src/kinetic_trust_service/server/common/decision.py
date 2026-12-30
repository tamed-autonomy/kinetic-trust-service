"""The local deployment's decision on one action, from Library's or its own checks."""

import logging
from dataclasses import dataclass, replace
from decimal import Decimal
from pathlib import Path
from traceback import extract_tb

from .account import Account

__all__ = ["VALID", "Decision", "decide", "decide_error", "refuse_early"]

VALID = "NATIVE_PREREQUISITES_VALID"

_LOG = logging.getLogger("kinetic_trust_service.v3")
_RESULT = (
    "reason",
    "supervision",
    "association",
    "checked_at",
    "expires_at",
    "checks_not_installed",
    "settings_missing",
    "trust_velocity",
    "canonical_geometry_bytes",
    "tightened_constraints_bytes",
    "live_reading_bytes",
    "readiness",
    "supervision_evidence",
)


@dataclass(frozen=True)
class _Presented:
    """What the receiver was given, when evaluation did not say what it verified."""

    compact_proof: str
    canonical_request_bytes: bytes | None = None
    carrier_binding: object = None
    proof_reason: str | None = None


@dataclass(frozen=True)
class Decision:
    """An evaluation result with an account of the action that it judged.

    Only Library can create its own results, so a refusal made after or outside
    Library's checks also needs this type.
    """

    reason: str
    supervision: str
    association: object
    account: Account
    checked_at: int | None = None
    expires_at: int | None = None
    checks_not_installed: tuple[str, ...] | None = None
    settings_missing: tuple[str, ...] | None = None
    # dE/dt in points per second, if two scores show it.
    trust_velocity: Decimal | None = None
    canonical_geometry_bytes: bytes | None = None
    tightened_constraints_bytes: bytes | None = None
    live_reading_bytes: bytes | None = None
    readiness: object = None
    # What Library made of the statements of supervisors, and the level that it asked
    # for. The latter stays if the action is refused.
    supervision_evidence: object = None
    level: str | None = None
    # The proof that was presented fails its own checks, whatever else is wrong.
    proof_is_invalid: bool = False

    def refuse(self, reason, *, proof_is_invalid=False):
        """Refuse the action, keeping the evidence that was evaluated."""
        return replace(
            self,
            reason=reason,
            supervision="silent_veto",
            proof_is_invalid=self.proof_is_invalid or proof_is_invalid,
        )


def decide(result, account, *, proof_is_invalid):
    decision = Decision(
        account=account,
        proof_is_invalid=proof_is_invalid,
        level=result.supervision,
        **{name: getattr(result, name) for name in _RESULT},
    )
    if decision.reason == VALID:
        return decision
    # Library can name the supervision that a refused action still needs. Its
    # geometry keeps that. Here every refusal has the same level.
    return decision.refuse(decision.reason)


def refuse_early(account, proof, reason, *, proof_reason=None, proof_is_invalid=False):
    """Refuse an action that Library did not evaluate."""
    return Decision(
        reason,
        "silent_veto",
        _Presented(proof, proof_reason=proof_reason),
        account,
        proof_is_invalid=proof_is_invalid,
    )


def decide_error(proof, error, reason, account):
    """Refuse an action that an error stopped, and log where that happened.

    The message stays out of the log because it can quote private evidence.
    """
    trace = " > ".join(
        f"{Path(frame.filename).name}:{frame.lineno} {frame.name}"
        for frame in extract_tb(error.__traceback__)
    )
    _LOG.error("%s: %s at %s", reason, type(error).__name__, trace)
    return refuse_early(account, proof, reason)
