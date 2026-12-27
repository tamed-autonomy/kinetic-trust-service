"""Refusals that the local deployment makes after or outside Library's checks."""

import logging
from dataclasses import dataclass
from pathlib import Path
from traceback import extract_tb

__all__ = ["VALID", "Refusal", "refuse", "refuse_error"]

VALID = "NATIVE_PREREQUISITES_VALID"

_LOG = logging.getLogger("kinetic_trust_service.v3")
_EVIDENCE = (
    "association",
    "expires_at",
    "checks_not_installed",
    "canonical_geometry_bytes",
    "tightened_constraints_bytes",
    "readiness",
)


@dataclass(frozen=True)
class _Presented:
    """What the receiver was given, when evaluation did not say what it verified."""

    compact_proof: str
    canonical_request_bytes: bytes | None = None
    carrier_binding: object = None
    proof_reason: str | None = None


@dataclass(frozen=True)
class Refusal:
    """A final refusal with the same evidence that an evaluation result carries."""

    reason: str
    association: object
    expires_at: int | None = None
    checks_not_installed: tuple[str, ...] | None = None
    canonical_geometry_bytes: bytes | None = None
    tightened_constraints_bytes: bytes | None = None
    readiness: object = None
    supervision: str = "silent_veto"


def refuse(result, reason):
    """Refuse an evaluated action, keeping the evidence that was evaluated."""
    return Refusal(reason, **{name: getattr(result, name) for name in _EVIDENCE})


def refuse_error(invocation, error):
    """Refuse an action whose evaluation failed, and log where it failed.

    The message stays out of the log because it can quote private evidence.
    """
    trace = " > ".join(
        f"{Path(frame.filename).name}:{frame.lineno} {frame.name}"
        for frame in extract_tb(error.__traceback__)
    )
    _LOG.error("evaluation failed: %s at %s", type(error).__name__, trace)
    return Refusal("EVALUATION_ERROR", _Presented(invocation.compact_proof))
