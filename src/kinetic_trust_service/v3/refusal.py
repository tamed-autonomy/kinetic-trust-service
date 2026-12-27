"""Refusals that the local deployment makes after or outside Library's checks."""

from dataclasses import dataclass

__all__ = ["Refusal", "refuse"]

_EVIDENCE = (
    "association",
    "expires_at",
    "checks_not_installed",
    "canonical_geometry_bytes",
    "tightened_constraints_bytes",
    "readiness",
)


@dataclass(frozen=True)
class Refusal:
    """A final refusal with the same evidence that an evaluation result carries."""

    reason: str
    association: object
    expires_at: int | None
    checks_not_installed: tuple[str, ...]
    canonical_geometry_bytes: bytes | None
    tightened_constraints_bytes: bytes | None
    readiness: object
    supervision: str = "silent_veto"


def refuse(result, reason):
    """Refuse an evaluated action, keeping the evidence that was evaluated."""
    return Refusal(reason, **{name: getattr(result, name) for name in _EVIDENCE})
