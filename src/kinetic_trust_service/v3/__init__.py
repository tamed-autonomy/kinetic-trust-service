"""Synchronous composition for native KTP v3 software evaluation."""

from dataclasses import dataclass

from kinetic_trust_library.v3.api import (
    InstalledExistingAssociationVerifier,
    InstalledNativeEvaluationVerifier,
    NativeEvaluationResult,
)


@dataclass(frozen=True, slots=True)
class Invocation:
    """Artifacts and trusted invocation evidence supplied by the product."""

    request_bytes: bytes
    association_bytes: bytes
    compact_proof: str
    decision_bytes: bytes
    attestation_bytes: bytes
    invocation_evidence: bytes
    geometry_body_bytes: bytes | None = None
    adjudication_token: bytes | None = None
    adjudication_tokens: tuple[tuple[str, bytes], ...] = ()
    # A person's eligibility, when a person asks for the action.
    human_claims_bytes: bytes | None = None
    # Signed statements of whoever supervises the action, by the supervisor's name.
    supervision_statements: tuple[tuple[str, bytes], ...] = ()
    # The eligibility of each person among them.
    supervision_human_claims: tuple[tuple[str, bytes], ...] = ()


def evaluate_invocation(
    verifier: InstalledNativeEvaluationVerifier,
    invocation: Invocation,
    *,
    now: int,
    clock_healthy: bool,
    minimum_supervision: str = "stable",
) -> NativeEvaluationResult:
    """Evaluate one invocation using the product's installed Library policy.

    ``minimum_supervision`` can raise the level that Library requires, never lower it.
    """
    return verifier.verify(
        invocation.request_bytes,
        invocation.association_bytes,
        invocation.compact_proof,
        decision_bytes=invocation.decision_bytes,
        attestation_bytes=invocation.attestation_bytes,
        invocation_evidence=invocation.invocation_evidence,
        geometry_body_bytes=invocation.geometry_body_bytes,
        adjudication_token=invocation.adjudication_token,
        adjudication_tokens=invocation.adjudication_tokens,
        human_claims_bytes=invocation.human_claims_bytes,
        supervision_statements=invocation.supervision_statements,
        supervision_human_claims=invocation.supervision_human_claims,
        minimum_supervision=minimum_supervision,
        now=now,
        clock_healthy=clock_healthy,
    )


def revalidate_invocation(
    verifier: InstalledNativeEvaluationVerifier,
    previous: NativeEvaluationResult,
    *,
    reservation_verifier: InstalledExistingAssociationVerifier,
    invocation_evidence: bytes,
    now: int,
    clock_healthy: bool,
    decision_bytes: bytes | None = None,
    attestation_bytes: bytes | None = None,
    adjudication_token: bytes | None = None,
    adjudication_tokens: tuple[tuple[str, bytes], ...] = (),
    human_claims_bytes: bytes | None = None,
    supervision_statements: tuple[tuple[str, bytes], ...] | None = None,
    supervision_human_claims: tuple[tuple[str, bytes], ...] | None = None,
    minimum_supervision: str = "stable",
) -> NativeEvaluationResult:
    """Recheck the original reserved invocation under current prerequisites.

    Library checks the earlier supervision statements again, unless new ones are given.
    """
    return verifier.revalidate_existing(
        previous,
        reservation_verifier=reservation_verifier,
        invocation_evidence=invocation_evidence,
        now=now,
        clock_healthy=clock_healthy,
        decision_bytes=decision_bytes,
        attestation_bytes=attestation_bytes,
        adjudication_token=adjudication_token,
        adjudication_tokens=adjudication_tokens,
        human_claims_bytes=human_claims_bytes,
        supervision_statements=supervision_statements,
        supervision_human_claims=supervision_human_claims,
        minimum_supervision=minimum_supervision,
    )


__all__ = ["Invocation", "evaluate_invocation", "revalidate_invocation"]
