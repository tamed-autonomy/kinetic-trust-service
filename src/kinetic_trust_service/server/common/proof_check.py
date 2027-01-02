"""Library's check of the proofs that this zone's Oracle signs.

The Oracle checks each proof that it signs, and the enforcement point each one that it
gets. Both ask in the same way.
"""

from kinetic_trust_library import wire_number
from kinetic_trust_library.v3.api import (
    AuthenticatedProofKeys,
    AuthenticatedProofStatus,
)
from kinetic_trust_library.v3.canonical_json import canonical_json

from .rules import ALGORITHM
from .sources import proof_verifier

__all__ = [
    "DECISION",
    "EXECUTION",
    "FULLY_VERIFIED",
    "PROOF",
    "SIGNED_WITH",
    "proof_check",
]

# What the Oracle signs, each with keys of its own.
PROOF = "trust-proof"
DECISION = "readiness-decision"
EXECUTION = "execution-decision"
SIGNED_WITH = "ES256"

# Library's last stage of proof verification. A proof that reaches it passed every
# check: signature, issuer, audience, time, schema and root. After that, only the
# Soul gate that it carries can still refuse the action.
FULLY_VERIFIED = 8


def proof_check(rules, agent, *, keys, revoked, roots, signs=lambda: None):
    """Return the check for the proofs of one agent.

    ``keys`` returns the Oracle's keys for proofs by name, as they are now, and
    ``signs`` the name of the one that signs. ``revoked`` tells whether the proof
    with a given name is revoked. ``roots`` returns the attestations behind the agent.
    """

    def current_keys(*, issuer, zone, evaluated_at):
        return AuthenticatedProofKeys(
            issuer, zone, evaluated_at, canonical_json(keys()), signs()
        )

    def status(*, issuer, zone, jti, evaluated_at):
        return AuthenticatedProofStatus(issuer, zone, jti, evaluated_at, revoked(jti))

    return proof_verifier(
        zone=rules.zone,
        issuer=rules.issuer,
        audience=rules.audience,
        agent=agent,
        algorithm=ALGORITHM,
        signed_with=SIGNED_WITH,
        ceilings={"zone_mass": wire_number(rules.policy.mass.ceiling)},
        keys=current_keys,
        status=status,
        roots=roots,
    )
