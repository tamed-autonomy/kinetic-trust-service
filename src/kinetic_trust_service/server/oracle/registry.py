"""The Oracle's keys and proofs in the forms in which Library asks for them."""

import rfc8785
from kinetic_trust_library import wire_number
from kinetic_trust_library.v3.api import (
    AuthenticatedProofKeys,
    AuthenticatedProofStatus,
)

from ..common.rules import ALGORITHM
from ..common.sources import proof_verifier

__all__ = ["DECISION", "PROOF", "SIGNED_WITH", "Registry"]

PROOF = "trust-proof"
DECISION = "readiness-decision"
SIGNED_WITH = "ES256"


class Registry:
    """``keys`` are those of the Oracle."""

    def __init__(self, rules, keys):
        self._rules = rules
        self._keys = keys

    def _entries(self, purpose, members):
        return {
            kid: {
                "kid": kid,
                **key.jwk,
                **members,
                "revoked": key.revoked,
                "not_before": key.not_before,
                "not_after": key.not_after,
            }
            for kid, key in self._keys.listed(purpose).items()
        }

    def proof_keys(self):
        return self._entries(
            PROOF,
            {
                "issuer": self._rules.issuer,
                "zone": self._rules.zone,
                "role": "trust-proof-oracle",
            },
        )

    def decision_keys(self):
        return self._entries(
            DECISION,
            {
                "subject": self._keys.owner,
                "zone_id": self._rules.zone,
                "purpose": "ktp-readiness-decision-v1",
            },
        )

    def verifier(self, agent, *, revoked):
        """Return Library's check of this agent's proofs, as this Oracle signs them.

        ``revoked`` tells whether the proof with a given name is revoked.
        """
        rules = self._rules

        def keys(*, issuer, zone, evaluated_at):
            current = self._keys.current(PROOF)
            return AuthenticatedProofKeys(
                issuer,
                zone,
                evaluated_at,
                rfc8785.dumps(self.proof_keys()),
                None if current is None else current.kid,
            )

        def status(*, issuer, zone, jti, evaluated_at):
            return AuthenticatedProofStatus(
                issuer, zone, jti, evaluated_at, revoked(jti)
            )

        return proof_verifier(
            zone=rules.zone,
            issuer=rules.issuer,
            audience=rules.audience,
            agent=agent,
            algorithm=ALGORITHM,
            signed_with=SIGNED_WITH,
            ceilings={"zone_mass": wire_number(rules.policy.mass.ceiling)},
            keys=keys,
            status=status,
        )
