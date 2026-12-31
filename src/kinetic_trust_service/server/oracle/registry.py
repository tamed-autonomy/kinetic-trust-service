"""The Oracle's keys and proofs in the forms in which Library asks for them."""

from ..common.proof_check import DECISION, PROOF, proof_check

__all__ = ["Registry"]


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

    def verifier(self, agent, *, revoked, roots):
        """Return Library's check of this agent's proofs, as this Oracle signs them.

        ``revoked`` tells whether the proof with a given name is revoked, and ``roots``
        returns the attestations behind the agent.
        """

        def signs():
            current = self._keys.current(PROOF)
            return None if current is None else current.kid

        return proof_check(
            self._rules,
            agent,
            keys=self.proof_keys,
            revoked=revoked,
            roots=roots,
            signs=signs,
        )
