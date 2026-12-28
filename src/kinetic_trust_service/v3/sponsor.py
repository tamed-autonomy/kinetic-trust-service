"""What the agent owes as a sponsor, modeled for the offline deployment.

Library asks this of every agent that is old enough to sponsor another. A product
answers from an authenticated registry of all bonds, in every zone.
"""

import rfc8785
from kinetic_trust_library import (
    AuthenticatedSponsorObligations,
    InstalledSponsorObligationsVerifier,
    digest_demand_operation,
)

__all__ = ["ObligationsUnknown", "install_sponsor_obligations"]

# An answer must outlast any proof that relies on it.
_VALID_SECONDS = 10
_POLICY = dict(
    id="urn:ktp:example:sponsor-obligations",
    version=1,
    zone="zone:alpha",
    formula="severity-liable-amount-rate-v1",
)


class ObligationsUnknown(Exception):
    """The registry gave no answer."""


def install_sponsor_obligations(deployment, operation, algorithm, digest, obligations):
    """Return the policy over ``obligations``, a tuple of every bond it answers for."""

    class Registry:
        def resolve(self, *, evaluated_at, **scope):
            if type(obligations) is not tuple:
                raise ObligationsUnknown("the registry does not say what is owed")
            state = dict(
                deployment_digest=digest(deployment),
                profile_digest=digest(_POLICY),
                operation_digest=digest_demand_operation(
                    operation, algorithm=algorithm
                ),
                sponsor=operation["actor"],
                checked_at=evaluated_at,
                expires_at=evaluated_at + _VALID_SECONDS,
                obligations=list(obligations),
            )
            return AuthenticatedSponsorObligations(
                rfc8785.dumps(state), b"modeled-current-bond-registry"
            )

    return InstalledSponsorObligationsVerifier(
        rfc8785.dumps(deployment), rfc8785.dumps(_POLICY), Registry(), algorithm
    )
