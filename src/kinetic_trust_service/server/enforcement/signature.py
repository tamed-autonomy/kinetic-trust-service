"""The enforcement point's signature over what a decision rests on.

KTP requires it for a decision record that crosses a trust boundary. The Flight
Recorder is such a boundary: another program keeps the record, and other people read
it. The signature shows who evaluated what. It permits nothing.
"""

from kinetic_trust_library.v3.api import (
    InstalledGeometryCarrierIssuer,
    InstalledGeometryCarrierVerifier,
)
from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.documents import read_object
from ..common.geometry import geometry_keys
from ..common.proof_check import SIGNED_WITH

__all__ = ["sign_geometry"]


class _Known:
    def __init__(self, raw):
        self._raw = raw

    def produce(self, *, evaluated_at):
        return self._raw


def sign_geometry(raw, signer, *, verifier, proof, request, ends, now, clock_healthy):
    """Return the decision record ``raw`` as a compact JWS, or raise.

    ``ends`` are the times at which something ends that the decision rests on.
    """
    body, key = read_object(raw), signer.key
    context = {
        "identity": {
            name: body[name] for name in ("evaluator", "audience", "evaluated_at")
        },
        "proof": proof,
        "request": read_object(request),
        # The profile holds as long as the declaration, which no program outlives.
        "profile_expires_at": min(ends),
        "supporting_expiries": ends,
    }
    carrier_verifier = InstalledGeometryCarrierVerifier(
        canonical_json(
            geometry_keys([key], evaluator=body["evaluator"], audience=body["audience"])
        ),
        canonical_json(context),
        verifier,
        (SIGNED_WITH,),
    )
    issuer = InstalledGeometryCarrierIssuer(
        _Known(raw), signer, carrier_verifier, SIGNED_WITH, key.kid
    )
    return issuer.issue(now=now, clock_healthy=clock_healthy).compact
