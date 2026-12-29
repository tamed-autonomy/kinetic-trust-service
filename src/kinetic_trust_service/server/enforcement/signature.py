"""The enforcement point's signature over what a decision rests on.

KTP requires it for a decision record that crosses a trust boundary. The Flight
Recorder is such a boundary: another program keeps the record, and other people read
it. The signature shows who evaluated what. It permits nothing.
"""

import rfc8785
from kinetic_trust_library.v3.api import (
    InstalledGeometryCarrierIssuer,
    InstalledGeometryCarrierVerifier,
)

from ..common.documents import read_object
from ..common.proof_check import SIGNED_WITH

__all__ = ["GEOMETRY", "KeyInside", "geometry_keys", "sign_geometry"]

GEOMETRY = "decision-geometry"


def geometry_keys(keys, evaluator):
    """Return ``keys`` by name in the form in which Library asks for them.

    ``evaluator`` is the name of the enforcement point in every decision record. It
    is the audience too, because it evaluates only what is asked of itself.
    """
    return {
        key.kid: {
            **key.jwk,
            "kid": key.kid,
            "curve": key.jwk["crv"],
            "issuer": evaluator,
            "audience": evaluator,
            "role": "decision-geometry-evaluator",
            "not_before": key.not_before,
            "not_after": key.not_after,
            "revoked": key.revoked,
        }
        for key in keys
    }


class KeyInside:
    """The key that signs, as the transaction ``db`` has it.

    A key can be revoked just before the transaction began. This program may not have
    noticed that yet, but what comes after it must not have the signature.
    """

    def __init__(self, keys, db):
        self._keys = keys
        self._db = db
        self.key = keys.current(GEOMETRY)

    def sign(self, signing_input, **more):
        self._keys.check_inside(self._db, self.key.kid)
        return self._keys.signer(GEOMETRY).sign(signing_input, **more)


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
        rfc8785.dumps(geometry_keys([key], body["evaluator"])),
        rfc8785.dumps(context),
        verifier,
        (SIGNED_WITH,),
    )
    issuer = InstalledGeometryCarrierIssuer(
        _Known(raw), signer, carrier_verifier, SIGNED_WITH, key.kid
    )
    return issuer.issue(now=now, clock_healthy=clock_healthy).compact
