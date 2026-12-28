"""What an assessor does with an order: sign the result of a readiness test.

This runs where the assessor works, with a key that no program of the zone has.
"""

import base64

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..common.keys import sign_es256

__all__ = ["ATTESTATION", "AssessmentRefused", "seal_attestation", "sign_order"]

ATTESTATION = "ktp-readiness-attestation-v1"
# What an order says to the assessor. The rest is part of what the assessor signs.
INSTRUCTIONS = ("required_checks", "max_age_seconds")


class AssessmentRefused(Exception):
    """This test is not complete, so there is nothing to sign."""


def _segment(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def seal_attestation(body, *, key, kid):
    """Return the body with a signature over all of it."""
    edwards = isinstance(key, Ed25519PrivateKey)
    head = {"alg": "EdDSA" if edwards else "ES256", "kid": kid, "typ": ATTESTATION}
    message = f"{_segment(rfc8785.dumps(head))}.{_segment(rfc8785.dumps(body))}"
    raw = message.encode("ascii")
    signature = key.sign(raw) if edwards else sign_es256(key, raw)
    return {**body, "signature": f"{message}.{_segment(signature)}"}


def sign_order(order, checks, *, key, kid, now):
    """Return the signed result of a test that was passed.

    ``checks`` holds for each required check the second in which it was done, and the
    digest of what shows that. A test that was not passed is not signed at all.
    """
    if order.get("attestation_version") != ATTESTATION or "outcome" in order:
        raise AssessmentRefused("this is no order of a test")
    required, ordered_at = order["required_checks"], order["challenge"]["issued_at"]
    for name in required:
        if name not in checks:
            raise AssessmentRefused(f"the check {name} is missing")
    for name in sorted(set(checks) - set(required)):
        raise AssessmentRefused(f"the check {name} is unknown")
    for name, (observed_at, _) in checks.items():
        if observed_at < ordered_at:
            raise AssessmentRefused(f"the check {name} was done before the order")
        if observed_at > now:
            raise AssessmentRefused(f"the check {name} is in the future")
    oldest = min(observed_at for observed_at, _ in checks.values())
    body = {name: order[name] for name in order if name not in INSTRUCTIONS}
    body.update(
        checks=[
            {
                "check_id": name,
                "observed_at": checks[name][0],
                "evidence_digest": checks[name][1],
            }
            for name in required
        ],
        assessed_at=now,
        issued_at=now,
        expires_at=oldest + order["max_age_seconds"],
        outcome="passed",
    )
    return seal_attestation(body, key=key, kid=kid)
