"""What an assessor does with an order: sign the result of a readiness test.

This runs where the assessor works, with a key that no program of the zone has.
"""

from functools import partial

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..common.forms import (
    WORDS,
    DeclarationRefused,
    check_number,
    check_object,
    check_text,
)
from ..common.jws import sign_over
from ..common.keys import sign_es256
from ..common.rules import digests_of

__all__ = [
    "ATTESTATION",
    "AssessmentRefused",
    "check_order",
    "seal_attestation",
    "sign_order",
]

ATTESTATION = "ktp-readiness-attestation-v1"
# What an order says to the assessor. The rest is part of what the assessor signs.
INSTRUCTIONS = ("tested", "required_checks", "max_age_seconds", "assessor_keys")
_ORDER = (
    "attestation_version",
    "attestation_id",
    "subject",
    "deployment_profile_digest",
    "readiness_profile_digest",
    "readiness_epoch",
    "operation_id",
    "scope",
    "challenge",
    "assessment_spec_digest",
    "assessor_id",
    *INSTRUCTIONS,
)
_TESTED = (
    *("software", "method", "path", "irreversibility"),
    *("parameters", "parameter_range", "parts"),
)
_DIGESTS = ("environment_digest", "parameters_digest")
_LAST_SECOND = 2**53 - 1


class AssessmentRefused(Exception):
    """This test is not complete, so there is nothing to sign."""


def seal_attestation(body, *, key, kid):
    """Return the body with a signature over all of it."""
    edwards = isinstance(key, Ed25519PrivateKey)
    return sign_over(
        body,
        algorithm="EdDSA" if edwards else "ES256",
        kid=kid,
        kind=ATTESTATION,
        sign=key.sign if edwards else partial(sign_es256, key),
    )


def _check_members(order):
    check_object(order, "the file", *_ORDER)
    if order["attestation_version"] != ATTESTATION:
        raise DeclarationRefused("attestation_version: this is another one")
    scope, tested = order["scope"], order["tested"]
    check_object(scope, "scope", "zone_id", "resource_id", *_DIGESTS)
    check_object(tested, "tested", *_TESTED)
    # The signature covers only digests, so the assessor has to know what they mean.
    if {name: scope[name] for name in _DIGESTS} != digests_of(tested, "tested"):
        raise DeclarationRefused("scope: it is not about what stands in tested")
    if type(order["subject"]) is not dict:
        raise DeclarationRefused("subject: needs an object")
    challenge, required = order["challenge"], order["required_checks"]
    check_object(challenge, "challenge", "challenge_id", "nonce", "issued_at")
    check_number(challenge["issued_at"], _LAST_SECOND, "challenge.issued_at")
    check_number(order["max_age_seconds"], _LAST_SECOND, "max_age_seconds")
    if type(required) is not list or not required:
        raise DeclarationRefused("required_checks: needs a list")
    for name in required:
        check_text(name, WORDS, "required_checks")
    if type(order["assessor_keys"]) is not dict:
        raise DeclarationRefused("assessor_keys: needs an object")
    for name, end in order["assessor_keys"].items():
        check_number(end, _LAST_SECOND, f"assessor_keys.{name}")


def check_order(order):
    """Refuse anything that has not the form of an order."""
    try:
        _check_members(order)
    except DeclarationRefused as error:
        raise AssessmentRefused(f"this is no order of a test: {error}") from None


def sign_order(order, checks, *, key, kid, now):
    """Return the signed result of a test that was passed.

    ``checks`` holds for each required check the second in which it was done, and the
    digest of what shows that. A test that was not passed is not signed at all.
    """
    check_order(order)
    if kid not in order["assessor_keys"]:
        raise AssessmentRefused(
            f"the zone has no key {kid} of {order['assessor_id']} that counts"
        )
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
        # Library takes no test that outlives the key of its assessor.
        expires_at=min(oldest + order["max_age_seconds"], order["assessor_keys"][kid]),
        outcome="passed",
    )
    return seal_attestation(body, key=key, kid=kid)
