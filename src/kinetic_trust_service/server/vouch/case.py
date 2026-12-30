"""What the judge of a zone gets: an attestation, all that was said, and the keys.

The operator sends it as one file. So the judge can check every signature in it.
"""

from ..common.attestations import (
    ATTESTATION,
    FOR_CAUSE,
    STATEMENT,
    answered_in,
    check_attestation,
    check_statement,
)
from ..common.forms import DeclarationRefused, check_object
from ..common.key_beside import check_with
from ..common.rules import digest

__all__ = ["CASE", "check_case", "make_case", "open_claim"]

CASE = "ktp-attestation-case-v1"


def make_case(attestation, statements, key_of):
    """``key_of(signed, at)`` returns the public key that signed something."""
    keys = {attestation["key_id"]: key_of(attestation, attestation["start_time"])}
    for signed in statements:
        keys[signed["key_id"]] = key_of(signed, signed["signed_at"])
    return {
        "case_version": CASE,
        "attestation": attestation,
        "statements": statements,
        "keys": keys,
    }


def open_claim(statements):
    """Return the withdrawal for a cause that nobody has judged yet, or None."""
    judged = {signed.get("claim_digest") for signed in statements}
    for signed in statements:
        if signed["kind"] == FOR_CAUSE and digest(signed) not in judged:
            return signed
    return None


def _check_key(case, signed, kind):
    kid = signed["key_id"]
    if kid not in case["keys"]:
        raise DeclarationRefused(f"there is no key {kid} in it")
    check_with(signed, case["keys"][kid], kind=kind)


def _check(case):
    members = "case_version", "attestation", "statements", "keys"
    check_object(case, "the file", *members)
    if case["case_version"] != CASE:
        raise DeclarationRefused("case_version: this is another one")
    attestation, statements = case["attestation"], case["statements"]
    if type(attestation) is not dict or type(case["keys"]) is not dict:
        raise DeclarationRefused("attestation and keys: need an object")
    if type(statements) is not list or any(type(one) is not dict for one in statements):
        raise DeclarationRefused("statements: needs a list of objects")
    check_attestation(attestation)
    _check_key(case, attestation, ATTESTATION)
    claims = {}
    for signed in statements:
        check_statement(signed, attestation, answered_in(claims, signed))
        _check_key(case, signed, STATEMENT)
        claims[digest(signed)] = signed


def check_case(case):
    """Refuse a file that is not complete, or in which a signature is wrong."""
    try:
        _check(case)
    except DeclarationRefused as error:
        raise DeclarationRefused(
            f"this is no case about an attestation: {error}"
        ) from None
