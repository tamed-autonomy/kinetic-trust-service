"""What the verifier of a repair gets: the order, all that was signed, and the keys.

The operator sends it as one file. The verifier can check every signature in it again,
and signs its digest. So the Oracle sees if anybody said something else since.
"""

import re

from kinetic_trust_library.v3.api import KTPError

from ..common.forms import DeclarationRefused, check_object, check_text
from ..common.jws import check_over
from ..common.rules import digest
from .statements import (
    RELATIONS,
    STATEMENT,
    check_order,
    check_statement,
    parties_of,
)

__all__ = [
    "LARGEST_REVIEW",
    "LARGEST_STATEMENT",
    "check_review",
    "make_review",
    "silent_in",
    "verification",
]

REVIEW = "ktp-repair-review-v1"
# In bytes. There can be 100 people, and each can write 1,000 characters.
LARGEST_REVIEW = 2**22
# The verifier signs all of the names.
LARGEST_STATEMENT = 2**18

_ENTRY = ("signed", "key", "entered_for_this_breach")
_KEY = {"alg": "EdDSA", "crv": "Ed25519", "kty": "OKP"}
_VALUE = re.compile("[A-Za-z0-9_-]{43}")
# First what the one who answers for the agent said, then everybody else.
_FIRST = ("seek", "acknowledge")


def _place(signed):
    kind = signed["kind"]
    return (_FIRST.index(kind) if kind in _FIRST else len(_FIRST), signed["person"])


def make_review(order, entries):
    """Return the review of ``entries``: each is a statement, the key that signed it,
    and whether the operator entered that key for this breach only."""
    return {
        "review_version": REVIEW,
        "order": order,
        "statements": [
            dict(zip(_ENTRY, entry, strict=True))
            for entry in sorted(entries, key=lambda entry: _place(entry[0]))
        ],
    }


def _check_entry(entry, order):
    check_object(entry, "a statement", *_ENTRY)
    signed, key = entry["signed"], entry["key"]
    if type(signed) is not dict:
        raise DeclarationRefused("signed: needs an object")
    if type(entry["entered_for_this_breach"]) is not bool:
        raise DeclarationRefused("entered_for_this_breach: can be true or false")
    check_statement(signed, order)
    if signed["kind"] == "verify":
        raise DeclarationRefused("kind: verify is not for a review")
    check_object(key, "key", *_KEY, "x")
    check_text(key["x"], _VALUE, "key.x")
    if any(key[name] != value for name, value in _KEY.items()):
        raise DeclarationRefused("key: is one for EdDSA with Ed25519")
    try:
        right = check_over(signed, key, kid=signed["key_id"], kind=STATEMENT)
    except KTPError as error:
        raise DeclarationRefused(f"key: {error}") from None
    if not right:
        raise DeclarationRefused(
            f"signature: this is none of {signed['person']} with the key beside it"
        )


def check_review(review):
    """Refuse a review that is not complete, or in which a signature is wrong."""
    check_object(review, "the review", "review_version", "order", "statements")
    if review["review_version"] != REVIEW:
        raise DeclarationRefused("review_version: this is another one")
    order, entries = review["order"], review["statements"]
    check_order(order)
    if type(entries) is not list:
        raise DeclarationRefused("statements: needs a list")
    for entry in entries:
        _check_entry(entry, order)
    places = [_place(entry["signed"]) for entry in entries]
    if len(set(places)) != len(places):
        raise DeclarationRefused("statements: somebody said the same thing twice")
    kinds = {entry["signed"]["kind"] for entry in entries}
    for kind, text in (
        ("seek", "nobody has asked for this repair"),
        ("acknowledge", "nobody has acknowledged this breach"),
    ):
        if kind not in kinds:
            raise DeclarationRefused(text)


def silent_in(review):
    """Return the affected parties who did not say which harm remains."""
    said = {
        entry["signed"]["person"]
        for entry in review["statements"]
        if entry["signed"]["kind"] == "harm"
    }
    return [person for person in review["order"]["affected"] if person not in said]


def verification(review, *, route_followed):
    """Return what the statement of the verifier says besides what all of them say."""
    return {
        "review_digest": digest(review),
        "independent_of": parties_of(review["order"]),
        "has_none_of": list(RELATIONS),
        "route_followed": route_followed,
    }
