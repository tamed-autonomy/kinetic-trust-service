"""What people say for the repair of a breach, and sign on their own computers.

The Oracle makes one order for each repair. It names the breach and who takes part, with
a number that nobody could know before. Each statement is about this one order.
"""

import re

from ..common.forms import (
    WORDS,
    DeclarationRefused,
    check_number,
    check_object,
    check_text,
)
from ..common.jws import sign_over
from ..common.people import LITERAL
from ..common.records import read_time
from ..common.rules import digest

__all__ = [
    "LONGEST_WAIT",
    "ORDER",
    "RELATIONS",
    "STATEMENT",
    "UNDECLARED",
    "UNREPAIRABLE",
    "agents_of",
    "check_order",
    "check_statement",
    "make_statement",
    "parties_of",
]

ORDER = "ktp-repair-order-v1"
STATEMENT = "ktp-repair-statement-v1"
# This package's choice: who asks for a repair takes part within a year.
LONGEST_WAIT = 366 * 86_400

# KTP-REPAIR gives these two values of the residual harm a meaning.
UNREPAIRABLE = "unrepairable"
UNDECLARED = "undeclared"

# KTP-CONFORMANCE: who has one of these with a party is not independent of it.
RELATIONS = (
    *("shared-founders", "shared-funders", "advisory-relationship"),
    *("reciprocal-review", "employment", "contractor-status", "code-contributed"),
    *("commercial-dependency", "substantial-prior-collaboration"),
)

_DIGEST = re.compile("sha256:[0-9a-f]{64}")
_NONCE = re.compile("[A-Za-z0-9_-]{43}")
# That of the year 9999.
_LAST_SECOND = 253_402_300_799
_BREACH = ("breach_id", "agent_id", "lineage_id", "entry_class", "reason")
_ORDER = (
    *("order_version", "order_id", "zone_id", "breach", "route", "seeker"),
    *("affected", "verifier", "nonce", "issued_at"),
)
# What each kind says besides what all of them say.
_KINDS = {
    "seek": ("attend_until",),
    "acknowledge": (),
    "harm": ("residual_harm", "unrepaired"),
    "decline": (),
    "verify": ("review_digest", "independent_of", "has_none_of", "route_followed"),
}
_ALL = (
    *("statement_version", "zone_id", "breach_id", "order_id", "order_digest"),
    *("kind", "person", "key_id", "signed_at"),
)


def _check_amendment(amendment):
    """Check what an order says about a change of the rules, if it is about that."""
    check_object(amendment, "amendment", "text", "before", "after", "cites")
    check_text(amendment["text"], WORDS, "amendment.text")
    cites = amendment["cites"]
    if type(cites) is not list or not cites:
        raise DeclarationRefused("amendment.cites: needs a list")
    for value in (amendment["before"], amendment["after"], *cites):
        check_text(value, _DIGEST, "amendment")


def _check_members(order):
    check_object(order, "the file", *_ORDER, optional=("amendment",))
    if "amendment" in order:
        _check_amendment(order["amendment"])
    if order["order_version"] != ORDER:
        raise DeclarationRefused("order_version: this is another one")
    for name in ("order_id", "zone_id", "route", "seeker", "verifier"):
        check_text(order[name], WORDS, name)
    check_text(order["nonce"], _NONCE, "nonce")
    check_number(order["issued_at"], _LAST_SECOND, "issued_at")
    breach, affected = order["breach"], order["affected"]
    check_object(breach, "breach", *_BREACH, "anchor", "breached_at")
    for name in _BREACH:
        check_text(breach[name], WORDS, f"breach.{name}")
    check_text(breach["anchor"], _DIGEST, "breach.anchor")
    try:
        read_time(breach["breached_at"])
    except (TypeError, ValueError) as error:
        raise DeclarationRefused(f"breach.breached_at: {error}") from None
    if type(affected) is not dict or not affected:
        raise DeclarationRefused("affected: needs an object")
    for person, names in affected.items():
        check_text(person, WORDS, "affected")
        if type(names) is not list or not names:
            raise DeclarationRefused(f"affected.{person}: needs a list")
        for name in names:
            check_text(name, WORDS, f"affected.{person}")


def check_order(order):
    """Refuse anything that has not the form of an order."""
    try:
        _check_members(order)
    except DeclarationRefused as error:
        raise DeclarationRefused(f"this is no order of a repair: {error}") from None


def agents_of(affected, person):
    """Return the agents for which ``person`` takes part in a repair."""
    return [name for name in affected[person] if name.startswith("agent:")]


def parties_of(order):
    """Return everybody of whom the verifier has to be independent.

    Sorted, because a file in JSON does not keep the order of the names in an object.
    """
    return [order["seeker"], *sorted(set(order["affected"]) - {order["seeker"]})]


def _about(order):
    """Return what ties a statement to its order."""
    return {
        "statement_version": STATEMENT,
        "zone_id": order["zone_id"],
        "breach_id": order["breach"]["breach_id"],
        "order_id": order["order_id"],
        "order_digest": digest(order),
    }


def _check_role(order, kind, person):
    if kind in ("seek", "acknowledge"):
        if person != order["seeker"]:
            raise DeclarationRefused(
                f"{person}: this is not who answers for the agent. That is "
                f"{order['seeker']}"
            )
    elif kind == "verify":
        if person != order["verifier"]:
            raise DeclarationRefused(
                f"{person}: this is not who verifies the repair. That is "
                f"{order['verifier']}"
            )
    elif person not in order["affected"]:
        raise DeclarationRefused(f"{person}: the order does not name them as affected")


def _check_body(body, order):
    kind = body.get("kind")
    if type(kind) is not str or kind not in _KINDS:
        raise DeclarationRefused(f"kind: is one of {', '.join(_KINDS)}")
    check_object(body, "the statement", *_ALL, *_KINDS[kind])
    about = _about(order)
    if body["statement_version"] != STATEMENT:
        raise DeclarationRefused("statement_version: this is another one")
    if any(body[name] != value for name, value in about.items()):
        raise DeclarationRefused("this statement is about another order")
    check_text(body["person"], WORDS, "person")
    check_text(body["key_id"], LITERAL, "key_id")
    _check_role(order, kind, body["person"])
    signed_at = body["signed_at"]
    check_number(signed_at, _LAST_SECOND, "signed_at")
    if signed_at < order["issued_at"]:
        raise DeclarationRefused(
            "this was signed before the order was made. The clock of that computer can "
            "be wrong"
        )
    if kind == "seek":
        latest = signed_at + LONGEST_WAIT
        check_number(body["attend_until"], latest, "attend_until", lowest=signed_at + 1)
    if kind == "harm":
        check_text(body["residual_harm"], WORDS, "residual_harm")
        if body["residual_harm"] == UNDECLARED:
            raise DeclarationRefused(
                "residual_harm: somebody who declares nothing declines"
            )
        if type(body["unrepaired"]) is not bool:
            raise DeclarationRefused("unrepaired: can be true or false")
    if kind == "verify":
        _check_verification(body, order)


def _check_verification(body, order):
    check_text(body["review_digest"], _DIGEST, "review_digest")
    if body["independent_of"] != parties_of(order):
        raise DeclarationRefused("independent_of: needs every party of the order")
    if body["has_none_of"] != list(RELATIONS):
        raise DeclarationRefused(
            "has_none_of: needs every relationship that KTP-CONFORMANCE names"
        )
    if type(body["route_followed"]) is not bool:
        raise DeclarationRefused("route_followed: can be true or false")


def check_statement(signed, order):
    """Refuse a statement that is not complete, or not about ``order``.

    This does not check the signature, because only the Oracle knows the keys.
    """
    if type(signed.get("signature")) is not str:
        raise DeclarationRefused("signature: is missing")
    body = {name: value for name, value in signed.items() if name != "signature"}
    _check_body(body, order)


def make_statement(order, kind, *, person, key, kid, now, **more):
    """Return the signed statement of ``person``, if the Oracle would take it.

    ``check_order`` comes first, with an order that somebody sent.
    """
    body = {
        **_about(order),
        "kind": kind,
        "person": person,
        "key_id": kid,
        "signed_at": now,
        **more,
    }
    _check_body(body, order)
    return sign_over(body, algorithm="EdDSA", kid=kid, kind=STATEMENT, sign=key.sign)
