"""People who take part in the repair of a breach, and their statements."""

from kinetic_trust_service.server.repair.review import verification
from kinetic_trust_service.server.repair.statements import make_statement

from .oracle import NOW
from .zone import person_key

OWNER, AUTHORITY, VERIFIER = "team-reports", "zone:test", "Verifier Ltd"
CUSTOMER = "customer 12"

KEYS = {}
PEOPLE = {}
for _number, _person in enumerate((OWNER, AUTHORITY, VERIFIER), 1):
    KEYS[_person], PEOPLE[f"key-{_number}"] = person_key(
        _person, _number, verifies=_person == VERIFIER
    )
KEYS[CUSTOMER], CUSTOMER_ENTRY = person_key(CUSTOMER, 9)
KIDS = {entry["person"]: kid for kid, entry in PEOPLE.items()} | {CUSTOMER: "key-9"}

MORE = {
    "seek": {"attend_until": NOW + 86_400},
    "harm": {"residual_harm": "One report is lost", "unrepaired": False},
}


def said(order, kind, person, *, at=NOW, key=None, kid=None, **more):
    """Return the signed statement of a person about an order."""
    return make_statement(
        order,
        kind,
        person=person,
        key=key or KEYS[person],
        kid=kid or KIDS[person],
        now=at,
        **{**MORE.get(kind, {}), **more},
    )


def entries(*signed):
    """Return statements as a review has them, each with the key of its person."""
    found = []
    for each in signed:
        entry = PEOPLE.get(each["key_id"], CUSTOMER_ENTRY)
        jwk = {name: entry[name] for name in ("alg", "crv", "kty", "x")}
        found.append((each, jwk, each["key_id"] not in PEOPLE))
    return found


def verified(review, *, person=VERIFIER, at=NOW, route_followed=False, **more):
    """Return what the verifier signs about a review."""
    order = review["order"]
    said_of_it = {**verification(review, route_followed=route_followed), **more}
    return said(order, "verify", person, at=at, **said_of_it)
