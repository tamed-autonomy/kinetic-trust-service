"""Public keys of people, as the operator writes them into the declaration."""

import re
import unicodedata
from dataclasses import dataclass

from kinetic_trust_library.v3._jws_keys import public_key
from kinetic_trust_library.v3.api import KTPError

from .forms import WORDS, DeclarationRefused, check_object, check_text
from .records import read_time

__all__ = [
    *("LITERAL", "People", "PublicKey", "alike", "read_people", "read_public_keys"),
]

# KTP compares these names letter by letter, and has no wildcards.
LITERAL = re.compile(r"[^\s*?\[\]{}]{1,200}")
# Nobody sees these characters either. In Unicode, they are the rest of those with the
# property Default_Ignorable_Code_Point.
_UNSEEN = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2065\u3164\ufe00-\ufe0f\uffa0"
    "\ufff0-\ufff8\U000e0000-\U000e0fff]"
)
_KEYS = {"EdDSA": ("OKP", "Ed25519", ("x",)), "ES256": ("EC", "P-256", ("x", "y"))}


def alike(name):
    """Return the same text for names that somebody could take for each other.

    Letters of other alphabets can look the same as well, and stay different here.
    """
    text = unicodedata.normalize("NFKC", name)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    # Without them, other letters can belong together.
    text = unicodedata.normalize("NFKC", _UNSEEN.sub("", text)).casefold()
    text = " ".join(unicodedata.normalize("NFKC", text).split())
    return text.removeprefix("person:").lstrip()


@dataclass(frozen=True)
class PublicKey:
    """A key and whose it is. It counts from its first second to before its last."""

    holder: str
    jwk: dict
    not_before: int
    not_after: int
    # What else stands beside the key.
    more: dict

    def counts(self, at):
        return self.not_before <= at < self.not_after


def _read_seconds(text, where):
    try:
        return read_time(text) // 1000
    except (TypeError, ValueError):
        raise DeclarationRefused(
            f"{where}: a time looks like 2027-01-15T08:00:00Z"
        ) from None


def _read_public_key(body, where, *, holder, form, more, algorithms):
    algorithm = body.get("alg") if type(body) is dict else None
    if type(algorithm) is not str or algorithm not in algorithms:
        raise DeclarationRefused(f"{where}.alg: has to be {' or '.join(algorithms)}")
    kind, curve, coordinates = _KEYS[algorithm]
    names = ("alg", "kty", "crv", *coordinates)
    check_object(body, where, holder, *names, "not_before", "not_after", *more)
    check_text(body[holder], form, f"{where}.{holder}")
    try:
        if (body["kty"], body["crv"]) != (kind, curve):
            raise ValueError("another kind of key")
        public_key(body)
    except (KTPError, TypeError, ValueError):
        raise DeclarationRefused(f"{where}: this is no {algorithm} key") from None
    start, end = (
        _read_seconds(body[name], f"{where}.{name}")
        for name in ("not_before", "not_after")
    )
    if start >= end:
        raise DeclarationRefused(f"{where}: it ends before it starts")
    return PublicKey(
        body[holder],
        {name: body[name] for name in names},
        start,
        end,
        {name: body[name] for name in more},
    )


def read_public_keys(
    entries, where, *, holder, form=LITERAL, more=(), algorithms=tuple(_KEYS)
):
    """Return the checked keys by their names, or raise DeclarationRefused.

    ``holder`` is the member with the name of whose key it is, and ``form`` how such a
    name looks. ``more`` are other members that the caller checks.
    """
    if type(entries) is not dict:
        raise DeclarationRefused(f"{where}: needs an object")
    found, holders = {}, {}
    for kid, body in entries.items():
        check_text(kid, LITERAL, where)
        place = f"{where}.{kid}"
        key = _read_public_key(
            body, place, holder=holder, form=form, more=more, algorithms=algorithms
        )
        first = holders.setdefault((key.jwk["x"], key.jwk.get("y")), key.holder)
        if first != key.holder:
            raise DeclarationRefused(f"{place}: this is the key of {first} already")
        found[kid] = key
    return found


class People:
    """Those who can sign for the repair of a breach, with their keys."""

    def __init__(self, keys):
        self._keys = keys

    def knows(self, person):
        return any(key.holder == person for key in self._keys.values())

    def values_of(self, person):
        """Return the value of every key of ``person``, whether it counts or not."""
        keys = self._keys.values()
        return {key.jwk["x"] for key in keys if key.holder == person}

    def holder(self, x):
        """Return whose key has this value, or None."""
        found = (key.holder for key in self._keys.values() if key.jwk["x"] == x)
        return next(found, None)

    def keys_of(self, person, *, at, verifies=False):
        """Return each key by its name that counts for ``person`` in this second.

        With ``verifies`` only those of somebody who may verify a repair.
        """
        return {
            kid: key.jwk
            for kid, key in self._keys.items()
            if key.holder == person
            and key.counts(at)
            and (key.more["verifies"] or not verifies)
        }


def read_people(entries, where="people"):
    """Return the people in ``entries``, or raise DeclarationRefused."""
    keys = read_public_keys(
        entries,
        where,
        holder="person",
        form=WORDS,
        more=("verifies",),
        algorithms=("EdDSA",),
    )
    for kid, key in keys.items():
        if type(key.more["verifies"]) is not bool:
            raise DeclarationRefused(f"{where}.{kid}.verifies: can be true or false")
    return People(keys)
