"""Whether the enforcement point signed what its records say.

The chain shows that a record is as it came. A signature shows who evaluated the
decision in it. The key for that also stands in the chain, in a record of the same
program from before the decision. So a signature can be checked long after the
program has forgotten the key.
"""

import json
from base64 import urlsafe_b64decode
from dataclasses import dataclass

import rfc8785
from kinetic_trust_library.v3.api import verify_archived_carrier

from ..common.geometry import GEOMETRY, geometry_keys
from ..common.keys import Key
from ..common.proof_check import SIGNED_WITH
from ..common.records import read_time
from ..common.rules import ALGORITHM
from ..common.sources import digest_of

__all__ = ["ANNOUNCED", "SignatureReport", "Signatures"]

# What a program said about itself, the oldest first.
ANNOUNCED = """
    SELECT position, content_hash, salt, raw FROM chain JOIN contents USING (position)
    WHERE sender = ? AND record_type = 'system_event' ORDER BY position
"""


@dataclass(frozen=True)
class SignatureReport:
    """How many signatures were right, and what is wrong with the first wrong one.

    For the ``unchecked`` ones, the chain does not have the key, or not any more.
    """

    checked: int
    unchecked: int
    problem: str | None


def _claimed(compact):
    """Return which key, evaluator and audience a signed text names.

    Nobody has checked it yet. What cannot be read has empty names, and Library then
    says what is wrong with it.
    """
    try:
        head, payload = (
            json.loads(urlsafe_b64decode(part + "=="))
            for part in compact.split(".")[:2]
        )
        body = payload["geometry"]
        found = head["kid"], body["evaluator"], body["audience"]
        rfc8785.dumps(found)
    except (LookupError, RecursionError, TypeError, ValueError):
        return "", "", ""
    return tuple(name if type(name) is str else "" for name in found)


def _fits(signed, record):
    """Tell whether the rest of a record names what the signed part of it names."""
    body = json.loads(signed)["geometry"]
    return (
        body["decision_id"] == record["record_id"]
        and body["subject"] == record["agent_id"]
        and body["association"]["proof_jti"] == record["content"].get("proof_id")
    )


def _read_key(content):
    """Return the key that a program announced. Raise if Library could not read it."""
    key = Key(
        content["key_id"],
        content["purpose"],
        content["public_key"],
        *(read_time(content[name]) // 1000 for name in ("not_before", "not_after")),
        forgotten_at=None,
        revoked_at=None,
        reason=None,
    )
    rfc8785.dumps(geometry_keys([key], evaluator="", audience=""))
    return key


class Signatures:
    """Checks the records of the chain ``db``, one after the other."""

    def __init__(self, db):
        self._db = db
        # For each program its keys by name, with the records between which each signed.
        self._keys = {}
        self._checked = self._unchecked = 0
        self._problem = None

    @property
    def report(self):
        return SignatureReport(self._checked, self._unchecked, self._problem)

    def look(self, position, sender, raw):
        """Check the record ``raw`` of this program, if it has a signature."""
        record = json.loads(raw)
        compact = record["carrier"]
        if compact is None:
            return
        kid, evaluator, audience = _claimed(compact)
        key, since, until = self._keys_of(sender).get(kid, (None, position, None))
        if since >= position:
            key = None
        known = [] if key is None else [key]
        entries = geometry_keys(known, evaluator=evaluator, audience=audience)
        if until is not None and until < position:
            # Records come in the order in which the program wrote them. So it had
            # given up this key before it wrote this one.
            entries[kid]["revoked"] = True
        result = verify_archived_carrier(
            compact,
            trusted_keys_bytes=rfc8785.dumps(entries),
            algorithm=ALGORITHM,
            installed_algorithms=(SIGNED_WITH,),
        )
        if result.canonical_payload_bytes is None:
            if result.reason == "DG_CARRIER_KEY" and key is None:
                self._unchecked += 1
            else:
                self._note(position, result.reason)
        elif not _fits(result.canonical_payload_bytes, record):
            self._note(position, "it belongs to another decision")
        else:
            self._checked += 1

    def _note(self, position, flaw):
        if self._problem is None:
            self._problem = f"the signature of record {position} is wrong: {flaw}"

    def _keys_of(self, sender):
        if sender not in self._keys:
            self._keys[sender] = self._find_keys(sender)
        return self._keys[sender]

    def _find_keys(self, sender):
        found = {}
        rows = self._db.execute(ANNOUNCED, (sender,))
        for position, content_hash, salt, raw in rows:
            if digest_of(salt + raw, "sha256") != content_hash:
                continue
            content = json.loads(raw)["content"]
            match content:
                case {"event": "key_created", "purpose": purpose} if (
                    purpose == GEOMETRY
                ):
                    try:
                        key = _read_key(content)
                    except (LookupError, TypeError, ValueError):
                        continue
                    found.setdefault(key.kid, (key, position, None))
                case {"event": "key_retired" | "key_revoked", "key_id": kid} if (
                    kid in found and found[kid][2] is None
                ):
                    found[kid] = (*found[kid][:2], position)
        return found
