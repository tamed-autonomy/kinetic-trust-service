"""Whether the enforcement point signed what its records say.

The chain shows that a record is as it came. A signature shows who evaluated the
decision in it. The key for that also stands in the chain, in a record of the same
program from before the decision. So a signature can be checked long after the
program has forgotten the key.
"""

import json
import logging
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

__all__ = ["ANNOUNCED", "SignatureReport", "Signatures", "still_needed"]

_LOG = logging.getLogger("kinetic_trust_service.server")
# The members of a public key, each a text, as programs announce it.
_KEY = dict.fromkeys(("alg", "kty", "crv", "x", "y"), str)
# What a program said about itself, the oldest first.
ANNOUNCED = """
    SELECT position, content_hash, salt, raw FROM chain JOIN contents USING (position)
    WHERE sender = ? AND record_type = 'system_event' ORDER BY position
"""


@dataclass(frozen=True)
class SignatureReport:
    """How many signatures were right, and what is wrong with the first wrong one.

    For the ``unchecked`` ones, the chain does not have the key, or not any more.
    ``unsigned`` counts the refusals that have none.
    """

    checked: int
    unchecked: int
    unsigned: int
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


def _permitted(record):
    """Tell whether any part of a record says that the action was permitted."""
    return (
        record["supervision"] != "silent_veto"
        or record["content"].get("outcome") == "written"
    )


def _flaw(signed, record):
    """Say how the rest of a record differs from the signed part, or return None."""
    body = json.loads(signed)["geometry"]
    if (
        body["decision_id"] != record["record_id"]
        or body["subject"] != record["agent_id"]
        or body["association"]["proof_jti"] != record["content"].get("proof_id")
    ):
        return "it belongs to another decision"
    if _permitted(record) and body["result"]["supervision"] != "stable":
        return "it does not permit this"
    return None


def _read_key(content):
    """Return the key that a program announced. Raise if Library could not read it."""
    if {n: type(v) for n, v in content["public_key"].items()} != _KEY:
        raise ValueError("the key has another form")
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
        self._checked = self._unchecked = self._unsigned = 0
        self._problem = None

    @property
    def report(self):
        return SignatureReport(
            self._checked, self._unchecked, self._unsigned, self._problem
        )

    def look(self, position, sender, raw):
        """Check the record ``raw`` of this program, if it needs a signature.

        Whatever goes wrong here says nothing about the chain.
        """
        try:
            self._look(position, sender, json.loads(raw))
        except Exception as error:
            # The message can quote the record.
            _LOG.error("record %d: %s", position, type(error).__name__)
            self._note(position, "it cannot be checked")

    def _look(self, position, sender, record):
        compact = record["carrier"]
        if compact is None:
            if record["record_type"] != "authorization_decision":
                return
            if _permitted(record):
                self._note(position, "it is missing")
            else:
                self._unsigned += 1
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
        elif flaw := _flaw(result.canonical_payload_bytes, record):
            self._note(position, flaw)
        else:
            self._checked += 1

    def _note(self, position, flaw):
        if self._problem is None:
            self._problem = f"the signature of record {position} is wrong: {flaw}"

    def _keys_of(self, sender):
        if sender not in self._keys:
            self._keys[sender] = {
                kid: (key, positions[0], positions[1] if positions[1:] else None)
                for kid, (key, positions) in _find_keys(self._db, sender).items()
            }
        return self._keys[sender]


def _find_keys(db, sender):
    """Return the keys that a program announced, by name.

    Beside each key are the numbers of the records about it: the one that announced
    it, and those that ended it.
    """
    found = {}
    for position, content_hash, salt, raw in db.execute(ANNOUNCED, (sender,)):
        if digest_of(salt + raw, "sha256") != content_hash:
            continue
        content = json.loads(raw)["content"]
        match content:
            case {"event": "key_created", "purpose": purpose} if purpose == GEOMETRY:
                try:
                    key = _read_key(content)
                except (AttributeError, LookupError, TypeError, ValueError):
                    continue
                found.setdefault(key.kid, (key, [position]))
            case {"event": "key_retired" | "key_revoked", "key_id": str(kid)} if (
                kid in found
            ):
                found[kid][1].append(position)
    return found


def still_needed(db, now):
    """Return the numbers of the records without which a signature proves nothing.

    A key is needed while the chain has the content of a decision from its time, and
    while it can still sign one. ``now`` is in seconds. What ended the key stays with
    it, or the key would seem to be good again.
    """
    needed = []
    senders = db.execute(
        """SELECT DISTINCT sender FROM chain WHERE record_type = 'system_event'"""
    ).fetchall()
    for (sender,) in senders:
        for key, positions in _find_keys(db, sender).values():
            since, until = positions[0], positions[1] if positions[1:] else None
            if until is None and now < key.not_after:
                needed += positions
                continue
            signed = db.execute(
                """SELECT 1 FROM chain JOIN contents USING (position)
                   WHERE sender = ? AND record_type = 'authorization_decision'
                   AND position > ? AND position < ? LIMIT 1""",
                (sender, since, until or 2**62),
            ).fetchone()
            if signed:
                needed += positions
    return needed
