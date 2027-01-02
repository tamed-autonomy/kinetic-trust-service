"""Whether the enforcement point signed what its records say.

The chain shows that a record is as it came. A signature shows who evaluated the
decision in it, and with those of the supervisors, who agreed to it. The key for that
also stands in the chain, in a record of the same program from before the decision. So a
signature can be checked long after the program has forgotten the key. A restored program
that sends decisions of the former one shows the keys of that one first.
"""

import json
import logging
import re
from base64 import urlsafe_b64decode
from dataclasses import dataclass

from kinetic_trust_library.v3.api import verify_archived_carrier
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.supervision_evidence import SUPERVISION_KINDS

from ..common.certificates import describe_authority
from ..common.geometry import GEOMETRY, geometry_keys
from ..common.keys import Key
from ..common.proof_check import SIGNED_WITH
from ..common.records import read_time
from ..common.rules import ALGORITHM
from ..common.sources import digest_of
from ..common.supervisors import LONGEST_OPEN, SELF_CHECK, read_statement

__all__ = ["ANNOUNCED", "SignatureReport", "Signatures", "still_needed"]

_LOG = logging.getLogger("kinetic_trust_service.server")
# The members of a public key, each a text, as programs announce it.
_KEY = dict.fromkeys(("alg", "kty", "crv", "x", "y"), str)
# What an action can need before it is done, the least first.
_LEVELS = ("stable", *SUPERVISION_KINDS)
# What all statements about one action have in common, besides its agent.
_BOUND = "cnf_jkt", "operation_digest", "grant_digest", "topology_epoch"
# Everything that a statement says, as the enforcement point takes it.
_STATEMENT = {
    **dict.fromkeys(("kind", "participant_id", "level", "zone_id", "jti"), str),
    **dict.fromkeys(("actor", "cnf_jkt", "operation_digest", "grant_digest"), str),
    **dict.fromkeys(("iat", "exp", "topology_epoch"), int),
    "favorable": bool,
}
_WORD = re.compile(r"\S+")
_DIGEST = re.compile("sha256:[0-9a-f]{64}")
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
        canonical_json(found)
    except (LookupError, RecursionError, TypeError, ValueError):
        return "", "", ""
    return tuple(name if type(name) is str else "" for name in found)


def _permitted(record):
    """Tell whether any part of a record says that the action was permitted."""
    return (
        record["supervision"] != "silent_veto"
        or record["content"].get("outcome") == "written"
    )


def _is_statement(said):
    """Tell whether everything is there that a statement has to say, in its form."""
    return (
        {name: type(value) for name, value in said.items()} == _STATEMENT
        and all(_WORD.fullmatch(said[name]) for name in ("jti", "cnf_jkt"))
        and _DIGEST.fullmatch(said["grant_digest"]) is not None
        and min(said["iat"], said["topology_epoch"]) >= 0
        and said["exp"] - said["iat"] <= LONGEST_OPEN
    )


def _is_agreed(record, body, authority):
    """Tell whether everybody has signed for this action whom the record names.

    Nobody can see here whether they were the right ones. The declaration of that time
    says so. The chain does not show either whether a certificate was revoked by then,
    and what exactly the action was. It has only the digest that each of them signed.
    """
    content, level = record["content"], record["supervision"]
    agreement = content["agreement"]
    if not agreement or (agreement["request_id"], agreement["level"]) != (
        *(content["request_id"], level),
    ):
        return False
    # The signed part is as old as the proof. What people said about the action counted
    # when the enforcement point looked at everything again.
    at = content["live_reading"]["evaluated_at"]
    if not body["evaluated_at"] <= at <= read_time(record["timestamp"]) // 1000:
        return False
    alone = level == SELF_CHECK
    if alone and agreement["asked"] != [body["actor"]]:
        return False
    zone, _ = describe_authority(authority)
    keys, bound = set(), set()
    for name, each in zip(agreement["asked"], agreement["statements"], strict=True):
        found = read_statement(
            each["statement"],
            authority=authority,
            zone=zone,
            at=at,
            revoked=lambda serial, at: False,
        )
        said = json.loads(found.payload)
        expected = {
            "kind": SUPERVISION_KINDS[level],
            "level": level,
            "zone_id": zone,
            "actor": body["actor"],
            "participant_id": name,
            "operation_digest": agreement["operation_digest"],
        }
        if (
            not _is_statement(said)
            or {member: said[member] for member in expected} != expected
            or said["favorable"] is not True
            or found.signer.ktp_id != name
            or found.signer.kind != ("agent" if alone else "supervisor")
            or not said["iat"] <= at < said["exp"]
        ):
            return False
        keys.add(found.signer.key_id)
        bound.add(tuple(said[member] for member in _BOUND))
    if len(bound) != 1 or len(keys) != len(agreement["asked"]):
        return False
    ((agent_key, *_),) = bound
    return (agent_key in keys) == alone


def _flaw(signed, record, authority):
    """Say how the rest of a record differs from the signed part, or return None."""
    body = json.loads(signed)["geometry"]
    if (
        body["decision_id"] != record["record_id"]
        or body["subject"] != record["agent_id"]
        or body["association"]["proof_jti"] != record["content"].get("proof_id")
    ):
        return "it belongs to another decision"
    if not _permitted(record):
        return None
    level, needed = record["supervision"], body["result"]["supervision"]
    if not {level, needed} <= set(_LEVELS) or _LEVELS.index(level) < _LEVELS.index(
        needed
    ):
        return "it does not permit this"
    try:
        agreed = level == "stable" or _is_agreed(record, body, authority)
    except (LookupError, TypeError, ValueError):
        agreed = False
    return None if agreed else "nobody can see who agreed"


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
    canonical_json(geometry_keys([key], evaluator="", audience=""))
    return key


class Signatures:
    """Checks the records of the chain ``db``, one after the other. ``authority`` issues
    the certificates of the zone."""

    def __init__(self, db, authority=None):
        self._db = db
        self._authority = authority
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
            trusted_keys_bytes=canonical_json(entries),
            algorithm=ALGORITHM,
            installed_algorithms=(SIGNED_WITH,),
        )
        if result.canonical_payload_bytes is None:
            if result.reason == "DG_CARRIER_KEY" and key is None:
                self._unchecked += 1
            else:
                self._note(position, result.reason)
        elif flaw := _flaw(result.canonical_payload_bytes, record, self._authority):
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
            case {"event": "key_created" | "key_handed_over", "purpose": purpose} if (
                purpose == GEOMETRY
            ):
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
