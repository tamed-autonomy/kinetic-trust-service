"""Whether the enforcement point signed what its records say.

The chain shows that a record is as it came. A signature shows who evaluated the
decision in it, and with those of the supervisors, who agreed to it. The key for that
also stands in the chain, in a record of the same program from before the decision. So a
signature can be checked long after the program has forgotten the key. A restored program
that sends decisions of the former one shows the keys of that one first.

If the action was permitted, the record also has what [the Oracle signed
](execution.py) about the system.
"""

import json
import logging
import math
import re
from base64 import urlsafe_b64decode
from dataclasses import dataclass

from kinetic_trust_library.v3.api import verify_archived_carrier
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.supervision_evidence import SUPERVISION_KINDS

from ..common.certificates import describe_authority
from ..common.geometry import GEOMETRY, geometry_keys
from ..common.keys import Key, name_of_key, stand_in
from ..common.proof_check import EXECUTION, SIGNED_WITH
from ..common.records import read_time
from ..common.rules import ALGORITHM
from ..common.sources import digest_of
from ..common.supervisors import LONGEST_OPEN, SELF_CHECK, read_statement
from .execution import MARGIN, ORACLE, KeyMissing, what_is_wrong

__all__ = [
    "KEY_EVENTS",
    "SIGNATURE_TABLES",
    "SignatureReport",
    "Signatures",
    "still_needed",
]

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
# How far the clocks of two programs are apart at most, by a wide margin, in seconds.
_APART = 24 * 60 * 60
# Tells what a program said about a key from the millions of other records. Canonical JSON
# has only one way to write this, and it cannot stand inside a text.
_IS_ABOUT_A_KEY = """instr(raw, CAST('"event":"key_' AS BLOB))"""
SIGNATURE_TABLES = (
    f"CREATE INDEX by_key ON contents (position) WHERE {_IS_ABOUT_A_KEY}",
)
# What all programs said about their keys, the oldest first.
KEY_EVENTS = f"""
    SELECT position, sender, content_hash, salt, raw
    FROM contents INDEXED BY by_key CROSS JOIN chain USING (position)
    WHERE {_IS_ABOUT_A_KEY} AND record_type = 'system_event' ORDER BY position
"""


@dataclass(frozen=True)
class SignatureReport:
    """How many signatures were right, and what is wrong with the first wrong one.

    For the ``unchecked`` ones, the chain does not have the key, or not any more.
    ``first_unchecked`` names the first of these records. ``unsigned`` counts the
    refusals that have none.
    """

    checked: int
    unchecked: int
    unsigned: int
    problem: str | None
    first_unchecked: str | None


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


def _claims(record):
    """Tell whether a record of another type says that an action was permitted. That of a
    framework's veto has a level as well."""
    return (
        record["supervision"] not in (None, "silent_veto")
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
    # What people said about the action counted when the enforcement point looked at
    # everything again.
    at = content["live_reading"]["evaluated_at"]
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
    payload = json.loads(signed)
    body = payload["geometry"]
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
    # The signed part is as old as the proof.
    at = record["content"]["live_reading"]["evaluated_at"]
    if not body["evaluated_at"] <= at < payload["expires_at"]:
        return "it did not count at that moment"
    try:
        agreed = level == "stable" or _is_agreed(record, body, authority)
    except (LookupError, TypeError, ValueError):
        agreed = False
    return None if agreed else "nobody can see who agreed"


def _read_key(content):
    """Return the key that a program announced. Raise if Library could not read it."""
    if {n: type(v) for n, v in content["public_key"].items()} != _KEY:
        raise ValueError("the key has another form")
    if content["key_id"] != name_of_key(content["purpose"], content["public_key"]):
        raise ValueError("this is the name of another key")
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
        self._authority = authority
        said = _key_events(db)
        # For each program its keys by name, with the records between which each signed.
        self._keys = {
            sender: {
                kid: (key, since, ends[0][0] if ends else None)
                for kid, (key, since, ends) in _find_keys(events).items()
            }
            for sender, events in said.items()
        }
        # Those of all Oracles together, with what ended each.
        self._of_oracles = {
            kid: (key, ends) for kid, (key, _, ends) in _keys_of_oracles(said).items()
        }
        # What the Oracles have decided for the records so far, each with its record.
        self._used = {}
        # The latest time of an action of each program, with the number of the record, and
        # the latest time at which the recorder has received anything.
        self._newest, self._received = {}, 0
        self._checked = self._unchecked = self._unsigned = 0
        self._problem = self._first_unchecked = None

    @property
    def report(self):
        return SignatureReport(
            self._checked,
            self._unchecked,
            self._unsigned,
            self._problem,
            self._first_unchecked,
        )

    def look(self, position, sender, received_at, raw):
        """Check the record ``raw`` of this program, if it needs a signature. It is None
        if it was deleted. When it came still says something about the others.

        Whatever goes wrong here says nothing about the chain.
        """
        if received_at < self._received - MARGIN * 1000:
            # Somebody has put a clock right that was ahead. So later records can have an
            # earlier time.
            self._newest.clear()
            self._received = received_at
        self._received = max(self._received, received_at)
        if raw is None:
            return
        try:
            self._look(position, sender, received_at, json.loads(raw))
        except Exception as error:
            # The message can quote the record.
            _LOG.error("record %d: %s", position, type(error).__name__)
            self._note(position, "it cannot be checked")

    def _look(self, position, sender, received_at, record):
        compact = record["carrier"]
        if record["record_type"] != "authorization_decision":
            if _claims(record):
                self._note(position, "only a decision about an action can say this")
            elif compact is not None:
                self._note(position, "only a decision about an action has one")
            return
        if compact is None:
            if _permitted(record):
                self._note(position, "it is missing")
            else:
                self._unsigned += 1
            return
        checks = [lambda: self._look_at_carrier(position, sender, record)]
        if _permitted(record):
            zone = sender.partition(":")[2].rpartition(":")[0]
            keys = {
                kid: (key, _ended_at(ends, position))
                for kid, (key, ends) in self._of_oracles.items()
            }
            checks.append(
                lambda: what_is_wrong(
                    record, keys, self._used, zone=zone, received_at=received_at
                )
            )
            checks.append(lambda: self._look_at_time(sender, record))
        missing = False
        for check in checks:
            try:
                flaw = check()
            except KeyMissing:
                missing = True
                continue
            if flaw is not None:
                self._note(position, flaw)
                return
        if missing:
            self._unchecked += 1
            self._first_unchecked = self._first_unchecked or record["record_id"]
            return
        self._checked += 1
        if _permitted(record):
            # A program whose clock was ahead has said nothing about the time.
            at = min(read_time(record["timestamp"]), received_at)
            self._newest[sender] = max((at, position), self._newest.get(sender, (0, 0)))

    def _look_at_time(self, sender, record):
        """Say whether an action comes too late. Each program sends its records in the order
        in which it has written them."""
        newest, number = self._newest.get(sender, (0, 0))
        if read_time(record["timestamp"]) < newest - MARGIN * 1000:
            return f"its time is long before that of record {number}"
        return None

    def _look_at_carrier(self, position, sender, record):
        """Say what is wrong with the signature of the program that sent the record."""
        compact = record["carrier"]
        kid, evaluator, audience = _claimed(compact)
        keys = self._keys.get(sender, {})
        key, since, until = keys.get(kid, (None, position, None))
        missing = since >= position
        if missing:
            try:
                key, compact = stand_in(GEOMETRY, kid, compact)
            except ValueError:
                key = None
        known = [] if key is None else [key]
        entries = geometry_keys(known, evaluator=evaluator, audience=audience)
        if key is not None and until is not None and until < position:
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
            return result.reason
        flaw = _flaw(result.canonical_payload_bytes, record, self._authority)
        if flaw is None and missing:
            raise KeyMissing(kid)
        return flaw

    def _note(self, position, flaw):
        if self._problem is None:
            self._problem = f"the signature of record {position} is wrong: {flaw}"


def _key_events(db):
    """Return what each program said about its keys, by its name: for each time the
    number of the record and the record, the oldest first."""
    said = {}
    for position, sender, content_hash, salt, raw in db.execute(KEY_EVENTS):
        if digest_of(salt + raw, "sha256") == content_hash:
            said.setdefault(sender, []).append((position, json.loads(raw)))
    return said


def _find_keys(events, purpose=GEOMETRY):
    """Return the keys that somebody announced for ``purpose``, by name.

    Beside each key are the number of the record that announced it, and those that
    ended it: for each its number and the second that it names.
    """
    found, ends = {}, {}
    for position, record in events:
        content = record["content"]
        match content:
            case {"event": "key_created" | "key_handed_over", "purpose": named} if (
                named == purpose
            ):
                try:
                    key = _read_key(content)
                except (AttributeError, LookupError, TypeError, ValueError):
                    continue
                found.setdefault(key.kid, (key, position))
            case {"event": "key_retired" | "key_revoked", "key_id": str(kid)}:
                at = read_time(record["timestamp"]) // 1000
                ends.setdefault(kid, []).append((position, at))
    return {kid: (*each, ends.get(kid, [])) for kid, each in found.items()}


def _keys_of_oracles(said):
    """Return the keys with which the Oracles sign what they say about the system.

    Any Oracle of the zone can end one. But no command lets the next one do that yet, if
    the one with the key is lost.
    """
    events = [
        event
        for sender, events in said.items()
        if sender.startswith(ORACLE)
        for event in events
    ]
    return _find_keys(events, EXECUTION)


def _ended_at(ends, before=math.inf):
    """Return the first second in which a key was given up, or None.

    Only what stands ``before`` a record says something about that one. If a clock was
    ahead, a key can have signed at a time that came after its end.
    """
    return min((at for position, at in ends if position < before), default=None)


def still_needed(db, now):
    """Return the numbers of the records without which a signature proves nothing.

    A key is needed while the chain has the content of a decision from its time, and
    while it can still sign one. ``now`` is in seconds. What ended the key stays with
    it, or the key would seem to be good again.
    """
    needed, said = [], _key_events(db)
    for key, since, ends in _keys_of_oracles(said).values():
        # A decision is in the record of another program, which can come first. Only the
        # times say which key it needs.
        ended = _ended_at(ends)
        # It can have been made while the clock was ahead.
        was_right = ended is not None and ended >= key.not_before
        until = ended if was_right else key.not_after
        since_then, until, last = (
            second * 1000
            for second in (
                key.not_before - _APART,
                until + _APART,
                key.not_after + _APART,
            )
        )
        signed = db.execute(
            """SELECT 1 FROM contents JOIN chain USING (position)
               WHERE at BETWEEN ? AND ? AND (at <= ? OR position < ?)
               AND record_type = 'authorization_decision' LIMIT 1""",
            # The clock can also have been ahead for a while. Then it signed at a time
            # after its end, and that stands in the chain before the end.
            (since_then, max(until, last), until, max((p for p, _ in ends), default=0)),
        ).fetchone()
        if signed or ended is None and now < key.not_after:
            needed += [since, *(position for position, _ in ends)]
    for sender, events in said.items():
        for key, since, ends in _find_keys(events).values():
            until = ends[0][0] if ends else None
            signed = (
                until is None
                and now < key.not_after
                or db.execute(
                    """SELECT 1 FROM chain JOIN contents USING (position)
                       WHERE sender = ? AND record_type = 'authorization_decision'
                       AND position > ? AND position < ? LIMIT 1""",
                    (sender, since, until or 2**62),
                ).fetchone()
            )
            if signed:
                needed += [since, *(position for position, _ in ends)]
    return needed
