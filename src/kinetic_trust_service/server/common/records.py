"""The form of a Flight Recorder record, which its sender and the recorder share.

KTP-AUDIT names the types and the identifiers. It gives examples of the other
members, and no schema. This form is this package's choice. The signed Decision
Geometry stays whole in ``carrier``, apart from everything that a product adds.
"""

import re
import uuid
from datetime import UTC, datetime, timedelta

from kinetic_trust_library.v3.canonical_json import canonical_json

from .documents import read_object

__all__ = [
    "LARGEST_RECORD",
    "RECORD_TYPES",
    "SUPERVISION",
    "check_record",
    "new_name",
    "new_record",
    "pack_record",
    "read_time",
    "write_time",
]

RECORD_TYPES = (
    "authorization_decision",
    "trust_score_change",
    "tier_transition",
    "soul_veto",
    "attestation",
    "reconciliation",
    "system_event",
)
# As canonical JSON. A signed Decision Geometry alone can have 512 KiB.
LARGEST_RECORD = 2**20
SUPERVISION = ("stable", "metacognitive", "assisted", "regulated", "silent_veto")

_TEXTS = ("agent_id", "action", "resource", "reason", "carrier")
_MEMBERS = {
    "record_id",
    "record_type",
    "timestamp",
    "supervision",
    "content",
    *_TEXTS,
}
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
_TIME = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{3})?Z"
)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MILLISECOND = timedelta(milliseconds=1)


def write_time(at):
    """Write milliseconds since 1970 as KTP-AUDIT does."""
    text = (_EPOCH + at * _MILLISECOND).isoformat(timespec="milliseconds")
    return text.replace("+00:00", "Z")


def read_time(text):
    """Return the milliseconds since 1970, or raise ValueError."""
    if not (found := _TIME.fullmatch(text)):
        raise ValueError("a time looks like 2027-01-15T08:00:00.000Z")
    at = datetime.strptime(found[1] + "+0000", "%Y-%m-%dT%H:%M:%S%z")
    return (at - _EPOCH) // _MILLISECOND + int((found[2] or ".0")[1:])


def _prefix(record_type):
    return "dr-" if record_type == "authorization_decision" else "fr-"


def new_name(record_type):
    """Return a name that no other record has."""
    return _prefix(record_type) + str(uuid.uuid4())


def new_record(
    record_type,
    *,
    name=None,
    at,
    content,
    agent_id=None,
    action=None,
    resource=None,
    supervision=None,
    reason=None,
    carrier=None,
):
    """Return a record. ``at`` counts milliseconds since 1970.

    Without a ``name``, it gets a new one.
    """
    return {
        "record_id": name or new_name(record_type),
        "record_type": record_type,
        "timestamp": write_time(at),
        "agent_id": agent_id,
        "action": action,
        "resource": resource,
        "supervision": supervision,
        "reason": reason,
        "carrier": carrier,
        "content": content,
    }


def check_record(record):
    """Return when it happened, or raise ValueError if the form is wrong."""
    if set(record) != _MEMBERS:
        raise ValueError(f"a record has exactly: {', '.join(sorted(_MEMBERS))}")
    if record["record_type"] not in RECORD_TYPES:
        raise ValueError(f"record_type is one of: {', '.join(RECORD_TYPES)}")
    form = _prefix(record["record_type"]) + _UUID
    if type(record["record_id"]) is not str or not re.fullmatch(
        form, record["record_id"]
    ):
        raise ValueError("record_id does not fit")
    for name in _TEXTS:
        if type(record[name]) not in (str, type(None)):
            raise ValueError(f"{name} is a text or null")
    if record["supervision"] not in (None, *SUPERVISION):
        raise ValueError("supervision is no level of KTP")
    if record["record_type"] == "authorization_decision":
        # KTP-CONFORMANCE wants to know who asked for what, and what came of it.
        for name in ("agent_id", "action", "supervision"):
            if record[name] is None:
                raise ValueError(f"a decision needs {name}")
    if type(record["content"]) is not dict:
        raise ValueError("content is an object")
    if type(record["timestamp"]) is not str:
        raise ValueError("timestamp is a text")
    at = read_time(record["timestamp"])
    if write_time(at) != record["timestamp"]:
        raise ValueError("timestamp has milliseconds")
    return at


def pack_record(record):
    """Return when it happened, and the record as canonical JSON, or raise ValueError.

    Whoever gets it has to read it and write it again. Not everything that can be
    written allows that: canonical JSON makes a whole number of 1e16, and that is too
    large for a reader.
    """
    at = check_record(record)
    raw = canonical_json(record)
    if len(raw) > LARGEST_RECORD:
        raise ValueError("this record is too large")
    read_object(raw)
    return at, raw
