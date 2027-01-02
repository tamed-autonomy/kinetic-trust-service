"""Read JSON in only one way, so that two readers never differ. Write times."""

import json
import math
from datetime import UTC, datetime

from kinetic_trust_library.v3.passed import Passed

__all__ = ["moment", "read_object"]

# Deep enough for every KTP document. Python's own limit differs by version.
_DEPTH = 64
# Bytes that can be read in only one way. Each program reads most of them many times.
_READ = Passed()


def moment(seconds):
    """Write a time as KTP-TRANSPORT does."""
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _members(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a member occurs twice")
    return found


def _whole(text):
    number = int(text)
    if abs(number) >= 2**53:
        raise ValueError("a number is too large")
    return number


def _real(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("a number is too large")
    return number


def _constant(name):
    raise ValueError(f"{name} is not a number")


def _check_depth(value, left):
    if not left:
        raise ValueError("the JSON is nested too deeply")
    for part in value.values() if type(value) is dict else value:
        if type(part) in (dict, list):
            _check_depth(part, left - 1)


def read_object(raw):
    """Return the JSON object in ``raw``, or raise ValueError.

    Refuse doubled members, other encodings than UTF-8, and every text or number
    that has no canonical form.
    """
    try:
        if raw in _READ:
            return json.loads(raw)
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_members,
            parse_int=_whole,
            parse_float=_real,
            parse_constant=_constant,
        )
        if type(value) is not dict:
            raise ValueError("this is not a JSON object")
        _check_depth(value, _DEPTH)
        if b"\\u" in raw:
            # Half of a surrogate pair is no text. Encoding refuses it.
            json.dumps(value, ensure_ascii=False).encode("utf-8")
    except RecursionError:
        raise ValueError("the JSON is nested too deeply") from None
    _READ.add(raw)
    return value
