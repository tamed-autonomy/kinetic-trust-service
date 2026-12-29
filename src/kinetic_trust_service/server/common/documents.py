"""Read JSON in only one way, so that two readers never differ. Write times."""

import json
from datetime import UTC, datetime

import rfc8785

__all__ = ["moment", "read_object"]


def moment(seconds):
    """Write a time as KTP-TRANSPORT does."""
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _members(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a member occurs twice")
    return found


def read_object(raw):
    """Return the JSON object in ``raw``, or raise ValueError.

    Refuse doubled members, other encodings than UTF-8, and every text or number
    that has no canonical form.
    """
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_members)
        if type(value) is not dict:
            raise ValueError("this is not a JSON object")
        rfc8785.dumps(value)  # refuses NaN, among others
    except RecursionError:
        raise ValueError("the JSON is nested too deeply") from None
    return value
