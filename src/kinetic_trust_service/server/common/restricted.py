"""What the operator has restricted, as the Oracle tells it and both programs use it.

A restriction only makes things stricter. Several of them count together: the strictest
level, and the smallest of each size.
"""

from .forms import check_number, check_object
from .rules import SIZES
from .supervisors import LEVELS, is_stricter

__all__ = [
    "ASKED",
    "NO_LEVEL",
    "stops_as_events",
    "check_restrictions",
    "level_with",
    "limits_with",
]

# The level at which nobody can agree any more.
NO_LEVEL = "silent_veto"
# What a restriction can ask for, the least first.
ASKED = (*LEVELS, NO_LEVEL)

_LARGEST = 2**53 - 1


def check_restrictions(restrictions, where):
    """Check what the Oracle says about those that count for a request."""
    if type(restrictions) is not list:
        raise ValueError(f"{where}: needs a list")
    last = 0
    for each in restrictions:
        check_object(each, where, "number", "supervision", "limits", "set_at")
        check_number(each["number"], _LARGEST, f"{where}.number", lowest=last + 1)
        last = each["number"]
        check_number(each["set_at"], _LARGEST, f"{where}.set_at", lowest=0)
        if each["supervision"] not in (None, *ASKED):
            raise ValueError(f"{where}.supervision: this is no level")
        check_object(each["limits"], f"{where}.limits", optional=SIZES)
        for name, size in each["limits"].items():
            check_number(size, _LARGEST, f"{where}.limits.{name}", lowest=0)


def level_with(restrictions, level):
    """Return the strictest of these levels, and ``level``."""
    for each in restrictions:
        asked = each["supervision"]
        if NO_LEVEL in (asked, level):
            return NO_LEVEL
        if asked is not None and is_stricter(asked, level):
            level = asked
    return level


def limits_with(restrictions, limits):
    """Return the smallest of each of these sizes, and of ``limits``."""
    return {
        name: min([size, *(r["limits"].get(name, size) for r in restrictions)])
        for name, size in limits.items()
    }


def stops_as_events(restrictions, zone, authority, *, at):
    """Return those that stop everything, in Library's form. ``at`` is the second of the
    decision.

    KTP's software profile has a history of restrictions that nobody has resolved, and
    one of them blocks the action. The others are in its sizes and its level instead.

    Library wants their times to be in order. But somebody can have corrected the clock
    since, and a restriction counts whatever the clock says.
    """
    events, latest = [], 0
    for each in restrictions:
        if each["supervision"] != NO_LEVEL:
            continue
        latest = max(latest, each["set_at"] // 1000)
        name = f"urn:ktp:restriction:{zone}:{each['number']}"
        events.append(
            {
                "kind": "impose",
                "anchor": name,
                "sequence": each["number"],
                "occurred_at": min(latest, at),
                "authority": authority,
                "cause_anchor": f"{name}:cause",
            }
        )
    return events
