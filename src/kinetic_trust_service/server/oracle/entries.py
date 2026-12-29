"""What the entries of an operator have in common: their checks and their answers."""

from contextlib import contextmanager

from ..common.forms import DeclarationRefused
from ..common.records import read_time
from ..common.refusal import Refusal

__all__ = ["bad", "check_moment", "checked", "conflict", "unknown", "unknown_agent"]


def bad(text):
    return Refusal(400, "BAD_REQUEST", text)


def conflict(text):
    return Refusal(409, "CONFLICT", text)


def unknown(what):
    return Refusal(404, "NOT_FOUND", f"There is no such {what}")


def unknown_agent():
    # KTP-TRANSPORT has a code of its own for this.
    return Refusal(404, "TRUST_AGENT_UNKNOWN", "There is no such agent")


@contextmanager
def checked():
    """Answer the caller whose entry does not pass one of the usual checks."""
    try:
        yield
    except DeclarationRefused as error:
        raise bad(str(error)) from None


def check_moment(text, where):
    """Return the milliseconds since 1970."""
    try:
        found = read_time(text)
    except (TypeError, ValueError):
        raise bad(f"{where}: a time looks like 2027-01-15T08:00:00.000Z") from None
    if found < 0:
        # Library counts from then, and refuses everything with an earlier time.
        raise bad(f"{where}: this is before 1970")
    return found
