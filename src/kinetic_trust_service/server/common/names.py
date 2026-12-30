"""The names of requests, and the header with that of a decision."""

import re

__all__ = ["DECISION_HEADER", "is_request_id"]

# A refusal has it, so that an agent can say which one it contests.
DECISION_HEADER = "X-KTP-Decision-ID"

# Longer, or with other letters, it would be part of no path. The names . and .. would
# lead to another one.
_REQUEST_ID = re.compile(r"(?!\.{1,2}$)[A-Za-z0-9._~:-]{1,255}")


def is_request_id(text):
    """Tell whether a request can have this name."""
    return _REQUEST_ID.fullmatch(text) is not None
