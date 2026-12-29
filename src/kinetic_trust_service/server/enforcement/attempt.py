"""What a request asks for, before anybody knows whether it may.

The caller's certificate says who asks. The method, the path and the body say what for,
and an action counts only if the operator declared exactly that. So no other spelling
of a path can reach the data.
"""

import base64
import re
from dataclasses import dataclass

from ..common.documents import read_object
from ..common.rules import DeclaredAction
from ..common.refusal import Refusal

__all__ = ["Attempt", "read_attempt"]

_PROOF = "x-trust-proof"
_REQUEST_ID = "x-ktp-request-id"
# This becomes a part of a path when the Oracle is asked about the proof.
_PROOF_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~:-]{0,254}")
_LONGEST_NAME = 200


@dataclass(frozen=True)
class Attempt:
    """``reason`` says why it is refused already, or is None."""

    agent: str
    request_id: str
    # The compact proof as it came, or an empty text.
    proof: str
    # What the proof says about itself. Nobody checked that yet.
    proof_id: str | None
    # The declared operation, or the method and the path.
    name: str
    action: DeclaredAction | None
    reason: str | None


def _plain(text):
    """Return a text that every reader of the records can show, and not a long one."""
    shown = (c if " " <= c <= "~" else f"%{ord(c):02X}" for c in text)
    return "".join(shown)[:_LONGEST_NAME]


def _proof_id(proof):
    """Return the name that a compact proof gives itself, or None."""
    parts = proof.split(".")
    if len(parts) != 3:
        return None
    body = parts[1]
    try:
        raw = base64.b64decode(
            body + "=" * (-len(body) % 4), altchars=b"-_", validate=True
        )
        name = read_object(raw).get("jti")
    except ValueError:
        return None
    if type(name) is not str or not _PROOF_ID.fullmatch(name):
        return None
    return name


def _find(rules, request):
    """Return the declared action, or None. Only a body that is no JSON is an error."""
    parameters = request.json() if request.body else None
    if request.query:
        # No action has any, and the agent has to know that they do not count.
        return None
    return rules.find(request.method, request.path, parameters)


def read_attempt(rules, request):
    """Return what the request asks for. Raise Refusal if that cannot be said."""
    proof = request.headers.get(_PROOF, "")
    action = reason = None
    if not proof:
        reason = "PROOF_MISSING"
    elif request.caller.kind != "agent":
        reason = "CALLER_NOT_AGENT"
    elif request.headers.get(_REQUEST_ID) != request.request_id:
        raise Refusal(
            400,
            "BAD_REQUEST",
            "An action needs a new name in the header X-KTP-Request-ID",
        )
    try:
        action = _find(rules, request)
    except Refusal:
        if reason is None:
            raise
    proof_id = _proof_id(proof)
    if reason is None and action is None:
        reason = "ACTION_UNDECLARED"
    if reason is None and proof_id is None:
        reason = "PROOF_UNREADABLE"
    return Attempt(
        agent=request.caller.ktp_id,
        request_id=request.request_id,
        proof=proof,
        proof_id=proof_id,
        name=(
            _plain(f"{request.method} {request.path}")
            if action is None
            else action.operation
        ),
        action=action,
        reason=reason,
    )
