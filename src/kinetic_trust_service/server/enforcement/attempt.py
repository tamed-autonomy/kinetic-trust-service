"""What a request asks for, before anybody knows whether it may.

The caller's certificate says who asks. The method, the path and the body say what for,
and an action counts only if the operator declared exactly that, or a range around the
body. So no other spelling of a path can reach the data.
"""

import base64
import re
from collections.abc import Callable
from dataclasses import dataclass

from kinetic_trust_library.v3.canonical_json import canonical_json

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
    """``reason`` says why it is refused already, or is None.

    ``refusal`` is the answer to that, if it is not one about an action. ``admit``
    raises Refusal if the caller's certificate does not count any more.
    """

    agent: str
    # The digest of the key in the certificate that the agent shows.
    key_id: str
    request_id: str
    # The compact proof as it came, or an empty text.
    proof: str
    # What the proof says about itself. Nobody checked that yet.
    proof_id: str | None
    # The declared operation, or the method and the path.
    name: str
    action: DeclaredAction | None
    # What was sent, as canonical JSON, if somebody declared the action.
    parameters: bytes | None
    reason: str | None
    refusal: Refusal | None
    admit: Callable[[], None]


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
    """Return the declared action and its parameters, or None twice.

    The third value says why the request makes no sense, or is None.
    """
    if request.refusal is not None:
        return None, None, request.refusal
    try:
        parameters = request.json() if request.body else None
    except Refusal as refusal:
        return None, None, refusal
    # No action has a query, and the agent has to know that it does not count.
    declared = not request.query
    action = rules.find(request.method, request.path, parameters) if declared else None
    sent = None if action is None else canonical_json(parameters)
    if request.headers.get(_REQUEST_ID) == request.request_id:
        return action, sent, None
    return (
        action,
        sent,
        Refusal(
            400,
            "BAD_REQUEST",
            "An action needs a new name in the header X-KTP-Request-ID",
        ),
    )


def read_attempt(rules, request):
    """Return what the request asks for, as far as that can be said.

    An action that nobody declared is no reason yet. The proof comes before that.
    """
    proof = request.headers.get(_PROOF, "")
    proof_id = _proof_id(proof)
    action, parameters, refusal = _find(rules, request)
    reason = None
    if not proof:
        reason = "PROOF_MISSING"
    elif request.caller.kind != "agent":
        reason = "CALLER_NOT_AGENT"
    elif refusal is not None:
        reason = "REQUEST_MALFORMED"
    elif proof_id is None:
        reason = "PROOF_UNREADABLE"
    return Attempt(
        agent=request.caller.ktp_id,
        key_id=request.caller.key_id,
        request_id=request.request_id,
        proof=proof,
        proof_id=proof_id,
        name=(
            _plain(f"{request.method} {request.path}")
            if action is None
            else action.operation
        ),
        action=action,
        parameters=parameters,
        reason=reason,
        refusal=refusal if reason == "REQUEST_MALFORMED" else None,
        admit=request.admit,
    )
