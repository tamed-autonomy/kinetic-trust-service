"""The compact form of a JSON Web Signature over canonical JSON."""

import base64

from cryptography.exceptions import InvalidSignature
from kinetic_trust_library.v3._jws_keys import public_key
from kinetic_trust_library.v3.canonical_json import canonical_json

__all__ = ["check_over", "segment", "sign_over", "unsegment"]


def segment(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unsegment(text):
    """Return the bytes in one part of a compact form, or raise ValueError.

    Only one spelling of the same bytes counts.
    """
    ends = "=" * (-len(text) % 4)
    raw = base64.b64decode(f"{text}{ends}", altchars=b"-_", validate=True)
    if segment(raw) != text:
        raise ValueError("another spelling")
    return raw


def _message(body, algorithm, kid, kind):
    head = {"alg": algorithm, "kid": kid, "typ": kind}
    return f"{segment(canonical_json(head))}.{segment(canonical_json(body))}"


def sign_over(body, *, algorithm, kid, kind, sign):
    """Return ``body`` with a signature over all of it, and nothing else."""
    message = _message(body, algorithm, kid, kind)
    signature = sign(message.encode("ascii"))
    return {**body, "signature": f"{message}.{segment(signature)}"}


def check_over(signed, key, *, kid, kind):
    """Tell whether ``key``, an Ed25519 key as a JWK, signed all of ``signed``.

    What the signature has to be about is written again here, and compared. So nobody
    has to read what a stranger wrote into it.
    """
    body = {name: value for name, value in signed.items() if name != "signature"}
    compact = signed.get("signature")
    message = _message(body, key["alg"], kid, kind)
    if type(compact) is not str or not compact.startswith(f"{message}."):
        return False
    try:
        raw = unsegment(compact[len(message) + 1 :])
        public_key(key).verify(raw, message.encode("ascii"))
    except (InvalidSignature, ValueError):
        return False
    return True
