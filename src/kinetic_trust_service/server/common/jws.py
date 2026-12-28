"""The compact form of a JSON Web Signature over canonical JSON."""

import base64

import rfc8785

__all__ = ["segment", "sign_over"]


def segment(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def sign_over(body, *, algorithm, kid, kind, sign):
    """Return ``body`` with a signature over all of it, and nothing else."""
    head = {"alg": algorithm, "kid": kid, "typ": kind}
    message = f"{segment(rfc8785.dumps(head))}.{segment(rfc8785.dumps(body))}"
    signature = sign(message.encode("ascii"))
    return {**body, "signature": f"{message}.{segment(signature)}"}
