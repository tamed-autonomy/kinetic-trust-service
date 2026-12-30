"""A public key in a file, beside what somebody signed with it."""

import base64
import re

from kinetic_trust_library.v3.api import KTPError

from .forms import DeclarationRefused, check_object, check_text
from .jws import check_over

__all__ = ["check_with", "public_of"]

_KEY = {"alg": "EdDSA", "crv": "Ed25519", "kty": "OKP"}
_VALUE = re.compile("[A-Za-z0-9_-]{43}")


def public_of(key):
    """Return the public half of a private key, as it stands beside something."""
    value = base64.urlsafe_b64encode(key.public_key().public_bytes_raw())
    return {**_KEY, "x": value.rstrip(b"=").decode()}


def check_with(signed, key, *, kind):
    """Refuse ``signed`` if this key has not signed all of it."""
    check_object(key, "key", *_KEY, "x")
    check_text(key["x"], _VALUE, "key.x")
    if any(key[name] != value for name, value in _KEY.items()):
        raise DeclarationRefused("key: is one for EdDSA with Ed25519")
    try:
        right = check_over(signed, key, kid=signed["key_id"], kind=kind)
    except KTPError as error:
        raise DeclarationRefused(f"key: {error}") from None
    if not right:
        raise DeclarationRefused(
            f"signature: this is none of {signed['person']} with the key beside it"
        )
