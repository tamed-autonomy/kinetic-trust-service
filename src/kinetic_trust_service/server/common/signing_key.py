"""The private key of a person, in a file that only a passphrase opens."""

import base64
import hashlib
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from kinetic_trust_library.v3.canonical_json import canonical_json

from .documents import moment, read_object
from .files import read_private, write_private
from .sealed import seal, unseal

__all__ = ["create_signing_key", "open_signing_key"]

_YEAR = 365 * 86_400


def create_signing_key(path, passphrase, *, purpose, holder, prefix):
    """Make a key that counts for a year. Return its name and its public members."""
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    kid = f"{prefix}-{hashlib.sha256(public).hexdigest()[:16]}"
    private = {
        "kid": kid,
        "holder": holder,
        "key": base64.b64encode(key.private_bytes_raw()).decode(),
    }
    write_private(path, seal(canonical_json(private), passphrase, purpose=purpose))
    now = int(time.time())
    return kid, {
        "alg": "EdDSA",
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(public).rstrip(b"=").decode(),
        "not_before": moment(now),
        "not_after": moment(now + _YEAR),
    }


def open_signing_key(path, passphrase, *, purpose):
    """Return the private key, its name, and whose it is.

    An older key of an assessor does not say that.
    """
    held = read_object(unseal(read_private(path), passphrase, purpose=purpose))
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(held["key"]))
    return key, held["kid"], held.get("holder")
