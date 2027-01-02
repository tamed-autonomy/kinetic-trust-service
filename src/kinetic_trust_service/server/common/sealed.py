"""Encrypt what a program keeps on disk, as KTP-CRYPTO asks for at Level 1.

A secret is either 32 random bytes or a passphrase. KTP-CRYPTO derives the key
from hardware IDs and the boot time instead. That key would be lost at each
restart, so this package uses a random secret.
"""

import binascii
import json
import os
import unicodedata
from base64 import b64decode, b64encode

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from kinetic_trust_library.v3.canonical_json import canonical_json

from .files import read_private, write_private

__all__ = [
    "SECRET_SIZE",
    "SealRefused",
    "create_secret",
    "load_secret",
    "seal",
    "unseal",
]

SECRET_SIZE = 32
# My choice. KTP sets no minimum.
_PASSPHRASE_LENGTH = 12
_FORMAT = "ktp-sealed-file-v1"
_MEMBERS = {"format", "purpose", "kdf", "salt", "nonce", "ciphertext"}
_RANDOM, _PASSPHRASE = "hkdf-sha256", "argon2id-64mib-3-4"


class SealRefused(Exception):
    """The file does not open with this secret, for this purpose, or at all."""


def _derive(secret, salt, purpose):
    """Return the name of the derivation, and the key for one file."""
    if type(secret) is bytes and len(secret) == SECRET_SIZE:
        info = f"{_FORMAT}:{purpose}".encode()
        return _RANDOM, HKDF(SHA256(), 32, salt, info).derive(secret)
    if type(secret) is str and len(secret) >= _PASSPHRASE_LENGTH:
        typed = unicodedata.normalize("NFC", secret).encode()
        derive = Argon2id(
            salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024
        )
        return _PASSPHRASE, derive.derive(typed)
    raise SealRefused(
        f"use {SECRET_SIZE} random bytes, or a passphrase of at least "
        f"{_PASSPHRASE_LENGTH} characters"
    )


def seal(content, secret, *, purpose):
    """Return ``content`` as an encrypted file that names its purpose."""
    salt, nonce = os.urandom(16), os.urandom(12)
    kdf, key = _derive(secret, salt, purpose)
    header = {
        "format": _FORMAT,
        "purpose": purpose,
        "kdf": kdf,
        "salt": b64encode(salt).decode(),
        "nonce": b64encode(nonce).decode(),
    }
    ciphertext = AESGCM(key).encrypt(nonce, content, canonical_json(header))
    return canonical_json({**header, "ciphertext": b64encode(ciphertext).decode()})


def unseal(raw, secret, *, purpose):
    """Return the content of a file that ``seal`` wrote for this purpose."""
    try:
        sealed = json.loads(raw)
        if type(sealed) is not dict or set(sealed) != _MEMBERS:
            raise ValueError
        salt, nonce, ciphertext = (
            b64decode(sealed.pop(name), validate=True)
            for name in ("salt", "nonce", "ciphertext")
        )
    except (ValueError, TypeError, RecursionError, binascii.Error):
        raise SealRefused("this is not a sealed file") from None
    if len(salt) != 16 or len(nonce) != 12:
        raise SealRefused("this is not a sealed file")
    kdf, key = _derive(secret, salt, purpose)
    if sealed != {"format": _FORMAT, "purpose": purpose, "kdf": kdf}:
        raise SealRefused("this file has another purpose, or another kind of secret")
    header = {
        **sealed,
        "salt": b64encode(salt).decode(),
        "nonce": b64encode(nonce).decode(),
    }
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, canonical_json(header))
    except InvalidTag:
        raise SealRefused("the secret is wrong, or the file was changed") from None


def create_secret(path, passphrase=None):
    """Make the random secret that opens a program's other files.

    With the plain file, the program can start by itself. With a passphrase,
    somebody has to type it at each start.
    """
    secret = os.urandom(SECRET_SIZE)
    if passphrase is not None:
        secret = seal(secret, passphrase, purpose="program-secret")
    write_private(path, secret)


def load_secret(path, ask):
    """Return the secret. ``ask`` returns the passphrase, if the file needs one."""
    raw = read_private(path)
    if len(raw) == SECRET_SIZE:
        return raw
    secret = unseal(raw, ask(), purpose="program-secret")
    if len(secret) != SECRET_SIZE:
        raise SealRefused("this is not a secret file")
    return secret
