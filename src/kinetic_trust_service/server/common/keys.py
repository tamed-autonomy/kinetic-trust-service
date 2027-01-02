"""The keys with which a program signs, as KTP-CRYPTO describes them for Level 1.

The program's database holds each private key encrypted, next to its dates and its
state. So a change of keys counts as a whole or not at all.
"""

import base64
import hashlib
import json
import logging
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
from itertools import zip_longest
from threading import Lock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.hashes import SHA256
from kinetic_trust_library.v3._jws_keys import public_key
from kinetic_trust_library.v3.canonical_json import canonical_json

from .documents import moment
from .jws import segment, sign_over, unsegment
from .records import new_record
from .sealed import seal, unseal

__all__ = [
    "KEY_TABLES",
    "PURPOSES",
    "REASONS",
    "Key",
    "KeyInside",
    "KeyRefused",
    "Keys",
    "is_es256",
    "name_of_key",
    "sign_es256",
    "stand_in",
]

_LOG = logging.getLogger("kinetic_trust_service.server")

PURPOSES = frozenset(
    {
        "trust-proof",
        "readiness-decision",
        "execution-decision",
        "act-attestation",
        "decision-geometry",
    }
)
# KTP-CRYPTO, Revocation Triggers. It gives only the first one a name.
REASONS = (
    "key_compromise",
    "holder_left",
    "role_changed",
    "weak_algorithm",
    "hardware_retired",
)

_DAY = 24 * 60 * 60
# KTP-CRYPTO, Key Rotation, for Oracle signing keys. It has no numbers for the key
# of an enforcement point, so that one follows the same.
_LIFETIME = 365 * _DAY
_OVERLAP = 7 * _DAY
_GRACE = 30 * _DAY
_WARNING = 30 * _DAY
_NEXT_LIST = 60 * 60

_ALGORITHM = "ES256"
# How many bytes each signature has.
_LENGTH = 64
# No key ends later than this.
_NEVER = 2**53 - 1
_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_LIST_TYPE = "ktp-key-revocation-list-v1"

KEY_TABLES = (
    # Only the key that signs now still has its private half.
    """CREATE TABLE signing_keys (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        kid TEXT NOT NULL UNIQUE,
        purpose TEXT NOT NULL,
        jwk TEXT NOT NULL,
        not_before INTEGER NOT NULL,
        not_after INTEGER NOT NULL,
        forgotten_at INTEGER,
        revoked_at INTEGER,
        reason TEXT,
        sealed BLOB
    )""",
    """CREATE UNIQUE INDEX one_key_signs ON signing_keys (purpose)
       WHERE sealed IS NOT NULL""",
)


class KeyRefused(Exception):
    """This key does not sign now, or cannot be changed this way."""


@dataclass(frozen=True)
class Key:
    kid: str
    purpose: str
    jwk: dict
    not_before: int
    not_after: int
    forgotten_at: int | None
    revoked_at: int | None
    reason: str | None

    @property
    def revoked(self):
        return self.revoked_at is not None


@dataclass(frozen=True)
class _State:
    """All keys at one moment. It never changes: a change makes a new one."""

    keys: dict  # for each purpose the keys by name, the oldest first
    signing: dict  # for each purpose the key that signs, and its private half


def _public(private):
    numbers = private.public_key().public_numbers()
    return {
        "alg": _ALGORITHM,
        "kty": "EC",
        "crv": "P-256",
        "x": segment(numbers.x.to_bytes(32, "big")),
        "y": segment(numbers.y.to_bytes(32, "big")),
    }


def name_of_key(purpose, jwk):
    """Return the name of a key, which nobody can give to another one."""
    return f"{purpose}-{hashlib.sha256(canonical_json(jwk)).hexdigest()[:16]}"


def sign_es256(private, message):
    """Return the signature in the one form that KTP-CRYPTO allows."""
    # KTP-CRYPTO forbids a random number here, and the higher of the two values of s.
    method = ec.ECDSA(SHA256(), deterministic_signing=True)
    r, s = decode_dss_signature(private.sign(message, method))
    return r.to_bytes(32, "big") + min(s, _ORDER - s).to_bytes(32, "big")


def is_es256(public, signature, message):
    """Tell whether this is the one signature that ``sign_es256`` would make."""
    r, s = (int.from_bytes(half, "big") for half in (signature[:32], signature[32:]))
    if len(signature) != _LENGTH or s > _ORDER // 2:
        return False
    try:
        public.verify(encode_dss_signature(r, s), message, ec.ECDSA(SHA256()))
    except InvalidSignature:
        return False
    return True


def stand_in(purpose, kid, compact):
    """Return a key in place of one that nobody has, and ``compact`` signed with it.

    Then all the rest of the signed text can be checked as usual. Raise ValueError if no
    key for this purpose has such a name, or no signature this form.
    """
    message, _, signature = compact.rpartition(".")
    if not re.fullmatch(f"{purpose}-[0-9a-f]{{16}}", kid):
        raise ValueError("this is the name of no key")
    if len(unsegment(signature)) != _LENGTH:
        raise ValueError("this is no signature")
    private = ec.generate_private_key(ec.SECP256R1())
    again = segment(sign_es256(private, message.encode("ascii")))
    dates = 0, _NEVER, None, None, None
    return Key(kid, purpose, _public(private), *dates), f"{message}.{again}"


class _Signer:
    """What Library asks for a signature, for one purpose."""

    def __init__(self, keys, purpose):
        self._keys = keys
        self._purpose = purpose

    def sign(self, signing_input, *, algorithm, kid):
        key, private = self._keys._usable(self._purpose)
        if key.kid != kid or algorithm != _ALGORITHM:
            raise KeyRefused(f"{kid} does not sign {self._purpose} with {algorithm}")
        return sign_es256(private, signing_input)


class Keys:
    """The keys of the program ``owner``: one that signs for each of ``purposes``.

    A new key signs at once. The former one stays valid for 7 days, but not beyond
    its own year, and is listed for 30 more. A revoked key stops at once and stays
    listed, so that its signatures fail as revoked. ``record`` gets the transaction
    and the Flight Recorder's record of each change.
    """

    def __init__(self, store, secret, *, zone, owner, purposes, clock, record):
        if not purposes or not PURPOSES.issuperset(purposes):
            raise ValueError(f"purposes: use some of {', '.join(sorted(PURPOSES))}")
        self._store = store
        self._secret = secret
        self._zone = zone
        self._owner = owner
        self._purposes = tuple(purposes)
        self._clock = clock
        self._record = record
        self._loading = Lock()
        self._load()

    @property
    def owner(self):
        return self._owner

    def _seal_purpose(self, purpose, kid):
        """An encrypted key opens only as this key of this program."""
        return f"signing-key:{self._owner}:{purpose}:{kid}"

    def _load(self):
        with self._loading:
            with self._store.read() as db:
                rows = db.execute(
                    """SELECT kid, purpose, jwk, not_before, not_after, forgotten_at,
                              revoked_at, reason, sealed
                       FROM signing_keys ORDER BY number"""
                ).fetchall()
            keys = {purpose: {} for purpose in self._purposes}
            signing = {}
            for kid, purpose, jwk, *dates, sealed in rows:
                if purpose not in keys:
                    continue
                key = Key(kid, purpose, json.loads(jwk), *dates)
                if kid != name_of_key(purpose, key.jwk):
                    raise KeyRefused(f"{kid}: this name belongs to another key")
                keys[purpose][kid] = key
                if sealed is not None:
                    signing[purpose] = key, self._unsealed(key, sealed)
            self._state = _State(keys, signing)

    def _unsealed(self, key, sealed):
        plain = unseal(
            sealed, self._secret, purpose=self._seal_purpose(key.purpose, key.kid)
        )
        return serialization.load_der_private_key(plain, None)

    @contextmanager
    def _changing(self):
        """Change the file. What signs changes only after that."""
        with self._store.write() as db:
            yield db
        try:
            self._load()
        except BaseException:
            # A revoked key must not go on signing from memory.
            self._state = _State({purpose: {} for purpose in self._purposes}, {})
            raise
        # The change counts, even if the disk refuses this now.
        try:
            self._store.shred()
        except sqlite3.Error as error:
            _LOG.error("a former key is not overwritten yet: %s", error)

    def _create(self, db, purpose, now, by):
        private = ec.generate_private_key(ec.SECP256R1())
        jwk = _public(private)
        kid = name_of_key(purpose, jwk)
        plain = private.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        db.execute(
            """INSERT INTO signing_keys
               (kid, purpose, jwk, not_before, not_after, sealed)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                kid,
                purpose,
                json.dumps(jwk),
                now,
                now + _LIFETIME,
                seal(plain, self._secret, purpose=self._seal_purpose(purpose, kid)),
            ),
        )
        self._note(
            db,
            now,
            "key_created",
            kid,
            by,
            purpose=purpose,
            public_key=jwk,
            not_before=moment(now),
            not_after=moment(now + _LIFETIME),
        )

    def _note(self, db, now, event, kid, by, **more):
        """Record a change of a key. With the public halves, old signatures can be
        checked long after this program has forgotten the key."""
        content = {"event": event, "key_id": kid, "by": by, **more}
        self._record(db, new_record("system_event", at=now * 1000, content=content))
        _LOG.info("%s: %s by %s", event, kid, by)

    def make_missing(self):
        """Give each purpose without a key its first one, once the clock is trusted."""
        reading = self._clock.read()
        missing = [p for p in self._purposes if p not in self._state.signing]
        if missing and reading.healthy:
            with self._changing() as db:
                # Another thread may have made it just now.
                rows = db.execute(
                    "SELECT purpose FROM signing_keys WHERE sealed IS NOT NULL"
                ).fetchall()
                for purpose in missing:
                    if (purpose,) not in rows:
                        self._create(db, purpose, reading.time, self._owner)

    def rotate(self, purpose, *, by):
        """Replace the key of this purpose as planned. Return the new one."""
        with self._changing() as db:
            # Another change can take a while, and the former key signs until now.
            reading = self._clock.read()
            if not reading.healthy:
                raise KeyRefused("a planned rotation needs a trusted clock")
            former = db.execute(
                "SELECT kid FROM signing_keys WHERE purpose = ? AND sealed IS NOT NULL",
                (purpose,),
            ).fetchone()
            if former is None:
                raise KeyRefused(f"{purpose}: there is no key to replace")
            overlap_ends = reading.time + _OVERLAP
            db.execute(
                """UPDATE signing_keys SET sealed = NULL, forgotten_at = ?,
                          not_after = min(not_after, ?)
                   WHERE kid = ?""",
                (overlap_ends + _GRACE, overlap_ends, *former),
            )
            self._create(db, purpose, reading.time, by)
            self._note(db, reading.time, "key_retired", *former, by)
        return self.current(purpose)

    def revoke(self, kid, reason, *, by):
        """Stop trusting a key at once, and replace it if it is the one that signs."""
        if reason not in REASONS:
            raise KeyRefused(f"reason: use one of {', '.join(REASONS)}")
        with self._changing() as db:
            reading = self._clock.read()
            # What it has signed until now has the last trusted time at most.
            now = reading.time if reading.healthy else self._clock.latest
            found = db.execute(
                "SELECT revoked_at FROM signing_keys WHERE kid = ?", (kid,)
            ).fetchone()
            if found is None:
                raise KeyRefused(f"{kid}: there is no such key")
            if found != (None,):
                raise KeyRefused(f"{kid}: this key is revoked already")
            db.execute(
                """UPDATE signing_keys SET sealed = NULL, forgotten_at = NULL,
                          revoked_at = ?, reason = ?
                   WHERE kid = ?""",
                (now, reason, kid),
            )
            self._note(db, now, "key_revoked", kid, by, reason=reason)
        try:
            self.make_missing()
        except Exception:
            # The key is revoked, and the caller has to tell others about that. The
            # program tries again to make a new one all the time.
            _LOG.exception("there is no new key yet")

    def current(self, purpose):
        """Return the key that signs for this purpose, or None."""
        return self._state.signing.get(purpose, (None,))[0]

    def listed(self, purpose):
        """Return every key by its name that a reader of signatures needs now."""
        now = self._latest()
        return {
            kid: key
            for kid, key in self._state.keys[purpose].items()
            if key.revoked
            or key.not_before <= now
            and (key.forgotten_at is None or now < key.forgotten_at)
        }

    def _latest(self):
        """A clock that was set back must not bring a former key back."""
        return max(self._clock.read().time, self._clock.latest)

    @staticmethod
    def check_inside(db, kid):
        """Raise if this key does not sign any more, as the transaction ``db`` has it."""
        found = db.execute(
            "SELECT 1 FROM signing_keys WHERE kid = ? AND sealed IS NOT NULL", (kid,)
        ).fetchone()
        if found is None:
            raise KeyRefused(f"{kid}: this key was replaced or revoked")

    def signer(self, purpose):
        return _Signer(self, purpose)

    def _usable(self, purpose):
        reading = self._clock.read()
        found = self._state.signing.get(purpose)
        if found is None or not reading.healthy:
            raise KeyRefused(f"{purpose}: nothing can be signed now")
        if not found[0].not_before <= reading.time < found[0].not_after:
            raise KeyRefused(f"{found[0].kid}: this key is not valid now")
        return found

    def problem(self):
        """Say what keeps this program from signing, or return None."""
        now = self._latest()
        for purpose in self._purposes:
            key = self.current(purpose)
            if key is None:
                return f"there is no key for {purpose} yet"
            if now < key.not_before:
                # The clock was ahead when this key was made.
                start = moment(key.not_before)
                return f"the key for {purpose} is not valid before {start}: replace it"
            if now >= key.not_after:
                return f"the key for {purpose} ended on {moment(key.not_after)}"
        return None

    def warnings(self):
        """Name each key that ends soon and has no successor."""
        now = self._latest()
        return [
            f"the key for {purpose} ends on {moment(key.not_after)}: replace it"
            for purpose, (key, _) in self._state.signing.items()
            if now >= key.not_after - _WARNING
        ]

    def public_list(self):
        """Return the keys in the form of KTP-TRANSPORT, without the revoked ones."""
        now = self._latest()
        return {
            "zone_id": self._zone,
            "keys": [
                {
                    "key_id": key.kid,
                    "purpose": purpose,
                    "algorithm": _ALGORITHM,
                    "public_key": base64.b64encode(
                        public_key(key.jwk).public_bytes(
                            serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo,
                        )
                    ).decode("ascii"),
                    "valid_from": moment(key.not_before),
                    "valid_until": moment(key.not_after),
                    "status": "active" if now < key.not_after else "grace_period",
                }
                for purpose in self._purposes
                for key in self.listed(purpose).values()
                if not key.revoked
            ],
        }

    def revocation_list(self):
        """Return the signed list in the form of KTP-CRYPTO.

        KTP-CRYPTO does not say who signs it, or how. Here, the key of the program's
        first purpose signs a compact JWS over the list without its signature.
        """
        now = self._clock.read().time
        entries = []
        for purpose in self._purposes:
            keys = list(self._state.keys[purpose].values())
            for key, following in zip_longest(keys, keys[1:]):
                if key.revoked:
                    entry = {
                        "key_id": key.kid,
                        "revoked_at": moment(key.revoked_at),
                        "reason": key.reason,
                    }
                    if following is not None:
                        entry["replacement_key_id"] = following.kid
                    entries.append(entry)
        body = {
            "version": 1,
            "zone_id": self._zone,
            "issued_at": moment(now),
            "next_update": moment(now + _NEXT_LIST),
            "revoked_keys": entries,
        }
        key, private = self._usable(self._purposes[0])
        return sign_over(
            body,
            algorithm=_ALGORITHM,
            kid=key.kid,
            kind=_LIST_TYPE,
            sign=partial(sign_es256, private),
        )


class KeyInside:
    """The key for a purpose, as the transaction ``db`` has it.

    A key can be revoked just before the transaction began. This program may not have
    noticed that yet, but what comes after it must not have the signature.
    """

    def __init__(self, keys, db, purpose):
        self._keys = keys
        self._db = db
        self._purpose = purpose
        self.key = keys.current(purpose)

    def check(self):
        """Raise if the key was revoked. Its dates are not looked at here."""
        self._keys.check_inside(self._db, self.key.kid)

    def sign(self, signing_input, **more):
        self.check()
        return self._keys.signer(self._purpose).sign(signing_input, **more)
