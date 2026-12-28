"""Ephemeral local key registry and signer adapters for Library issuance."""

import logging
from threading import RLock

import rfc8785
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from kinetic_trust_library.v3.complete_proof_verifier import (
    AuthenticatedProofKeys,
    AuthenticatedProofStatus,
    InstalledProofVerifier,
)
from kinetic_trust_library.v3.installed_root import InstalledRootVerifier
from kinetic_trust_library.v3.live_root import (
    AuthenticatedRootInventory,
    InstalledLiveRootVerifier,
)
from kinetic_trust_library.v3.native_proof_profile import native_schema_bundle

from .clock import ForwardClock, SystemClock
from .readiness import segment


_LOG = logging.getLogger("kinetic_trust_service.v3")

_DAY = 24 * 60 * 60
# KTP-CRYPTO, Key Rotation: an Oracle signing key is replaced every year. The
# former key stays valid for the overlap, then only verifies during the grace.
_LIFETIME = 365 * _DAY
_OVERLAP = 7 * _DAY
_GRACE = 30 * _DAY

_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _coordinate(number):
    return number.to_bytes(32, "big")


class _KeyDatingClock:
    """The clock that an Oracle shares, which also dates the Oracle's new key.

    A key that was made while the clock was unhealthy starts its year at the first
    healthy reading, whoever reads it. Nothing is signed before that.
    """

    def __init__(self, clock, date_key):
        self._clock = ForwardClock(clock)
        self._date_key = date_key

    def read(self):
        reading = self._clock.read()
        if reading.healthy:
            self._date_key(reading.time)
        return reading


class LocalOracle:
    """Generate, rotate and revoke local signing keys, which live in memory.

    ``level`` is the KTP conformance level: 1 for Basic, 2 for Standard, 3 for
    Full. Basic signs proofs with ES256, which KTP-CRYPTO requires at that level.
    The others also need the FROST tools that ``prepare_action`` takes.

    The Oracle and every receiver of its proofs share ``clock``. It is the
    operating system's clock unless a test installs another.

    A signing key lasts one year and is not replaced on its own. Call ``rotate``
    at least seven days before the year ends. After it, issuance fails.
    """

    issuer = "https://oracle.example.com"

    def __init__(self, level=1, *, clock=None):
        if level not in (1, 2, 3):
            raise ValueError("expected level 1 (Basic), 2 (Standard) or 3 (Full)")
        self.level = level
        self.algorithm = "ES256" if level == 1 else "EdDSA"
        # Whoever holds this sees no key change. Never wait for a database with it.
        self.keys_held = RLock()
        self._revoked_proofs = set()
        self.clock = _KeyDatingClock(clock or SystemClock(), self._date_key)
        self._keys = {}
        self._forgotten_at = {}
        self._companions = {}
        with self.keys_held:
            self._replace_key()

    def _date_key(self, now):
        with self.keys_held:
            key = self._keys[self._kid]
            if "not_before" not in key:
                key.update(not_before=now, not_after=now + _LIFETIME)

    def rotate(self):
        """Replace the signing key as planned, so that valid proofs still verify.

        Return when the former key stops being valid. That is after the overlap,
        but never after the key's own year, which a late rotation cannot extend.
        """
        with self.keys_held:
            reading = self.clock.read()
            if not reading.healthy:
                raise ValueError("planned rotation requires a healthy clock")
            former_kid, former = self._kid, self._keys[self._kid]
            self._replace_key()
            overlap_ends = reading.time + _OVERLAP
            if former["not_after"] < overlap_ends:
                _LOG.warning(
                    "late key rotation: the former key's year ends before the overlap"
                )
            former["not_after"] = min(former["not_after"], overlap_ends)
            self._forgotten_at[former_kid] = overlap_ends + _GRACE
            return former["not_after"]

    def revoke(self, kid=None):
        """Stop trusting a key at once, by default the one that signs now.

        Use this when a key may be compromised. Its unexpired proofs also stop, even
        during their last check. A write that already passed it is committed first.
        """
        with self.keys_held:
            if kid is None:
                kid = self._kid
            if kid not in self._keys:
                raise ValueError("this Oracle has no key with that ID")
            self._keys[kid]["revoked"] = True
            # A revoked key stays listed, so that its proofs fail as revoked.
            self._forgotten_at.pop(kid, None)
            if kid == self._kid:
                self._replace_key()

    def revoke_proof(self, proof_id):
        """Stop one proof at once, even during its last check. Others stay valid.

        This Oracle remembers the ID for as long as it exists. A product keeps it
        at least until the proof expires, where every receiver can read it.
        """
        if type(proof_id) is not str or not proof_id:
            raise ValueError("a proof is revoked by its ID")
        with self.keys_held:
            self._revoked_proofs.add(proof_id)

    def has_revoked(self, *, kid, proof_id):
        """Tell whether the key or the proof itself was revoked."""
        with self.keys_held:
            return self._keys[kid]["revoked"] or proof_id in self._revoked_proofs

    def _replace_key(self):
        """Install a new signing key, or change nothing if it cannot be made."""
        kid, pq = f"local-{len(self._keys) + 1}", None
        if self.level == 3:
            from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
            from cryptography.hazmat.primitives.asymmetric.mldsa import (
                MLDSA65PrivateKey,
            )

            private, pq = Ed448PrivateKey.generate(), MLDSA65PrivateKey.generate()
        elif self.level == 2:
            private = Ed25519PrivateKey.generate()
        else:
            private = ec.generate_private_key(ec.SECP256R1())
        key = dict(
            kid=kid,
            issuer=self.issuer,
            zone="zone:alpha",
            role="trust-proof-oracle",
            alg=self.algorithm,
            revoked=False,
            **self._public_key(private.public_key()),
        )
        if self.level == 3:
            key["mldsa65_public_key"] = segment(
                pq.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            )
        self._keys[kid], self._kid = key, kid
        self._private, self._pq = private, pq
        self.clock.read()

    def _public_key(self, public):
        if self.level == 1:
            point = public.public_numbers()
            x, y = segment(_coordinate(point.x)), segment(_coordinate(point.y))
            return dict(kty="EC", crv="P-256", x=x, y=y)
        return dict(
            kty="OKP",
            crv="Ed448" if self.level == 3 else "Ed25519",
            x=segment(public.public_bytes(Encoding.Raw, PublicFormat.Raw)),
        )

    def sign(self, signing_input, *, algorithm, kid):
        with self.keys_held:
            return self._sign(signing_input, algorithm=algorithm, kid=kid)

    def _sign(self, signing_input, *, algorithm, kid):
        if kid != self._kid or algorithm != self.algorithm:
            raise ValueError("inactive key")
        if self.level == 1:
            der = self._private.sign(signing_input, ec.ECDSA(SHA256()))
            r, s = decode_dss_signature(der)
            # KTP accepts only the lower of the two equivalent values of s.
            return _coordinate(r) + _coordinate(min(s, _P256_ORDER - s))
        signature = self._private.sign(signing_input)
        if self.level == 3:
            # The detached companion covers the exact Library signing input and signature.
            raw = signing_input + b"." + segment(signature).encode("ascii")
            self._companions[raw] = self._pq.sign(
                raw, context=b"KTP-NATIVE-PROOF-HYBRID-MLDSA65-V1"
            )
        return signature

    def _lists(self, kid, now):
        forgotten_at = self._forgotten_at.get(kid)
        return forgotten_at is None or now < forgotten_at

    def install(self, operation, algorithm, required_ceilings):
        def registry(*, issuer, zone, evaluated_at):
            with self.keys_held:
                keys = {
                    kid: key
                    for kid, key in self._keys.items()
                    if self._lists(kid, evaluated_at)
                }
                return AuthenticatedProofKeys(
                    issuer, zone, evaluated_at, rfc8785.dumps(keys), self._kid
                )

        def revocation(*, issuer, zone, jti, evaluated_at):
            with self.keys_held:
                revoked = jti in self._revoked_proofs
            return AuthenticatedProofStatus(issuer, zone, jti, evaluated_at, revoked)

        def companion(raw, *, evaluated_at):
            return self._companions.get(raw)

        class RootInventory:
            def resolve(self, *, context_bytes, evaluated_at):
                return AuthenticatedRootInventory(
                    (),
                    b"fixture-current-complete-empty-root-inventory",
                    context_bytes,
                    evaluated_at,
                )

        class RootInstrument:
            def verify(self, *args, **kwargs):
                raise AssertionError("empty inventory has no instrument")

        root_context = rfc8785.dumps(
            dict(subject=operation["actor"], subject_profile="software")
        )
        live_root = InstalledLiveRootVerifier(
            InstalledRootVerifier(RootInstrument(), algorithm),
            RootInventory(),
            root_context,
            "zone:alpha",
        )
        verifier = InstalledProofVerifier(
            native_schema_bundle(),
            b"{}",
            rfc8785.dumps(
                dict(
                    issuer=self.issuer,
                    audience=operation["audience"],
                    zone="zone:alpha",
                    subject=operation["actor"],
                    subject_kind="software_agent",
                    required_ceilings=required_ceilings,
                    ring_depth=0,
                )
            ),
            (self.algorithm,),
            live_root,
            eddsa_curve="Ed448" if self.level == 3 else "Ed25519",
            key_source=registry,
            hybrid_signature_source=companion if self.level == 3 else None,
            revocation_source=revocation,
        )
        with self.keys_held:
            return verifier, self, self._kid
