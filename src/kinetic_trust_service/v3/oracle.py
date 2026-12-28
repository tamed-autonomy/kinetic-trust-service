"""Ephemeral local key registry and signer adapters for Library issuance."""

import rfc8785
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from kinetic_trust_library.v3.complete_proof_verifier import (
    AuthenticatedProofKeys,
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


_DAY = 24 * 60 * 60
# KTP-CRYPTO, Key Rotation: an Oracle signing key is replaced every year. The
# former key stays valid for the overlap, then only verifies during the grace.
_LIFETIME = 365 * _DAY
_OVERLAP = 7 * _DAY
_GRACE = 30 * _DAY

_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _coordinate(number):
    return number.to_bytes(32, "big")


class LocalOracle:
    """Generate, rotate and revoke local signing keys, which live in memory.

    ``level`` is the KTP conformance level: 1 for Basic, 2 for Standard, 3 for
    Full. Basic signs proofs with ES256, which KTP-CRYPTO requires at that level.
    The others also need the FROST tools that ``prepare_action`` takes.

    The Oracle and every receiver of its proofs share ``clock``. It is the
    operating system's clock unless a test installs another.
    """

    issuer = "https://oracle.example.com"

    def __init__(self, level=1, *, clock=None):
        if level not in (1, 2, 3):
            raise ValueError("expected level 1 (Basic), 2 (Standard) or 3 (Full)")
        self.level = level
        self.algorithm = "ES256" if level == 1 else "EdDSA"
        self.clock = ForwardClock(clock or SystemClock())
        self._keys = {}
        self._forgotten_at = {}
        self._companions = {}
        self._replace_key()

    def read_clock(self):
        """Read the shared clock, and date the signing key if it has no dates yet.

        A key that was made while the clock was unhealthy starts its year at the
        first healthy reading. Nothing is signed before that.
        """
        reading = self.clock.read()
        key = self._keys[self._kid]
        if reading.healthy and "not_before" not in key:
            key.update(not_before=reading.time, not_after=reading.time + _LIFETIME)
        return reading

    def rotate(self):
        """Replace the signing key as planned, so that valid proofs still verify."""
        reading = self.read_clock()
        if not reading.healthy:
            raise ValueError("planned rotation requires a healthy clock")
        former = self._keys[self._kid]
        overlap_ends = reading.time + _OVERLAP
        former["not_after"] = min(former["not_after"], overlap_ends)
        self._forgotten_at[self._kid] = overlap_ends + _GRACE
        self._replace_key()

    def revoke(self, kid=None):
        """Stop trusting a key at once, by default the one that signs now.

        Use this when a key may be compromised. Its unexpired proofs also stop.
        """
        kid = kid or self._kid
        self._keys[kid]["revoked"] = True
        # A revoked key stays listed, so that its proofs fail as revoked.
        self._forgotten_at.pop(kid, None)
        if kid == self._kid:
            self._replace_key()

    def _replace_key(self):
        self._kid = f"local-{len(self._keys) + 1}"
        if self.level == 3:
            from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
            from cryptography.hazmat.primitives.asymmetric.mldsa import (
                MLDSA65PrivateKey,
            )

            self._private = Ed448PrivateKey.generate()
            self._pq = MLDSA65PrivateKey.generate()
        elif self.level == 2:
            self._private = Ed25519PrivateKey.generate()
        else:
            self._private = ec.generate_private_key(ec.SECP256R1())
        key = dict(
            kid=self._kid,
            issuer=self.issuer,
            zone="zone:alpha",
            role="trust-proof-oracle",
            alg=self.algorithm,
            revoked=False,
            **self._public_key(),
        )
        if self.level == 3:
            key["mldsa65_public_key"] = segment(
                self._pq.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            )
        self._keys[self._kid] = key
        self.read_clock()

    def _public_key(self):
        public = self._private.public_key()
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

    def install(self, operation, algorithm):
        def registry(*, issuer, zone, evaluated_at):
            keys = {
                kid: key
                for kid, key in self._keys.items()
                if self._lists(kid, evaluated_at)
            }
            return AuthenticatedProofKeys(
                issuer, zone, evaluated_at, rfc8785.dumps(keys), self._kid
            )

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
                    required_ceilings={},
                    ring_depth=0,
                )
            ),
            (self.algorithm,),
            live_root,
            eddsa_curve="Ed448" if self.level == 3 else "Ed25519",
            key_source=registry,
            hybrid_signature_source=companion if self.level == 3 else None,
        )
        return verifier, self, self._kid
