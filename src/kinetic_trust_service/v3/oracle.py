"""Ephemeral local key registry and signer adapters for Library issuance."""

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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


class LocalOracle:
    """Generate, rotate and revoke local signing keys, which live in memory.

    The Oracle and every receiver of its proofs share ``clock``. It is the
    operating system's clock unless a test installs another.
    """

    issuer = "https://oracle.example.com"

    def __init__(self, level=2, *, clock=None):
        if level not in (2, 3):
            raise ValueError("expected Standard or Full")
        self.level = level
        self.clock = ForwardClock(clock or SystemClock())
        self._keys = {}
        self._forgotten_at = {}
        self._companions = {}
        self._replace_key(self.clock.read().time)

    def rotate(self):
        """Replace the signing key as planned, so that valid proofs still verify."""
        reading = self.clock.read()
        if not reading.healthy:
            raise ValueError("planned rotation requires a healthy clock")
        former = self._keys[self._kid]
        overlap_ends = reading.time + _OVERLAP
        former["not_after"] = min(former["not_after"], overlap_ends)
        self._forgotten_at[self._kid] = overlap_ends + _GRACE
        self._replace_key(reading.time)

    def revoke(self, kid=None):
        """Stop trusting a key at once, by default the one that signs now.

        Use this when a key may be compromised. Its unexpired proofs also stop.
        """
        kid = kid or self._kid
        self._keys[kid]["revoked"] = True
        # A revoked key stays listed, so that its proofs fail as revoked.
        self._forgotten_at.pop(kid, None)
        if kid == self._kid:
            self._replace_key(self.clock.read().time)

    def _replace_key(self, now):
        self._kid = f"local-{len(self._keys) + 1}"
        if self.level == 3:
            from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
            from cryptography.hazmat.primitives.asymmetric.mldsa import (
                MLDSA65PrivateKey,
            )

            self._private = Ed448PrivateKey.generate()
            self._pq = MLDSA65PrivateKey.generate()
        else:
            self._private = Ed25519PrivateKey.generate()
        key = dict(
            kid=self._kid,
            issuer=self.issuer,
            zone="zone:alpha",
            role="trust-proof-oracle",
            alg="EdDSA",
            kty="OKP",
            crv="Ed448" if self.level == 3 else "Ed25519",
            not_before=now,
            not_after=now + _LIFETIME,
            revoked=False,
            x=segment(
                self._private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            ),
        )
        if self.level == 3:
            key["mldsa65_public_key"] = segment(
                self._pq.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            )
        self._keys[self._kid] = key

    def sign(self, signing_input, *, algorithm, kid):
        if kid != self._kid or algorithm != "EdDSA":
            raise ValueError("inactive key")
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
            ("EdDSA",),
            live_root,
            eddsa_curve=self._keys[self._kid]["crv"],
            key_source=registry,
            hybrid_signature_source=companion if self.level == 3 else None,
        )
        return verifier, self, self._kid
