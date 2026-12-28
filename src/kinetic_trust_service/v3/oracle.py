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


class LocalOracle:
    """Generate and rotate short-lived local credentials.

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
        self._companions = {}
        self.rotate()

    def rotate(self):
        now = self.clock.read().time
        if self._keys:
            self._keys[self._kid]["revoked"] = True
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
            not_before=now - 200,
            not_after=now + 1000,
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

    def install(self, operation, algorithm):
        def registry(*, issuer, zone, evaluated_at):
            return AuthenticatedProofKeys(
                issuer, zone, evaluated_at, rfc8785.dumps(self._keys), self._kid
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
