"""Public offline integration adapters. Local evidence and clocks are synthetic.

This is a single-zone, fixed-clock deployment. Do not use its generated
credentials, simulated source authentication or local grants in production.
"""

import hashlib
import json
import logging
import subprocess
from copy import deepcopy
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from typing import Callable

import rfc8785
from kinetic_trust_library import InstalledNativeEvaluationVerifier, ValidationError
from kinetic_trust_library.v3.core_claims import NativeCoreClaimsSource
from kinetic_trust_library.v3.geometry_verifier import InstalledGeometryVerifier
from kinetic_trust_library.v3.native_geometry import (
    AuthenticatedGeometryAuthority,
    NativeGeometrySource,
)
from kinetic_trust_library.v3.native_issuance import InstalledProofIssuer
from kinetic_trust_library.v3.readiness_decision import (
    InstalledReadinessDecisionVerifier,
)
from kinetic_trust_library.v3.request_association import (
    InstalledRequestAssociationVerifier,
)

from kinetic_trust_service import Invocation, evaluate_invocation

from .flight_recorder import FlightRecorder
from .oracle import LocalOracle
from .providers import install_sources
from .readiness import install_readiness
from .storage import ReplayLedger, ReportTarget
from .transport import exercise_authenticated_transport

__all__ = [
    "LocalOracle",
    "Observation",
    "Outcome",
    "PendingAction",
    "prepare_action",
    "UnsupportedDeployment",
    "IssuanceFailure",
    "recover_reports",
]

_LOG = logging.getLogger("kinetic_trust_service.v3")


class IssuanceFailure(ValueError):
    """Local evidence could not produce a verified proof."""


class UnsupportedDeployment(ValueError):
    """A declaration that this local provider cannot safely implement."""


@dataclass(frozen=True)
class Observation:
    history: tuple[dict, ...]
    stress: float = 0
    veto: bool = False


@dataclass(frozen=True)
class Outcome:
    dispatched: bool
    reason: str
    supervision: str
    proof_reason: str | None
    assurance: str | None


def recover_reports(database: Path, *, ledger: Path):
    """Return the target's records once they match its effects and the ledger.

    ``ledger`` is the replay database that the target's actions used. It holds
    the newest record digest, so a shortened or rebuilt history raises.
    """
    from contextlib import closing

    recorder = FlightRecorder(ledger)
    with closing(recorder.connect(database, create=False)) as db:
        db.execute("BEGIN")
        return recorder.recover(db)


@dataclass(frozen=True)
class PendingAction:
    """Each dispatch goes through a fresh receiver check and shared reservation."""

    invocation: Invocation
    _ledger: Path
    _evaluate: Callable
    _carrier: str | None

    def dispatch(
        self,
        target: Path,
        *,
        now: int,
        clock_healthy: bool = True,
        transport: bool = False,
    ) -> Outcome:
        def receive(received, carrier=None):
            return self._evaluate(received, carrier, now, clock_healthy)

        if transport or self._carrier is not None:
            result = exercise_authenticated_transport(
                self.invocation,
                evaluate=receive,
                invocation_evidence=self.invocation.invocation_evidence,
                carrier=self._carrier,
            )
            if self._carrier is not None:
                wrong, result = result
                if wrong.reason != "RB_CARRIER":
                    raise RuntimeError("Wrong-purpose carrier reached evaluation")
                if (
                    result.reason == "NATIVE_PREREQUISITES_VALID"
                    and result.association.carrier_binding.compact_carrier
                    != self._carrier
                ):
                    raise RuntimeError("Carrier binding lost")
        else:
            result = receive(self.invocation)
        report = ReportTarget(
            target, self.invocation.request_bytes, FlightRecorder(self._ledger)
        )
        written = report.dispatch(result, now=now)
        return Outcome(
            written,
            result.reason,
            result.supervision,
            result.association.proof_reason,
            getattr(result.readiness, "verified_signature_scope", None),
        )


def _install_demo_threshold(tools, invocation, now, level):
    """Generate ephemeral shares for the already constructed invocation."""
    from kinetic_trust_library.v3.frost_ed25519 import (
        FrostTranscript,
        frost_participation_message,
        install_frost_ed25519_policy,
    )
    from kinetic_trust_library.v3.threshold_assurance import (
        Level3ThresholdBinding,
        ThresholdBinding,
    )

    total, minimum = (5, 3) if level == 3 else (3, 2)
    profile_id = f"urn:ktp:example:frost-ed25519-{minimum}of{total}"
    binding_type = Level3ThresholdBinding if level == 3 else ThresholdBinding
    digest = hashlib.sha384 if level == 3 else sha256
    expires_at = now + 5
    artifacts = (
        invocation.request_bytes,
        invocation.compact_proof.encode("ascii"),
        invocation.attestation_bytes,
        invocation.decision_bytes,
    )
    binding = binding_type(
        profile_id, *(digest(raw).hexdigest() for raw in artifacts), now
    )
    fixture = json.loads(
        subprocess.check_output(
            [tools / "examples/fixture", str(total), str(minimum)],
            input=frost_participation_message(binding, expires_at),
            timeout=10,
        )
    )
    members = tuple(
        (f"oracle-{index}", bytes(identifier))
        for index, identifier in enumerate(fixture["enrolled"])
    )
    shares = tuple(
        (name, bytes(share)) for (name, _), share in zip(members, fixture["shares"])
    )

    class TranscriptSource:
        transcript = FrostTranscript(
            bytes(fixture["signing_package"]), shares, expires_at
        )

        def fetch(self, expected):
            return self.transcript if expected == binding else None

    source = TranscriptSource()
    policy = install_frost_ed25519_policy(
        verifier=tools / "ktp-frost-ed25519-verifier",
        profile_id=profile_id,
        public_keys=bytes(fixture["public_keys"]),
        members=members,
        minimum_signers=minimum,
        transcripts=source,
        level=level,
    )
    return policy, source


def prepare_action(
    configuration: dict,
    *,
    read: Callable[[], Observation],
    ledger: Path,
    oracle: LocalOracle | None = None,
    frost_tools: Path | None = None,
    cross_zone: bool = False,
    threshold_fault: str | None = None,
) -> PendingAction:
    """Issue using the public Library pipeline and retain policy for consumption."""
    inputs = deepcopy(configuration)
    deployment = inputs["deployment"]
    if "enclosure" in deployment:
        raise UnsupportedDeployment(
            "Declared enclosure requires authenticated parent evidence"
        )
    if deployment["peer_share"] != 0:
        raise UnsupportedDeployment("This local provider has no peer evidence")
    oracle = oracle or LocalOracle()
    level = oracle.level
    if level == 3 and (cross_zone or frost_tools is None):
        raise UnsupportedDeployment("Level 3 requires local geometry and 3-of-5 FROST")
    algorithm = "sha384" if level == 3 else "sha256"
    operation = inputs["operation"]
    readiness = install_readiness(inputs, level, algorithm)
    pv, signer, kid = oracle.install(operation, algorithm)
    failures = []

    def observe():
        try:
            return read()
        except ValidationError:
            raise
        except Exception as error:
            failures.append(type(error).__name__)
            raise

    software, bv = install_sources(inputs, algorithm, readiness.digest, observe)
    computed = None
    try:
        computed = software.compute(rfc8785.dumps(operation), evaluated_at=1000)
    except ValidationError as exc:
        raise IssuanceFailure(str(exc)) from exc
    except Exception:
        # Library handles a source failure at dispatch. Other errors are defects.
        if not failures:
            raise
    if computed is None:
        # Raised here so that no traceback carries the source's private message.
        _LOG.warning("software source is unavailable: %s", failures[0])
        raise IssuanceFailure("source unavailable")
    core, context, standing = computed
    try:
        metadata = rfc8785.dumps(
            dict(
                iss=oracle.issuer,
                aud=operation["audience"],
                jti=inputs["proof_id"],
                exp=1008,
                zone="zone:alpha",
                advancement_floor=0,
            )
        )
        claims = NativeCoreClaimsSource(core, standing, context, metadata)
        issued = InstalledProofIssuer(claims, signer, pv, "EdDSA", kid).issue(
            now=1000, clock_healthy=True
        )
    except ValidationError as exc:
        raise IssuanceFailure(str(exc)) from exc
    if issued.verification.reason != "TP_CLEAR":
        raise IssuanceFailure(
            f"Trust Proof does not support an action ({issued.verification.reason})"
        )
    ordinary_compact = issued.compact
    evaluation = inputs["geometry_profile"]
    evaluation["core_deployment_digest"] = readiness.digest(deployment)
    limits = deployment["envelope_thresholds"]
    evaluation["thresholds"].update(veto=limits["m_veto"], allow=limits["m_allow"])

    class Authority:
        def verify(self, **kwargs):
            return AuthenticatedGeometryAuthority(
                rfc8785.dumps(inputs["authority"]), b"modeled-current-grant"
            )

    producer = NativeGeometrySource(
        claims,
        core.classified_demand,
        ordinary_compact,
        pv,
        rfc8785.dumps(evaluation),
        Authority(),
        operation["request_id"],
        True,
    )
    actual_bytes = producer.request_bytes
    actual = json.loads(actual_bytes)
    geometry = json.loads(producer.produce(evaluated_at=1000))
    association_bytes = rfc8785.dumps(geometry["association"])
    gv = InstalledGeometryVerifier(producer, pv, algorithm)

    class InvocationSource:
        def reconstruct(self, evidence, *, evaluated_at):
            if evidence != b"fixture-actual-invocation":
                raise ValidationError("unrecognized invocation")
            return actual_bytes

    invocation = Invocation(
        request_bytes=actual_bytes,
        association_bytes=association_bytes,
        compact_proof=ordinary_compact,
        decision_bytes=readiness.decision_for(ordinary_compact),
        attestation_bytes=readiness.attestation_bytes,
        invocation_evidence=b"fixture-actual-invocation",
        geometry_body_bytes=rfc8785.dumps(geometry),
    )

    policy = None
    if frost_tools is not None:
        policy, source = _install_demo_threshold(
            frost_tools.resolve(), invocation, 1000, level
        )
        if threshold_fault:
            shares = source.transcript.shares
            first, second, *others = shares
            faults = {
                "missing": shares[:-1],
                "swapped": ((first[0], second[1]), (second[0], first[1]), *others),
            }
            source.transcript = replace(
                source.transcript, shares=faults[threshold_fault]
            )
    elif threshold_fault:
        raise ValueError("threshold failure requires a provider")
    dv = InstalledReadinessDecisionVerifier(readiness.verifier, pv, policy)
    carrier = None
    if cross_zone:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from kinetic_trust_library.v3.carrier_association import (
            AssociationGeometryCarrier,
        )
        from kinetic_trust_library.v3.geometry_carrier import (
            InstalledGeometryCarrierVerifier,
        )
        from kinetic_trust_library.v3.geometry_issuance import (
            InstalledGeometryCarrierIssuer,
        )

        from .readiness import segment

        evaluator = Ed25519PrivateKey.generate()
        carrier_key = dict(
            alg="EdDSA",
            kty="OKP",
            crv="Ed25519",
            revoked=False,
            not_before=800,
            not_after=2000,
            zone_id="zone:alpha",
            kid="geometry-evaluator",
            curve="Ed25519",
            role="decision-geometry-evaluator",
            issuer=geometry["evaluator"],
            audience=operation["audience"],
            x=segment(
                evaluator.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            ),
        )
        carrier_context = rfc8785.dumps(
            dict(
                identity=dict(
                    evaluator=geometry["evaluator"],
                    audience=operation["audience"],
                    evaluated_at=1000,
                ),
                request=actual,
                proof=ordinary_compact,
                profile_expires_at=1006,
            )
        )
        carrier_verifier = InstalledGeometryCarrierVerifier(
            rfc8785.dumps({carrier_key["kid"]: carrier_key}),
            carrier_context,
            gv,
            ("EdDSA",),
        )

        class GeometrySigner:
            def sign(self, message, **kwargs):
                return evaluator.sign(message)

        issued = InstalledGeometryCarrierIssuer(
            producer,
            GeometrySigner(),
            carrier_verifier,
            "EdDSA",
            carrier_key["kid"],
        ).issue(now=1000, clock_healthy=True)

        carrier = issued.compact
        invocation = replace(invocation, geometry_body_bytes=None)

    def receive(received, signed_carrier, now, clock_healthy):
        if received != invocation:
            raise ValueError("unexpected invocation")
        replay = ReplayLedger(ledger)
        if cross_zone:
            protected = InstalledRequestAssociationVerifier(
                InvocationSource(),
                pv,
                replay,
                algorithm,
                True,
                AssociationGeometryCarrier(signed_carrier, carrier_verifier),
            )
            native = InstalledNativeEvaluationVerifier(
                protected, dv, boundary_verifier=bv, software_source=software
            )
        else:
            av = InstalledRequestAssociationVerifier(
                InvocationSource(), pv, replay, algorithm
            )
            native = InstalledNativeEvaluationVerifier(
                av, dv, gv, 1000, 1006, boundary_verifier=bv, software_source=software
            )
        return evaluate_invocation(
            native, received, now=now, clock_healthy=clock_healthy
        )

    return PendingAction(invocation, ledger, receive, carrier)
