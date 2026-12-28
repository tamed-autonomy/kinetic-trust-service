"""Public offline integration adapters. Local evidence is synthetic.

This is a single-zone deployment. Do not use its generated credentials,
simulated source authentication or local grants in production.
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
    RequestContextFailure,
)

from kinetic_trust_service import Invocation, evaluate_invocation

from .clock import Clock, SimulatedClock, SystemClock
from .flight_recorder import FlightRecorder
from .oracle import LocalOracle
from .providers import install_sources
from .readiness import install_readiness
from .refusal import VALID, refuse, refuse_error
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
    "SimulatedClock",
    "SystemClock",
]

_LOG = logging.getLogger("kinetic_trust_service.v3")

# Lifetimes from the moment of issuance. The earliest one ends the action.
_PROOF_SECONDS = 8
_EVALUATION_SECONDS = 6
_PARTICIPATION_SECONDS = 5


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
    _operation: bytes
    _ledger: Path
    _receive: Callable
    _carrier: str | None
    _clock: Clock

    def _check_again(self):
        """Evaluate now an action whose request is already reserved."""
        return self._receive(self.invocation, self._carrier, reserved=True)

    def _send(self):
        """Evaluate over transport, which has to deliver the action and its reply."""
        if (
            self._carrier is not None
            and self.invocation.geometry_body_bytes is not None
        ):
            # A crossing has no place for this field, so the receiver would see
            # the real request and reserve it. Judge the substitute here instead.
            return self._check_again()
        try:
            result = exercise_authenticated_transport(
                self.invocation,
                evaluate=self._receive,
                invocation_evidence=self.invocation.invocation_evidence,
                carrier=self._carrier,
            )
        except Exception as error:
            return refuse_error(self.invocation, error, "TRANSPORT_ERROR")
        if self._carrier is None:
            return result
        wrong, result = result
        if result.reason == VALID and wrong.reason != "RB_CARRIER":
            _LOG.error("carrier verification did not refuse a wrong carrier")
            result = refuse(result, "RB_CARRIER")
        return result

    def dispatch(self, target: Path, *, transport: bool = False) -> Outcome:
        over_transport = transport or self._carrier is not None
        result = self._send() if over_transport else self._receive(self.invocation)
        # The invocation may be a substitute. The record names the real operation.
        report = ReportTarget(target, self._operation, FlightRecorder(self._ledger))
        written, result = report.dispatch(
            result, clock=self._clock, check_again=self._check_again
        )
        return Outcome(
            written,
            result.reason,
            result.supervision,
            result.association.proof_reason,
            getattr(result.readiness, "verified_signature_scope", None),
        )


class _NoReservation:
    """Judge a request without reserving it.

    A substitute must not use up the real request's identifiers, and a request
    that this receiver already reserved needs no second reservation.
    """

    def reserve(self, **scope):
        return "RB_BOUND"


def _install_demo_threshold(tools, invocation, now, level, fault):
    """Have a local group sign the already constructed invocation.

    Participation covers one second. The fixture tool never exports its shares, so
    each further second enrols a new group for the same artifacts.
    """
    from kinetic_trust_library.v3.frost_ed25519 import (
        FrostTranscript,
        frost_participation_message,
        install_frost_ed25519_policy,
    )
    from kinetic_trust_library.v3.threshold_assurance import (
        InstalledThresholdPolicy,
        Level3ThresholdBinding,
        ThresholdBinding,
    )

    total, minimum = (5, 3) if level == 3 else (3, 2)
    profile_id = f"urn:ktp:example:frost-ed25519-{minimum}of{total}"
    binding_type = Level3ThresholdBinding if level == 3 else ThresholdBinding
    digest = hashlib.sha384 if level == 3 else sha256
    artifacts = (
        invocation.request_bytes,
        invocation.compact_proof.encode("ascii"),
        invocation.attestation_bytes,
        invocation.decision_bytes,
    )
    issued = binding_type(
        profile_id, *(digest(raw).hexdigest() for raw in artifacts), now
    )

    def enrol(binding):
        expires_at = binding.evaluated_at + _PARTICIPATION_SECONDS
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
        first, second, *others = shares
        shares = {
            None: shares,
            "missing": shares[:-1],
            "swapped": ((first[0], second[1]), (second[0], first[1]), *others),
        }[fault]
        transcript = FrostTranscript(
            bytes(fixture["signing_package"]), shares, expires_at
        )

        class TranscriptSource:
            def fetch(self, expected):
                return transcript if expected == binding else None

        return install_frost_ed25519_policy(
            verifier=tools / "ktp-frost-ed25519-verifier",
            profile_id=profile_id,
            public_keys=bytes(fixture["public_keys"]),
            members=members,
            minimum_signers=minimum,
            transcripts=TranscriptSource(),
            level=level,
        )

    group = enrol(issued)

    class Participation:
        def verify(self, binding):
            if replace(binding, evaluated_at=now) != issued:
                return None
            current = group if binding == issued else enrol(binding)
            return current.source.verify(binding)

    return InstalledThresholdPolicy(
        profile_id, group.members, minimum, Participation(), level
    )


def prepare_action(
    configuration: dict,
    *,
    read: Callable[[], Observation],
    ledger: Path,
    clock: Clock | None = None,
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
    if oracle is None:
        oracle = LocalOracle(clock=clock)
    elif clock is not None:
        raise ValueError("the Oracle already has a clock")
    clock = oracle.clock
    issued_at = clock.read()
    if not issued_at.healthy:
        raise IssuanceFailure("proof issuance requires a healthy clock")
    now = issued_at.time
    proof_expires_at = now + _PROOF_SECONDS
    evaluation_expires_at = now + _EVALUATION_SECONDS
    level = oracle.level
    if level == 3 and (cross_zone or frost_tools is None):
        raise UnsupportedDeployment("Level 3 requires local geometry and 3-of-5 FROST")
    algorithm = "sha384" if level == 3 else "sha256"
    operation = inputs["operation"]
    readiness = install_readiness(inputs, level, algorithm, now)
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
        computed = software.compute(rfc8785.dumps(operation), evaluated_at=now)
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
                exp=proof_expires_at,
                zone="zone:alpha",
                advancement_floor=0,
            )
        )
        claims = NativeCoreClaimsSource(core, standing, context, metadata)
        issued = InstalledProofIssuer(claims, signer, pv, "EdDSA", kid).issue(
            now=now, clock_healthy=True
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
    geometry = json.loads(producer.produce(evaluated_at=now))
    association_bytes = rfc8785.dumps(geometry["association"])
    gv = InstalledGeometryVerifier(producer, pv, algorithm)

    class InvocationSource:
        def reconstruct(self, evidence, *, evaluated_at):
            if evidence != b"fixture-actual-invocation":
                raise RequestContextFailure("RB_CONTEXT")
            return actual_bytes

    invocation = Invocation(
        request_bytes=actual_bytes,
        association_bytes=association_bytes,
        compact_proof=ordinary_compact,
        decision_bytes=readiness.decision_for(ordinary_compact, proof_expires_at),
        attestation_bytes=readiness.attestation_bytes,
        invocation_evidence=b"fixture-actual-invocation",
        geometry_body_bytes=rfc8785.dumps(geometry),
    )

    policy = None
    if frost_tools is not None:
        policy = _install_demo_threshold(
            frost_tools.resolve(), invocation, now, level, threshold_fault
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
            not_before=now - 200,
            not_after=now + 1000,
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
                    evaluated_at=now,
                ),
                request=actual,
                proof=ordinary_compact,
                profile_expires_at=evaluation_expires_at,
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
        ).issue(now=now, clock_healthy=True)

        carrier = issued.compact
        invocation = replace(invocation, geometry_body_bytes=None)

    def evaluate(received, signed_carrier, reading, reserved):
        substituted = received != invocation or signed_carrier != carrier
        reserve = not substituted and not reserved
        replay = ReplayLedger(ledger) if reserve else _NoReservation()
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
                av,
                dv,
                gv,
                now,
                evaluation_expires_at,
                boundary_verifier=bv,
                software_source=software,
            )
        result = evaluate_invocation(
            native, received, now=reading.time, clock_healthy=reading.healthy
        )
        if substituted and result.reason == VALID:
            # Even another spelling of the same request is not what was issued.
            return refuse(result, "RB_CONTEXT")
        return result

    def receive(received, signed_carrier=None, *, reserved=False):
        try:
            return evaluate(received, signed_carrier, clock.read(), reserved)
        except Exception as error:
            return refuse_error(received, error, "EVALUATION_ERROR")

    return PendingAction(invocation, actual_bytes, ledger, receive, carrier, clock)
