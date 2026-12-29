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
from functools import partial
from hashlib import sha256
from pathlib import Path
from typing import Callable, ContextManager, Mapping

import rfc8785
from kinetic_trust_library import (
    InstalledNativeEvaluationVerifier,
    InstalledZoneMassCeiling,
    NativeEvaluationResult,
    ValidationError,
    wire_number,
)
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
from kinetic_trust_library.v3.request_binding import digest_complete_proof
from kinetic_trust_library.v3.soul import SoulGateState

from kinetic_trust_service import Invocation, evaluate_invocation
from kinetic_trust_service.server.common.account import (
    Accounts,
    classified_risk,
    known,
)
from kinetic_trust_service.server.common.decision import VALID, decide, decide_error
from kinetic_trust_service.server.common.sources import (
    BreachUnknown,
    ObligationsUnknown,
)

from .agents import AgentMemory, is_behind
from .clock import Clock, SimulatedClock, SystemClock
from .flight_recorder import FlightRecorder, IssuanceJournal, ProofIdReused
from .oracle import LocalOracle
from .providers import AFFECTED_OUTSIDE, install_sources
from .readiness import install_readiness
from .sensors import unobserved_factors
from .storage import ReplayLedger, ReportTarget, unmet_condition
from .transport import exercise_authenticated_transport, unsent_fields

# Library builds share one prerelease version, so the dependency accepts older ones.
if "supervision_evidence" not in NativeEvaluationResult.__dataclass_fields__:
    raise ImportError(
        "this Service needs a newer build of kinetic-trust-library 3.0.0.dev0: "
        "install the commit that its CI workflow names"
    )

__all__ = [
    "LocalOracle",
    "Observation",
    "Outcome",
    "PendingAction",
    "prepare_action",
    "UnsupportedDeployment",
    "IssuanceFailure",
    "recover_issuances",
    "recover_reports",
    "SimulatedClock",
    "SystemClock",
]

_LOG = logging.getLogger("kinetic_trust_service.v3")

_UNRECONCILED = "REPAIR_UNRECONCILED"
_SOUL_STOPS = {
    SoulGateState.VETO: "TP_VETO",
    SoulGateState.UNDETERMINED: "TP_UNDETERMINED",
}

# Lifetimes from the moment of issuance. The earliest one ends the action.
_PROOF_SECONDS = 8
_EVALUATION_SECONDS = 6
_PARTICIPATION_SECONDS = 5

# Library's last stage of proof verification. A proof that reaches it passed every
# check: signature, issuer, audience, time, schema and root. After that, only the
# Soul gate that it carries can still refuse the action.
_FULLY_VERIFIED = 8


class IssuanceFailure(ValueError):
    """Local evidence could not produce a verified proof."""


class UnsupportedDeployment(ValueError):
    """A declaration that this local provider cannot safely implement."""


@dataclass(frozen=True)
class Observation:
    """What the product's sources say now.

    ``soul`` gives each declared sovereignty framework's own answer: "clear",
    "veto", or "unanswered". A framework that is left out has not answered. Without
    ``soul``, ``veto`` answers for every framework. A true ``veto`` always stops. Any
    value of it but True or False counts as unknown, which clears nothing.

    ``open_breach`` tells whether the zone's audit holds a breach by this agent
    that nobody has reconciled. Any value but True or False counts as unknown.

    ``obligations`` holds every bond that this agent answers for as a sponsor, each
    as Library's sponsor obligations describe it. The empty tuple says that there
    are none. Anything but a tuple counts as unknown, and then no proof is issued.
    """

    history: tuple[dict, ...]
    stress: float = 0
    veto: bool = False
    soul: Mapping[str, str] | None = None
    open_breach: bool = False
    obligations: tuple[dict, ...] = ()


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


def recover_issuances(ledger: Path):
    """Return the record of every proof that was issued or refused.

    ``ledger`` is the replay database that was passed to ``prepare_action``.
    """
    return IssuanceJournal(ledger).recover()


@dataclass(frozen=True)
class PendingAction:
    """Each dispatch goes through a fresh receiver check and shared reservation."""

    invocation: Invocation
    _operation: bytes
    _ledger: Path
    _receive: Callable
    _fail: Callable
    _carrier: str | None
    _clock: Clock
    _keys_held: ContextManager
    _revoked: Callable[[], bool]
    _memory: AgentMemory

    def _check_again(self):
        """Evaluate now an action whose request is already reserved."""
        return self._receive(self.invocation, self._carrier, reserved=True)

    def _send(self):
        """Evaluate over transport, which has to deliver the action and its reply."""
        if unsent_fields(self.invocation, cross_zone=self._carrier is not None):
            # Without these fields the receiver would see the real request and
            # reserve it. Judge the substitute here instead.
            return self._check_again()
        try:
            result = exercise_authenticated_transport(
                self.invocation,
                evaluate=self._receive,
                invocation_evidence=self.invocation.invocation_evidence,
                carrier=self._carrier,
            )
        except Exception as error:
            return self._fail(self.invocation, error, "TRANSPORT_ERROR")
        if self._carrier is None:
            return result
        wrong, result = result
        if result.reason == VALID and wrong.reason != "RB_CARRIER":
            _LOG.error("carrier verification did not refuse a wrong carrier")
            result = result.refuse("RB_CARRIER")
        return result

    def dispatch(self, target: Path, *, transport: bool = False) -> Outcome:
        over_transport = transport or self._carrier is not None
        result = self._send() if over_transport else self._receive(self.invocation)
        # The invocation may be a substitute. The record names the real operation.
        try:
            report = ReportTarget(
                target,
                self._operation,
                FlightRecorder(self._ledger),
                keys_held=self._keys_held,
                revoked=self._revoked,
                joining=self._memory.within,
            )
            written, result = report.dispatch(
                result, clock=self._clock, check_again=self._check_again
            )
        except Exception:
            # Nothing was recorded, but a low score that was read still counts.
            self._memory.save()
            raise
        return Outcome(
            written,
            result.reason,
            result.supervision,
            result.association.proof_reason,
            getattr(result.readiness, "verified_signature_scope", None),
        )


class _LiveSoftware:
    """Keep the live reading of one evaluation. Library's result omits it."""

    def __init__(self, software):
        self._software = software
        self.core = None

    def assess(self, operation_bytes, *, evaluated_at):
        reading = self._software.assess(operation_bytes, evaluated_at=evaluated_at)
        self.core = reading[0]
        return reading


def _verified_claims(association, issued):
    """Return the proof's KTP claims, if this evaluation verified who signed them.

    Library checks the time only after the signature, issuer and audience. So the
    issued proof is still authentic when its time alone has failed.
    """
    verified = association.proof_verification
    if verified is None:
        return None
    if verified.stage == _FULLY_VERIFIED:
        return json.loads(verified.authenticated_payload_bytes)["ktp"]
    if verified.reason == "TP_TIME" and association.compact_proof == issued.compact:
        return json.loads(issued.payload_bytes)["ktp"]
    return None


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
    """Issue using the public Library pipeline and retain policy for consumption.

    Every attempt that names its request is recorded, whether it issues or not.
    """
    if oracle is None:
        oracle = LocalOracle(clock=clock)
    elif clock is not None:
        raise ValueError("the Oracle already has a clock")
    inputs = deepcopy(configuration)
    attempt = _Attempt(inputs, IssuanceJournal(ledger), oracle)
    try:
        return _issue(
            inputs,
            attempt,
            oracle,
            read=read,
            ledger=ledger,
            frost_tools=frost_tools,
            cross_zone=cross_zone,
            threshold_fault=threshold_fault,
        )
    except Exception as error:
        if not attempt.recorded:
            reason = {
                UnsupportedDeployment: "UNSUPPORTED_DEPLOYMENT",
                ValidationError: "EVIDENCE_INVALID",
            }.get(type(error), "ISSUANCE_ERROR")
            attempt.record("refused", reason)
        attempt.memory.save()
        raise


class _Attempt:
    """One attempt at issuance, and the record of how it ended."""

    def __init__(self, inputs, journal, oracle):
        self.operation = inputs["operation"]
        if known(self.operation["request_id"]) is None:
            raise ValueError("the operation has no readable request ID")
        self.algorithm = "sha384" if oracle.level == 3 else "sha256"
        self.reading = oracle.clock.read()
        self.recorded = False
        self._accounts = Accounts(
            self.operation,
            inputs.get("deployment"),
            AFFECTED_OUTSIDE,
        )
        self._journal = journal
        self._issuer = oracle.issuer
        self._proof_id = known(inputs.get("proof_id"))
        self.memory = AgentMemory(
            journal.database,
            agent=known(self.operation.get("actor")),
            zone="zone:alpha",
        )
        self._hibernating = None

    def live_reading(self, core):
        return self._accounts.reading(core)

    def keep_reading(self, core):
        """Count the reading that this attempt was made with."""
        effective_trust, soul_clear = self.live_reading(core)
        now = self.reading.time
        state = self.memory.keep(
            effective_trust=effective_trust, soul_clear=soul_clear, now=now, start=True
        )
        self._hibernating = state.hibernating
        if is_behind(now, state):
            message = "the clock is behind the last reading of this agent"
            raise self.refused("CLOCK_UNTRUSTED", message, core=core)

    def account(self, **known):
        return self._accounts.of(**known)

    def record(self, outcome, reason, *, core=None, issued=None):
        payload = None if issued is None else json.loads(issued.payload_bytes)
        claims = None if payload is None else payload["ktp"]
        self._journal.record(
            self.account(
                action_risk=classified_risk(core),
                claims=claims,
                core=core,
                hibernating=self._hibernating,
            ),
            operation=self.operation,
            reading=self.reading,
            outcome=outcome,
            reason=reason,
            issuer=self._issuer,
            proof_id=self._proof_id,
            compact_proof=None if issued is None else issued.compact,
            reservation_digest=(
                digest_complete_proof(issued.compact, algorithm=self.algorithm)
                if outcome == "issued"
                else None
            ),
            expires_at=None if payload is None else payload["exp"],
        )
        self.recorded = True

    def refused(self, reason, message, **known):
        self.record("refused", reason, **known)
        return IssuanceFailure(message)


def _issue(
    inputs,
    attempt,
    oracle,
    *,
    read,
    ledger,
    frost_tools,
    cross_zone,
    threshold_fault,
) -> PendingAction:
    record, refused = attempt.record, attempt.refused
    if not attempt.reading.healthy:
        raise refused("CLOCK_UNTRUSTED", "proof issuance requires a healthy clock")
    if known(inputs["action_class"]) is None:
        raise UnsupportedDeployment("The profile names no action class")
    deployment = inputs["deployment"]
    if "enclosure" in deployment:
        raise UnsupportedDeployment(
            "Declared enclosure requires authenticated parent evidence"
        )
    if deployment["peer_share"] != 0:
        raise UnsupportedDeployment("This local provider has no peer evidence")
    if unobserved := unobserved_factors(deployment):
        raise UnsupportedDeployment(
            f"The profile declares no feed for {', '.join(unobserved)}"
        )
    clock = oracle.clock
    now = attempt.reading.time
    proof_expires_at = now + _PROOF_SECONDS
    evaluation_expires_at = now + _EVALUATION_SECONDS
    level = oracle.level
    if level == 1 and frost_tools is not None:
        raise UnsupportedDeployment(
            "Level 1 has no threshold. Pass LocalOracle(2) or LocalOracle(3) with "
            "the FROST tools"
        )
    if level != 1 and frost_tools is None:
        threshold = "3-of-5" if level == 3 else "2-of-3"
        raise UnsupportedDeployment(
            f"Level {level} requires {threshold} FROST. Pass frost_tools, or use "
            "Level 1, which needs none"
        )
    if level == 3 and cross_zone:
        raise UnsupportedDeployment("Level 3 requires local geometry")
    algorithm = attempt.algorithm
    operation = inputs["operation"]
    readiness = install_readiness(inputs, level, algorithm, now)
    # KTP-CORE: every zone defines this. Library reports it when it is missing.
    ceiling = inputs.get("zone_mass_ceiling")
    zone_mass = (
        None if ceiling is None else InstalledZoneMassCeiling("zone:alpha", ceiling)
    )
    pv, signer, kid = oracle.install(
        operation,
        algorithm,
        {} if zone_mass is None else {"zone_mass": wire_number(zone_mass.ceiling)},
    )
    failures = []

    def observe():
        try:
            return read()
        except ValidationError:
            raise
        except Exception as error:
            failures.append(type(error).__name__)
            raise

    software, bv, repair, ambient = install_sources(
        inputs, algorithm, observe, now, zone_mass
    )
    computed = None
    try:
        computed = software.compute(rfc8785.dumps(operation), evaluated_at=now)
    except ValidationError as exc:
        # Library names an open breach by this code. Its other texts are no reasons.
        reason = _UNRECONCILED if str(exc) == _UNRECONCILED else "EVIDENCE_INVALID"
        raise refused(reason, str(exc)) from exc
    except BreachUnknown as exc:
        raise refused("REPAIR_UNAVAILABLE", str(exc)) from exc
    except ObligationsUnknown as exc:
        raise refused("SPONSOR_OBLIGATIONS_UNAVAILABLE", str(exc)) from exc
    except Exception:
        # Library handles a source failure at dispatch. Other errors are defects.
        if not failures:
            raise
    if computed is None:
        # Raised here so that no traceback carries the source's private message.
        _LOG.warning("software source is unavailable: %s", failures[0])
        raise refused("SOFTWARE_SOURCE_UNAVAILABLE", "source unavailable")
    core, context, standing = computed
    # This is a reading too. One below 22 puts the agent into Hibernation.
    attempt.keep_reading(core)
    if core.soul.state is not SoulGateState.CLEAR:
        # No other evidence was needed, so there is nothing to put in a proof.
        reason = _SOUL_STOPS[core.soul.state]
        raise refused(reason, f"Soul does not clear this action ({reason})", core=core)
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
        claims = NativeCoreClaimsSource(
            core,
            standing,
            context,
            metadata,
            previous_measurement=attempt.memory.last_score(
                standing.deployment_digest, now=now
            ),
        )
        issued = InstalledProofIssuer(claims, signer, pv, oracle.algorithm, kid).issue(
            now=now, clock_healthy=True
        )
    except ValidationError as exc:
        raise refused("PROOF_INVALID", str(exc), core=core) from exc
    except Exception:
        record("refused", "ISSUANCE_ERROR", core=core)
        raise
    if issued.verification.reason != "TP_CLEAR":
        raise refused(
            issued.verification.reason,
            f"Trust Proof does not support an action ({issued.verification.reason})",
            core=core,
            issued=issued,
        )
    try:
        record("issued", issued.verification.reason, core=core, issued=issued)
    except ProofIdReused as exc:
        raise refused("PROOF_ID_REUSED", str(exc), core=core) from exc
    score = json.loads(issued.payload_bytes)["ktp"]["e_trust"]
    attempt.memory.keep_score(standing.deployment_digest, score, now=now)
    ordinary_compact = issued.compact
    evaluation = inputs["geometry_profile"]
    evaluation["core_deployment_digest"] = readiness.digest(deployment)
    evaluation["ambient_repair_profile_digest"] = readiness.digest(
        json.loads(ambient.profile_bytes)
    )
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

        issued_carrier = InstalledGeometryCarrierIssuer(
            producer,
            GeometrySigner(),
            carrier_verifier,
            "EdDSA",
            carrier_key["kid"],
        ).issue(now=now, clock_healthy=True)

        carrier = issued_carrier.compact
        invocation = replace(invocation, geometry_body_bytes=None)

    checks = dict(
        boundary_verifier=bv,
        repair_verifier=repair,
        ambient_verifier=ambient,
        zone_mass=zone_mass,
        hibernation_source=attempt.memory.dormancy,
        # Library treats every other requester as a person.
        software_requesters=tuple(inputs.get("software_requesters", ())),
    )

    def evaluate(received, signed_carrier, live, reading, reserve):
        replay = (
            ReplayLedger(ledger, holds_issuances=True) if reserve else _NoReservation()
        )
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
                protected,
                dv,
                software_source=live,
                **checks,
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
                software_source=live,
                **checks,
            )
        return evaluate_invocation(
            native, received, now=reading.time, clock_healthy=reading.healthy
        )

    # The risk that the proof request carries is known, whatever else fails.
    account = partial(
        attempt.account,
        action_risk=actual["demand"]["value"],
        classified_request=actual_bytes,
    )

    def fail(received, error, reason, *, core=None):
        try:
            facts = account(core=core)
        except Exception:
            # The live reading can be the very thing that failed. It stays unknown.
            facts = account()
        return decide_error(received, error, reason, facts)

    def proof_is_invalid(association, reading):
        """Judge the proof itself, even if something else was refused before it."""
        verified = association.proof_verification
        if verified is None and association.compact_proof:
            verified = pv.verify(
                association.compact_proof,
                now=reading.time,
                clock_healthy=reading.healthy,
            )
        return verified is not None and verified.stage != _FULLY_VERIFIED

    def hibernates(live, reading, *, accepted):
        """Count this reading, and tell whether the agent hibernates, if known."""
        if live.core is None:
            return None
        effective_trust, soul_clear = attempt.live_reading(live.core)
        state = attempt.memory.keep(
            effective_trust=effective_trust,
            soul_clear=soul_clear,
            now=reading.time,
            accepted=accepted,
        )
        return None if state is None else state.hibernating

    def receive(received, signed_carrier=None, *, reserved=False):
        substituted = received != invocation or signed_carrier != carrier
        reserve = not substituted and not reserved
        live = _LiveSoftware(software)
        try:
            reading = clock.read()
            try:
                result = evaluate(received, signed_carrier, live, reading, reserve)
            except Exception:
                hibernates(live, reading, accepted=False)
                raise
            # Library reports a good score only if nothing stopped the action before.
            hibernating = hibernates(
                live, reading, accepted=result.hibernation is not None
            )
            claims = _verified_claims(result.association, issued)
            decision = decide(
                result,
                account(claims=claims, core=live.core, hibernating=hibernating),
                proof_is_invalid=proof_is_invalid(result.association, reading),
            )
        except Exception as error:
            return fail(received, error, "EVALUATION_ERROR", core=live.core)
        if decision.reason != VALID:
            return decision
        # Even another spelling of the same request is not what was issued.
        reason = "RB_CONTEXT" if substituted else unmet_condition(decision)
        return decision if reason is None else decision.refuse(reason)

    return PendingAction(
        invocation,
        actual_bytes,
        ledger,
        receive,
        fail,
        carrier,
        clock,
        oracle.keys_held,
        partial(oracle.has_revoked, kid=kid, proof_id=inputs["proof_id"]),
        attempt.memory,
    )
