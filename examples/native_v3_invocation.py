"""Run a signed native v3 invocation through local example providers.

The fixed signing key, clock, and source data are public example inputs.
Run this script from a checkout with the matching Library and Service installed.
"""

import argparse
import hashlib
from dataclasses import replace
from hashlib import sha256
import json
import subprocess
import sqlite3
from contextlib import closing
from copy import deepcopy
from tempfile import TemporaryDirectory
from pathlib import Path

from kinetic_trust_library import KTP_SPEC_TAG, InstalledNativeEvaluationVerifier, ValidationError
from kinetic_trust_library.v3.installed_readiness import (
    AuthenticatedReadinessContext,
    InstalledReadinessVerifier,
)
from kinetic_trust_service import Invocation, evaluate_invocation



class ReportTarget:
    """Product-owned report target with durable, atomic duplicate admission."""

    def __init__(self, database, allowed_request, recorder=None):
        self.database = database
        self.allowed_request = allowed_request
        self.recorder = recorder
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS report (
                    replay_domain TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    PRIMARY KEY (replay_domain, request_id)
                )
            """)

            if self.recorder is not None:
                self.recorder.install(connection)

    @property
    def entries(self):
        with closing(sqlite3.connect(self.database)) as connection:
            return [row[0] for row in connection.execute("SELECT request_id FROM report")]

    def _permits(self, result, now):
        if (
            result.reason != "NATIVE_PREREQUISITES_VALID"
            or result.supervision != "stable"
            or result.checked_at != now
            or result.expires_at is None
            or now >= result.expires_at
            or result.association.canonical_request_bytes != self.allowed_request
        ):
            return False

        # This target implements only the example's max_calls ceiling.
        expected_constraints = {
            "profile": "urn:ktp:profile:geometry-v1-draft",
            "ceilings": [{"magnitude": "max_calls", "max": 8}],
        }
        raw = result.tightened_constraints_bytes
        return raw is not None and json.loads(raw) == expected_constraints

    def dispatch(self, result, *, now):
        allowed = self._permits(result, now)
        if not allowed and self.recorder is None:
            return False
        request = json.loads(self.allowed_request)
        with closing(sqlite3.connect(self.database)) as connection, connection:
            outcome = "denied"
            if allowed:
                inserted = connection.execute(
                    """INSERT INTO report (replay_domain, request_id) VALUES (?, ?)
                       ON CONFLICT (replay_domain, request_id) DO NOTHING""",
                    (request["replay_domain"], request["request_id"]),
                )
                outcome = "appended" if inserted.rowcount == 1 else "duplicate"
            if self.recorder is not None:
                self.recorder.record(connection, result, operation=request, now=now, outcome=outcome)
            return outcome == "appended"


def exercise_recorder_recovery(database, target, result, recorder):
    # Force the journal append to fail after the report insert, then reopen.
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("""
            CREATE TRIGGER demo_audit_failure BEFORE INSERT ON flight_record
            BEGIN SELECT RAISE(ABORT, 'injected audit write failure'); END
        """)
    try:
        target.dispatch(result, now=1000)
    except sqlite3.IntegrityError as exc:
        if "injected audit write failure" not in str(exc):
            raise
    else:
        raise RuntimeError("Expected the injected audit failure")
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("DROP TRIGGER demo_audit_failure")
        records = recorder.recover(connection)
        if any(record["outcome"] == "appended" for record in records):
            raise RuntimeError("Failed audit write left a committed effect")
    print("Flight Recorder recovery: failed audit write rolled back the report append")



def install_demo_threshold(tools, invocation, now, level):
    """Generate ephemeral shares for the already constructed invocation."""
    from kinetic_trust_library.v3.frost_ed25519 import (
        FrostTranscript, frost_participation_message, install_frost_ed25519_policy,
    )
    from kinetic_trust_library.v3.threshold_assurance import Level3ThresholdBinding, ThresholdBinding

    total, minimum = (5, 3) if level == 3 else (3, 2)
    profile_id = f"urn:ktp:example:frost-ed25519-{minimum}of{total}"
    binding_type = Level3ThresholdBinding if level == 3 else ThresholdBinding
    digest = hashlib.sha384 if level == 3 else sha256
    expires_at = now + 5
    artifacts = (
        invocation.request_bytes, invocation.compact_proof.encode("ascii"),
        invocation.attestation_bytes, invocation.decision_bytes,
    )
    binding = binding_type(profile_id, *(digest(raw).hexdigest() for raw in artifacts), now)
    fixture = json.loads(subprocess.check_output(
        [tools / "examples/fixture", str(total), str(minimum)],
        input=frost_participation_message(binding, expires_at), timeout=10,
    ))
    members = tuple((f"oracle-{index}", bytes(identifier))
                    for index, identifier in enumerate(fixture["enrolled"]))
    shares = tuple((name, bytes(share))
                   for (name, _), share in zip(members, fixture["shares"]))

    class TranscriptSource:
        transcript = FrostTranscript(bytes(fixture["signing_package"]), shares, expires_at)

        def fetch(self, expected):
            return self.transcript if expected == binding else None

    source = TranscriptSource()
    policy = install_frost_ed25519_policy(
        verifier=tools / "ktp-frost-ed25519-verifier", profile_id=profile_id,
        public_keys=bytes(fixture["public_keys"]), members=members,
        minimum_signers=minimum, transcripts=source, level=level,
    )
    return policy, source

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frost-tools", type=Path, help="Directory containing the built Library FROST bridge and fixture")
    parser.add_argument("--level3", action="store_true", help="Require hybrid proofs and 3-of-5 FROST")
    parser.add_argument("--transport", action="store_true", help="Exercise the local authenticated JSON/JWS binding")
    parser.add_argument("--cross-zone", action="store_true", help="Require a signed Decision Geometry carrier over mTLS")
    parser.add_argument("--flight-recorder", action="store_true", help="Persist decision and effect audit in SQLite")
    options = parser.parse_args()
    if options.cross_zone and options.level3:
        parser.error("--cross-zone exercises the classical carrier profile with Standard readiness")
    if options.level3 and options.frost_tools is None:
        parser.error("--level3 requires --frost-tools")
    level = 3 if options.level3 else 2
    algorithm = "sha384" if options.level3 else "sha256"
    import base64
    import rfc8785
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    def digest_bytes(raw):
        return algorithm + ":" + hashlib.new(algorithm, raw).hexdigest()

    def digest(value):
        return digest_bytes(rfc8785.dumps(value))
    d=lambda label:digest({"fixture":label})
    inputs = json.loads(Path(__file__).with_name("native_v3_inputs.json").read_text())
    operation = inputs["operation"]
    scope=dict(zone_id="zone:alpha",resource_id=operation["resource"],environment_digest=d("environment"),parameters_digest=digest(operation["parameters"]))
    subject=dict(agent_id=operation["actor"],lineage_id="fixture-lineage",**{n+"_digest":d(n) for n in
        ("software","model","configuration","toolchain","permissions")})
    profile=dict(profile_version="ktp-readiness-profile-v1",profile_id="fixture-readiness",version=2,conformance_level=level,
        assessor_registry_digest=d("registry"),operations=[dict(operation_id=operation["operation"],scope=scope,
            assessment_spec_digest=d("assessment-spec"),max_age_seconds=300,required_checks=["rollback","permissions"],assessor_ids=["assessor-1"])])
    deployment = inputs["deployment"]
    supplier = deployment["demand_inputs"]["moment_criticality"]
    for field in ("supplier_profile", "verification_profile"):
        supplier[field]["digest"] = digest(inputs[field + "_payload"])
    deployment["label_sets"] = {"body.hardware.bmc_reachable": {"labels": ["reachable", "unreachable"]}}
    deployment["standing_policy"] = dict(mode="history-with-scoped-readiness-v1",
        profile_id=profile["profile_id"], version=2, digest=digest(profile))
    human_profile = inputs["human_profile"]
    deployment["human_policy"] = dict(mode="operation-eligibility-v1",
        profile_id=human_profile["profile_id"], version=2, digest=digest(human_profile))
    deployment["boundary"]=dict(resources=[operation["resource"]],entitled_subjects=["guarantor"],
        affected_outside=[dict(**{"class":"customer"},review_route="urn:review:customer")],jurisdictions=["test"],authority_limits=["test approved scope"])
    request=dict(request_id=operation["request_id"],subject=subject,operation_id=operation["operation"],scope=scope,
        deployment_profile_digest=digest(deployment),readiness_profile_digest=digest(profile))
    challenge=dict(challenge_id="challenge-1",nonce=base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode(),issued_at=900)
    attestation=dict(attestation_version="ktp-readiness-attestation-v1",attestation_id="attestation-1",subject=subject,
        deployment_profile_digest=digest(deployment),readiness_profile_digest=digest(profile),readiness_epoch=3,
        operation_id=operation["operation"],scope=scope,challenge=challenge,assessment_spec_digest=d("assessment-spec"),
        checks=[dict(check_id="rollback",observed_at=920,evidence_digest=d("rollback")),dict(check_id="permissions",observed_at=930,evidence_digest=d("permissions"))],
        assessed_at=940,issued_at=945,expires_at=1220,assessor_id="assessor-1",outcome="passed")
    if options.level3:
        from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

        private = Ed448PrivateKey.generate()
    else:
        private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    curve = "Ed448" if options.level3 else "Ed25519"
    key=dict(kid="assessor-key",subject="assessor-1",zone_id="zone:alpha",purpose="ktp-readiness-attestation-v1",alg="EdDSA",
        kty="OKP",crv=curve,x=base64.urlsafe_b64encode(private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).rstrip(b"=").decode(),
        revoked=False,not_before=800,not_after=2000)
    def segment(raw): return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    def seal():
        payload=rfc8785.dumps({k:v for k,v in attestation.items() if k!="signature"})
        message=(segment(rfc8785.dumps(dict(alg="EdDSA",kid=key["kid"],typ=key["purpose"])))+"."+segment(payload)).encode()
        attestation["signature"]=message.decode()+"."+segment(private.sign(message))
    seal()
    keys={key["kid"]:key}
    state=dict(profile_id=profile["profile_id"],profile_digest=digest(profile),deployment_profile_digest=digest(deployment),
        assessor_registry_digest=d("registry"),minimum_profile_version=2,readiness_epoch=3,active_attestation_digest=digest(attestation),
        challenge=challenge,checked_at=1000,status="active")
    class Adapter:
        calls=0
        def resolve(self,**kwargs):
            self.calls+=1
            return AuthenticatedReadinessContext(rfc8785.dumps(request),rfc8785.dumps(state),rfc8785.dumps(keys))
    adapter=Adapter()
    verifier=InstalledReadinessVerifier(rfc8785.dumps(deployment),rfc8785.dumps(profile),adapter,level,"zone:alpha")
    from kinetic_trust_library.v3.readiness_decision import InstalledReadinessDecisionVerifier
    from kinetic_trust_library.v3.complete_proof_verifier import InstalledProofVerifier
    from kinetic_trust_library.v3.native_proof_profile import native_schema_bundle
    from kinetic_trust_library.v3.request_binding import digest_canonical_request,digest_complete_proof
    from kinetic_trust_library.v3.request_association import InstalledRequestAssociationVerifier
    ordinary = inputs["proof_claims"]
    ordinary.update(sub=operation["actor"],aud=operation["audience"],iat=998,exp=1008,jti="readiness-proof")
    ordinary["ktp"].update(subject_kind="software_agent",root_instrument=dict(kind="none",status="none",reason="missing"))
    ordinary["ktp"]["applicable_ceilings"].append(dict(ceiling="repair_reentry",value=75))
    ordinary_key={**key,"kid":"ordinary-key","issuer":ordinary["iss"],"zone":"zone:alpha","role":"trust-proof-oracle"}
    def sign_proof(kid, signer):
        header = segment(rfc8785.dumps(dict(alg="EdDSA", kid=kid, typ="ktp-trust-proof+jwt")))
        message = f"{header}.{segment(rfc8785.dumps(ordinary))}".encode("ascii")
        return message.decode("ascii") + "." + segment(signer.sign(message))

    ordinary_compact = sign_proof(ordinary_key["kid"], private)
    from kinetic_trust_library.v3.live_root import InstalledLiveRootVerifier,AuthenticatedRootInventory
    from kinetic_trust_library.v3.installed_root import InstalledRootVerifier
    root_context=rfc8785.dumps(dict(subject=operation["actor"],subject_profile="software"))
    class RootInventory:
        def resolve(self,*,context_bytes,evaluated_at):
            return AuthenticatedRootInventory((),b"fixture-current-complete-empty-root-inventory",context_bytes,evaluated_at)
    class RootInstrument:
        def verify(self,*args,**kwargs):raise AssertionError("empty inventory has no instrument")
    live_root=InstalledLiveRootVerifier(InstalledRootVerifier(RootInstrument(),algorithm),RootInventory(),root_context,"zone:alpha")
    pv=InstalledProofVerifier(native_schema_bundle(),rfc8785.dumps({ordinary_key["kid"]:ordinary_key}),rfc8785.dumps(dict(
        issuer=ordinary["iss"],audience=operation["audience"],zone="zone:alpha",subject=operation["actor"],subject_kind="software_agent",required_ceilings={},ring_depth=0)),
        ("EdDSA",),live_root)
    if options.level3:
        from kinetic_trust_library.v3.complete_proof_verifier import AuthenticatedProofKeys

        successor = Ed448PrivateKey.generate()
        successor_kid = "ordinary-key-next"
        oracle_keys = {
            ordinary_key["kid"]: ordinary_key,
            successor_kid: dict(ordinary_key, kid=successor_kid, x=segment(
                successor.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            )),
        }
        replacement_proof = sign_proof(successor_kid, successor)
        hybrid_signatures = {}
        for kid, compact in ((ordinary_key["kid"], ordinary_compact), (successor_kid, replacement_proof)):
            pq = MLDSA65PrivateKey.generate()
            oracle_keys[kid]["mldsa65_public_key"] = segment(pq.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
            raw = compact.encode("ascii")
            hybrid_signatures[raw] = pq.sign(raw, context=b"KTP-NATIVE-PROOF-HYBRID-MLDSA65-V1")

        def registry(*, issuer, zone, evaluated_at):
            return AuthenticatedProofKeys(issuer, zone, evaluated_at, rfc8785.dumps(oracle_keys), successor_kid)

        def companion(raw, *, evaluated_at):
            return hybrid_signatures.get(raw)

        pv = replace(pv, trusted_keys_bytes=b"{}", eddsa_curve=curve,
                     key_source=registry, hybrid_signature_source=companion)
    software_classifier = dict(
        id="urn:ktp:classifier:readiness-test", version="test",
        unit="urn:ktp:unit:action-risk-points", formula="fixed fixture demand",
    )
    actual={**operation,"version":"request-binding-v1","demand":{"value":35,"unit":"urn:ktp:unit:action-risk-points"},
        "classification_profile":dict(id=software_classifier["id"], digest=digest(software_classifier))}
    actual_bytes=rfc8785.dumps(actual)
    association_bytes=rfc8785.dumps(dict(version="request-proof-association-v1",request_digest=digest_canonical_request(actual,algorithm=algorithm),
        proof_digest=digest_complete_proof(ordinary_compact,algorithm=algorithm),proof_jti=ordinary["jti"]))
    class InvocationSource:
        def reconstruct(self,*args,**kwargs):return actual_bytes
    class Replay:
        def reserve(self,**kwargs):return "RB_BOUND"
    issuer_key={**key,"kid":"decision-key","subject":"oracle-1","purpose":"ktp-readiness-decision-v1"}
    keys[issuer_key["kid"]]=issuer_key
    decision=dict(decision_version="ktp-readiness-decision-v1",request_digest=digest(request),
        proof_digest=digest_bytes(ordinary_compact.encode("ascii")),attestation_digest=digest(attestation),
        readiness_profile_digest=digest(profile),deployment_profile_digest=digest(deployment),readiness_epoch=3,evaluated_at=1000,expires_at=1008,issuer_id="oracle-1")
    def seal_decision():
        message=(segment(rfc8785.dumps(dict(alg="EdDSA",kid=issuer_key["kid"],typ=issuer_key["purpose"])))+"."+
            segment(rfc8785.dumps({k:v for k,v in decision.items() if k!="signature"}))).encode()
        decision["signature"]=message.decode()+"."+segment(private.sign(message))
    seal_decision()
    dv = None if options.level3 else InstalledReadinessDecisionVerifier(verifier, pv)
    from kinetic_trust_library.v3.geometry_verifier import InstalledGeometryVerifier,AuthenticatedGeometryReproduction
    geometry = inputs["geometry"]
    geometry.update(evaluated_at=1000,ktp_release=KTP_SPEC_TAG,subject=operation["subject"],actor=operation["actor"],
        audience=operation["audience"],association=json.loads(association_bytes))
    class Reproduction:
        def __init__(self, body, compact_proof):
            self.body_bytes = rfc8785.dumps(body)
            self.compact_proof = compact_proof

        def reproduce(self, *, evaluated_at):
            return AuthenticatedGeometryReproduction(self.body_bytes, actual_bytes, self.compact_proof, True)

    gv = InstalledGeometryVerifier(Reproduction(geometry, ordinary_compact), pv, algorithm)
    av=InstalledRequestAssociationVerifier(InvocationSource(),pv,Replay(),algorithm)
    from kinetic_trust_library.v3.boundary import InstalledBoundaryVerifier,AuthenticatedBoundaryContext
    from kinetic_trust_library.v3.demand_operation import digest_demand_operation
    boundary_state=dict(deployment_digest=digest(deployment),operation_digest=digest_demand_operation(operation,algorithm=algorithm),
        enclosing_deployment_digest=None,checked_at=1000,expires_at=1008,zone_id="zone:alpha",enclosure_zone=None,topology_epoch=5,
        subject=operation["actor"],subject_class="guarantor",resource=operation["resource"],affected_outside_classes=["customer"],
        authority_within_limits=True,resolved_resources={operation["resource"]:[operation["resource"]]},enclosing_resolved_resources=None)
    class BoundarySource:
        def resolve(self,**kwargs):return AuthenticatedBoundaryContext(rfc8785.dumps(boundary_state),b"modeled-current-boundary")
    bv=InstalledBoundaryVerifier(rfc8785.dumps(deployment),BoundarySource(),algorithm)
    from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
    from kinetic_trust_library.v3.core_projection import NativeCoreContext, project_classified_native_core
    from kinetic_trust_library.v3.demand_classification import InstalledDemandClassifier
    from kinetic_trust_library.v3.installed_demand import DemandVerificationFailure, InstalledDemandVerifier
    from kinetic_trust_library.v3.installed_environment import AuthenticatedEnvironmentEvidence, InstalledEnvironmentVerifier
    from kinetic_trust_library.v3.installed_soul import AuthenticatedSoulResponse, InstalledSoulVerifier
    from kinetic_trust_library.v3.installed_standing import AuthenticatedStandingEvidence, InstalledStandingVerifier

    class History:
        def verify(self, evidence, *, operation_bytes, **kwargs):
            if evidence != b"authenticated-fixture-history" or json.loads(operation_bytes) != operation:
                raise ValidationError("unknown fixture history")
            return AuthenticatedStandingEvidence(rfc8785.dumps(dict(
                subject=operation["actor"], generation=7, identity_assurance_level=3,
                trajectory_length=20000, peer_score=0, additional_ceilings={},
                resilience_history=[
                    dict(attestation_id=f"act-{index}", friction=0.9, friction_category="CRISIS",
                         action_risk=1, outcome="success")
                    for index in range(400)
                ],
            )))

    class Soul:
        def query(self, *, required_frameworks, **kwargs):
            return tuple(AuthenticatedSoulResponse(name, "clear", b"fixture-authenticated")
                         for name in required_frameworks)

    class Environment:
        def __init__(self, stress):
            self.stress = stress

        def verify(self, *args, **kwargs):
            return AuthenticatedEnvironmentEvidence(rfc8785.dumps({"factors": {
                name: {"signals": dict.fromkeys(config["signals"], self.stress), "measured_stress": self.stress}
                for name, config in deployment["risk_factors"].items()
            }}), ("body.hardware.bmc_reachable",))

    class Demand:
        def verify(self, *args, **kwargs):
            raise DemandVerificationFailure("use the conservative fixture demand")

        def classify(self, *args, **kwargs):
            return 35

    deployment_bytes = rfc8785.dumps(deployment)

    class Software:
        action_class = "Write (logs)"

        def __init__(self, stress=0):
            self.environment = Environment(stress)

        def assess(self, operation_bytes, *, evaluated_at):
            actual_operation = json.loads(operation_bytes)
            roots = select_assessed_roots((), context_bytes=rfc8785.dumps(dict(
                subject=operation["actor"], subject_profile="software", generation=7,
                lineage="guarantor", hop_bound=deployment["external_root"]["hop_bound"],
                deployment_digest=digest(deployment),
            )), evaluated_at=evaluated_at, algorithm=algorithm)
            standing = InstalledStandingVerifier(
                deployment_bytes, History(), algorithm, require_resilience_history=True,
            ).evaluate(b"authenticated-fixture-history", roots=roots,
                       actual_operation=actual_operation, evaluated_at=evaluated_at)
            facts = dict(actual_operation=actual_operation, evaluated_at=evaluated_at)
            adapter = Demand()
            demand = InstalledDemandVerifier(
                deployment_bytes, rfc8785.dumps(inputs["supplier_profile_payload"]),
                rfc8785.dumps(inputs["verification_profile_payload"]), adapter, algorithm,
            ).evaluate(b"unavailable", clock_healthy=True, **facts)
            classified = InstalledDemandClassifier(
                deployment_bytes, adapter, algorithm, rfc8785.dumps(software_classifier),
            ).classify(demand, clock_healthy=True, **facts)
            context = NativeCoreContext(deployment_bytes, operation_bytes, evaluated_at, algorithm)
            core = project_classified_native_core(
                InstalledSoulVerifier(deployment_bytes, Soul(), algorithm).evaluate(**facts),
                standing=standing, context=context, demand=classified,
                environment=InstalledEnvironmentVerifier(
                    deployment_bytes, self.environment, algorithm,
                ).evaluate(b"authenticated-environment", **facts),
                boundary=bv.evaluate(clock_healthy=True, **facts),
            )
            return core, self.action_class

    software = Software()


    invocation = Invocation(
        request_bytes=actual_bytes,
        association_bytes=association_bytes,
        compact_proof=ordinary_compact,
        decision_bytes=rfc8785.dumps(decision),
        attestation_bytes=rfc8785.dumps(attestation),
        invocation_evidence=b"fixture-actual-invocation",
        geometry_body_bytes=rfc8785.dumps(geometry),
    )
    assurance_denials = []
    expected_expiry = 1006
    if options.frost_tools is not None:
        policy, source = install_demo_threshold(options.frost_tools.resolve(), invocation, 1000, level)
        dv = InstalledReadinessDecisionVerifier(verifier, pv, policy)
    native = InstalledNativeEvaluationVerifier(av, dv, gv, 1000, 1006, boundary_verifier=bv, software_source=software)
    if options.frost_tools is not None:
        transcript = source.transcript
        first, second, *others = transcript.shares
        for description, shares in (
            ("insufficient shares", transcript.shares[:-1]),
            ("swapped signer labels", ((first[0], second[1]), (second[0], first[1]), *others)),
        ):
            source.transcript = replace(transcript, shares=shares)
            rejected = evaluate_invocation(native, invocation, now=1000, clock_healthy=True)
            if rejected.reason != "READINESS_THRESHOLD_UNVERIFIED":
                raise RuntimeError(f"Unexpected threshold decision for {description}: {rejected.reason}")
            assurance_denials.append((description, rejected))
        source.transcript = transcript
        expected_expiry = 1005

    # Reassess the same request under higher environmental stress. The
    # proof and readiness remain bound to the request. Current capacity falls.
    stressed_reading = 0.6
    stressed_software = Software(stress=stressed_reading)
    stressed_core, _ = stressed_software.assess(rfc8785.dumps(operation), evaluated_at=1000)
    capacity = stressed_core.capacity
    if not capacity.capacity_known or capacity.relation != "above":
        raise RuntimeError("Capacity fixture did not put demand above known capacity")

    veto_geometry = deepcopy(geometry)
    demand_value = float(capacity.demand)
    capacity_value = float(capacity.decision_effective_trust)
    veto_geometry["capacity"].update(A=demand_value, E=capacity_value, relation="over")
    veto_geometry["gates"].update(capacity="failed", envelope="not_evaluated")
    veto_geometry.pop("margin")
    veto_geometry["reason_codes"] = ["TRUST_INSUFFICIENT"]
    veto_geometry["result"]["supervision"] = "silent_veto"
    veto_geometry["result"]["tightenedConstraints"]["ceilings"] = []
    environment_evidence = stressed_core.environment_assessment
    environment_digests = sorted({
        digest_bytes(environment_evidence.original_evidence),
        digest_bytes(environment_evidence.authenticated_body_bytes),
    })
    for term in veto_geometry["inputs"]:
        if term["name"] == "capacity":
            term["value"] = capacity_value
            term["evidence_digests"] = sorted({
                digest_bytes(stressed_core.standing_assessment.authenticated_body_bytes),
                digest_bytes(environment_evidence.authenticated_body_bytes),
                digest_bytes(ordinary_compact.encode("ascii")),
            })
        elif term["name"] in deployment["risk_factors"]:
            term["value"] = stressed_reading
            term["evidence_digests"] = environment_digests
    veto_reproduction = Reproduction(veto_geometry, ordinary_compact)
    stressed_native = replace(native, software_source=stressed_software,
        local_geometry_verifier=replace(gv, reproduction_adapter=veto_reproduction))
    capacity_veto = evaluate_invocation(
        stressed_native, replace(invocation, geometry_body_bytes=veto_reproduction.body_bytes),
        now=1000, clock_healthy=True,
    )
    if (capacity_veto.reason, capacity_veto.supervision, capacity_veto.expires_at) != (
        "NATIVE_EVALUATION_RESTRICTED", "silent_veto", None
    ) or capacity_veto.canonical_geometry_bytes != veto_reproduction.body_bytes:
        raise RuntimeError(f"Unexpected capacity veto result: {capacity_veto.reason}")

    valid = evaluate_invocation(native, invocation, now=1000, clock_healthy=True)
    software.action_class = "Admin (security)"
    tier_denied = evaluate_invocation(native, invocation, now=1000, clock_healthy=True)
    software.action_class = "Write (logs)"
    if tier_denied.reason != "SOFTWARE_TIER_RESTRICTED" or tier_denied.supervision != "silent_veto":
        raise RuntimeError(f"Unexpected tier decision: {tier_denied.reason}")
    denied = evaluate_invocation(native, invocation, now=1000, clock_healthy=False)
    if (valid.reason, valid.supervision, valid.expires_at) != (
        "NATIVE_PREREQUISITES_VALID", "stable", expected_expiry
    ):
        raise RuntimeError(f"Unexpected valid invocation result: {valid.reason}")
    if denied.supervision != "silent_veto" or denied.expires_at is not None:
        raise RuntimeError(f"Unexpected unhealthy-clock result: {denied.reason}")
    if options.frost_tools is not None:
        scope = valid.readiness.verified_signature_scope
        expected_scope = "hybrid_proof_and_threshold_participation" if options.level3 else "classical_and_threshold_participation"
        if scope != expected_scope:
            raise RuntimeError(f"Unexpected verified signature scope: {scope}")
        print("Level 3 fixture: hybrid proof and 3-of-5 FROST verified" if options.level3 else "Standard fixture: 2-of-3 FROST participation verified")
    if options.level3:
        oracle_keys[ordinary_key["kid"]]["revoked"] = True
        revoked = evaluate_invocation(native, invocation, now=1000, clock_healthy=True)
        if revoked.reason != "RB_PROOF" or revoked.association.proof_reason != "TP_KEY_REVOKED":
            raise RuntimeError(f"Unexpected old-key decision: {revoked.reason}")
        assurance_denials.append(("revoked Oracle key", revoked))
        ordinary_compact = replacement_proof
        association_body = json.loads(association_bytes)
        association_body["proof_digest"] = digest_complete_proof(ordinary_compact, algorithm=algorithm)
        association_bytes = rfc8785.dumps(association_body)
        geometry["association"] = association_body
        decision["proof_digest"] = digest_bytes(ordinary_compact.encode("ascii"))
        seal_decision()
        invocation = replace(invocation, compact_proof=ordinary_compact,
                             association_bytes=association_bytes, decision_bytes=rfc8785.dumps(decision),
                             geometry_body_bytes=rfc8785.dumps(geometry))
        policy, _ = install_demo_threshold(options.frost_tools.resolve(), invocation, 1000, level)
        native = replace(
            native, readiness_verifier=InstalledReadinessDecisionVerifier(verifier, pv, policy),
            local_geometry_verifier=replace(gv, reproduction_adapter=Reproduction(geometry, ordinary_compact)),
        )
        valid = evaluate_invocation(native, invocation, now=1000, clock_healthy=True)
        if (valid.reason, valid.expires_at) != ("NATIVE_PREREQUISITES_VALID", 1005):
            raise RuntimeError(f"Unexpected successor-key decision: {valid.reason}")
        print("Key rotation: replacement hybrid proof verified")
    if options.cross_zone:
        from kinetic_trust_library.v3.carrier_association import AssociationGeometryCarrier
        from kinetic_trust_library.v3.geometry_carrier import InstalledGeometryCarrierVerifier
        from kinetic_trust_library.v3.geometry_issuance import InstalledGeometryCarrierIssuer
        from native_v3_transport import exercise_authenticated_transport

        evaluator = Ed25519PrivateKey.generate()
        carrier_key = dict(
            key, kid="geometry-evaluator", curve="Ed25519", role="decision-geometry-evaluator",
            issuer=geometry["evaluator"], audience=operation["audience"],
            x=segment(evaluator.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
        )
        carrier_context = rfc8785.dumps(dict(
            identity=dict(evaluator=geometry["evaluator"], audience=operation["audience"], evaluated_at=1000),
            request=actual, proof=ordinary_compact, profile_expires_at=1006,
        ))
        carrier_verifier = InstalledGeometryCarrierVerifier(
            rfc8785.dumps({carrier_key["kid"]: carrier_key}), carrier_context, gv, ("EdDSA",),
        )

        class GeometrySource:
            def produce(self, *, evaluated_at):
                return rfc8785.dumps(geometry)

        class GeometrySigner:
            def sign(self, message, **kwargs):
                return evaluator.sign(message)

        issued = InstalledGeometryCarrierIssuer(
            GeometrySource(), GeometrySigner(), carrier_verifier, "EdDSA", carrier_key["kid"],
        ).issue(now=1000, clock_healthy=True)
        carried_invocation = replace(invocation, geometry_body_bytes=None)

        def evaluate_carrier(received, signed_carrier):
            if received != carried_invocation:
                raise RuntimeError("cross-zone transport altered the invocation artifacts")
            protected = InstalledRequestAssociationVerifier(
                InvocationSource(), pv, Replay(), algorithm, True,
                AssociationGeometryCarrier(signed_carrier, carrier_verifier),
            )
            receiver = InstalledNativeEvaluationVerifier(
                protected, dv, boundary_verifier=bv, software_source=software,
            )
            return evaluate_invocation(receiver, received, now=1000, clock_healthy=True)

        wrong_purpose, valid = exercise_authenticated_transport(
            carried_invocation, evaluate=evaluate_carrier, carrier=issued.compact,
            invocation_evidence=b"fixture-actual-invocation",
        )
        if wrong_purpose.reason != "RB_CARRIER":
            raise RuntimeError(f"Wrong-purpose carrier returned {wrong_purpose.reason}")
        if (
            valid.reason != "NATIVE_PREREQUISITES_VALID"
            or valid.association.carrier_binding.compact_carrier != issued.compact
            or valid.canonical_geometry_bytes != invocation.geometry_body_bytes
            or valid.expires_at != expected_expiry
        ):
            raise RuntimeError(f"Signed carrier failed binding or readiness: {valid.reason}")
        assurance_denials.append(("wrong-purpose cross-zone carrier", wrong_purpose))
        print("Cross-zone mTLS: signed decision carrier verified; unsigned geometry rejected")
    elif options.transport:
        from native_v3_transport import exercise_authenticated_transport

        def evaluate_received(received):
            if received != invocation:
                raise RuntimeError("transport altered the invocation artifacts")
            return evaluate_invocation(native, received, now=1000, clock_healthy=True)

        valid = exercise_authenticated_transport(
            invocation, evaluate=evaluate_received,
            invocation_evidence=b"fixture-actual-invocation",
        )
        if valid.reason != "NATIVE_PREREQUISITES_VALID":
            raise RuntimeError(f"Transported invocation failed readiness: {valid.reason}")
        print("mTLS JSON/JWS: anonymous peer and unknown profile rejected; exact artifacts verified")
    # The product policy authorizes only this declared demo append.
    with TemporaryDirectory(prefix="ktp-v3-example-") as directory:
        database = Path(directory) / "report.sqlite"
        recorder = None
        if options.flight_recorder:
            from native_v3_flight_recorder import FlightRecorder

            recorder = FlightRecorder()
        target = ReportTarget(database, actual_bytes, recorder)
        if target.dispatch(denied, now=1000) or target.entries:
            raise RuntimeError("Vetoed invocation changed the target")
        print(f"Unhealthy clock: {denied.reason}, {denied.supervision}, target entries: 0")
        if target.dispatch(tier_denied, now=1000) or target.entries:
            raise RuntimeError("Tier denial changed the target")
        print(f"Tier denial: {tier_denied.reason}, target entries: 0")
        if target.dispatch(capacity_veto, now=1000) or target.entries:
            raise RuntimeError("Capacity veto changed the report target")
        print(f"Capacity veto: demand {demand_value:g} > capacity {capacity_value:g}, target entries: 0")
        for description, rejected in assurance_denials:
            if target.dispatch(rejected, now=1000) or target.entries:
                raise RuntimeError(f"Assurance denial changed the target: {description}")
            print(f"Assurance denied ({description}): target entries: 0")
        if recorder is not None:
            exercise_recorder_recovery(database, target, valid, recorder)
        if not target.dispatch(valid, now=1000) or target.entries != [operation["request_id"]]:
            raise RuntimeError("Guarded dispatch did not append the expected entry")
        reopened = ReportTarget(database, actual_bytes, recorder)
        if reopened.dispatch(valid, now=1000) or len(reopened.entries) != 1:
            raise RuntimeError("Repeated dispatch changed the target")
        print(f"RFC {KTP_SPEC_TAG}: {valid.supervision}, expires at {valid.expires_at}, target entries: 1")
        print("Repeated dispatch after reopening blocked; target entries: 1")
        if recorder is not None:
            with closing(sqlite3.connect(database)) as connection:
                records = recorder.recover(connection)
            successes = [record for record in records if record["outcome"] == "appended"]
            binding = valid.association.carrier_binding
            if (
                len(successes) != 1
                or successes[0]["geometry"] != valid.canonical_geometry_bytes.decode("utf-8")
                or successes[0]["carrier"] != (None if binding is None else binding.compact_carrier)
                or records[-1]["outcome"] != "duplicate"
                or sum(record["outcome"] == "denied" for record in records) != 3 + len(assurance_denials)
            ):
                raise RuntimeError("Recovered audit did not retain the expected decisions and outcomes")
            print(f"Flight Recorder recovered {len(records)} records and exactly one committed report entry")



if __name__ == "__main__":
    main()
