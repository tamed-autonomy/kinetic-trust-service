"""Run a signed native v3 invocation through local example providers.

The fixed signing key, clock, and source data are public example inputs.
Run this script from a checkout with the matching Library and Service installed.
"""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
import subprocess
import sqlite3
from contextlib import closing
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

    def __init__(self, database, allowed_request):
        self.database = database
        self.allowed_request = allowed_request
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS report (
                    replay_domain TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    PRIMARY KEY (replay_domain, request_id)
                )
            """)

    @property
    def entries(self):
        with closing(sqlite3.connect(self.database)) as connection:
            return [row[0] for row in connection.execute("SELECT request_id FROM report")]

    def dispatch(self, result, *, now):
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
        if raw is None or json.loads(raw) != expected_constraints:
            return False
        request = json.loads(self.allowed_request)
        # The report entry is also the admission record, so both commit together.
        with closing(sqlite3.connect(self.database)) as connection, connection:
            inserted = connection.execute(
                """INSERT INTO report (replay_domain, request_id) VALUES (?, ?)
                   ON CONFLICT (replay_domain, request_id) DO NOTHING""",
                (request["replay_domain"], request["request_id"]),
            )
            return inserted.rowcount == 1



def install_demo_threshold(tools, invocation, now):
    """Generate ephemeral shares for the already constructed invocation."""
    from kinetic_trust_library.v3.frost_ed25519 import (
        FrostTranscript, frost_participation_message, install_frost_ed25519_policy,
    )
    from kinetic_trust_library.v3.threshold_assurance import ThresholdBinding

    profile_id = "urn:ktp:example:standard-frost-ed25519-2of3"
    expires_at = now + 5
    artifacts = (
        invocation.request_bytes, invocation.compact_proof.encode("ascii"),
        invocation.attestation_bytes, invocation.decision_bytes,
    )
    binding = ThresholdBinding(profile_id, *(sha256(raw).hexdigest() for raw in artifacts), now)
    fixture = json.loads(subprocess.check_output(
        [tools / "examples/fixture"],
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
        minimum_signers=2, transcripts=source,
    )
    return policy, source

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frost-tools", type=Path, help="Directory containing the built Library FROST bridge and fixture")
    options = parser.parse_args()
    import base64
    import hashlib
    import rfc8785
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    def digest(value): return "sha256:"+hashlib.sha256(rfc8785.dumps(value)).hexdigest()
    d=lambda label:digest({"fixture":label})
    inputs = json.loads(Path(__file__).with_name("native_v3_inputs.json").read_text())
    operation = inputs["operation"]
    scope=dict(zone_id="zone:alpha",resource_id=operation["resource"],environment_digest=d("environment"),parameters_digest=digest(operation["parameters"]))
    subject=dict(agent_id=operation["actor"],lineage_id="fixture-lineage",**{n+"_digest":d(n) for n in
        ("software","model","configuration","toolchain","permissions")})
    profile=dict(profile_version="ktp-readiness-profile-v1",profile_id="fixture-readiness",version=2,conformance_level=2,
        assessor_registry_digest=d("registry"),operations=[dict(operation_id=operation["operation"],scope=scope,
            assessment_spec_digest=d("assessment-spec"),max_age_seconds=300,required_checks=["rollback","permissions"],assessor_ids=["assessor-1"])])
    deployment = inputs["deployment"]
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
    private=Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    key=dict(kid="assessor-key",subject="assessor-1",zone_id="zone:alpha",purpose="ktp-readiness-attestation-v1",alg="EdDSA",
        kty="OKP",crv="Ed25519",x=base64.urlsafe_b64encode(private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).rstrip(b"=").decode(),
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
    verifier=InstalledReadinessVerifier(rfc8785.dumps(deployment),rfc8785.dumps(profile),adapter,2,"zone:alpha")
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
    signing=(segment(rfc8785.dumps(dict(alg="EdDSA",kid=ordinary_key["kid"],typ="ktp-trust-proof+jwt")))+"."+segment(rfc8785.dumps(ordinary))).encode()
    ordinary_compact=signing.decode()+"."+segment(private.sign(signing))
    from kinetic_trust_library.v3.live_root import InstalledLiveRootVerifier,AuthenticatedRootInventory
    from kinetic_trust_library.v3.installed_root import InstalledRootVerifier
    root_context=rfc8785.dumps(dict(subject=operation["actor"],subject_profile="software"))
    class RootInventory:
        def resolve(self,*,context_bytes,evaluated_at):
            return AuthenticatedRootInventory((),b"fixture-current-complete-empty-root-inventory",context_bytes,evaluated_at)
    class RootInstrument:
        def verify(self,*args,**kwargs):raise AssertionError("empty inventory has no instrument")
    live_root=InstalledLiveRootVerifier(InstalledRootVerifier(RootInstrument(),"sha256"),RootInventory(),root_context,"zone:alpha")
    pv=InstalledProofVerifier(native_schema_bundle(),rfc8785.dumps({ordinary_key["kid"]:ordinary_key}),rfc8785.dumps(dict(
        issuer=ordinary["iss"],audience=operation["audience"],zone="zone:alpha",subject=operation["actor"],subject_kind="software_agent",required_ceilings={},ring_depth=0)),
        ("EdDSA",),live_root)
    software_classifier = dict(
        id="urn:ktp:classifier:readiness-test", version="test",
        unit="urn:ktp:unit:action-risk-points", formula="fixed fixture demand",
    )
    actual={**operation,"version":"request-binding-v1","demand":{"value":35,"unit":"urn:ktp:unit:action-risk-points"},
        "classification_profile":dict(id=software_classifier["id"], digest=digest(software_classifier))}
    actual_bytes=rfc8785.dumps(actual)
    association_bytes=rfc8785.dumps(dict(version="request-proof-association-v1",request_digest=digest_canonical_request(actual,algorithm="sha256"),
        proof_digest=digest_complete_proof(ordinary_compact,algorithm="sha256"),proof_jti=ordinary["jti"]))
    class InvocationSource:
        def reconstruct(self,*args,**kwargs):return actual_bytes
    class Replay:
        def reserve(self,**kwargs):return "RB_BOUND"
    issuer_key={**key,"kid":"decision-key","subject":"oracle-1","purpose":"ktp-readiness-decision-v1"}
    keys[issuer_key["kid"]]=issuer_key
    decision=dict(decision_version="ktp-readiness-decision-v1",request_digest=digest(request),
        proof_digest="sha256:"+hashlib.sha256(ordinary_compact.encode("ascii")).hexdigest(),attestation_digest=digest(attestation),
        readiness_profile_digest=digest(profile),deployment_profile_digest=digest(deployment),readiness_epoch=3,evaluated_at=1000,expires_at=1008,issuer_id="oracle-1")
    def seal_decision():
        message=(segment(rfc8785.dumps(dict(alg="EdDSA",kid=issuer_key["kid"],typ=issuer_key["purpose"])))+"."+
            segment(rfc8785.dumps({k:v for k,v in decision.items() if k!="signature"}))).encode()
        decision["signature"]=message.decode()+"."+segment(private.sign(message))
    seal_decision()
    dv=InstalledReadinessDecisionVerifier(verifier,pv)
    from kinetic_trust_library.v3.geometry_verifier import InstalledGeometryVerifier,AuthenticatedGeometryReproduction
    geometry = inputs["geometry"]
    geometry.update(evaluated_at=1000,ktp_release=KTP_SPEC_TAG,subject=operation["subject"],actor=operation["actor"],
        audience=operation["audience"],association=json.loads(association_bytes))
    class Reproduction:
        def reproduce(self,*,evaluated_at):
            return AuthenticatedGeometryReproduction(rfc8785.dumps(geometry),actual_bytes,ordinary_compact,True)
    gv=InstalledGeometryVerifier(Reproduction(),pv,"sha256")
    av=InstalledRequestAssociationVerifier(InvocationSource(),pv,Replay(),"sha256")
    from kinetic_trust_library.v3.boundary import InstalledBoundaryVerifier,AuthenticatedBoundaryContext
    from kinetic_trust_library.v3.demand_operation import digest_demand_operation
    boundary_state=dict(deployment_digest=digest(deployment),operation_digest=digest_demand_operation(operation,algorithm="sha256"),
        enclosing_deployment_digest=None,checked_at=1000,expires_at=1008,zone_id="zone:alpha",enclosure_zone=None,topology_epoch=5,
        subject=operation["actor"],subject_class="guarantor",resource=operation["resource"],affected_outside_classes=["customer"],
        authority_within_limits=True,resolved_resources={operation["resource"]:[operation["resource"]]},enclosing_resolved_resources=None)
    class BoundarySource:
        def resolve(self,**kwargs):return AuthenticatedBoundaryContext(rfc8785.dumps(boundary_state),b"modeled-current-boundary")
    bv=InstalledBoundaryVerifier(rfc8785.dumps(deployment),BoundarySource(),"sha256")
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
        def verify(self, *args, **kwargs):
            return AuthenticatedEnvironmentEvidence(rfc8785.dumps({"factors": {
                name: {"signals": dict.fromkeys(config["signals"], 0), "measured_stress": 0}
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

        def assess(self, operation_bytes, *, evaluated_at):
            actual_operation = json.loads(operation_bytes)
            roots = select_assessed_roots((), context_bytes=rfc8785.dumps(dict(
                subject=operation["actor"], subject_profile="software", generation=7,
                lineage="guarantor", hop_bound=deployment["external_root"]["hop_bound"],
                deployment_digest=digest(deployment),
            )), evaluated_at=evaluated_at, algorithm="sha256")
            standing = InstalledStandingVerifier(
                deployment_bytes, History(), "sha256", require_resilience_history=True,
            ).evaluate(b"authenticated-fixture-history", roots=roots,
                       actual_operation=actual_operation, evaluated_at=evaluated_at)
            facts = dict(actual_operation=actual_operation, evaluated_at=evaluated_at)
            adapter = Demand()
            demand = InstalledDemandVerifier(
                deployment_bytes, rfc8785.dumps(inputs["supplier_profile_payload"]),
                rfc8785.dumps(inputs["verification_profile_payload"]), adapter, "sha256",
            ).evaluate(b"unavailable", clock_healthy=True, **facts)
            classified = InstalledDemandClassifier(
                deployment_bytes, adapter, "sha256", rfc8785.dumps(software_classifier),
            ).classify(demand, clock_healthy=True, **facts)
            context = NativeCoreContext(deployment_bytes, operation_bytes, evaluated_at, "sha256")
            core = project_classified_native_core(
                InstalledSoulVerifier(deployment_bytes, Soul(), "sha256").evaluate(**facts),
                standing=standing, context=context, demand=classified,
                environment=InstalledEnvironmentVerifier(
                    deployment_bytes, Environment(), "sha256",
                ).evaluate(b"authenticated-environment", **facts),
                boundary=bv.evaluate(clock_healthy=True, **facts),
            )
            return core, self.action_class

    software = Software()
    native=InstalledNativeEvaluationVerifier(av,dv,gv,1000,1006,boundary_verifier=bv,software_source=software)

    invocation = Invocation(
        request_bytes=actual_bytes,
        association_bytes=association_bytes,
        compact_proof=ordinary_compact,
        decision_bytes=rfc8785.dumps(decision),
        attestation_bytes=rfc8785.dumps(attestation),
        invocation_evidence=b"fixture-actual-invocation",
        geometry_body_bytes=rfc8785.dumps(geometry),
    )
    threshold_denials = []
    expected_expiry = 1006
    if options.frost_tools is not None:
        policy, source = install_demo_threshold(options.frost_tools.resolve(), invocation, 1000)
        native = replace(native, readiness_verifier=replace(dv, threshold_policy=policy))
        transcript = source.transcript
        first, second = transcript.shares
        for description, shares in (
            ("one share", (first,)),
            ("swapped signer labels", ((first[0], second[1]), (second[0], first[1]))),
        ):
            source.transcript = replace(transcript, shares=shares)
            rejected = evaluate_invocation(native, invocation, now=1000, clock_healthy=True)
            if rejected.reason != "READINESS_THRESHOLD_UNVERIFIED":
                raise RuntimeError(f"Unexpected threshold decision for {description}: {rejected.reason}")
            threshold_denials.append((description, rejected))
        source.transcript = transcript
        expected_expiry = 1005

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
        if scope != "classical_and_threshold_participation":
            raise RuntimeError(f"Unexpected verified signature scope: {scope}")
        print("Standard fixture: 2-of-3 FROST participation verified")
    # The product policy authorizes only this declared demo append.
    with TemporaryDirectory(prefix="ktp-v3-example-") as directory:
        database = Path(directory) / "report.sqlite"
        target = ReportTarget(database, actual_bytes)
        if target.dispatch(denied, now=1000) or target.entries:
            raise RuntimeError("Vetoed invocation changed the target")
        print(f"Unhealthy clock: {denied.reason}, {denied.supervision}, target entries: 0")
        if target.dispatch(tier_denied, now=1000) or target.entries:
            raise RuntimeError("Tier denial changed the target")
        print(f"Tier denial: {tier_denied.reason}, target entries: 0")
        for description, rejected in threshold_denials:
            if target.dispatch(rejected, now=1000) or target.entries:
                raise RuntimeError(f"Threshold denial changed the target: {description}")
            print(f"Threshold denied ({description}): target entries: 0")
        if not target.dispatch(valid, now=1000) or target.entries != [operation["request_id"]]:
            raise RuntimeError("Guarded dispatch did not append the expected entry")
        reopened = ReportTarget(database, actual_bytes)
        if reopened.dispatch(valid, now=1000) or len(reopened.entries) != 1:
            raise RuntimeError("Repeated dispatch changed the target")
        print(f"RFC {KTP_SPEC_TAG}: {valid.supervision}, expires at {valid.expires_at}, target entries: 1")
        print("Repeated dispatch after reopening blocked; target entries: 1")


if __name__ == "__main__":
    main()
