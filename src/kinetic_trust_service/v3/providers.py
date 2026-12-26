"""Installed single-zone providers for the offline integration profile."""

import json

import rfc8785
from kinetic_trust_library import ValidationError
from kinetic_trust_library.v3 import NativeEnvelopeThresholds, project_native_envelope


def install_sources(inputs, algorithm, digest, read):
    deployment = inputs["deployment"]
    operation = inputs["operation"]
    software_classifier = inputs["classifier"]
    from kinetic_trust_library.v3.boundary import (
        AuthenticatedBoundaryContext,
        InstalledBoundaryVerifier,
    )
    from kinetic_trust_library.v3.demand_operation import digest_demand_operation

    boundary_state = dict(
        deployment_digest=digest(deployment),
        operation_digest=digest_demand_operation(operation, algorithm=algorithm),
        enclosing_deployment_digest=None,
        checked_at=1000,
        expires_at=1008,
        zone_id="zone:alpha",
        enclosure_zone=None,
        topology_epoch=5,
        subject=operation["actor"],
        subject_class="guarantor",
        resource=operation["resource"],
        affected_outside_classes=["customer"],
        authority_within_limits=True,
        resolved_resources={operation["resource"]: [operation["resource"]]},
        enclosing_resolved_resources=None,
    )

    class BoundarySource:
        def resolve(self, **kwargs):
            return AuthenticatedBoundaryContext(
                rfc8785.dumps(boundary_state), b"modeled-current-boundary"
            )

    bv = InstalledBoundaryVerifier(
        rfc8785.dumps(deployment), BoundarySource(), algorithm
    )
    from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
    from kinetic_trust_library.v3.core_projection import (
        NativeCoreContext,
        project_classified_native_core,
    )
    from kinetic_trust_library.v3.demand_classification import InstalledDemandClassifier
    from kinetic_trust_library.v3.installed_demand import (
        DemandVerificationFailure,
        InstalledDemandVerifier,
    )
    from kinetic_trust_library.v3.installed_environment import (
        AuthenticatedEnvironmentEvidence,
        InstalledEnvironmentVerifier,
    )
    from kinetic_trust_library.v3.installed_soul import (
        AuthenticatedSoulResponse,
        InstalledSoulVerifier,
    )
    from kinetic_trust_library.v3.installed_standing import (
        AuthenticatedStandingEvidence,
        InstalledStandingVerifier,
    )

    class History:
        def __init__(self, snapshot):
            self.snapshot = snapshot

        def verify(self, evidence, *, operation_bytes, **kwargs):
            if (
                evidence != b"authenticated-fixture-history"
                or json.loads(operation_bytes) != operation
            ):
                raise ValidationError("unknown fixture history")
            return AuthenticatedStandingEvidence(
                rfc8785.dumps(
                    dict(
                        subject=operation["actor"],
                        generation=7,
                        identity_assurance_level=3,
                        trajectory_length=20000,
                        peer_score=0,
                        additional_ceilings={},
                        resilience_history=list(self.snapshot.history),
                    )
                )
            )

    class Soul:
        def __init__(self, snapshot):
            self.snapshot = snapshot

        def query(self, *, required_frameworks, **kwargs):
            if self.snapshot.veto:
                evidence = rfc8785.dumps(
                    dict(
                        soul=1,
                        constraint_type="ocap",
                        authority="urn:ktp:authority:fixture",
                    )
                )
                return tuple(
                    AuthenticatedSoulResponse(
                        name, "veto", b"fixture-authenticated", evidence
                    )
                    for name in required_frameworks
                )
            return tuple(
                AuthenticatedSoulResponse(name, "clear", b"fixture-authenticated")
                for name in required_frameworks
            )

    class Environment:
        def __init__(self, stress):
            self.stress = stress

        def verify(self, *args, **kwargs):
            return AuthenticatedEnvironmentEvidence(
                rfc8785.dumps(
                    {
                        "factors": {
                            name: {
                                "signals": dict.fromkeys(
                                    config["signals"], self.stress
                                ),
                                "measured_stress": self.stress,
                            }
                            for name, config in deployment["risk_factors"].items()
                        }
                    }
                ),
                ("body.hardware.bmc_reachable",),
            )

    class Demand:
        def verify(self, *args, **kwargs):
            raise DemandVerificationFailure("use the conservative fixture demand")

        def classify(self, *args, **kwargs):
            return software_classifier["value"]

    deployment_bytes = rfc8785.dumps(deployment)

    bands = inputs["geometry_profile"]["thresholds"]
    limits = deployment["envelope_thresholds"]
    thresholds = NativeEnvelopeThresholds(
        limits["m_veto"],
        bands["assisted_floor"],
        bands["metacognitive_floor"],
        limits["m_allow"],
    )

    class Software:
        def assess(self, operation_bytes, *, evaluated_at):
            core, _, _ = self.compute(operation_bytes, evaluated_at=evaluated_at)
            # A stored stable decision cannot authorize a newly restricted operation.
            # Leave Soul and the actual action tier to the native evaluator.
            if core.capacity is not None:
                live = project_native_envelope(core.capacity, thresholds=thresholds)
                if live.supervision != "stable":
                    raise ValidationError("current operation requires more supervision")
            return core, inputs["action_class"]

        def compute(self, operation_bytes, *, evaluated_at):
            try:
                snapshot = read()
            except OSError as exc:
                raise ValidationError("source unavailable") from exc
            actual_operation = json.loads(operation_bytes)
            roots = select_assessed_roots(
                (),
                context_bytes=rfc8785.dumps(
                    dict(
                        subject=operation["actor"],
                        subject_profile="software",
                        generation=7,
                        lineage="guarantor",
                        hop_bound=deployment["external_root"]["hop_bound"],
                        deployment_digest=digest(deployment),
                    )
                ),
                evaluated_at=evaluated_at,
                algorithm=algorithm,
            )
            standing = InstalledStandingVerifier(
                deployment_bytes,
                History(snapshot),
                algorithm,
                require_resilience_history=True,
            ).evaluate(
                b"authenticated-fixture-history",
                roots=roots,
                actual_operation=actual_operation,
                evaluated_at=evaluated_at,
            )
            facts = dict(actual_operation=actual_operation, evaluated_at=evaluated_at)
            adapter = Demand()
            demand = InstalledDemandVerifier(
                deployment_bytes,
                rfc8785.dumps(inputs["supplier_profile_payload"]),
                rfc8785.dumps(inputs["verification_profile_payload"]),
                adapter,
                algorithm,
            ).evaluate(b"unavailable", clock_healthy=True, **facts)
            classified = InstalledDemandClassifier(
                deployment_bytes,
                adapter,
                algorithm,
                rfc8785.dumps(software_classifier),
            ).classify(demand, clock_healthy=True, **facts)
            context = NativeCoreContext(
                deployment_bytes, operation_bytes, evaluated_at, algorithm
            )
            core = project_classified_native_core(
                InstalledSoulVerifier(
                    deployment_bytes, Soul(snapshot), algorithm
                ).evaluate(**facts),
                standing=standing,
                context=context,
                demand=classified,
                environment=InstalledEnvironmentVerifier(
                    deployment_bytes,
                    Environment(snapshot.stress),
                    algorithm,
                ).evaluate(b"authenticated-environment", **facts),
                boundary=bv.evaluate(clock_healthy=True, **facts),
            )

            return core, context, standing

    return Software(), bv
