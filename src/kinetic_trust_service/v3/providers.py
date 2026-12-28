"""Installed single-zone providers for the offline integration profile."""

import json

import rfc8785
from kinetic_trust_library import ValidationError

from .breach import install_breach_checks

# A boundary reading must outlast any proof that relies on it.
_BOUNDARY_SECONDS = 10

# Every action of this fixture can affect these parties outside the zone.
AFFECTED_OUTSIDE = ("customer",)


def install_sources(inputs, algorithm, digest, read, now):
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
        zone_id="zone:alpha",
        enclosure_zone=None,
        topology_epoch=5,
        subject=operation["actor"],
        subject_class="guarantor",
        resource=operation["resource"],
        affected_outside_classes=list(AFFECTED_OUTSIDE),
        authority_within_limits=True,
        resolved_resources={operation["resource"]: [operation["resource"]]},
        enclosing_resolved_resources=None,
    )

    class BoundarySource:
        def resolve(self, *, evaluated_at, **kwargs):
            current = dict(
                boundary_state,
                checked_at=evaluated_at,
                expires_at=evaluated_at + _BOUNDARY_SECONDS,
            )
            return AuthenticatedBoundaryContext(
                rfc8785.dumps(current), b"modeled-current-boundary"
            )

    bv = InstalledBoundaryVerifier(
        rfc8785.dumps(deployment), BoundarySource(), algorithm
    )

    def breach_checks(read):
        return install_breach_checks(
            deployment, operation, algorithm, digest, now, read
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
    from kinetic_trust_library.v3.soul import SoulGateState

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

    constraint = rfc8785.dumps(
        dict(
            soul=1,
            constraint_type="ocap",
            authority="urn:ktp:authority:fixture",
        )
    )

    class Soul:
        def __init__(self, snapshot):
            self.snapshot = snapshot

        def query(self, *, required_frameworks, **kwargs):
            answers, veto = self.snapshot.soul, self.snapshot.veto
            if veto is True or answers is None:
                state = "veto" if veto is True else "clear"
                answers = dict.fromkeys(required_frameworks, state)
            if veto is not True and veto is not False:
                # Nobody knows whether there is a veto, so nothing is clear.
                answers = {n: state for n, state in answers.items() if state != "clear"}
            # Library counts a framework without an answer as a stop, and refuses
            # an answer from a framework that the deployment did not declare.
            return tuple(
                AuthenticatedSoulResponse(
                    name,
                    state,
                    b"fixture-authenticated",
                    constraint if state == "veto" else None,
                )
                for name, state in answers.items()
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
                                "signals": dict.fromkeys(config["signals"], self.stress)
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

    class Software:
        def assess(self, operation_bytes, *, evaluated_at):
            core, _, _ = self.compute(operation_bytes, evaluated_at=evaluated_at)
            return core, inputs["action_class"]

        def compute(self, operation_bytes, *, evaluated_at):
            snapshot = read()
            repair, ambient = breach_checks(lambda: snapshot)
            actual_operation = json.loads(operation_bytes)
            facts = dict(actual_operation=actual_operation, evaluated_at=evaluated_at)
            context = NativeCoreContext(
                deployment_bytes,
                operation_bytes,
                evaluated_at,
                algorithm,
                repair_profile_bytes=repair.profile_bytes,
                ambient_profile_bytes=ambient.profile_bytes,
            )
            soul = InstalledSoulVerifier(
                deployment_bytes, Soul(snapshot), algorithm
            ).evaluate(**facts)
            boundary = bv.evaluate(clock_healthy=True, **facts)
            if soul.gate.state is not SoulGateState.CLEAR:
                # KTP-CORE 6.7: Soul is first. Nothing below can hide its stop.
                stopped = project_classified_native_core(
                    soul,
                    standing=None,
                    environment=None,
                    demand=None,
                    context=context,
                    boundary=boundary,
                )
                return stopped, context, None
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
                repair_verifier=repair,
            ).evaluate(b"authenticated-fixture-history", roots=roots, **facts)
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
            core = project_classified_native_core(
                soul,
                standing=standing,
                context=context,
                demand=classified,
                environment=InstalledEnvironmentVerifier(
                    deployment_bytes,
                    Environment(snapshot.stress),
                    algorithm,
                    ambient_verifier=ambient,
                ).evaluate(b"authenticated-environment", **facts),
                boundary=boundary,
            )
            return core, context, standing

    return Software(), bv, *breach_checks(read)
