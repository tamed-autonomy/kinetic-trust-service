"""The modeled zone: what its operator decided, and evidence that it makes up.

How Library uses both is the same as in the server. See ``server/common/sources.py``.
"""

from kinetic_trust_library.v3.canonical_json import canonical_json

from kinetic_trust_service.server.common.sources import (
    Action,
    Evidence,
    Policy,
    Sources,
)

from .breach import breach_policy, install_breach_checks, modeled_audit
from .sensors import modeled_readings, sensor_configurations

__all__ = [
    "AFFECTED_OUTSIDE",
    "install_sources",
    "modeled_evidence",
    "modeled_policy",
]

# Every action of this fixture can affect these parties outside the zone.
AFFECTED_OUTSIDE = ("customer",)

_CONSTRAINT = dict(
    soul=1, constraint_type="ocap", authority="urn:ktp:authority:fixture"
)
_OBLIGATIONS = dict(
    id="urn:ktp:example:sponsor-obligations",
    version=1,
    zone="zone:alpha",
    formula="severity-liable-amount-rate-v1",
)


def modeled_policy(inputs, algorithm, zone_mass):
    """Return the operator's side of the profile ``inputs``."""
    deployment, classifier = inputs["deployment"], inputs["classifier"]
    return Policy(
        zone="zone:alpha",
        algorithm=algorithm,
        deployment=canonical_json(deployment),
        sensors=sensor_configurations(deployment),
        classifier=canonical_json(classifier),
        obligations=canonical_json(_OBLIGATIONS),
        topology_epoch=5,
        mass=zone_mass,
        action=lambda operation: Action(
            inputs["action_class"], classifier["value"], AFFECTED_OUTSIDE
        ),
        demand_supplier=canonical_json(inputs["supplier_profile_payload"]),
        demand_verification=canonical_json(inputs["verification_profile_payload"]),
        **breach_policy(algorithm),
    )


def _soul(observation, frameworks):
    answers, veto = observation.soul, observation.veto
    if veto is True or answers is None:
        answers = dict.fromkeys(frameworks, "veto" if veto is True else "clear")
    if veto is not True and veto is not False:
        # Nobody knows whether there is a veto, so nothing is clear.
        answers = {n: state for n, state in answers.items() if state != "clear"}
    return {
        name: dict(state=state, constraint=_CONSTRAINT if state == "veto" else None)
        for name, state in answers.items()
    }


def modeled_evidence(inputs, observation, algorithm, now, *, evaluated_at):
    """Make up the evidence behind an ``Observation``. The action began at ``now``."""
    deployment, taken_at = inputs["deployment"], evaluated_at * 1000
    audit = modeled_audit(inputs["operation"], observation, algorithm, now)
    owed = observation.obligations
    return Evidence(
        taken_at=taken_at,
        agent=dict(
            generation=7,
            identity_assurance_level=3,
            trajectory_length=20000,
            peer_score=0,
            additional_ceilings={},
            resilience_history=list(observation.history),
        ),
        readings=modeled_readings(deployment, observation.stress, taken_at),
        soul=_soul(observation, deployment["soul_veto"]["frameworks"]),
        breaches=audit.breaches,
        ledger=audit.ledger,
        obligations=list(owed) if type(owed) is tuple else None,
        roots=[],
    )


def install_sources(inputs, algorithm, read, now, zone_mass):
    """Return the evaluator of one action, and the policies that it is held to.

    ``read`` returns the current ``Observation``. Each calculation reads it once.
    """
    operation = inputs["operation"]
    policy = modeled_policy(inputs, algorithm, zone_mass)

    class Software:
        def assess(self, operation_bytes, *, evaluated_at):
            core, _, _ = self.compute(operation_bytes, evaluated_at=evaluated_at)
            return core, inputs["action_class"]

        def compute(self, operation_bytes, *, evaluated_at):
            evidence = modeled_evidence(
                inputs, read(), algorithm, now, evaluated_at=evaluated_at
            )
            return Sources(policy, operation, lambda evaluated_at: evidence).compute(
                operation_bytes, evaluated_at=evaluated_at
            )

    return (
        Software(),
        Sources(policy, operation, read=None).boundary,
        *install_breach_checks(inputs["deployment"], operation, algorithm, now, read),
    )
