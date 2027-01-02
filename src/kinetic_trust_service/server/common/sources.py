"""How the parts of Library fit together, for one operation and any evidence.

The Oracle and the enforcement point use this with what the zone knows. The
simulation in ``v3`` uses it with evidence that it makes up. This module only
passes evidence on, and never judges it. It needs Library and nothing else.
"""

import hashlib
from collections.abc import Callable
from dataclasses import asdict, dataclass
from decimal import Decimal
from fractions import Fraction

from kinetic_trust_library import ValidationError, project_wire_trust, wire_number
from kinetic_trust_library.v3.api import (
    AuthenticatedAmbientContext,
    AuthenticatedBoundaryContext,
    AuthenticatedEnvironmentEvidence,
    AuthenticatedRepairContext,
    AuthenticatedRootInventory,
    AuthenticatedSoulResponse,
    AuthenticatedSponsorObligations,
    AuthenticatedStandingEvidence,
    AuthenticatedTrustMeasurement,
    DemandVerificationFailure,
    InstalledAmbientRepairVerifier,
    InstalledBoundaryVerifier,
    InstalledDemandClassifier,
    InstalledDemandVerifier,
    InstalledEnvironmentVerifier,
    InstalledLiveRootVerifier,
    InstalledProofVerifier,
    InstalledRepairVerifier,
    InstalledRootVerifier,
    InstalledSoulVerifier,
    InstalledSponsorObligationsVerifier,
    InstalledStandingVerifier,
    InstalledZoneMassCeiling,
    NativeCoreClaimsSource,
    NativeCoreContext,
    RootVerificationFailure,
    SoulGateState,
    canonical_json,
    digest_demand_operation,
    native_schema_bundle,
    project_classified_native_core,
    select_assessed_roots,
)

from .documents import read_object

__all__ = [
    "Action",
    "BreachUnknown",
    "Evidence",
    "LiveSources",
    "ObligationsUnknown",
    "Policy",
    "Pressure",
    "Roots",
    "Scope",
    "Sources",
    "breach_checks",
    "chosen_root",
    "claims_again",
    "claims_of",
    "digest_of",
    "environment_evidence",
    "feeds_of",
    "lineage_of",
    "estimate",
    "measure",
    "no_credit_reason",
    "proof_verifier",
    "root_ends",
    "root_outcomes",
    "sensor_configuration",
]

# An answer must outlast any proof that relies on it, which lasts 10 seconds at most.
_VALID_SECONDS = 10

# What Library keeps as the origin of an answer. The evidence itself has the details.
_ORIGIN = b"zone-evidence"


class BreachUnknown(Exception):
    """The audit gave no answer. Library reports this as an unavailable source."""


class ObligationsUnknown(Exception):
    """The registry of bonds gave no answer."""


@dataclass(frozen=True)
class Evidence:
    """What the zone knows about one agent and one action at one moment.

    Every member is JSON, so that evidence can travel and be kept. ``None`` says that
    a source gave no answer, which is never the same as "nothing".
    """

    # Milliseconds since 1970.
    taken_at: int
    # The members of Library's standing evidence, except the agent's name. What the
    # agent did under stress is one total, however much that was.
    agent: dict
    # The newest reading of each signal by the name of its feed: when it was
    # observed, its own ID, and the value as "raw" or "normalized".
    readings: dict[str, dict[str, dict]]
    # "state" and "constraint" by the name of the sovereignty framework.
    soul: dict[str, dict]
    # Every breach of this agent, with its reconciliation if there is one.
    breaches: list[dict] | None
    # The zone's own account of breaches and repairs, for all agents together.
    ledger: dict | None
    # Every bond that this agent answers for as a sponsor.
    obligations: list[dict] | None
    # Each attestation of somebody outside the zone for this agent, with every
    # "statements" about it. The newest one comes last.
    roots: list[dict]

    def shortened(self, algorithm):
        """Return this for a record, with digests in the place of the attestations.

        Each of them has a record of its own, with everything that was signed.
        """
        roots = [digest_of(canonical_json(root), algorithm) for root in self.roots]
        return {**asdict(self), "roots": roots}


@dataclass(frozen=True)
class Action:
    """What the operator decided about one kind of operation."""

    name: str
    # A in the Zeroth Law, before any demand that changes with the moment.
    demand: int | float
    # Every class of people outside the zone that it can affect.
    affected_outside: tuple[str, ...]


def _unverified(agent, root):
    """Take no attestation. Somebody has to say whose signatures count."""
    return canonical_json(root["attestation"]), None


@dataclass(frozen=True)
class Policy:
    """What the operator decided for the whole zone, in the form that Library needs.

    The profiles are canonical JSON. ``action`` finds the ``Action`` of an operation.
    """

    zone: str
    algorithm: str
    deployment: bytes
    sensors: tuple[bytes, ...]
    classifier: bytes
    repair: bytes
    ambient: bytes
    normalizer: bytes
    obligations: bytes
    topology_epoch: int
    mass: InstalledZoneMassCeiling | None
    action: Callable[[dict], Action]
    # Of whoever says how critical a moment is, if the deployment names anyone.
    demand_supplier: bytes = b"{}"
    demand_verification: bytes = b"{}"
    # Returns the signed bytes of an attestation, and what Library has to know of it.
    attested: Callable[[str, dict], tuple] = _unverified
    # How later acts lift the ceiling after a repair. Without it nothing does.
    ceiling_lift: bytes | None = None


def digest_of(raw, algorithm):
    return f"{algorithm}:{hashlib.new(algorithm, raw).hexdigest()}"


def lineage_of(agent):
    """Return the class in an Agent URI: sponsored, independent or guarantor."""
    return agent.split(":")[1]


def feeds_of(signal, deployment):
    """Name the feeds of a signal, in no particular order."""
    feeds = deployment.get("feeds", {}).items()
    return [name for name, feed in feeds if signal in feed["populates"]]


def sensor_configuration(name, factor, feeds):
    """Return the configuration of the Risk Factor ``name``, as KTP-SENSORS 2.2 has it.

    ``factor`` is its part of the deployment. ``feeds`` holds the configured feeds of
    each signal: the main one first, and then those that back it up.
    """
    aggregation, signals = factor["aggregation"], factor["signals"]
    weights = aggregation.get("parameters", {}).get("weights")
    configuration = {
        "dimension": name,
        "feeds": [feed for signal in signals for feed in feeds[signal]],
        "aggregation": aggregation["method"],
    }
    # Slots give the order of backups. They cannot name a signal without a feed.
    if any(len(feeds[signal]) > 1 for signal in signals):
        configuration["aggregation_slots"] = [
            {
                "id": signal,
                "weight": 1 if weights is None else weights[index],
                "alternatives": [feed["id"] for feed in feeds[signal]],
            }
            for index, signal in enumerate(signals)
        ]
    return canonical_json(configuration)


def _ordered_feeds(deployment, configurations):
    """Name the feeds of each signal by Risk Factor. The first is the main one."""
    ordered = {
        name: {signal: feeds_of(signal, deployment) for signal in factor["signals"]}
        for name, factor in deployment["risk_factors"].items()
    }
    for raw in configurations:
        configuration = read_object(raw)
        for slot in configuration.get("aggregation_slots", ()):
            ordered[configuration["dimension"]][slot["id"]] = slot["alternatives"]
    return ordered


class Pressure:
    """Nothing within capacity adds pressure. A backlog beyond it does."""

    formula = "0.4*max(index-1,bank,0), capped at one"

    def normalize(self, *, index, banked_excess, **scope):
        excess = max(Fraction(0), index - 1, banked_excess)
        # Round up, so that the decimal never understates the pressure.
        return min(Decimal(1), Decimal(-(-excess * 400_000 // 1)) / 1_000_000)


class Scope:
    """What every answer to Library repeats: deployment, operation and time."""

    def __init__(self, deployment, operation, *, algorithm, zone, topology_epoch):
        self.deployment = deployment
        self.operation = operation
        self.algorithm = algorithm
        self.zone = zone
        self.topology_epoch = topology_epoch
        self._digests = {
            "deployment_digest": digest_of(deployment, algorithm),
            "operation_digest": digest_demand_operation(operation, algorithm=algorithm),
        }

    def answer(self, evaluated_at, *, profile=None, **members):
        """Return canonical JSON with ``members``, for this evaluation only."""
        if profile is not None:
            members["profile_digest"] = digest_of(profile, self.algorithm)
        return canonical_json(
            {
                **self._digests,
                **members,
                "checked_at": evaluated_at,
                "expires_at": evaluated_at + _VALID_SECONDS,
            }
        )


class _Boundary:
    def __init__(self, scope, resources, affected_outside):
        self._scope = scope
        # Each declared name stands for itself, because there are no patterns.
        self._resources = {name: [name] for name in resources}
        self._affected_outside = affected_outside

    def resolve(self, *, evaluated_at, **scope):
        operation = self._scope.operation
        answer = self._scope.answer(
            evaluated_at,
            zone_id=self._scope.zone,
            topology_epoch=self._scope.topology_epoch,
            subject=operation["actor"],
            subject_class=lineage_of(operation["actor"]),
            resource=operation["resource"],
            resolved_resources=self._resources,
            affected_outside_classes=list(self._affected_outside),
            # The operator declared exactly this action for the zone.
            authority_within_limits=True,
            enclosing_deployment_digest=None,
            enclosing_resolved_resources=None,
            enclosure_zone=None,
        )
        return AuthenticatedBoundaryContext(answer, _ORIGIN)


class _Breaches:
    def __init__(self, scope, profile, read):
        self._scope, self._profile, self._read = scope, profile, read

    def resolve(self, *, evaluated_at, **scope):
        breaches = self._read(evaluated_at).breaches
        if breaches is None:
            raise BreachUnknown("the audit does not say whether a breach is open")
        answer = self._scope.answer(
            evaluated_at,
            profile=self._profile,
            zone_id=self._scope.zone,
            actor=self._scope.operation["actor"],
            lineage=self._scope.operation["actor"],
            breaches=breaches,
        )
        return AuthenticatedRepairContext(answer, _ORIGIN)


class _Ledger:
    def __init__(self, scope, profile, read):
        self._scope, self._profile, self._read = scope, profile, read

    def resolve(self, *, evaluated_at, **scope):
        ledger = self._read(evaluated_at).ledger
        if ledger is None:
            raise BreachUnknown("the audit does not say what the zone has to repair")
        answer = self._scope.answer(
            evaluated_at,
            profile=self._profile,
            zone_id=self._scope.zone,
            topology_epoch=self._scope.topology_epoch,
            parent=None,
            **ledger,
        )
        return AuthenticatedAmbientContext(answer, _ORIGIN)


def breach_checks(scope, read, *, repair, ambient, normalizer, ceiling_lift=None):
    """Return Library's repair policy and its ambient one, over the same evidence.

    ``read`` takes the second of an evaluation, and returns the evidence for it.
    """
    return (
        InstalledRepairVerifier(
            scope.deployment,
            repair,
            _Breaches(scope, repair, read),
            scope.algorithm,
            ceiling_lift_profile_bytes=ceiling_lift,
        ),
        InstalledAmbientRepairVerifier(
            scope.deployment,
            ambient,
            normalizer,
            _Ledger(scope, ambient, read),
            Pressure(),
            scope.algorithm,
        ),
    )


class _Bonds:
    def __init__(self, scope, profile, read):
        self._scope, self._profile, self._read = scope, profile, read

    def resolve(self, *, evaluated_at, **scope):
        obligations = self._read(evaluated_at).obligations
        if obligations is None:
            raise ObligationsUnknown("the registry does not say what is owed")
        answer = self._scope.answer(
            evaluated_at,
            profile=self._profile,
            sponsor=self._scope.operation["actor"],
            obligations=obligations,
        )
        return AuthenticatedSponsorObligations(answer, _ORIGIN)


class Roots:
    """The attestations behind one agent. Library asks for each and picks one."""

    def __init__(self, agent, algorithm, found=(), **about):
        self._found = dict(found)
        self._algorithm = algorithm
        self._context = canonical_json(
            {"subject": agent, "subject_profile": "software", **about}
        )

    @classmethod
    def of(cls, policy, agent, evidence):
        """Return those that somebody knows now, with every signature checked."""
        deployment = read_object(policy.deployment)
        return cls(
            agent,
            policy.algorithm,
            (policy.attested(agent, root) for root in evidence.roots),
            generation=evidence.agent["generation"],
            lineage=lineage_of(agent),
            hop_bound=deployment["external_root"]["hop_bound"],
            deployment_digest=digest_of(policy.deployment, policy.algorithm),
        )

    def verify(self, evidence, **scope):
        found = self._found[evidence]
        if found is None:
            raise RootVerificationFailure("unverifiable")
        return found

    def select(self, *, evaluated_at, context_bytes=None):
        """Return Library's choice of the strongest one."""
        facts = {
            "context_bytes": context_bytes or self._context,
            "evaluated_at": evaluated_at,
        }
        check = InstalledRootVerifier(self, self._algorithm)
        return select_assessed_roots(
            tuple(check.evaluate(raw, **facts) for raw in self._found),
            algorithm=self._algorithm,
            **facts,
        )

    def resolve(self, *, context_bytes, evaluated_at):
        """List them for the check of a proof."""
        selection = self.select(context_bytes=context_bytes, evaluated_at=evaluated_at)
        return AuthenticatedRootInventory(
            tuple(self._found),
            _ORIGIN,
            context_bytes,
            evaluated_at,
            no_credit_reason(selection),
        )

    @classmethod
    def verifier(cls, current, algorithm, zone):
        """Return Library's check that a proof fits to ``current()`` at that moment."""
        live = _Now(current)
        context = current()._context
        return InstalledLiveRootVerifier(
            InstalledRootVerifier(live, algorithm), live, context, zone
        )


class _Now:
    """The attestations that somebody knows at the moment of the question."""

    def __init__(self, current):
        self._current = current

    def verify(self, *arguments, **scope):
        return self._current().verify(*arguments, **scope)

    def resolve(self, **scope):
        return self._current().resolve(**scope)


def chosen_root(selection):
    """Return what a proof says about the attestation that counts, or None."""
    chosen = selection.selected
    return None if chosen is None else read_object(chosen.projection_bytes)


def no_credit_reason(selection):
    """Say in a word of KTP why no attestation counts, as the newest one has it."""
    if selection.selected is not None or not selection.candidates:
        return "missing"
    return read_object(selection.candidates[-1].projection_bytes)["reason"]


def root_outcomes(selection):
    """Return for a record what became of each attestation, in their order.

    external-root.md wants that, so that somebody can repeat the choice.
    """
    found = []
    for candidate in selection.candidates:
        projection = read_object(candidate.projection_bytes)
        found.append(
            {
                "outcome": projection.get("reason") or projection["status"],
                # Exactly, because two of them can be very close.
                "score": {
                    "n": str(candidate.score_numerator),
                    "d": str(candidate.score_denominator),
                },
                "selected": candidate is selection.selected,
            }
        )
    return found


def root_ends(standing):
    """Return when the attestation behind a standing ends, or None without one.

    KTP-CORE 5.1: no proof lasts longer.
    """
    chosen = chosen_root(standing.roots)
    return chosen and chosen["end_time"]


class _History:
    def __init__(self, scope, read):
        self._scope, self._read = scope, read

    def verify(self, evidence, *, evaluated_at, **scope):
        return AuthenticatedStandingEvidence(
            canonical_json(
                {
                    **self._read(evaluated_at).agent,
                    "subject": self._scope.operation["actor"],
                }
            )
        )


class _Soul:
    def __init__(self, read):
        self._read = read

    def query(self, *, evaluated_at, **scope):
        # Library counts a framework without an answer as a stop, and refuses an
        # answer from a framework that the deployment did not declare.
        return tuple(
            AuthenticatedSoulResponse(
                framework,
                answer["state"],
                _ORIGIN,
                None
                if answer["constraint"] is None
                else canonical_json(answer["constraint"]),
            )
            for framework, answer in self._read(evaluated_at).soul.items()
        )


class _Demand:
    """The operator's own figure for an action, at the most critical moment."""

    def __init__(self, action):
        self._action = action

    def verify(self, *arguments, **scope):
        raise DemandVerificationFailure("nobody says how critical this moment is")

    def classify(self, *arguments, **scope):
        return self._action.demand


def environment_evidence(deployment, configurations, readings):
    """Give Library each reading in the place where the deployment wants it.

    A feed without a reading stays out, and Library treats it as silent.
    """
    factors = {}
    for factor, declared in _ordered_feeds(deployment, configurations).items():
        signals = {}
        for signal, feeds in declared.items():
            signals[signal] = {
                "coverage_complete": True,
                "denominator": 1,
                # Feeds of one signal measure the same: that is what declaring means.
                "equivalent_backups": feeds[1:],
                "readings": {
                    feed: {
                        **readings[feed][signal],
                        "authenticated": True,
                        "new_response": False,
                        "independence_confirmed": True,
                    }
                    for feed in feeds
                    if signal in readings.get(feed, {})
                },
            }
        factors[factor] = {"signals": signals}
    used = {signal for factor in factors.values() for signal in factor["signals"]}
    labelled = used & set(deployment.get("label_sets", {}))
    return AuthenticatedEnvironmentEvidence(
        canonical_json({"factors": factors}), tuple(sorted(labelled))
    )


class _Sensors:
    def __init__(self, deployment, configurations, read):
        self._deployment, self._read = deployment, read
        self._configurations = configurations

    def verify(self, evidence, *, evaluated_at, **scope):
        return environment_evidence(
            self._deployment, self._configurations, self._read(evaluated_at).readings
        )


class Sources:
    """Library's sources for one operation, under one policy.

    ``read`` takes the second of an evaluation, and returns the evidence for it.
    One calculation can read it several times, so it has to give the same evidence.
    """

    def __init__(self, policy, operation, read):
        self._policy = policy
        self._operation = operation
        self._operation_bytes = canonical_json(operation)
        self._read = read
        self._deployment = read_object(policy.deployment)
        self._action = policy.action(operation)
        self._scope = scope = Scope(
            policy.deployment,
            operation,
            algorithm=policy.algorithm,
            zone=policy.zone,
            topology_epoch=policy.topology_epoch,
        )
        self.boundary = InstalledBoundaryVerifier(
            policy.deployment,
            _Boundary(
                scope,
                self._deployment["boundary"]["resources"],
                self._action.affected_outside,
            ),
            policy.algorithm,
        )
        self.repair, self.ambient = breach_checks(
            scope,
            read,
            repair=policy.repair,
            ambient=policy.ambient,
            normalizer=policy.normalizer,
            ceiling_lift=policy.ceiling_lift,
        )

    @property
    def operation_bytes(self):
        return self._operation_bytes

    def standing(self, *, evaluated_at):
        """Return the agent's standing alone, whatever Soul or a sensor says."""
        return self._standing(
            {"actual_operation": self._operation, "evaluated_at": evaluated_at}
        )

    def assess(self, operation_bytes, *, evaluated_at):
        """Answer Library's evaluation, which asks for the current reading."""
        core, _, _ = self.compute(operation_bytes, evaluated_at=evaluated_at)
        return core, self._action.name

    def compute(self, operation_bytes, *, evaluated_at):
        """Return the core reading, its context, and the standing unless Soul stops."""
        if operation_bytes != self._operation_bytes:
            raise ValidationError("this evidence is for another operation")
        policy, algorithm = self._policy, self._policy.algorithm
        deployment = policy.deployment
        facts = dict(actual_operation=self._operation, evaluated_at=evaluated_at)
        context = NativeCoreContext(
            deployment,
            operation_bytes,
            evaluated_at,
            algorithm,
            repair_profile_bytes=self.repair.profile_bytes,
            ambient_profile_bytes=self.ambient.profile_bytes,
            sensor_config_bytes=policy.sensors,
        )
        soul = InstalledSoulVerifier(deployment, _Soul(self._read), algorithm).evaluate(
            **facts
        )
        boundary = self.boundary.evaluate(clock_healthy=True, **facts)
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
        standing = self._standing(facts)
        core = project_classified_native_core(
            soul,
            standing=standing,
            context=context,
            demand=self._demand(facts),
            environment=self._environment(facts),
            boundary=boundary,
        )
        return core, context, standing

    def _standing(self, facts):
        policy, scope = self._policy, self._scope
        evaluated_at = facts["evaluated_at"]
        known = self._read(evaluated_at)
        roots = Roots.of(policy, self._operation["actor"], known).select(
            evaluated_at=evaluated_at
        )
        return InstalledStandingVerifier(
            policy.deployment,
            _History(scope, self._read),
            policy.algorithm,
            require_resilience_history=True,
            accept_resilience_total=True,
            repair_verifier=self.repair,
            zone_mass=policy.mass,
            sponsor_obligations_verifier=InstalledSponsorObligationsVerifier(
                policy.deployment,
                policy.obligations,
                _Bonds(scope, policy.obligations, self._read),
                policy.algorithm,
            ),
        ).evaluate(_ORIGIN, roots=roots, **facts)

    def _demand(self, facts):
        policy, adapter = self._policy, _Demand(self._action)
        moment = InstalledDemandVerifier(
            policy.deployment,
            policy.demand_supplier,
            policy.demand_verification,
            adapter,
            policy.algorithm,
        ).evaluate(_ORIGIN, clock_healthy=True, **facts)
        return InstalledDemandClassifier(
            policy.deployment, adapter, policy.algorithm, policy.classifier
        ).classify(moment, clock_healthy=True, **facts)

    def _environment(self, facts):
        policy, evaluated_at = self._policy, facts["evaluated_at"]
        # Evidence can be from just before this second. It is then judged as at the
        # start of the second, and otherwise at its own moment.
        moment = max(self._read(evaluated_at).taken_at, evaluated_at * 1000)
        return InstalledEnvironmentVerifier(
            policy.deployment,
            _Sensors(self._deployment, policy.sensors, self._read),
            policy.algorithm,
            policy.sensors,
            ambient_verifier=self.ambient,
        ).evaluate(_ORIGIN, evaluated_at_ms=moment, clock_healthy=True, **facts)


class LiveSources:
    """Keep the reading of one evaluation. Library's result omits it."""

    def __init__(self, sources):
        self._sources = sources
        self.core = None

    def assess(self, operation_bytes, *, evaluated_at):
        reading = self._sources.assess(operation_bytes, evaluated_at=evaluated_at)
        self.core = reading[0]
        return reading


def measure(core, deployment):
    """Return E now, if it is known, and whether every Soul gate is clear."""
    soul_clear = core.soul.state is SoulGateState.CLEAR
    if core.capacity is None or not core.capacity.capacity_known:
        return None, soul_clear
    return estimate(core, deployment), soul_clear


def estimate(core, deployment):
    """Return E now, or the bound that Library still computes if a measurement is
    missing. That bound can only restrict. It is nobody's score.

    It is written as a proof would carry it, so that equal evidence looks equal. It is
    None if Library did not come that far.
    """
    if core.capacity is None:
        return None
    factors = deployment["risk_factors"].items()
    written = project_wire_trust(
        core.standing.base_trust,
        core.risk,
        weights={name: factor["weight"] for name, factor in factors},
    )
    return wire_number(written.effective_trust)


def claims_of(computed, metadata, previous):
    """Return Library's source for the claims of a proof.

    ``computed`` comes from ``Sources.compute``. ``metadata`` is what the Oracle adds,
    and ``previous`` the score in the agent's last proof, if there is one.
    """
    core, context, standing = computed
    return NativeCoreClaimsSource(
        core,
        standing,
        context,
        canonical_json(metadata),
        previous_measurement=None
        if previous is None
        else AuthenticatedTrustMeasurement(
            read_object(context.operation_bytes)["actor"],
            metadata["zone"],
            standing.deployment_digest,
            previous["effective_trust"],
            previous["measured_at"],
        ),
        no_credit_reason=no_credit_reason(standing.roots),
    )


def claims_again(policy, operation, basis):
    """Calculate the claims of a proof from what it rests on, for ``operation``.

    Only the name of the request may differ from the operation of the proof. Then
    the claims are the same.
    """
    evidence = Evidence(**basis["evidence"])
    sources = Sources(policy, operation, lambda _: evidence)
    computed = sources.compute(
        sources.operation_bytes, evaluated_at=basis["evaluated_at"]
    )
    return claims_of(computed, basis["metadata"], basis["previous_measurement"])


def proof_verifier(
    *,
    zone,
    issuer,
    audience,
    agent,
    algorithm,
    signed_with,
    ceilings,
    keys,
    status,
    roots=None,
    eddsa_curve="Ed25519",
    companion=None,
):
    """Return Library's check of the proofs that this zone's Oracle signs.

    ``ceilings`` are those that every proof has to name. ``keys`` and ``status``
    answer for the Oracle's keys and for each proof, at the moment of the check. So does
    ``roots`` for the attestations behind the agent. Without it there are none.
    """
    none = Roots(agent, algorithm)
    return InstalledProofVerifier(
        native_schema_bundle(),
        b"{}",
        canonical_json(
            {
                "issuer": issuer,
                "audience": audience,
                "zone": zone,
                "subject": agent,
                "subject_kind": "software_agent",
                "required_ceilings": ceilings,
                "ring_depth": 0,
            }
        ),
        (signed_with,),
        Roots.verifier(roots or (lambda: none), algorithm, zone),
        eddsa_curve=eddsa_curve,
        key_source=keys,
        hybrid_signature_source=companion,
        revocation_source=status,
    )
