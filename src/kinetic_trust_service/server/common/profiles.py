"""The rules of a zone in the form that Library needs.

The operator writes each decision once. This module makes every profile from that,
and the digests that tie them together, so that nobody has to calculate one. Rules
that Library would refuse later are refused here, before anybody signs them.
"""

import json
import re

from kinetic_trust_library.v3.api import (
    InstalledReadinessVerifier,
    InstalledZoneMassCeiling,
    KTPError,
    validate_deployment_declaration,
)
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.sensor_config import installed_signal_slots

from .certificates import component_id
from .forms import DeclarationRefused
from .people import read_people
from .roots import Attestations
from .rules import ALGORITHM, LEVEL, SIZES, digest, read_rules
from .sources import Action, Policy, Pressure, Sources, digest_of, sensor_configuration

__all__ = ["ZoneRules"]

# What the operator writes in the words of KTP's deployment profile.
_AS_WRITTEN = (
    "risk_factors",
    "aliases",
    "soul_veto",
    "external_root",
    "boundary",
)


def _address(program):
    return f"https://{program['host']}:{program['port']}"


_NUMBERS = {"version", "software"}


class ZoneRules:
    """The rules in one declaration, checked and ready for Library.

    ``declaration`` is the content that the operator signs. ``signals`` says who
    reports what, and ``actions`` what an agent can ask for.
    """

    def __init__(self, declaration):
        self.zone = declaration["zone"]
        rules = read_rules(declaration["rules"], self.zone)
        self.version = rules.body["version"]
        self.digest = digest(rules.body)
        # What the rules say. Another number alone does not make them other rules.
        said = {name: rules.body[name] for name in rules.body.keys() - _NUMBERS}
        self.definition = digest(said)
        self.repair = rules.body["repair"]
        self.external_root = rules.body["external_root"]
        self.attestations = Attestations(
            self.zone,
            read_people(declaration.get("people", {})),
            self.external_root["adjudicator"],
        )
        self.software = rules.body["software"]
        oracle = declaration["programs"]["oracle"]
        # The same for the standby, because they are one Oracle to everybody else.
        self.issuer = _address(oracle)
        both = [oracle, oracle["standby"]] if "standby" in oracle else [oracle]
        self.oracles = tuple(
            component_id("oracle", self.zone, each["name"]) for each in both
        )
        self.audience = _address(declaration["programs"]["pep"])
        self.replay_domain = (
            f"urn:ktp:replay:{self.zone}:{declaration['replay_domain']}"
        )
        self.signals = rules.signals
        self.execution = rules.execution
        self.execution_body = rules.body["execution"]
        self.assessors = rules.assessors
        self.actions = rules.actions
        self.frameworks = tuple(rules.body["soul_veto"]["frameworks"])
        self.entitled = tuple(rules.body["boundary"]["entitled_subjects"])
        self.breach_deltas = {
            name: entry["delta"]
            for name, entry in sorted(rules.body["repair"]["classes"].items())
        }
        self.breach_raises = {
            name: rules.body["repair"]["classes"][name]["unrepaired_raise"]
            for name in self.breach_deltas
        }
        self.breach_classes = tuple(self.breach_deltas)
        self.rest_seconds = rules.body["repair"]["rest_seconds"]
        self.repair_route = rules.body["repair"]["route"]
        self._window = rules.body["repair"]["window_seconds"]
        self._windows = rules.body["repair"]["windows"]
        self._exact, self._ranged = {}, {}
        for action in self.actions.values():
            address = action.method, action.path
            if action.parameter_range is None:
                self._exact[*address, action.parameters] = action
            else:
                self._ranged[address] = action
        # A range has its address for itself. So nobody has to compare two ranges.
        addresses = [(action.method, action.path) for action in self.actions.values()]
        for address, action in self._ranged.items():
            if addresses.count(address) > 1:
                raise DeclarationRefused(
                    f"rules.actions.{action.operation}: has a range, so no other "
                    "action can have the same method and path"
                )
        if len(self._exact) + len(self._ranged) != len(self.actions):
            raise DeclarationRefused("rules.actions: two of them mean the same request")
        try:
            self._compose(rules.body)
            self._try()
        except KTPError as error:
            raise DeclarationRefused(f"rules: {error}") from None

    def _profile(self, kind, **members):
        """Return a profile of this zone, as canonical JSON."""
        name = f"urn:ktp:profile:{self.zone}:{kind}"
        return canonical_json({"id": name, "version": self.version, **members})

    def _compose(self, rules):
        """Make every profile. Each one names the digests of those it depends on."""
        self.readiness = self._readiness()
        self.readiness_digest = digest_of(self.readiness, ALGORITHM)
        deployment = self._deployment(rules)
        self.deployment_digest = digest_of(deployment, ALGORITHM)
        lift = self._profile(
            "ceiling-lift", unit="ktp-standing-points", formula="resilience-gain-v1"
        )
        repair, ambient, normalizer = self._breach_profiles(rules["repair"], lift)
        self.policy = Policy(
            zone=self.zone,
            algorithm=ALGORITHM,
            deployment=deployment,
            sensors=tuple(self._sensors(rules["risk_factors"])),
            classifier=self._classifier(),
            repair=repair,
            ambient=ambient,
            normalizer=normalizer,
            ceiling_lift=lift,
            obligations=self._profile(
                "sponsor-obligations",
                zone=self.zone,
                formula="severity-liable-amount-rate-v1",
            ),
            topology_epoch=self.version,
            mass=InstalledZoneMassCeiling(self.zone, rules["mass_ceiling"]),
            action=self._classify,
            attested=self.attestations.read,
        )
        self.geometry = self._geometry(rules["margins"], ambient)

    def _sensors(self, factors):
        for name, factor in factors.items():
            feeds = {}
            for signal in factor["signals"]:
                sensor = self.signals[signal]
                feeds[signal] = [
                    sensor.configured(feed, self.zone) for feed in sensor.feeds
                ]
            yield sensor_configuration(name, factor, feeds)

    def _classify(self, operation):
        action = self.actions[operation["operation"]]
        return Action(action.action_class, action.demand, action.affected_outside)

    def _name(self):
        """KTP allows fewer characters in the name of a profile than in a zone's."""
        return re.sub(r"[^a-z0-9._-]", "-", self.zone.lower())

    def _readiness(self):
        return canonical_json(
            {
                "profile_version": "ktp-readiness-profile-v1",
                "profile_id": self._name(),
                "version": self.version,
                "conformance_level": LEVEL,
                "assessor_registry_digest": digest(self.assessors),
                "operations": [
                    {
                        "operation_id": action.operation,
                        "scope": action.scope,
                        "assessment_spec_digest": action.specification,
                        "max_age_seconds": action.max_age_seconds,
                        "required_checks": list(action.required_checks),
                        "assessor_ids": list(action.assessors),
                    }
                    for action in self.actions.values()
                ],
            }
        )

    def _deployment(self, rules):
        margins, name = rules["margins"], self._name()
        return canonical_json(
            {
                **{name: rules[name] for name in _AS_WRITTEN},
                "profile_id": name,
                "version": self.version,
                "feeds": {
                    feed.name: {"populates": [signal], **feed.independence}
                    for signal, sensor in self.signals.items()
                    for feed in sensor.feeds
                },
                "normalization": {
                    name: signal.normalization()
                    for name, signal in self.signals.items()
                },
                "label_sets": {
                    name: {"labels": list(signal.labels)}
                    for name, signal in self.signals.items()
                    if signal.labels is not None
                },
                # Agents of these programs do not vouch for each other's behavior.
                "peer_share": 0,
                "envelope_thresholds": {
                    "m_veto": margins["veto"],
                    "m_allow": margins["allow"],
                },
                "standing_policy": {
                    "mode": "history-with-scoped-readiness-v1",
                    "profile_id": name,
                    "version": self.version,
                    "digest": self.readiness_digest,
                },
            }
        )

    def _breach_profiles(self, repair, lift):
        """Return the profiles for one agent, for the zone, and for its pressure.
        ``lift`` is that for the acts after a repair."""
        classes, recovery = repair["classes"].items(), repair["recovery"]
        normalizer = {
            "unit": "normalized-adversarial-pressure",
            "formula": Pressure.formula,
        }
        normalizer = self._profile("breach-pressure", **normalizer)
        return (
            self._profile(
                "repair",
                formula="fractional-reentry-with-additive-unrepaired-raise-v1",
                route=repair["route"],
                entry_classes={
                    name: {"hard": True, "act_of": "actor", **entry}
                    for name, entry in classes
                },
                ceiling_lift={
                    **{name: json.loads(lift)[name] for name in ("id", "version")},
                    "digest": digest_of(lift, ALGORITHM),
                },
            ),
            self._profile(
                "ambient-repair",
                zone_id=self.zone,
                formula="pooled-and-class-pressure-with-anchored-retirement-v1",
                criticality_model="idle-reproduction-reference-v1",
                window_seconds=repair["window_seconds"],
                recovery_windows=repair["windows"],
                declared_capacity=repair["capacity"],
                criticality=repair["criticality"],
                single_lineage_share=repair["lineage_share"],
                repairer_interval=repair["rest_seconds"],
                retirement_credit_per_weight=1,
                recovery={
                    "margin": recovery["margin"],
                    "stock_target": recovery["open"],
                    "amendment_rate_limit": recovery["raised"],
                    "nonattendance_rate_limit": recovery["away"],
                    # KTP-REPAIR lets no tier change certain rules. These programs change
                    # none at all, and have no special measures to declare.
                    "crisis_invariants_preserved": True,
                    "contingency": None,
                },
                source_signals=[
                    "relational.obligation.breach_count",
                    "relational.repair.unresolved_count",
                ],
                entry_classes={
                    name: {
                        "hard": True,
                        "act_of": "actor",
                        "weight": 1,
                        "declared_capacity": repair["capacity"],
                    }
                    for name, _ in classes
                },
                normalizer={
                    "id": json.loads(normalizer)["id"],
                    "version": self.version,
                    "digest": digest_of(normalizer, ALGORITHM),
                },
            ),
            normalizer,
        )

    def _classifier(self):
        return canonical_json(
            {
                "id": f"urn:ktp:profile:{self.zone}:classifier",
                "version": str(self.version),
                "unit": "urn:ktp:unit:action-risk-points",
                "formula": "constant for each declared operation",
                "operations": {
                    name: {"class": action.action_class, "demand": action.demand}
                    for name, action in self.actions.items()
                },
            }
        )

    def _geometry(self, margins, ambient):
        """Return the profile for decision records. The enforcement point writes them."""
        sources = ("soul", "core", "environment", "demand", "authority")
        return canonical_json(
            {
                "id": f"urn:ktp:profile:{self.zone}:geometry",
                "release": "v3.0.0",
                "evaluator": self.audience,
                "core_deployment_digest": self.deployment_digest,
                "ambient_repair_profile_digest": digest_of(ambient, ALGORITHM),
                "input_order": "layer-then-name-v1",
                "sources": {
                    name: f"urn:ktp:source:{self.zone}:{name}" for name in sources
                },
                "magnitudes": {
                    name: {"unit": unit, "direction": "maximum"}
                    for name, unit in SIZES.items()
                },
                "thresholds": {
                    "veto": margins["veto"],
                    "assisted_floor": margins["assisted"],
                    "metacognitive_floor": margins["metacognitive"],
                    "allow": margins["allow"],
                },
                "numeric_convention": "exact-decimal-boundaries-binary64-margin-v1",
                "constraint_policy": "retain-grant-and-prior-v1",
            }
        )

    def _try(self):
        """Let Library check what it can check without any evidence."""
        deployment = validate_deployment_declaration(self.policy.deployment)
        installed_signal_slots(self.policy.sensors, deployment)
        for name in self.actions:
            operation = self.operation(name, agent="agent:any", request_id="any")
            Sources(self.policy, operation, read=None)

    def readiness_verifier(self, source):
        """Return Library's check of readiness tests, which asks ``source`` for facts."""
        # Two actions can have the same range.
        ranges = {
            action.scope["parameters_digest"]: action.parameter_range
            for action in self._ranged.values()
        }
        return InstalledReadinessVerifier(
            *(self.policy.deployment, self.readiness, source, LEVEL, self.zone),
            parameter_ranges=tuple(ranges.values()),
        )

    def operation(self, name, *, agent, request_id, parameters=None):
        """Describe one declared action of ``agent``, which acts for itself.

        ``parameters`` is canonical JSON. Without it, the declared ones are used.
        """
        action = self.actions[name]
        return {
            "subject": agent,
            "actor": agent,
            "audience": self.audience,
            "operation": action.operation,
            "resource": action.resource,
            "parameters": json.loads(parameters or action.parameters),
            "request_id": request_id,
            "replay_domain": self.replay_domain,
        }

    def find(self, method, path, parameters):
        """Return the action that a request means, or None if nobody declared it."""
        action = self._ranged.get((method, path))
        if action is None:
            return self._exact.get((method, path, canonical_json(parameters)))
        return action if action.parameter_range.covers(parameters) else None

    def windows(self, now):
        """Return the start and the end of each past window that counts, oldest first.

        They end at fixed times, so that every program counts the same ones.
        """
        end = now - now % self._window
        return [
            (end - (index + 1) * self._window, end - index * self._window)
            for index in reversed(range(self._windows))
        ]
