"""KTP's software profile: six pieces of evidence about the moment of an action.

KTP-CORE asks whether an agent is trusted enough. The profile asks in addition whether
the system can take the action now: how busy it is, how fast an action can be stopped,
whether it can be taken back, and whether somebody is there who would agree to it. If
any of that gets worse, less of the trust is left for the action.

The Oracle signs what follows from the six pieces, and the enforcement point makes the
same six again from the same small facts. So nobody has to send them around.
"""

from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction

from kinetic_trust_library import wire_number
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.demand_operation import digest_demand_operation
from kinetic_trust_library.v3.native_envelope import (
    NativeEnvelopeThresholds,
    project_comparable_envelope,
)
from kinetic_trust_library.v3.sensor_config import effective_stale_threshold
from kinetic_trust_library.v3.software_evidence import (
    SOURCE_UNITS,
    AuthenticatedSoftwareContext,
    AuthenticatedSoftwareObservation,
)
from kinetic_trust_library.v3.software_restrictions import project_software_restrictions
from kinetic_trust_library.v3.wire_precision import wire_bound

from .documents import read_object
from .forms import WORDS, check_number, check_object, check_text
from .rules import ALGORITHM, ROLLBACK, digest
from .restricted import NO_LEVEL, stops_as_events, level_with, limits_with
from .supervisors import LEVELS

__all__ = [
    "KIND",
    "LASTS",
    "WISH",
    "Asked",
    "Found",
    "SoftwareProfile",
    "check_state",
    "is_recent",
]

# What the Oracle signs, and the purpose of the key for it.
KIND = "ktp-software-substrate-decision-v1"
# What the enforcement point says for it about a request.
WISH = "parameters_digest", "session_digest", "sizes", "least", "there"
# A decision counts in the second in which it was made, and in the next one. The Flight
# Recorder calls a longer one wrong, also years later. So this never gets smaller.
LASTS = 2

_LARGEST = 2**53 - 1
_CAPACITY_EXCEEDED = "KINETIC_CAPACITY_EXCEEDED"
_CONSTRAINTS = "software-substrate-execution-v1"
# Six digits of a share are enough. The last one is rounded against the agent.
_PRECISE = 10**6
# What the three sizes of an action mean in these programs.
_SIZES_MEAN = {
    "effectBytes": "the length of the request's parameters as canonical JSON, with those "
    "of all earlier parts of the same report",
    "affectedObjects": "the number of reports that are written",
    "fanoutTargets": "the number of stores in which they are written",
}
_TRUST_MEANS = {
    "trust": "the lower one of that in the proof and that of this moment",
    "left": "trust times (1 - share * condition) for each of the conditions",
    "conditions": {
        "load": "the stress of the signal that says how busy the store is",
        "stop": "the time that the last stop took, by the longest that is allowed",
        "irreversibility": "as the operator declares it for the action",
        "supervision": "1 if nobody is there who could agree, or else 0",
    },
    "unknown": "counts as 1",
    "rounded": "down",
}


def check_state(state, where):
    """Check what an Oracle says about how far it is."""
    check_object(state, where, "run", "epoch", "revision", "former")
    check_text(state["run"], WORDS, f"{where}.run")
    for name in ("epoch", "revision"):
        check_number(state[name], _LARGEST, f"{where}.{name}")
    if (former := state["former"]) is not None:
        where = f"{where}.former"
        check_object(former, where, "run", "revision")
        check_text(former["run"], WORDS, f"{where}.run")
        if former["revision"] is not None:
            check_number(former["revision"], _LARGEST, f"{where}.revision")


def is_recent(at, moment, longest):
    """Say whether what somebody has observed at ``moment``, in milliseconds, counts for
    as long as a decision of the second ``at``. ``longest`` is for how many seconds.

    Nobody has observed what is still to come. A clock was wrong then.
    """
    second = _seconds(moment)
    return second <= at and at + LASTS - 1 < second + longest


@dataclass(frozen=True)
class Asked:
    """One request, as far as the evidence is about it."""

    operation: dict
    parameters_digest: str
    # Of the agent and the key with which it came.
    session: str
    sizes: dict

    @classmethod
    def about(cls, operation, *, session, sizes, parameters_digest=None):
        """``parameters_digest`` is that of the real ones, if they are not here."""
        found = parameters_digest or digest(operation["parameters"])
        return cls(operation, found, session, sizes)


@dataclass(frozen=True)
class Found:
    """What both programs know about one moment. All of it is JSON."""

    # The second in which the Oracle decides.
    at: int
    # The newest reading of each feed, as in ``Evidence``.
    readings: dict
    # How many milliseconds the last stop took, or None if it was not confirmed, and
    # when that was. None if there was none.
    stop: dict | None
    # The result of the readiness test that counts for this action.
    attestation: dict
    # For each level, the moment since when nobody of those who have to agree was away.
    there: dict
    # The name of the Oracle's run, the number with which it began, and that of now.
    state: dict
    # What the operator has restricted for this request, as in ``restricted``.
    restrictions: list
    # Whether the proof and everything behind it still counts.
    active: bool


def _seconds(milliseconds):
    """Return the second in which something was observed."""
    return milliseconds // 1000


def _exact(number):
    return Fraction(str(number))


def _up(share):
    """Return a share as JSON, never less than it is."""
    return float(Fraction(-(-share * _PRECISE // 1), _PRECISE))


class SoftwareProfile:
    """What the operator's rules say about the six pieces, in Library's form.

    ``supervisors`` are those of the zone, or None.
    """

    def __init__(self, rules, supervisors):
        self._rules = rules
        self._execution = rules.execution
        self._signal = rules.signals[self._execution.load]
        self._people = {level: () for level in LEVELS}
        if supervisors is not None:
            self._people = {level: supervisors.asked(level, None) for level in LEVELS}
        self._thresholds = read_object(rules.geometry)["thresholds"]
        self._patience = {feed.name: self._longest(feed) for feed in self._signal.feeds}
        self._ages = {
            "resource_pressure": max(self._patience.values()),
            "control_latency": self._execution.stop_max_age,
            "operation_assessment": self._longest_test,
            "repair_path": self._longest_test,
            "supervision_availability": self._execution.supervision_max_age,
            "invalidation": LASTS,
        }
        # Of what has an effect on the result.
        self._digest = digest(
            {
                "rules": rules.execution_body,
                "trust": _TRUST_MEANS,
                "actions": {
                    name: action.irreversibility for name, action in self._actions
                },
            }
        )
        self._mapping = digest(_SIZES_MEAN)
        self.evidence = self._evidence(supervisors)
        self.signature = self._signature()
        self.consumer = self._consumer()

    @property
    def _actions(self):
        return self._rules.actions.items()

    @property
    def _longest_test(self):
        return max(action.max_age_seconds for _, action in self._actions)

    @staticmethod
    def _longest(feed):
        """Return how old a reading may be, in whole seconds. After that, the feed is
        silent, and another one can say that it got worse."""
        patience = effective_stale_threshold({"refresh_interval_ms": feed.interval_ms})
        return patience // 1000

    def _profile(self, kind, **members):
        name = f"urn:ktp:profile:{self._rules.zone}:{kind}"
        common = {"id": name, "version": self._rules.version, "zone": self._rules.zone}
        return canonical_json({**common, **members})

    def _source(self, kind):
        return f"urn:ktp:source:{self._rules.zone}:{kind.replace('_', '-')}"

    def _registry(self, name):
        return f"urn:ktp:registry:{self._rules.zone}:{name}"

    def novelty_domain(self, operation):
        """Name what an action was tested with. Anything else is no such action."""
        scope = digest(self._rules.actions[operation].scope)
        return f"urn:ktp:tested:{scope}"

    def _evidence(self, supervisors):
        people = {level: [] for level in LEVELS}
        if supervisors is not None:
            people = read_object(supervisors.profile(self._rules))["participants"]
        actions = dict(self._actions)
        return self._profile(
            "execution-evidence",
            formula="native-software-current-evidence-v1",
            deployment_digest=self._rules.deployment_digest,
            execution_profile_digest=self._digest,
            policy_digest=self._rules.digest,
            scale="urn:ktp:unit:action-risk-points",
            mapping_digest=self._mapping,
            assessment_profile_digest=self._digest,
            authority_classes={a.consequence: a.consequence for a in actions.values()},
            sources=[
                {
                    "kind": kind,
                    "source": self._source(kind),
                    "unit": unit,
                    "max_age_seconds": self._ages[kind],
                }
                for kind, unit in SOURCE_UNITS.items()
            ],
            state_registry=self._registry("oracle-state"),
            key_registry=self._registry("oracle-keys"),
            restriction_authority=self._registry("operators"),
            checkpoint_seconds=LASTS,
            maximum_control_latency_ms=self._execution.longest_stop_ms,
            # Without the load, the action goes on if somebody agrees to it.
            allow_conservative_capacity=True,
            envelope_thresholds=self._thresholds,
            observation_time_resolution_ms=1000,
            # Each action was tested for itself, and has to have a way back.
            operation_classes={name: name for name in actions},
            repair_dependent_classes=list(actions),
            novelty_domains={name: self.novelty_domain(name) for name in actions},
            supervision_participants=people,
        )

    def _signature(self):
        return self._profile(
            "execution-signature",
            formula="software-decision-es256-ed25519-v1",
            execution_profile_digest=self._digest,
            policy_digest=self._rules.digest,
            issuer_ids=list(self._rules.oracles),
            algorithms=["ES256"],
        )

    def _consumer(self):
        return self._profile(
            "execution-consumption",
            formula="native-readiness-software-consumption-v1",
            evidence_profile_digest=digest(read_object(self.evidence)),
            signature_profile_digest=digest(read_object(self.signature)),
            prerequisite_order=["readiness"],
        )

    def binding(self, asked):
        """Say which request the evidence and the decision are about."""
        operation = asked.operation
        return {
            "request_id": operation["request_id"],
            "actor_id": operation["subject"],
            "workload_id": operation["actor"],
            "authority_class": self._action(asked).consequence,
            "operation_id": operation["operation"],
            "resource_id": operation["resource"],
            "enforcement_destination": operation["audience"],
            "parameters_digest": asked.parameters_digest,
            "identity_session_digest": asked.session,
            "execution_profile_digest": self._digest,
            "policy_digest": self._rules.digest,
        }

    def _action(self, asked):
        return self._rules.actions[asked.operation["operation"]]

    def limits(self, asked, found):
        """Return the largest sizes that the operator grants for this action now."""
        return limits_with(found.restrictions, self._action(asked).limits)

    def _scope(self, asked):
        revision = self._action(asked).scope["environment_digest"]
        return {
            "request_digest": digest(self.binding(asked)),
            "target_revision": f"urn:ktp:revision:{revision}",
            "recovery_boundary": self._rules.replay_domain,
        }

    def _still(self, kind, moment, found, *, longest=None):
        """Say whether something from this moment counts now and in the next second."""
        return is_recent(found.at, moment, longest or self._ages[kind])

    def _load(self, found):
        """Return the first reading that counts, in the order of the rules, or None."""
        for feed, patience in self._patience.items():
            reading = found.readings.get(feed, {}).get(self._execution.load)
            if reading is not None and self._still(
                "resource_pressure", reading["observed_at_ms"], found, longest=patience
            ):
                return {"feed": feed, **reading}
        return None

    def _stress(self, load):
        """Return the stress of a reading, rounded against the agent, or None."""
        return None if load is None else _up(self._signal.stress(load, number=_exact))

    def _stop(self, found):
        """Return the last stop if it says something, or None."""
        stop = found.stop
        if stop is None or stop["took_ms"] is None:
            return None
        return (
            stop if self._still("control_latency", stop["measured_at"], found) else None
        )

    def _reachable(self, found):
        """Return since when each level has everybody that it needs."""
        return {
            level: found.there[level]
            for level, people in self._people.items()
            if people
            and found.there[level] is not None
            and self._still("supervision_availability", found.there[level], found)
        }

    @staticmethod
    def _way_back(found):
        """Return when somebody has tested that the action can be undone, or None."""
        for check in found.attestation["checks"]:
            if check["check_id"] == ROLLBACK:
                return check["observed_at"]
        return None

    def _seen(self, asked, found):
        """Return for each kind the value, its second, its number, and what shows it."""
        at, epoch = found.at, found.state["epoch"]
        now = found.at * 1000
        load, stop, there = self._load(found), self._stop(found), self._reachable(found)
        tested, test = self._way_back(found), found.attestation["readiness_epoch"]
        oldest = min(there.values(), default=now)
        assessed = tested and {
            "irreversibility": self._action(asked).irreversibility,
            # Somebody has tested exactly this, or it is refused.
            "novelty": 0,
            "novelty_domain": self.novelty_domain(asked.operation["operation"]),
        }
        status = {
            "status": "active" if found.active else "revoked",
            "consumption_epoch": epoch,
        }
        observed = load["observed_at_ms"] if load else now
        measured = stop["measured_at"] if stop else now
        second = at if tested is None else tested
        attestation = {"attestation_digest": digest(found.attestation)}
        return {
            "resource_pressure": (
                *(self._stress(load), _seconds(observed), observed),
                {"reading": load},
            ),
            "control_latency": (
                *(stop and stop["took_ms"], _seconds(measured), measured),
                {"stop": found.stop},
            ),
            "operation_assessment": (assessed, second, test, attestation),
            "repair_path": (tested is not None, second, test, attestation),
            "supervision_availability": (
                *(bool(there), _seconds(oldest), oldest),
                {"there": there},
            ),
            "invalidation": (
                *(status, at, found.state["revision"]),
                {"state": found.state, "restrictions": found.restrictions},
            ),
        }

    def six(self, asked, found):
        """Return the six records, each with what shows that it is right."""
        scope, pieces = self._scope(asked), []
        for kind, seen in self._seen(asked, found).items():
            value, second, number, original = seen
            record = {
                "kind": kind,
                "source": self._source(kind),
                "scope": scope,
                "epoch": found.state["epoch"],
                "sequence": number,
                # Another program can have a clock that is a little ahead.
                "observed_at": min(second, found.at),
                "max_age_seconds": self._ages[kind],
                "value": value,
                "unit": SOURCE_UNITS[kind],
                "evidence_digest": digest(original),
            }
            if kind == "supervision_availability":
                record["available_supervision_levels"] = list(self._reachable(found))
            pieces.append((record, original))
        return pieces

    def _conditions(self, asked, found):
        """Return how bad each condition is, from 0 to 1. What nobody knows is 1."""
        load, stop = self._stress(self._load(found)), self._stop(found)
        longest = self._execution.longest_stop_ms
        return {
            "load": Fraction(1) if load is None else _exact(load),
            "stop": Fraction(1)
            if stop is None
            else min(Fraction(stop["took_ms"], longest), Fraction(1)),
            "irreversibility": _exact(self._action(asked).irreversibility),
            "supervision": Fraction(not self._reachable(found)),
        }

    def judge(self, asked, found, *, trust, known, least):
        """Return what the Oracle signs as the result.

        ``trust`` is the lower one of that in the proof and that of this moment, and
        ``known`` whether every input of it was there. ``least`` is the level of
        supervision that somebody already asks for, besides the operator's restrictions.
        """
        left, why = _exact(trust), []
        for name, condition in self._conditions(asked, found).items():
            taken = _exact(self._execution.shares[name]) * condition
            left *= 1 - taken
            if taken:
                why.append(f"{name} takes {float(taken):.6g} of the trust")
        action, there = self._action(asked), self._reachable(found)
        demand, left = Decimal(str(action.demand)), wire_bound(left, up=False)
        thresholds = NativeEnvelopeThresholds(**self._thresholds)
        known = known and self._load(found) is not None
        way_back = self._way_back(found) is not None
        least = level_with(found.restrictions, least)
        projected = project_software_restrictions(
            requested=asked.sizes,
            candidate_ceilings=asked.sizes,
            prior_ceilings=self.limits(asked, found),
            candidate_supervision=least,
            prior_supervision=least,
            demand=demand,
            capacity=left,
            capacity_known=known,
            repair_path_verified=way_back,
            supervision_available=bool(there),
            repair_dependent=True,
            available_supervision_levels=tuple(there),
            thresholds=thresholds,
        )
        envelope = project_comparable_envelope(
            demand=demand,
            decision_capacity=left,
            capacity_known=known,
            thresholds=thresholds,
        )
        result = {
            "autonomyDemand": wire_number(demand),
            "environmentalCapacity": wire_number(left),
            "capacityKnown": known,
            "repairPathVerified": way_back,
            "supervisionAvailable": bool(there),
            "supervision": projected.supervision,
            "rationale": why or ["nothing takes from the trust"],
            "tightenedConstraints": {
                "profile": _CONSTRAINTS,
                "ceilings": [
                    {"magnitude": name, "max": size}
                    for name, size in projected.ceilings
                ],
            },
        }
        # Then the numbers alone stop it, whoever could agree.
        if envelope.supervision == NO_LEVEL:
            result["policyCode"] = _CAPACITY_EXCEEDED
        return result

    def decision(self, asked, found, result, *, proof_digest, ready, issuer, until):
        """Return what the Oracle signs, or None if nobody could use it.

        ``ready`` is its decision about the readiness test, and ``until`` the moment when
        something else ends that this rests on.
        """
        stop = self._stop(found)
        if stop is None or stop["took_ms"] > self._execution.longest_stop_ms:
            return None
        records = [record for record, _ in self.six(asked, found)]
        lasts = (each["observed_at"] + each["max_age_seconds"] for each in records)
        ends = min(found.at + LASTS, until, *lasts)
        if ends <= found.at:
            return None
        binding = self.binding(asked)
        return {
            "artifact_type": KIND,
            "request_binding": binding,
            "request_digest": digest(binding),
            "proof_digest": proof_digest,
            "evidence_digest": digest(records),
            "prerequisite_digests": [digest(ready)],
            "consumption_epoch": found.state["epoch"],
            "evaluated_at": found.at,
            "expires_at": ends,
            "issuer_id": issuer,
            "result": result,
        }

    def source(self, asked, found, *, keys, assessed, least):
        """Return the place where Library finds the evidence of one request.

        ``keys`` are those of the Oracle for these decisions. ``assessed`` has the
        demand and the trust that this program stands for.
        """
        return _Source(self, asked, found, keys, assessed, least)


class _Source:
    def __init__(self, profile, asked, found, keys, assessed, least):
        self._profile = profile
        self._asked, self._found = asked, found
        self._keys, self._assessed, self._least = keys, assessed, least

    def resolve(
        self, *, deployment_profile_bytes, profile_bytes, evaluated_at, **scope
    ):
        asked, found = self._asked, self._found
        profile, state = read_object(profile_bytes), found.state
        ends, heads, counters, observations = found.at + LASTS, {}, {}, []
        pieces = self._profile.six(asked, found)
        for record, original in pieces:
            counter = {
                "source": record["source"],
                "epoch": record["epoch"],
                "sequence": record["sequence"],
                "record_digest": digest(record),
            }
            counters[record["kind"]] = counter
            heads[record["kind"]] = {
                **counter,
                "health_anchor": record["evidence_digest"],
                "checked_at": evaluated_at,
                "health_expires_at": ends,
                "status": "healthy",
            }
            observations.append(
                AuthenticatedSoftwareObservation(
                    canonical_json(record), canonical_json(original)
                )
            )
        operation, keys = asked.operation, canonical_json(self._keys)
        zone = profile["zone"]
        history = stops_as_events(
            found.restrictions, zone, profile["restriction_authority"], at=found.at
        )
        first = pieces[0][0]["scope"]
        described = {
            "deployment_digest": profile["deployment_digest"],
            "profile_digest": digest(profile),
            "operation_digest": digest_demand_operation(operation, algorithm=ALGORITHM),
            "subject": operation["actor"],
            "requesting_principal": operation["subject"],
            "zone": zone,
            "checked_at": evaluated_at,
            "expires_at": ends,
            "request_binding": self._profile.binding(asked),
            "target_revision": first["target_revision"],
            "recovery_boundary": first["recovery_boundary"],
            "mapping_digest": profile["mapping_digest"],
            "requested_magnitudes": asked.sizes,
            "existing_ceilings": self._profile.limits(asked, found),
            "consumption_epoch": state["epoch"],
            "state_revision": state["revision"],
            "state_registry": profile["state_registry"],
            "key_registry": profile["key_registry"],
            "key_registry_anchor": digest(self._keys),
            "signing_keys_digest": digest(self._keys),
            "heads": heads,
            # What is lifted has nothing to say any more.
            "restriction_history": history,
            "existing_supervision": level_with(found.restrictions, self._least),
            "assessment": {
                "profile_digest": profile["assessment_profile_digest"],
                "basis_anchor": digest(state),
                "evaluated_at": evaluated_at,
                **{
                    name: self._assessed[name]
                    for name in (
                        *("autonomyDemand", "environmentalCapacity"),
                        "capacityKnown",
                    )
                },
            },
            "continuity_checkpoint": {
                "anchor": state["run"],
                "registry": profile["state_registry"],
                "epoch": state["epoch"],
                "revision": state["revision"],
                "counter_heads_digest": digest(counters),
                "restriction_history_digest": digest(history),
            },
        }
        return AuthenticatedSoftwareContext(
            *(canonical_json(described), keys, tuple(observations), ()),
            canonical_json({"state": state, "restrictions": found.restrictions}),
        )
