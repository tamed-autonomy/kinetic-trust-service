"""The rules of a zone, as the operator writes them.

This module reads and checks them. ``profiles`` turns them into what Library needs.
"""

import re
from dataclasses import dataclass

from kinetic_trust_library.v3.api import (
    HARD_ENTRIES,
    InstalledParameterRange,
    KTPError,
    ValidationError,
)
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.trust_tier import tier_allows_action

from .certificates import NAME, component_id
from .forms import (
    WORDS,
    DeclarationRefused,
    check_amount,
    check_number,
    check_object,
    check_text,
)
from .people import LITERAL, read_public_keys
from .sources import digest_of
from .versions import SOFTWARE

__all__ = [
    "ALGORITHM",
    "LEVEL",
    "RULES",
    "SIZES",
    "DeclaredAction",
    "Execution",
    "Feed",
    "Parts",
    "Rules",
    "Signal",
    "digest",
    "digests_of",
    "read_rules",
    "size_of",
]

# KTP-CONFORMANCE. Library knows higher levels, but these programs do not.
LEVEL = 1
ALGORITHM = "sha256"
# How large an action can be, by the names and units of KTP's software profile.
SIZES = {
    "effectBytes": "bytes",
    "affectedObjects": "objects",
    "fanoutTargets": "targets",
}

# What KTP's hand-back specification calls the kinds of consequences. The third one,
# Relational, needs somebody who can hand the action back, and nobody can here.
_CONSEQUENCES = ("Logistics", "Coordination")
# The check that shows that a way to undo an action has been tried.
ROLLBACK = "rollback"
# Nobody waits longer than this for an answer to a stop.
LONGEST_STOP_MS = 2000
# A reading counts for five intervals, and a decision for the rest of its second and the
# whole next one.
_LEAST_FOR_LOAD = 1000
# What lowers the trust value for an action, if it gets worse. An action that is new, or
# that nobody has tried to undo, is refused, so nobody has to say how much that counts.
_SHARES = ("load", "stop", "irreversibility", "supervision")

_FACTORS = (
    "evidence_density",
    "trust_trend",
    "adversarial_pressure",
    "update_resistance",
    "attestation_coverage",
)
_CLASSES = ("sponsored", "independent", "guarantor")
_DAY = 86_400
_YEAR = 366 * _DAY
# This package's choice: how many parts a report can have, and how many seconds the store
# waits for the next one.
_MOST_PARTS = 100
LONGEST_PAUSE = 3600
# Clocks count from 1970.
_LONGEST_ACCOUNT = 40 * _YEAR
_LARGEST = 2**53 - 1

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# These carry content, and the content says what the action does.
_METHODS = re.compile("PATCH|POST|PUT")
# Every path has one spelling. The programs use /v1/ and /.well-known/ themselves.
_PATH = re.compile(r"(?!/v1(/|\Z))(/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,99}){1,10}")


def _sensor(calm, alarm, feed):
    return {
        "calm": calm,
        "alarm": alarm,
        "feeds": [{"feed": feed, "sensor": "monitor", "interval_ms": 1000}],
    }


def _factor(signal, weight):
    aggregation = {"method": "weighted_average"}
    return {"signals": [signal], "aggregation": aggregation, "weight": weight}


# What a first draft proposes: one action, and one signal for each Risk Factor. The
# empty places are decisions that nobody can propose.
RULES = {
    "version": 1,
    # A readiness test counts only for the software that it tested.
    "software": SOFTWARE,
    "risk_factors": {
        "evidence_density": _factor("soul.temporal.action_rate", 0.29),
        "trust_trend": _factor("soul.temporal.pattern_stability", 0.18),
        "adversarial_pressure": _factor("world.security.anomaly_score", 0.24),
        "update_resistance": _factor("soul.consistency.behavioral_drift_rate", 0.12),
        "attestation_coverage": _factor("body.hardware.bmc_reachable", 0.17),
    },
    "aliases": {},
    "sensors": {
        "soul.temporal.action_rate": _sensor(0, 10, "actions"),
        "soul.temporal.pattern_stability": _sensor(1, 0, "stability"),
        "world.security.anomaly_score": _sensor(0, 100, "anomaly"),
        "soul.consistency.behavioral_drift_rate": _sensor(0, 1, "drift"),
        "body.hardware.bmc_reachable": {
            "labels": {"reachable": 0, "unreachable": 1},
            "feeds": [{"feed": "controller", "sensor": "monitor", "interval_ms": 1000}],
        },
        "world.digital.disk_utilization": _sensor(0, 100, "store"),
    },
    "soul_veto": {"frameworks": []},
    "external_root": {"hop_bound": 3, "adjudicator": ""},
    "boundary": {
        "resources": ["urn:ktp:resource:reports"],
        "entitled_subjects": ["guarantor"],
        "affected_outside": None,
        "jurisdictions": [],
        "authority_limits": [],
    },
    "mass_ceiling": 95,
    # What the enforcement point needs to know about itself before it acts.
    "execution": {
        "load": "world.digital.disk_utilization",
        "longest_stop_ms": 1000,
        "max_age_seconds": {"stop": 30, "supervision": 300},
        "shares": {
            "load": 0.2,
            "stop": 0.1,
            "irreversibility": 0.1,
            "supervision": 0.05,
        },
    },
    "margins": {"veto": 0, "assisted": 0.05, "metacognitive": 0.1, "allow": 0.2},
    "repair": {
        "route": "",
        "window_seconds": _DAY,
        "windows": 7,
        "capacity": 4,
        "criticality": 2,
        "lineage_share": 0.5,
        "rest_seconds": 0,
        "recurrence": 3,
        "recovery": {"margin": 0.1, "open": 0, "raised": 1, "away": 1},
        "classes": {
            name: {"delta": 0.25, "unrepaired_raise": 0.15}
            for name in sorted(HARD_ENTRIES)
        },
    },
    "assessors": {},
    "actions": {
        "urn:ktp:operation:write-report": {
            "method": "PUT",
            "path": "/reports/2026",
            "resource": "urn:ktp:resource:reports",
            "parameters": {"text": "All programs are running."},
            "class": "Write (logs)",
            "demand": 20,
            "limits": {"effectBytes": 1000, "affectedObjects": 1, "fanoutTargets": 1},
            "affected_outside": None,
            "irreversibility": 0.1,
            "consequence": "Logistics",
            "assessment": {
                "specification": "",
                "max_age_seconds": _DAY,
                "checks": [ROLLBACK, "permissions"],
                "assessors": ["assessor-1"],
            },
        }
    },
}


@dataclass(frozen=True)
class Feed:
    """One source of a signal: who may report it, and how often."""

    name: str
    sensor: str
    interval_ms: int
    # The group and the evidence of a feed that can stand in for another, or nothing.
    independence: dict


@dataclass(frozen=True)
class Signal:
    """One Context Signal: its feeds, and what their answers mean.

    ``feeds`` has the main one first. The others back it up, in this order.
    """

    feeds: tuple[Feed, ...]
    calm: int | float | str
    # What means the highest stress, or the stress of each answer in words.
    alarm: int | float | None
    labels: dict | None

    def reading(self, value):
        """Return what a feed said as Library reads it, or raise ValueError."""
        if self.labels is not None:
            if type(value) is not str or value not in self.labels:
                raise ValueError(f"the answer is one of {', '.join(self.labels)}")
            return {"normalized": self.labels[value]}
        if type(value) not in (int, float) or not abs(value) <= _LARGEST:
            raise ValueError("the answer is a number")
        return {"raw": value}

    @property
    def _downwards(self):
        """A scale can end with the lower number, for example with no trust at all."""
        return {"invert": True} if self.calm > self.alarm else {}

    def stress(self, reading, *, number=lambda each: each):
        """Return what a reading says, from 0 for calm to 1 for the highest stress.
        ``number`` makes of each number one that is exact enough."""
        if self.labels is not None:
            return number(reading["normalized"])
        calm = number(self.calm)
        share = (number(reading["raw"]) - calm) / (number(self.alarm) - calm)
        return min(max(share, 0), 1)

    def normalization(self):
        """Return the method for the deployment profile, so that others can repeat it."""
        if self.labels is not None:
            return {
                "method": "declared-stress-of-each-label",
                "parameters": {"stress": self.labels},
            }
        ends = sorted((self.calm, self.alarm))
        return {
            "method": "min-max",
            "parameters": {"source_range": ends, **self._downwards},
        }

    def configured(self, feed, zone):
        """Return one feed as KTP-SENSORS 2.2 configures it."""
        found = {
            "id": feed.name,
            "source": component_id("sensor", zone, feed.sensor),
            "enabled": True,
            "refresh_interval_ms": feed.interval_ms,
            **feed.independence,
        }
        if self.labels is None:
            low, high = sorted((self.calm, self.alarm))
            found["normalization"] = {"min": low, "max": high, **self._downwards}
        return found


@dataclass(frozen=True)
class Execution:
    """What an action needs beyond trust: a store and a zone that can take it."""

    # The signal that says how busy the store is.
    load: str
    longest_stop_ms: int
    # For so many seconds counts how long a stop has taken, and that a supervisor was
    # there.
    stop_max_age: int
    supervision_max_age: int
    shares: dict


@dataclass(frozen=True)
class Parts:
    """How a report can come in parts. Each one is an action of its own."""

    # The most of them, and how many seconds there can be between two.
    most: int
    longest_pause: int


@dataclass(frozen=True)
class DeclaredAction:
    """One action that the zone knows. Anything else is refused."""

    operation: str
    method: str
    path: str
    resource: str
    # Canonical JSON, so that nobody can change it and equal means equal. If the action
    # has a range, this is one example of it.
    parameters: bytes
    parameter_range: InstalledParameterRange | None
    parts: Parts | None
    action_class: str
    demand: int | float
    limits: dict
    affected_outside: tuple[str, ...]
    # From 0, which is easy to undo, to 1. Somebody who tests the action signs this.
    irreversibility: int | float
    consequence: str
    # Exactly what a readiness test has to be about, and what its digests stand for.
    scope: dict
    tested: dict
    required_checks: tuple[str, ...]
    assessors: tuple[str, ...]
    max_age_seconds: int
    # The digest of the document that says how it is tested.
    specification: str


def _check_list(value, where, what, form=WORDS, *, empty=False):
    if type(value) is not list or not (value or empty):
        raise DeclarationRefused(f"{where}: list {what}")
    for entry in value:
        check_text(entry, form, where)
    if len(set(value)) != len(value):
        raise DeclarationRefused(f"{where}: something is listed twice")


def _filled(value, where, what):
    """Refuse the empty text of a draft with a question that helps."""
    if type(value) is not str or not WORDS.fullmatch(value):
        raise DeclarationRefused(f"{where}: say {what}")


def _read_feed(body, where):
    check_object(
        body, where, "feed", "sensor", "interval_ms", optional=("independence",)
    )
    check_text(body["feed"], NAME, f"{where}.feed")
    check_text(body["sensor"], NAME, f"{where}.sensor")
    check_number(body["interval_ms"], _DAY * 1000, f"{where}.interval_ms", lowest=100)
    independence = {}
    if "independence" in body:
        check_object(body["independence"], f"{where}.independence", "group", "evidence")
        for name, text in body["independence"].items():
            check_text(text, LITERAL, f"{where}.independence.{name}")
            independence[f"independence_{name}"] = text
    return Feed(body["feed"], body["sensor"], body["interval_ms"], independence)


def _read_feeds(body, where):
    if type(body) is not list or not body:
        raise DeclarationRefused(f"{where}: list the sensors that report this signal")
    feeds = tuple(
        _read_feed(feed, f"{where}.{index}") for index, feed in enumerate(body)
    )
    if len(feeds) > 1:
        groups = {feed.independence.get("independence_group") for feed in feeds}
        groups.discard(None)
        sensors = {feed.sensor for feed in feeds}
        if len(groups) != len(feeds) or len(sensors) != len(feeds):
            raise DeclarationRefused(
                f"{where}: a backup has to be independent of the others: another "
                "sensor, another group, and evidence for that"
            )
    return feeds


def _read_signal(body, where):
    if type(body) is dict and "labels" in body:
        check_object(body, where, "labels", "feeds")
        labels = body["labels"]
        if type(labels) is not dict:
            raise DeclarationRefused(f"{where}.labels: needs an object")
        for label, stress in labels.items():
            check_text(label, WORDS, f"{where}.labels")
            check_amount(stress, 1, f"{where}.labels.{label}")
        if not {0, 1} <= set(labels.values()):
            raise DeclarationRefused(
                f"{where}.labels: one has to mean no stress, which is 0, and one the "
                "highest, which is 1"
            )
        calm = next(label for label, stress in labels.items() if stress == 0)
        return Signal(_read_feeds(body["feeds"], f"{where}.feeds"), calm, None, labels)
    check_object(body, where, "calm", "alarm", "feeds")
    for name in ("calm", "alarm"):
        check_amount(body[name], _LARGEST, f"{where}.{name}", lowest=-_LARGEST)
    if body["calm"] == body["alarm"]:
        raise DeclarationRefused(f"{where}: calm and alarm are the same")
    feeds = _read_feeds(body["feeds"], f"{where}.feeds")
    return Signal(feeds, body["calm"], body["alarm"], None)


def _check_aggregation(factor, where):
    """Check what this package reads itself. Library checks the rest."""
    aggregation = factor["aggregation"]
    check_object(aggregation, where, "method", optional=("parameters",))
    check_text(aggregation["method"], WORDS, f"{where}.method")
    parameters = aggregation.get("parameters", {})
    if type(parameters) is not dict:
        raise DeclarationRefused(f"{where}.parameters: needs an object")
    weights = parameters.get("weights")
    if weights is None:
        return
    if type(weights) is not list or len(weights) != len(factor["signals"]):
        raise DeclarationRefused(
            f"{where}.parameters.weights: needs one for each signal"
        )
    for weight in weights:
        check_amount(weight, 1, f"{where}.parameters.weights")


def _read_signals(rules):
    factors = rules["risk_factors"]
    check_object(factors, "rules.risk_factors", *_FACTORS)
    used = {}
    for name, factor in factors.items():
        where = f"rules.risk_factors.{name}"
        check_object(factor, where, "signals", "aggregation", "weight")
        _check_list(factor["signals"], f"{where}.signals", "the signals that count")
        _check_aggregation(factor, f"{where}.aggregation")
        used.update(dict.fromkeys(factor["signals"]))
    used[rules["execution"]["load"]] = None
    check_object(rules["sensors"], "rules.sensors", *used)
    signals = {
        name: _read_signal(rules["sensors"][name], f"rules.sensors.{name}")
        for name in used
    }
    load = rules["execution"]["load"]
    if any(feed.interval_ms < _LEAST_FOR_LOAD for feed in signals[load].feeds):
        raise DeclarationRefused(
            f"rules.sensors.{load}.feeds: the load can be reported once per second at "
            "most. A decision lasts longer than readings that come faster"
        )
    names = [feed.name for signal in signals.values() for feed in signal.feeds]
    for name in names:
        if names.count(name) > 1:
            raise DeclarationRefused(f"rules.sensors: two feeds have the name {name}")
    return signals


def _read_execution(body):
    where = "rules.execution"
    check_object(body, where, *RULES["execution"])
    check_text(body["load"], LITERAL, f"{where}.load")
    check_number(body["longest_stop_ms"], LONGEST_STOP_MS, f"{where}.longest_stop_ms")
    ages, place = body["max_age_seconds"], f"{where}.max_age_seconds"
    check_object(ages, place, "stop", "supervision")
    # A new stop is tried several times before the last one is too old.
    check_number(ages["stop"], 3600, f"{place}.stop", lowest=5)
    # A supervisor looks for questions every few seconds.
    check_number(ages["supervision"], _DAY, f"{place}.supervision", lowest=5)
    check_object(body["shares"], f"{where}.shares", *_SHARES)
    for name, share in body["shares"].items():
        check_amount(share, 1, f"{where}.shares.{name}")
    return Execution(
        load=body["load"],
        longest_stop_ms=body["longest_stop_ms"],
        stop_max_age=ages["stop"],
        supervision_max_age=ages["supervision"],
        shares=body["shares"],
    )


def _check_boundary(boundary):
    where = "rules.boundary"
    check_object(
        boundary,
        where,
        "resources",
        "entitled_subjects",
        "affected_outside",
        "jurisdictions",
        "authority_limits",
    )
    _check_list(
        boundary["resources"], f"{where}.resources", "what the zone covers", LITERAL
    )
    _check_list(
        boundary["entitled_subjects"],
        f"{where}.entitled_subjects",
        "the classes of agents that may act",
        re.compile("|".join(_CLASSES)),
    )
    _check_list(
        boundary["jurisdictions"], f"{where}.jurisdictions", "whose law applies"
    )
    _check_list(
        boundary["authority_limits"],
        f"{where}.authority_limits",
        "what the zone may not do",
    )
    outside = boundary["affected_outside"]
    if type(outside) is not list:
        raise DeclarationRefused(
            f"{where}.affected_outside: list who outside the zone can be affected. An "
            "empty list says that nobody can"
        )
    for party in outside:
        check_object(party, f"{where}.affected_outside", "class", "review_route")
        for name, text in party.items():
            check_text(text, WORDS, f"{where}.affected_outside.{name}")
    if len({party["class"] for party in outside}) != len(outside):
        raise DeclarationRefused(f"{where}.affected_outside: a class is listed twice")


def _check_margins(margins):
    where = "rules.margins"
    names = ("veto", "assisted", "metacognitive", "allow")
    check_object(margins, where, *names)
    for name in names:
        check_amount(margins[name], 1, f"{where}.{name}")
    values = [margins[name] for name in names]
    if sorted(set(values)) != values:
        raise DeclarationRefused(f"{where}: each has to be higher than the one before")


def _check_repair(repair):
    where = "rules.repair"
    check_object(repair, where, *RULES["repair"])
    _filled(repair["route"], f"{where}.route", "where a breach is reconciled")
    check_number(repair["window_seconds"], _YEAR, f"{where}.window_seconds", lowest=60)
    # Library takes an account up to a certain size, and each window needs its part.
    check_number(repair["windows"], 60, f"{where}.windows")
    if repair["windows"] * repair["window_seconds"] > _LONGEST_ACCOUNT:
        raise DeclarationRefused(
            f"{where}.windows: together they are longer than 40 years, and would begin "
            "before the first moment that a clock here can show"
        )
    check_number(repair["capacity"], 1_000_000, f"{where}.capacity")
    check_number(repair["rest_seconds"], _YEAR, f"{where}.rest_seconds", lowest=0)
    check_amount(repair["criticality"], 1000, f"{where}.criticality", lowest=1)
    check_amount(repair["lineage_share"], 1, f"{where}.lineage_share")
    for name, limit in (("criticality", 1), ("lineage_share", 0)):
        if repair[name] == limit:
            raise DeclarationRefused(f"{where}.{name}: has to be above {limit}")
    check_number(repair["recurrence"], 100, f"{where}.recurrence")
    _check_recovery(repair["recovery"], f"{where}.recovery", repair["criticality"])
    check_object(repair["classes"], f"{where}.classes", *sorted(HARD_ENTRIES))
    for name, entry in repair["classes"].items():
        place = f"{where}.classes.{name}"
        check_object(entry, place, "delta", "unrepaired_raise")
        check_amount(entry["delta"], 1, f"{place}.delta", lowest=0.1)
        check_amount(entry["unrepaired_raise"], 1, f"{place}.unrepaired_raise")
        if not entry["unrepaired_raise"]:
            raise DeclarationRefused(f"{place}.unrepaired_raise: has to be above 0")


def _check_recovery(recovery, where, criticality):
    """Check when the zone has recovered. Nothing may make that impossible."""
    check_object(recovery, where, *RULES["repair"]["recovery"])
    check_number(recovery["open"], 1_000_000, f"{where}.open", lowest=0)
    # There have to be fewer than this in each window.
    for name in ("raised", "away"):
        check_number(recovery[name], 1_000_000, f"{where}.{name}")
    check_amount(recovery["margin"], 1, f"{where}.margin")
    if not 0 < recovery["margin"] < 1 / criticality:
        raise DeclarationRefused(
            f"{where}.margin: has to be above 0 and below 1 / criticality"
        )


def _read_assessors(assessors, zone):
    """Return the public keys of the assessors, as Library's readiness check wants."""
    where = "rules.assessors"
    if not assessors:
        raise DeclarationRefused(
            f"{where}: add the public key of somebody who tests the agents"
        )
    return {
        kid: {
            **key.jwk,
            "kid": kid,
            "subject": key.holder,
            "zone_id": zone,
            "purpose": "ktp-readiness-attestation-v1",
            "revoked": False,
            "not_before": key.not_before,
            "not_after": key.not_after,
        }
        for kid, key in read_public_keys(assessors, where, holder="assessor").items()
    }


def digest(value):
    return digest_of(canonical_json(value), ALGORITHM)


def _read_range(value, where):
    """Return the range that ``value`` declares, or None if there is none."""
    if value is None:
        return None
    try:
        return InstalledParameterRange(canonical_json(value))
    except KTPError as error:
        raise DeclarationRefused(f"{where}: {error}") from None


def size_of(parameters, *, before=0):
    """Return how much an action does here: it writes one report, with this content, into
    one store. The names and the time beside it are this package's own notes. If it is a
    part of a report, those ``before`` it count as well."""
    return {
        "effectBytes": before + len(parameters),
        "affectedObjects": 1,
        "fanoutTargets": 1,
    }


def digests_of(tested, where):
    """Return how a readiness test names what it is about: what runs, and with what."""
    parameters = tested["parameters"]
    if type(parameters) is not dict:
        raise DeclarationRefused(f"{where}.parameters: needs an object")
    found = _read_range(tested["parameter_range"], f"{where}.parameter_range")
    if found is not None and not found.covers(parameters):
        raise DeclarationRefused(f"{where}.parameters: has to be inside of the range")
    # What runs the action, and where it lands. A test holds for nothing else.
    named = "software", "method", "path", "irreversibility", "parts"
    environment = {name: tested[name] for name in named}
    return {
        "environment_digest": digest(environment),
        "parameters_digest": digest(parameters)
        if found is None
        else found.digest(LEVEL),
    }


def _read_parts(body, where):
    """Return how the reports of an action can come in parts, or None."""
    if (parts := body.get("parts")) is None:
        return None
    check_object(parts, where, "longest_pause_seconds")
    pause = parts["longest_pause_seconds"]
    check_number(pause, LONGEST_PAUSE, f"{where}.longest_pause_seconds")
    found = body.get("parameter_range")
    if found is None:
        raise DeclarationRefused(f"{where}: needs a parameter_range")
    ranges = found["parameters"]
    match ranges.get("report"):
        case {"kind": "text", "min_length": int() as least} if least > 0:
            pass
        case _:
            raise DeclarationRefused(
                f"{where}: needs the parameter report, a text that is not empty"
            )
    match ranges.get("part"):
        case {"kind": "integer", "minimum": 1, "maximum": int() as most} if (
            1 < most <= _MOST_PARTS
        ):
            pass
        case _:
            raise DeclarationRefused(
                f"{where}: needs the parameter part, a whole number from 1 to "
                f"{_MOST_PARTS} or less"
            )
    match ranges.get("last"):
        case {"kind": "choice", "values": [bool(), bool()]}:
            pass
        case _:
            raise DeclarationRefused(
                f"{where}: needs the parameter last, a choice of true and false"
            )
    return Parts(most, pause)


def _read_action(name, body, where, *, zone, software, boundary, assessors):
    check_object(
        body,
        where,
        *("method", "path", "resource", "parameters", "class", "demand", "limits"),
        *("affected_outside", "irreversibility", "consequence", "assessment"),
        optional=("parameter_range", "parts"),
    )
    check_text(body["method"], _METHODS, f"{where}.method")
    check_text(body["path"], _PATH, f"{where}.path")
    if body["resource"] not in boundary["resources"]:
        raise DeclarationRefused(
            f"{where}.resource: has to be in rules.boundary.resources"
        )
    check_amount(body["irreversibility"], 1, f"{where}.irreversibility")
    if body["consequence"] not in _CONSEQUENCES:
        raise DeclarationRefused(
            f"{where}.consequence: is one of {', '.join(_CONSEQUENCES)}. An action "
            "with any other consequence needs somebody who hands it back"
        )
    same = "method", "path", "irreversibility", "parameters"
    tested = {
        "software": software,
        **{name: body[name] for name in same},
        "parameter_range": body.get("parameter_range"),
        "parts": body.get("parts"),
    }
    digests = digests_of(tested, where)
    parts = _read_parts(body, f"{where}.parts")
    try:
        tier_allows_action("admin", body["class"])
    except ValidationError:
        raise DeclarationRefused(f"{where}.class: KTP has no such class") from None
    check_amount(body["demand"], 100, f"{where}.demand")
    if not body["demand"]:
        raise DeclarationRefused(f"{where}.demand: has to be above 0")
    check_object(body["limits"], f"{where}.limits", *SIZES)
    for magnitude, size in size_of(canonical_json(body["parameters"])).items():
        most, place = body["limits"][magnitude], f"{where}.limits.{magnitude}"
        check_number(most, _LARGEST, place)
        if most < size:
            raise DeclarationRefused(f"{place}: this action needs at least {size}")
    outside = {party["class"] for party in boundary["affected_outside"]}
    _check_list(
        body["affected_outside"],
        f"{where}.affected_outside",
        "whom this can affect. An empty list says nobody",
        empty=True,
    )
    if not outside.issuperset(body["affected_outside"]):
        raise DeclarationRefused(
            f"{where}.affected_outside: rules.boundary.affected_outside has the classes"
        )
    where, test = f"{where}.assessment", body["assessment"]
    check_object(test, where, "specification", "max_age_seconds", "checks", "assessors")
    if type(test["specification"]) is not str or not _DIGEST.fullmatch(
        test["specification"]
    ):
        raise DeclarationRefused(
            f"{where}.specification: needs the sha256 digest of the document that says "
            "how this action is tested"
        )
    check_number(test["max_age_seconds"], _YEAR, f"{where}.max_age_seconds")
    _check_list(test["checks"], f"{where}.checks", "what is tested", LITERAL)
    if ROLLBACK not in test["checks"]:
        raise DeclarationRefused(
            f"{where}.checks: needs {ROLLBACK}, which shows that somebody has tried to "
            "undo this action"
        )
    _check_list(test["assessors"], f"{where}.assessors", "who may test it", LITERAL)
    if not {key["subject"] for key in assessors.values()}.issuperset(test["assessors"]):
        raise DeclarationRefused(f"{where}.assessors: rules.assessors has their keys")
    return DeclaredAction(
        operation=name,
        method=body["method"],
        path=body["path"],
        resource=body["resource"],
        parameters=canonical_json(body["parameters"]),
        parameter_range=_read_range(tested["parameter_range"], where),
        parts=parts,
        action_class=body["class"],
        demand=body["demand"],
        limits=body["limits"],
        affected_outside=tuple(body["affected_outside"]),
        irreversibility=body["irreversibility"],
        consequence=body["consequence"],
        scope={
            "zone_id": zone,
            "resource_id": body["resource"],
            **digests,
        },
        tested=tested,
        required_checks=tuple(test["checks"]),
        assessors=tuple(test["assessors"]),
        max_age_seconds=test["max_age_seconds"],
        specification=test["specification"],
    )


@dataclass(frozen=True)
class Rules:
    """The checked rules. What Library can check itself, it has not checked yet."""

    body: dict
    signals: dict[str, Signal]
    execution: Execution
    # The public keys of the assessors by name.
    assessors: dict[str, dict]
    actions: dict[str, DeclaredAction]


def read_rules(body, zone):
    """Return the rules in ``body``, or raise DeclarationRefused with the place."""
    check_object(body, "rules", *RULES)
    check_number(body["version"], _LARGEST, "rules.version")
    check_object(body["software"], "rules.software", *SOFTWARE)
    for name, number in body["software"].items():
        check_text(number, LITERAL, f"rules.software.{name}")
    execution = _read_execution(body["execution"])
    signals = _read_signals(body)
    check_object(body["soul_veto"], "rules.soul_veto", "frameworks")
    _check_list(
        body["soul_veto"]["frameworks"],
        "rules.soul_veto.frameworks",
        "whom to ask before every action",
    )
    root = body["external_root"]
    check_object(root, "rules.external_root", "hop_bound", "adjudicator")
    check_number(root["hop_bound"], 12, "rules.external_root.hop_bound")
    _filled(
        root["adjudicator"],
        "rules.external_root.adjudicator",
        "who decides whether somebody attested something false",
    )
    _check_boundary(body["boundary"])
    check_amount(body["mass_ceiling"], 100, "rules.mass_ceiling")
    _check_margins(body["margins"])
    _check_repair(body["repair"])
    assessors = _read_assessors(body["assessors"], zone)
    if type(body["actions"]) is not dict or not body["actions"]:
        raise DeclarationRefused("rules.actions: declare what agents can do")
    actions = {}
    for name, action in body["actions"].items():
        check_text(name, LITERAL, "rules.actions")
        actions[name] = _read_action(
            name,
            action,
            f"rules.actions.{name}",
            zone=zone,
            software=body["software"],
            boundary=body["boundary"],
            assessors=assessors,
        )
    return Rules(body, signals, execution, assessors, actions)
