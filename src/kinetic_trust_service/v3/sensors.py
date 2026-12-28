"""Modeled sensors for the offline deployment.

Every feed that the deployment declares answers now, with one level of stress on
its own scale. A product reads real sensors and authenticates each reading.
"""

from decimal import Decimal

import rfc8785
from kinetic_trust_library import AuthenticatedEnvironmentEvidence

__all__ = ["ModeledSensors", "sensor_configurations", "unobserved_factors"]


def _attested(signal, deployment):
    """Tell whether the source must normalize this signal itself.

    Library calculates only min-max, and no number stands for a label.
    """
    rule = deployment.get("normalization", {}).get(signal)
    labelled = signal in deployment.get("label_sets", {})
    return labelled or rule is not None and rule["method"] != "min-max"


def _scale(signal, deployment):
    rule = deployment.get("normalization", {}).get(signal, {})
    return rule.get("parameters", {}).get("source_range", [0, 1])


def _feeds(signal, deployment):
    feeds = deployment.get("feeds", {}).items()
    return [name for name, feed in feeds if signal in feed["populates"]]


def unobserved_factors(deployment):
    """Name each Risk Factor that no feed says anything about."""
    return [
        factor
        for factor, declared in deployment["risk_factors"].items()
        if not any(_feeds(signal, deployment) for signal in declared["signals"])
    ]


def sensor_configurations(deployment):
    """Return one configuration for each Risk Factor, every feed polled each second."""
    configurations = []
    for factor, declared in deployment["risk_factors"].items():
        aggregation, feeds, slots = declared["aggregation"], [], []
        weights = aggregation.get("parameters", {}).get("weights")
        for index, signal in enumerate(declared["signals"]):
            names = _feeds(signal, deployment)
            for name in names:
                feed = dict(deployment["feeds"][name])
                del feed["populates"]
                if not _attested(signal, deployment):
                    low, high = _scale(signal, deployment)
                    feed["normalization"] = dict(min=low, max=high)
                feeds.append(
                    dict(
                        feed,
                        id=name,
                        source=f"https://sensors.example.com/{name}",
                        enabled=True,
                        refresh_interval_ms=1000,
                    )
                )
            weight = 1 if weights is None else weights[index]
            slots.append(dict(id=signal, weight=weight, alternatives=names))
        configuration = dict(
            dimension=factor, feeds=feeds, aggregation=aggregation["method"]
        )
        # Slots give the order of backups. They cannot name a signal without a feed.
        if any(len(slot["alternatives"]) > 1 for slot in slots):
            configuration["aggregation_slots"] = slots
        configurations.append(rfc8785.dumps(configuration))
    return tuple(configurations)


class ModeledSensors:
    """``stress`` is what every sensor reports, from 0 to 1. ``None`` is silence."""

    def __init__(self, deployment, stress):
        self._deployment = deployment
        self._stress = stress

    def _value(self, signal):
        if _attested(signal, self._deployment):
            return dict(normalized=self._stress)
        if type(self._stress) not in (int, float):
            # Silence, or no number at all. Library judges it.
            return dict(raw=self._stress)
        low, high = (Decimal(str(end)) for end in _scale(signal, self._deployment))
        return dict(raw=float(low + Decimal(str(self._stress)) * (high - low)))

    def verify(self, evidence, *, evaluated_at_ms, **scope):
        factors = {}
        for factor, declared in self._deployment["risk_factors"].items():
            signals = {}
            for signal in declared["signals"]:
                names = _feeds(signal, self._deployment)
                reading = dict(
                    self._value(signal),
                    observed_at_ms=evaluated_at_ms,
                    authenticated=True,
                    new_response=True,
                    independence_confirmed=True,
                )
                signals[signal] = dict(
                    coverage_complete=True,
                    denominator=1,
                    equivalent_backups=names[1:],
                    readings={
                        name: dict(reading, observation_id=f"{name}:{signal}")
                        for name in names
                    },
                )
            factors[factor] = dict(signals=signals)
        used = {signal for factor in factors.values() for signal in factor["signals"]}
        labelled = used & set(self._deployment.get("label_sets", {}))
        return AuthenticatedEnvironmentEvidence(
            rfc8785.dumps(dict(factors=factors)), tuple(sorted(labelled))
        )
