"""Modeled sensors for the offline deployment.

Every feed that the deployment declares answers now, with one level of stress on
its own scale. A product reads real sensors and authenticates each reading.
"""

from decimal import Decimal

from kinetic_trust_service.server.common.sources import (
    environment_evidence,
    feeds_of,
    sensor_configuration,
)

__all__ = [
    "ModeledSensors",
    "modeled_readings",
    "sensor_configurations",
    "unobserved_factors",
]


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


def unobserved_factors(deployment):
    """Name each Risk Factor that no feed says anything about."""
    return [
        factor
        for factor, declared in deployment["risk_factors"].items()
        if not any(feeds_of(signal, deployment) for signal in declared["signals"])
    ]


def _configured(name, signal, deployment):
    """Return one feed, polled each second."""
    feed = dict(deployment["feeds"][name])
    del feed["populates"]
    if not _attested(signal, deployment):
        low, high = _scale(signal, deployment)
        feed["normalization"] = dict(min=low, max=high)
    return dict(
        feed,
        id=name,
        source=f"https://sensors.example.com/{name}",
        enabled=True,
        refresh_interval_ms=1000,
    )


def sensor_configurations(deployment):
    """Return one configuration for each Risk Factor."""
    return tuple(
        sensor_configuration(
            factor,
            declared,
            {
                signal: [
                    _configured(name, signal, deployment)
                    for name in feeds_of(signal, deployment)
                ]
                for signal in declared["signals"]
            },
        )
        for factor, declared in deployment["risk_factors"].items()
    )


def _value(signal, deployment, stress):
    if _attested(signal, deployment):
        return dict(normalized=stress)
    if type(stress) not in (int, float):
        # Silence, or no number at all. Library judges it.
        return dict(raw=stress)
    low, high = (Decimal(str(end)) for end in _scale(signal, deployment))
    return dict(raw=float(low + Decimal(str(stress)) * (high - low)))


def modeled_readings(deployment, stress, observed_at_ms):
    """Let every feed of the deployment report ``stress``, from 0 to 1.

    ``None`` is silence.
    """
    return {
        name: {
            signal: dict(
                _value(signal, deployment, stress),
                observed_at_ms=observed_at_ms,
                observation_id=f"{name}:{signal}",
            )
            for signal in feed["populates"]
        }
        for name, feed in deployment.get("feeds", {}).items()
    }


class ModeledSensors:
    """The modeled readings in the form in which Library gets them."""

    def __init__(self, deployment, stress):
        self._deployment = deployment
        self._stress = stress

    def verify(self, evidence, *, evaluated_at_ms, **scope):
        return environment_evidence(
            self._deployment,
            sensor_configurations(self._deployment),
            modeled_readings(self._deployment, self._stress, evaluated_at_ms),
        )
