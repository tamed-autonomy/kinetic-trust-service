"""The zone's breach audit, modeled for the offline deployment.

KTP-REPAIR bars an agent whose breach nobody has reconciled, and measures the
zone's breaches against its capacity to repair them. A product must read both
from its own authenticated audit. This model knows one possible breach.
"""

from dataclasses import dataclass

import rfc8785
from kinetic_trust_library.v3.installed_repair import HARD_ENTRIES

from kinetic_trust_service.server.common.sources import Pressure as _Pressure
from kinetic_trust_service.server.common.sources import (
    Scope,
    breach_checks,
    digest_of,
)

__all__ = ["breach_policy", "install_breach_checks", "modeled_audit"]

_ENTRY = "act-outside-decision"
_WINDOW_SECONDS = 60
_WINDOWS = 2
_CAPACITY = 4

_NORMALIZER = dict(
    id="urn:ktp:example:breach-pressure",
    version=1,
    unit="normalized-adversarial-pressure",
    formula=_Pressure.formula,
)
_REPAIR = dict(
    id="urn:ktp:example:repair",
    version=1,
    formula="fractional-reentry-with-additive-unrepaired-raise-v1",
    route="urn:ktp:example:repair-route",
    entry_classes={
        name: dict(hard=True, delta="0.25", unrepaired_raise="0.15", act_of="actor")
        for name in sorted(HARD_ENTRIES)
    },
)


@dataclass(frozen=True)
class _Audit:
    """What the audit says. ``None`` means that it cannot tell."""

    breaches: list[dict] | None
    ledger: dict | None


def _ambient_profile(algorithm):
    return dict(
        id="urn:ktp:example:ambient-repair",
        version=1,
        zone_id="zone:alpha",
        formula="pooled-and-class-pressure-with-anchored-retirement-v1",
        criticality_model="idle-reproduction-reference-v1",
        window_seconds=_WINDOW_SECONDS,
        recovery_windows=_WINDOWS,
        declared_capacity=_CAPACITY,
        criticality=2,
        single_lineage_share=1,
        repairer_interval=0,
        retirement_credit_per_weight=1,
        source_signals=[
            "relational.obligation.breach_count",
            "relational.repair.unresolved_count",
        ],
        entry_classes={
            name: dict(hard=True, weight=1, declared_capacity=_CAPACITY, act_of="actor")
            for name in sorted(HARD_ENTRIES)
        },
        normalizer=dict(
            id=_NORMALIZER["id"],
            version=_NORMALIZER["version"],
            digest=digest_of(rfc8785.dumps(_NORMALIZER), algorithm),
        ),
    )


def breach_policy(algorithm):
    """Return the operator's three profiles for breaches, by their names."""
    return dict(
        repair=rfc8785.dumps(_REPAIR),
        ambient=rfc8785.dumps(_ambient_profile(algorithm)),
        normalizer=rfc8785.dumps(_NORMALIZER),
    )


def modeled_audit(operation, observation, algorithm, now):
    """Make up the audit behind an ``Observation``. The action began at ``now``."""
    open_breach = observation.open_breach
    if type(open_breach) is not bool:
        return _Audit(None, None)

    def digest(value):
        return digest_of(rfc8785.dumps(value), algorithm)

    opened = []
    if open_breach:
        opened.append(
            dict(
                breach_anchor=digest({"breach": operation["actor"]}),
                entry_class=_ENTRY,
                standing_at_breach="50",
                previous_delta="0",
                breached_at=now,
                breaching_terminator=operation["actor"],
                required_parties=[operation["actor"], operation["audience"]],
                record_facts=None,
            )
        )
    head, none = digest(opened), dict.fromkeys(HARD_ENTRIES, 0)
    ledger = dict(
        ledger_head=head,
        window_ledger_head=head,
        accountable_roots=1,
        consequential=True,
        reproduction_at_idle="0.1",
        prior_hard_times=[],
        capacity_windows=[
            dict(
                starts_at=now - (index + 1) * _WINDOW_SECONDS,
                ends_at=now - index * _WINDOW_SECONDS,
                backlog_positive=False,
                backlog_by_class=dict.fromkeys(HARD_ENTRIES, False),
                records=[],
            )
            for index in reversed(range(_WINDOWS))
        ],
        current=dict(
            prior_stock=0,
            prior_banked_excess=0,
            retired_excess=0,
            prior_stock_by_class=none,
            prior_bank_by_class=none,
            retired_excess_by_class=none,
            arrivals=[
                dict(lineage=operation["actor"], counts={_ENTRY: 1}) for _ in opened
            ],
        ),
    )
    return _Audit(opened, ledger)


def install_breach_checks(deployment, operation, algorithm, digest, now, read):
    """Return the repair and the ambient policy of one operation.

    ``read`` returns the current ``Observation``. Its ``open_breach`` tells
    whether the audit holds a breach by this agent that nobody has reconciled.
    Anything but True or False means that the audit cannot tell, which refuses.
    """
    scope = Scope(
        rfc8785.dumps(deployment),
        operation,
        algorithm=algorithm,
        zone="zone:alpha",
        topology_epoch=5,
    )
    return breach_checks(
        scope,
        lambda evaluated_at: modeled_audit(operation, read(), algorithm, now),
        **breach_policy(algorithm),
    )
