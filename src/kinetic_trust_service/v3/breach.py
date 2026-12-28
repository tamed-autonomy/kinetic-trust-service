"""The zone's breach audit, modeled for the offline deployment.

KTP-REPAIR bars an agent whose breach nobody has reconciled, and measures the
zone's breaches against its capacity to repair them. A product must read both
from its own authenticated audit. This model knows one possible breach.
"""

from decimal import Decimal
from fractions import Fraction

import rfc8785
from kinetic_trust_library.v3.demand_operation import digest_demand_operation
from kinetic_trust_library.v3.installed_ambient_repair import (
    AuthenticatedAmbientContext,
    InstalledAmbientRepairVerifier,
)
from kinetic_trust_library.v3.installed_repair import (
    HARD_ENTRIES,
    AuthenticatedRepairContext,
    InstalledRepairVerifier,
)

__all__ = ["BreachUnknown", "install_breach_checks"]

_ENTRY = "act-outside-decision"
# A reading must outlast any proof that relies on it.
_VALID_SECONDS = 10
_WINDOW_SECONDS = 60
_WINDOWS = 2
_CAPACITY = 4

_NORMALIZER = dict(
    id="urn:ktp:example:breach-pressure",
    version=1,
    unit="normalized-adversarial-pressure",
    formula="0.4*max(index-1,bank,0), capped at one",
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


class BreachUnknown(Exception):
    """The audit gave no answer. Library reports this as an unavailable source."""


def _ambient_profile(digest):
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
            digest=digest(_NORMALIZER),
        ),
    )


class _Pressure:
    """Nothing within capacity adds pressure. A backlog beyond it does."""

    def normalize(self, *, index, banked_excess, **kwargs):
        excess = max(Fraction(0), index - 1, banked_excess)
        # Round up, so that the decimal never understates the pressure.
        return min(Decimal(1), Decimal(-(-excess * 400_000 // 1)) / 1_000_000)


def install_breach_checks(deployment, operation, algorithm, digest, now, read):
    """Return the repair and the ambient policy of one operation.

    ``read`` returns the current ``Observation``. Its ``open_breach`` tells
    whether the audit holds a breach by this agent that nobody has reconciled.
    Anything but True or False means that the audit cannot tell, which refuses.
    """
    deployment_bytes = rfc8785.dumps(deployment)
    ambient_profile = _ambient_profile(digest)

    def scope(profile, evaluated_at):
        return dict(
            deployment_digest=digest(deployment),
            profile_digest=digest(profile),
            operation_digest=digest_demand_operation(operation, algorithm=algorithm),
            checked_at=evaluated_at,
            expires_at=evaluated_at + _VALID_SECONDS,
            zone_id="zone:alpha",
        )

    def breaches():
        open_breach = read().open_breach
        if type(open_breach) is not bool:
            raise BreachUnknown("the audit does not say whether a breach is open")
        if not open_breach:
            return []
        return [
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
        ]

    class RepairAudit:
        def resolve(self, *, evaluated_at, **kwargs):
            state = dict(
                scope(_REPAIR, evaluated_at),
                actor=operation["actor"],
                lineage=operation["actor"],
                breaches=breaches(),
            )
            return AuthenticatedRepairContext(
                rfc8785.dumps(state), b"modeled-current-breach-audit"
            )

    class AmbientAudit:
        def resolve(self, *, evaluated_at, **kwargs):
            opened = breaches()
            head = digest(opened)
            none = dict.fromkeys(HARD_ENTRIES, 0)
            state = dict(
                scope(ambient_profile, evaluated_at),
                topology_epoch=5,
                parent=None,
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
                        dict(lineage=operation["actor"], counts={_ENTRY: 1})
                        for _ in opened
                    ],
                ),
            )
            return AuthenticatedAmbientContext(
                rfc8785.dumps(state), b"modeled-current-zone-ledger"
            )

    return (
        InstalledRepairVerifier(
            deployment_bytes, rfc8785.dumps(_REPAIR), RepairAudit(), algorithm
        ),
        InstalledAmbientRepairVerifier(
            deployment_bytes,
            rfc8785.dumps(ambient_profile),
            rfc8785.dumps(_NORMALIZER),
            AmbientAudit(),
            _Pressure(),
            algorithm,
        ),
    )
