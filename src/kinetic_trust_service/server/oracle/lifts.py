"""What later acts give back of the standing that a breach has taken.

KTP-REPAIR 4.4: a ceiling "lifts only by acts recorded after the reconciliation record,
under the ordinary rail". It has no formula for that. Library has one: such an act lifts
the ceiling by as much as it would add to the standing. This finds the acts for it. They
are those that the agent itself has really done since the repair, in its registration of
now.

A short history gains much more by the same act than a long one. So this counts as if
the agent had the longest history that it or whoever broke the rule had until the repair.
Otherwise another name, a new registration or another word of the operator would shed a
breach, and so would an act from before the repair that somebody takes back.
"""

from dataclasses import dataclass
from functools import lru_cache, partial

from kinetic_trust_library.v3.api import (
    SoftwareResilienceTotal,
    lift_repaired_ceiling,
)

from .costs import wire_standing
from .histories import (
    FOREVER,
    NOTHING,
    between,
    earned,
    highest,
    last_act,
    registration,
)

__all__ = ["Lifts"]


@lru_cache(maxsize=2**12)
def _lifted(ceiling, before, since, deployment):
    """Let Library lift a ceiling by these acts, after a history of ``before``."""
    totals = {"before": before.record(), "now": before.plus(since).record()}
    return wire_standing(
        lift_repaired_ceiling(ceiling, totals, deployment_profile_bytes=deployment)
    )


@dataclass(frozen=True, slots=True)
class _Earned:
    """What an agent had earned at a moment: until its last act, in one history.
    ``said`` is what the operator told about the time before that."""

    history: int
    number: int
    total: SoftwareResilienceTotal
    said: SoftwareResilienceTotal


class Lifts:
    """What the acts give back in one look at the data, which is ``db``."""

    def __init__(self, rules, db):
        self._deployment = rules.policy.deployment
        self._db = db
        # What was found already.
        self._earned, self._before, self._most = {}, {}, {}

    def _find(self, agent, moment, until):
        found = registration(self._db, agent, moment)
        if found is None or moment is not None and found.ends < moment:
            return None
        last, *_ = last_act(
            self._db, found.history, FOREVER if moment is None else moment
        )
        number = min(last, until)
        total = earned(self._db, found.history, number)
        if not total.acts:
            return None
        return _Earned(found.history, number, total, found.told)

    def _earned_by(self, agent, moment=None, until=FOREVER):
        """Return what an agent had earned at a moment by the acts up to a number, or
        has now. That is None if it was nothing."""
        key = agent, moment, until
        if key not in self._earned:
            self._earned[key] = self._find(*key)
        return self._earned[key]

    def _last_before(self, breach, history):
        """Return the number of the last act from before a repair.

        One that was on its way then can come after others from after the repair. Then
        those do not lift anything either.
        """
        query = "SELECT max(number) FROM acts WHERE history = ? AND waited <= ?"
        (last,) = self._db.execute(query, (history, breach.measured_until)).fetchone()
        return max(last or 0, breach.acts_until)

    def _at_repair(self, breach, now):
        """Return what of it an agent had earned when a breach was repaired."""
        key = now.history, breach.name
        if key not in self._before:
            last = self._last_before(breach, now.history)
            self._before[key] = last, earned(self._db, now.history, last)
        last, total = self._before[key]
        # The breach that asks can be from before this repair was known.
        return now.total if last >= now.number else total

    def _longest(self, agent, breach):
        """Return the longest history that an agent had until a repair."""
        key = agent, breach.name
        if key not in self._most:
            last = partial(self._last_before, breach)
            self._most[key] = highest(self._db, agent, breach.closed_at, last)
        return self._most[key]

    def entry(self, agent, cost):
        """Return a breach as Library's repair policy reads it for this agent."""
        since = None
        if not cost.is_open:
            now = self._earned_by(agent)
            if now is None:
                before = after = registration(self._db, agent).told
            else:
                before = now.said.plus(self._at_repair(cost.breach, now))
                after = now.said.plus(now.total)
            since = {"before": before.record(), "now": after.record()}
        return {**cost.entry, "resilience_since_record": since}

    def has_earned(self, agent, moment, until):
        """Say whether an agent had earned anything here at a moment."""
        return self._earned_by(agent, moment, until) is not None

    def ceiling(self, agent, costs, moment=None, until=FOREVER):
        """Return the lowest ceiling that these breaches set for an agent, now or at a
        moment, when the acts up to ``until`` were known. It is None without any."""
        now, found = self._earned_by(agent, moment, until), []
        for cost in costs:
            # A repair counts from its second on.
            if cost.is_open or moment is not None and cost.closed > moment // 1000:
                found.append(cost.first[1])
            else:
                found.append(self._after_repair(agent, cost, now))
        return min(found, default=None)

    def _after_repair(self, agent, cost, now):
        if now is None:
            return cost.ceiling
        before = self._at_repair(cost.breach, now)
        since = between(before, now.total)
        if since == NOTHING:
            return cost.ceiling
        longest = max(
            now.said.plus(before),
            self._longest(agent, cost.breach),
            self._longest(cost.breach.agent, cost.breach),
            key=lambda total: total.score,
        )
        return _lifted(cost.ceiling, longest, since, self._deployment)
