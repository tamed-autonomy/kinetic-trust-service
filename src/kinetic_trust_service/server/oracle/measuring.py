"""How the Oracle measures an agent, and what it remembers of that.

Every calculation for an agent is a reading. A low one puts the agent into
Hibernation, whoever asked and whatever comes of it, so it is stored before anybody
gets an answer. Library calculates, and decides what a reading means.
"""

from dataclasses import dataclass

from kinetic_trust_library import ValidationError
from kinetic_trust_library.v3.api import NativeCoreContext, classify_trust_tier
from kinetic_trust_library.v3.core_projection import NativeCoreProjection
from kinetic_trust_library.v3.installed_standing import NativeStandingAssessment

from ..common.documents import read_object
from ..common.dormancy import DORMANCY_TABLES, Dormancy, Reading, is_behind
from ..common.records import new_record
from ..common.sources import Evidence, Sources, estimate, measure
from .tiers import TIERS

__all__ = ["MEASURING_TABLES", "Measured", "Measuring"]

MEASURING_TABLES = (
    *(table.format(schema="main") for table in DORMANCY_TABLES),
    # The score that the Flight Recorder heard of last.
    """CREATE TABLE noted_scores (
        agent_id TEXT PRIMARY KEY,
        tier TEXT NOT NULL,
        since INTEGER NOT NULL,
        trust REAL NOT NULL
    )""",
)

# KTP-AUDIT proposes this many points.
_LARGE_CHANGE = 5


def _transition(former, tier, direction, trust, *, seconds=None):
    """Return what a record says of a new tier. Without a ``former`` one, nobody had
    measured the agent before."""
    return {
        "transition": {
            "from_tier": former,
            "to_tier": tier,
            "direction": direction,
            "e_trust_at_transition": trust,
        },
        "duration_in_previous_tier_seconds": seconds,
    }


class _Matters(Exception):
    """What is stored has to be on the disk before anybody gets an answer."""


@dataclass(frozen=True)
class Measured:
    """One calculation. ``core`` is missing if Library refused the evidence."""

    agent: str
    operation: dict
    evidence: Evidence
    # The second for which it holds.
    at: int
    core: NativeCoreProjection | None = None
    context: NativeCoreContext | None = None
    standing: NativeStandingAssessment | None = None
    # Why Library refused.
    failure: str | None = None
    # E, if every sensor and every source gave an answer.
    trust: int | float | None = None
    # The same, or what Library assumes of it if something is silent.
    estimate: int | float | None = None
    soul_clear: bool | None = None

    @property
    def unknown(self):
        """Return what Library could not learn, in the form of a record."""
        inputs = () if self.core is None else self.core.undefined_inputs
        return [each.record() for each in inputs]


class Measuring:
    """``put`` stores a record with a change, and ``now`` gives the milliseconds."""

    def __init__(self, rules, store, knowledge, *, put, now):
        self._rules = rules
        self._store = store
        self._knowledge = knowledge
        self._put = put
        self._now = now
        self._deployment = read_object(rules.policy.deployment)
        # Readings that are not stored yet. Storing one twice does not matter, but
        # none may be lost.
        self._unsaved = {}
        knowledge.agents.registered.append(self._begin)

    @property
    def knowledge(self):
        return self._knowledge

    def measure(self, agent, action, *, request_id):
        """Calculate E for one declared action now, or return None for a stranger."""
        evidence = self._knowledge.evidence(agent, action)
        if evidence is None:
            return None
        operation = self._rules.operation(action, agent=agent, request_id=request_id)
        at = evidence.taken_at // 1000
        found = dict(agent=agent, operation=operation, evidence=evidence, at=at)
        sources = Sources(self._rules.policy, operation, lambda _: evidence)
        try:
            core, context, standing = sources.compute(
                sources.operation_bytes, evaluated_at=at
            )
        except ValidationError as error:
            return Measured(**found, failure=str(error))
        trust, soul_clear = measure(core, self._deployment)
        return Measured(
            **found,
            core=core,
            context=context,
            standing=standing,
            trust=trust,
            estimate=estimate(core, self._deployment),
            soul_clear=soul_clear,
        )

    def _memory(self, db, agent):
        return Dormancy(db, agent, self._rules.zone)

    def _begin(self, db, agent):
        """Let a new agent sleep in a restored Oracle. The former one could have known it,
        and why it slept."""
        db.execute(
            """INSERT OR IGNORE INTO agent_dormancy
               SELECT ?, ?, 1, NULL, ? WHERE EXISTS (SELECT 1 FROM restored)""",
            (agent, self._rules.zone, self._now() // 1000),
        )

    def state(self, agent):
        """Return whether an agent sleeps, or None if it was never measured."""
        with self._store.read() as db:
            return self._memory(db, agent).state()

    def last_score(self, agent, *, at):
        """Return the score in the agent's last proof, for its trust velocity."""
        with self._store.read() as db:
            memory = self._memory(db, agent)
            return memory.last_score(self._rules.deployment_digest, now=at)

    def keep_score(self, db, agent, trust, *, at):
        memory = self._memory(db, agent)
        memory.keep_score(self._rules.deployment_digest, trust, now=at)

    def keep(self, measured, *, accepted=True, start=False, also=None):
        """Store a reading. Return the state of the agent after it.

        A good score counts only if it was ``accepted``. Anything else counts always,
        and so does evidence that Library refused: that is no sustained recovery.
        With ``start``, this can be the first moment of the agent in the zone. ``also``
        is a function that stores something with it, in the same transaction.
        """
        agent, at = measured.agent, measured.at
        waiting = self._unsaved.setdefault(agent, {})
        reading = Reading(
            effective_trust=measured.trust,
            soul_clear=measured.soul_clear is True,
            now=at,
            start=start,
        )
        if accepted or not reading.good:
            waiting[reading] = None
        stored = tuple(waiting)
        try:
            with self._store.write(wait=False) as db:
                state = self._store_readings(db, measured, stored, only_good=True)
                if also is not None:
                    also(db)
        except _Matters:
            with self._store.write() as db:
                state = self._store_readings(db, measured, stored)
                if also is not None:
                    also(db)
        for reading in stored:
            waiting.pop(reading, None)
        return state

    def _store_readings(self, db, measured, readings, *, only_good=False):
        """Return the state of the agent after these readings.

        With ``only_good``, raise if there is a low one, a clock that was corrected, or
        something to record. If the power fails and good ones get lost, a sleeping
        agent sleeps for longer. So nobody has to wait until the disk has them, while
        the facts for an action get old. They could also have shown that the clock was
        ahead, but for that the program stores its latest time every few seconds.
        """
        memory = self._memory(db, measured.agent)
        before = memory.state()
        if before is not None and is_behind(self._now() // 1000, before):
            # The clock never goes back by itself, so an operator corrected it.
            # Nobody knows what the readings from that future were worth.
            if only_good:
                raise _Matters
            memory.restart(measured.at)
        for reading in readings:
            memory.add(reading)
        state = memory.state(measured.at)
        noted = self._note(db, measured, state)
        if only_good and (noted or not all(reading.good for reading in readings)):
            raise _Matters
        return state

    def _note(self, db, measured, state):
        """Tell the Flight Recorder about another tier, or a large change.

        Return whether anything was written.
        """
        agent, at, trust = measured.agent, measured.at, measured.trust
        if trust is None or state is None:
            return False
        tier = "hibernation" if state.hibernating else classify_trust_tier(trust)
        known = db.execute(
            "SELECT tier, since, trust FROM noted_scores WHERE agent_id = ?", (agent,)
        ).fetchone()
        since = at
        if known is None and state.hibernating:
            # That lasts, also if nobody has measured this agent before.
            content = _transition(None, tier, "demotion", trust)
            self._record(db, measured, "tier_transition", content)
        if known is not None:
            former, since, before = known
            if tier == former and abs(trust - before) < _LARGE_CHANGE:
                return False
            change = {
                "e_trust_before": before,
                "e_trust_after": trust,
                "delta": round(trust - before, 6),
            }
            self._record(db, measured, "trust_score_change", {"change": change})
            if tier != former:
                promoted = TIERS.index(tier) > TIERS.index(former)
                content = _transition(
                    *(former, tier, "promotion" if promoted else "demotion", trust),
                    seconds=max(0, at - since),
                )
                self._record(db, measured, "tier_transition", content)
                since = at
        db.execute(
            "INSERT OR REPLACE INTO noted_scores VALUES (?, ?, ?, ?)",
            (agent, tier, since, trust),
        )
        return True

    def _record(self, db, measured, kind, content):
        at = measured.evidence.taken_at
        self._put(db, new_record(kind, at=at, agent_id=measured.agent, content=content))
