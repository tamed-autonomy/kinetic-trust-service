"""Everything that the Oracle knows, and the evidence that follows from it."""

import hashlib
import logging
from decimal import ROUND_DOWN, Decimal
from fractions import Fraction
from functools import partial

from kinetic_trust_library import ValidationError
from kinetic_trust_library.v3.api import classify_trust_tier
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.native_envelope import declared_supervision_floor

from ..common.calendar import Calendar
from ..common.documents import read_object
from ..common.entries import checked
from ..common.records import new_record
from ..common.sources import Evidence, Roots, Sources, chosen_root
from .account import ACCOUNT_TABLES, PROFILE_CHANGES, Account
from .acts import Acts
from .agents import AGENT_ENDS, AGENT_TABLES, Agents
from .assessments import ASSESSMENT_TABLES, Assessments
from .breaches import BREACH_SHARES, BREACH_TABLES, Breaches
from .broken_rules import RULE_TABLES, BrokenRules
from .bypassed import Bypassed
from .closing import CLOSING_TABLES, RAISE_TABLES, Closings
from .contests import Contests
from .corrections import Corrections
from .costs import wire_share, wire_standing
from .dates import Dates
from .histories import told
from .lifts import Lifts
from .readings import Readings
from .repairs import Repairs
from .restrictions import Restrictions
from .silence import Silence
from .soul import SOUL_TABLES, Soul
from .tiers import TIERS, required_tier
from .vouchers import VOUCHER_TABLES, Vouchers

__all__ = [
    "AMENDING_TABLES",
    "KNOWLEDGE_TABLES",
    "RECONCILING_TABLES",
    "REPAIRED",
    "VOUCHER_TABLES",
    "Knowledge",
]

_LOG = logging.getLogger("kinetic_trust_service.server")
# So many standings are kept. Then all of them are calculated again.
_REMEMBERED = 1000
# What the evidence calls the ceiling after a repair, as ``Lifts`` finds it. Library has
# its own, which is as high or higher.
REPAIRED = "repaired_breaches"
# Library counts no further.
_MOST = 2**53 - 1

KNOWLEDGE_TABLES = AGENT_TABLES + SOUL_TABLES + BREACH_TABLES + ASSESSMENT_TABLES
RECONCILING_TABLES = BREACH_SHARES + CLOSING_TABLES + ACCOUNT_TABLES
AMENDING_TABLES = RULE_TABLES + AGENT_ENDS + RAISE_TABLES + PROFILE_CHANGES


def _history(agent, done):
    """Return what Library needs to know about an agent for its standing. It has
    ``done`` something here since the operator said what it did before."""
    return {
        "generation": agent["lineage"]["generation"],
        "identity_assurance_level": agent["assurance_level"],
        "trajectory_length": min(_MOST, agent["transaction_count"] + done.transactions),
        # The rules give the word of other agents no weight.
        "peer_score": 0,
        "additional_ceilings": {},
        "resilience_total": told(agent).plus(done.total).record(),
    }


def _shown(number):
    """Return a number for people, and never one that looks better than it is."""
    return None if number is None else wire_share(number)


class Knowledge:
    """``put`` stores a record with a change, and ``people`` are those who can sign for
    a repair. After ``kept_days`` nobody needs to know any more who took part in one, and
    after ``contest_days`` what somebody has answered to a contest.
    ``contests`` is what the operator has declared about those, or None. ``hears`` are
    watchers of the outbox, and ``jobs`` need a turn now and then. Call ``settle`` before
    anything that needs the time."""

    def __init__(
        self, rules, store, *, put, clock, people, kept_days, contests, contest_days
    ):
        self._rules = rules
        self._store = store
        self._put = put
        self._now = now = clock.milliseconds
        shared = {"put": put, "now": now}
        self.agents = Agents(
            store, **shared, ended=Assessments.end_all, entitled=rules.entitled
        )
        self.acts = Acts(store, put=put, clock=clock)
        self.readings = Readings(rules, now=now)
        self.silence = Silence(self.readings, store, put=put, clock=clock)
        self.soul = Soul(rules, store, **shared)
        self.restrictions = Restrictions(
            *(rules, store),
            **shared,
            is_known=lambda db, agent: self.agents.find(db, agent) is not None,
        )
        self.breaches = Breaches(
            rules,
            store,
            **shared,
            agent_of=self.agents.find_then,
            standing_then=self._standing_then,
            lifts=partial(Lifts, rules),
        )
        self.corrections = Corrections(
            store,
            **shared,
            agents=self.agents,
            acts=self.acts,
            breaches=self.breaches,
        )
        self.calendar = Calendar(store, now=now, sure=clock.confirmed)
        self.broken = BrokenRules(
            rules,
            store,
            put=put,
            clock=clock,
            breaches=self.breaches,
            agent_of=self.agents.find_then,
            tier=self._tier,
        )
        self.closings = Closings(
            rules,
            store,
            put=put,
            clock=clock,
            calendar=self.calendar,
            breaches=self.breaches,
            broken=self.broken,
            agent_of=self.agents.find_then,
            ended=Assessments.end_all,
            kept_days=kept_days,
        )
        self.repairs = Repairs(
            rules,
            store,
            **shared,
            people=people,
            closings=self.closings,
            broken=self.broken,
        )
        self.vouchers = Vouchers(
            rules,
            store,
            put=put,
            clock=clock,
            agents=self.agents,
            breaches=self.breaches,
            calendar=self.calendar,
            kept_days=kept_days,
        )
        self.bypassed = Bypassed(
            rules,
            store,
            now=now,
            breaches=self.breaches,
            agent_of=self.agents.find_then,
        )
        self.contests = Contests(
            store,
            contests,
            put=put,
            clock=clock,
            calendar=self.calendar,
            breaches=self.breaches,
            kept_days=contest_days,
        )
        self._account = Account(rules, store)
        self._dates = Dates(
            store, put=put, clock=clock, hears=(self.broken.begin, self._account.begin)
        )
        self.settle = self._dates.settle
        self.settle()
        self.hears = (
            *(self.breaches.confirmed, self.closings.confirmed),
            self.acts.confirmed,
        )
        self.jobs = (
            *(self.settle, self.silence.look, self.broken.look),
            *(self.closings.forget, self.soul.forget, self.contests.forget),
            *(self.vouchers.look, self.vouchers.forget, self.acts.forget),
        )
        self.assessments = Assessments(
            rules, store, **shared, agent_of=self.agents.find
        )
        self._deployment = read_object(rules.policy.deployment)
        self._standings = {}

    def _standing_of(self, db, raw):
        """Return the standing for a registration as it is stored. The same one with the
        same acts and the same person behind it gets the same standing, so this
        calculates it once."""
        agent, now = read_object(raw.encode()), self._now()
        name = agent["agent_id"]
        roots = self.vouchers.known(db, name)
        history = _history(agent, self.acts.now(db, name))
        known = self._known(now=now, agent=history, roots=roots)
        choice = Roots.of(self._rules.policy, name, known).select(
            evaluated_at=now // 1000
        )
        behind = canonical_json([name, history, chosen_root(choice)])
        key = hashlib.sha256(behind).digest()
        if key not in self._standings:
            if len(self._standings) >= _REMEMBERED:
                self._standings.clear()
            self._standings[key] = self._standing(name, history, roots, now)
        return self._standings[key]

    @staticmethod
    def _known(*, now, **known):
        """Return evidence that has only this."""
        return Evidence(
            **{
                "taken_at": now,
                "agent": None,
                "readings": {},
                "soul": {},
                "breaches": [],
                "ledger": None,
                "obligations": [],
                "roots": [],
                **known,
            }
        )

    def _sources(self, name, *, now, **known):
        """Return Library's sources for what is the same for every action."""
        operation = self._rules.operation(
            next(iter(self._rules.actions)), agent=name, request_id="none"
        )
        evidence = self._known(now=now, **known)
        return operation, Sources(self._rules.policy, operation, lambda _: evidence)

    def _standing(self, name, history, roots, at):
        """Return the standing that an agent would have at a moment without any breach,
        with its history and those who stood behind it."""
        _, sources = self._sources(name, now=at, agent=history, roots=roots)
        return sources.standing(evaluated_at=at // 1000).base.base_trust

    def _standing_then(self, db, agent, at):
        name = agent["agent_id"]
        roots = self.vouchers.known_then(db, name, at)
        history = _history(agent, self.acts.then(db, name, at))
        return self._standing(name, history, roots, at)

    def standing(self, agent):
        """Return it by the name of the agent, or None if nobody knows that one."""
        with self._store.read() as db:
            found = self.agents.find(db, agent)
            if found is None:
                return None
            roots = self.vouchers.known(db, agent)
            history = _history(found, self.acts.now(db, agent))
        return self._standing(agent, history, roots, self._now())

    def shown(self, agent):
        """Return a registered agent with its standing. That is None as long as a breach
        is open, and afterwards never above its ceiling."""
        found = self.agents.shown(agent)
        if found is None:
            return None
        registered = {**found}
        del registered["registered_at"]
        raw = canonical_json(registered).decode()
        with self._store.read() as db:
            barred, standing = self._lowered(db, agent, raw)
        return {**found, "current_e_base": None if barred else wire_standing(standing)}

    def _lowered(self, db, agent, raw):
        """Return whether a breach bars an agent, and the standing under its ceiling."""
        lineage = read_object(raw.encode())["lineage_id"]
        barred, ceiling = self.breaches.limit(db, agent, lineage)
        return barred, self._under(db, raw, ceiling)

    def _under(self, db, raw, ceiling):
        """Return the standing for a registration, under a ceiling if there is one."""
        standing = self._standing_of(db, raw)
        return standing if ceiling is None else min(standing, Decimal(str(ceiling)))

    def confirm(self, date, *, by):
        """Forget again what is due after a long pause: ``by`` says what date it is."""
        with checked():
            content = self.calendar.check(date)
        with self._store.write() as db:
            record = {**content, "by": by}
            self._put(db, new_record("system_event", at=self._now(), content=record))
        self.calendar.remember()

    def _tier(self):
        """Return the tier of KTP-REPAIR in which the zone is, or None if Library
        refuses the account."""
        account = self.account()
        return account and account["tier"]

    def account(self):
        """Return what breaches and repairs mean for the whole zone now.

        KTP-REPAIR wants a zone to report when more breaches come than it has shown
        that it can repair, and how the number of open ones has changed. It never tells
        this about a person. It is None if Library refuses the account, for example
        because there is too much in it. Then it refuses every action as well.
        """
        try:
            with self._store.read() as db:
                owners = self.agents.owners(db)
                # After what it reads, so that nothing is from its future.
                now = self._now()
                ledger = self._account.ledger(db, now=now, owners=owners)
            operation, sources = self._sources("agent:none", now=now, ledger=ledger)
            found = sources.ambient.evaluate(
                actual_operation=operation, evaluated_at=now // 1000, clock_healthy=True
            )
        except ValidationError as error:
            _LOG.error("the account of the breaches is not valid: %s", error)
            return None
        zone, further = found.metrics, ledger["reproduction_at_idle"]
        bank = zone.banked_excess
        return {
            "open": _shown(zone.open_stock),
            "change_of_open": _shown(zone.stock_change),
            "capacity": _shown(zone.effective_capacity),
            "index": _shown(zone.heard_index),
            "excess": _shown(zone.banked_excess_floor if bank is None else bank),
            "tier": found.recovery.tier,
            "pressure": _shown(found.pressure_floor),
            "stopped": found.consequential_hosting_forbidden,
            "beyond_capacity": zone.durable_capacity_exceeded is True,
            "reproduction": _shown(
                further and Fraction(int(further["n"]), int(further["d"]))
            ),
            "reproduction_too_high": not found.criticality_valid,
        }

    def warnings_of_breaches(self):
        """Say what breaches do to the zone, and to which agents."""
        with self._store.read() as db:
            barred = self.breaches.barred(db)
        account = self.account()
        if account is None:
            return [
                "Library refuses the account of the breaches and repairs, so every "
                "action is refused. With very many breaches it can be too large, until "
                "the oldest of rules.repair.windows is over"
            ]
        if account["stopped"]:
            found = ["an open breach stops the whole zone"]
        else:
            found = [f"an open breach stops the agents of {name}" for name in barred]
        if account["beyond_capacity"]:
            found.append(
                "breaches come faster than this zone has shown that it can repair. "
                f"Change of the open ones in one window: {account['change_of_open']:+}"
            )
        if account["tier"] != "normal":
            found.append(
                f"the zone is in the tier {account['tier']} of KTP-REPAIR, until its "
                "repairs have kept up as rules.repair.recovery wants for "
                f"{self._rules.repair['windows']} whole windows"
            )
        if account["pressure"]:
            found.append(
                f"breaches add {account['pressure']} to the pressure on every agent, "
                "until there are more repairs"
            )
        if account["reproduction_too_high"]:
            found.append(
                "too many breaches come from repairs, or are broken rules, so every "
                "action is refused. "
                "Declare a higher rules.repair.criticality, or wait until they are older"
            )
        return found

    def warnings(self):
        """Say what keeps agents from acting, so that the operator can look."""
        found = self.silence.warnings()
        for framework, operation in self.soul.missing():
            found.append(f"no answer of {framework} about {operation}")
        found += self.warnings_of_breaches() + self.repairs.warnings()
        found += self.vouchers.warnings() + self.contests.warnings()
        found += self.restrictions.warnings() + self.calendar.warnings()
        with self._store.read() as db:
            agents = self.agents.raw(db)
            ceilings = self.breaches.ceilings(
                db,
                {
                    agent: read_object(raw.encode())["lineage_id"]
                    for agent, raw in agents.items()
                },
            )
            standings = [
                self._under(db, raw, ceilings[agent]) for agent, raw in agents.items()
            ]
        for agent in agents:
            if (why := self.agents.not_entitled(agent)) is not None:
                found.append(f"the rules do not entitle {agent}: {why}")
        return found + self._out_of_reach(standings)

    def _out_of_reach(self, standings):
        """Name the actions that no agent can do, however calm the zone is."""
        if not standings:
            return []
        # Cut, because a rounded one could look sufficient. Library takes no number with
        # as many digits as an exact one can have.
        best = max(standings).quantize(Decimal("0.001"), ROUND_DOWN)
        shown = best.quantize(Decimal("0.1"), ROUND_DOWN)
        tier = TIERS.index(classify_trust_tier(best))
        found = []
        for name, action in self._rules.actions.items():
            needed = required_tier(action.action_class)
            floor = declared_supervision_floor(
                self._deployment,
                demand=action.demand,
                decision_capacity=best,
                capacity_known=True,
            )
            if tier < TIERS.index(needed) or floor == "silent_veto":
                found.append(
                    f"no agent can do {name}: it needs the tier {needed} and "
                    f"{action.demand} points, and the highest standing is {shown}"
                )
        return found

    def evidence(self, agent, operation):
        """Return all that is known now for one action, or None for a stranger."""
        with self._store.read() as db:
            found = self.agents.find(db, agent)
            if found is None:
                return None
            history = _history(found, self.acts.now(db, agent))
            breaches, ceiling = self.breaches.known(db, agent, found["lineage_id"])
            if ceiling is not None:
                history["additional_ceilings"] = {REPAIRED: ceiling}
            owners = self.agents.owners(db)
            readings = self.readings.newest()
            # After everything that it judges, so that nothing is from its future.
            now = self._now()
            return Evidence(
                taken_at=now,
                agent=history,
                readings=readings,
                soul=self.soul.known(db, operation),
                breaches=breaches,
                ledger=self._account.ledger(db, now=now, owners=owners),
                # No agent stands behind another one here.
                obligations=[],
                roots=self.vouchers.known(db, agent),
            )
