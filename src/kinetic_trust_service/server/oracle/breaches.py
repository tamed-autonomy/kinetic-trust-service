"""The breaches in the zone, and what follows from them for its agents.

An operator enters each one, and it stays open until its reconciliation is in the audit
chain. ``repairs`` has what people say for that. Afterwards the breach still lowers the
standing. KTP-REPAIR attaches it to the lineage, so that no other name and no new
registration sheds it.
"""

import json
import uuid
from dataclasses import replace

from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.documents import read_object
from ..common.entries import bad, check_moment, checked, unknown, unknown_agent
from ..common.forms import WORDS, check_object, check_text
from ..common.records import new_record, write_time
from ..common.rules import digest
from .acts import known_until
from .costs import Breached, costs, wire_standing

__all__ = [
    "BREACH_ANCHORS",
    "BREACH_SHARES",
    "BREACH_TABLES",
    "LONGEST_NAMES",
    "MOST_AFFECTED",
    "Breaches",
    "parties_in",
    "who_did",
]

BREACH_TABLES = (
    """CREATE TABLE breaches (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        breach_id TEXT NOT NULL UNIQUE,
        anchor TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        lineage_id TEXT NOT NULL,
        entry_class TEXT NOT NULL,
        breached_at INTEGER NOT NULL,
        entered_at INTEGER NOT NULL,
        standing REAL NOT NULL,
        body TEXT NOT NULL
    )""",
)

# Until the Flight Recorder has confirmed the record, ``anchor`` is its digest. From
# then on it is the hash in the chain, which is what KTP-REPAIR calls a breach by.
BREACH_ANCHORS = (
    "ALTER TABLE breaches ADD COLUMN record_id TEXT",
    "ALTER TABLE breaches ADD COLUMN confirmed_at INTEGER",
    "CREATE UNIQUE INDEX breach_records ON breaches (record_id)",
)

BREACH_SHARES = (
    # The largest share that the rules have declared since the breach.
    "ALTER TABLE breaches ADD COLUMN delta REAL",
    "CREATE INDEX breach_agents ON breaches (agent_id)",
    "CREATE INDEX breach_lineages ON breaches (lineage_id)",
)

_AGENT = "agent:"
# So many with names so long that one record can still name them all, several times.
MOST_AFFECTED = 100
LONGEST_NAMES = 2**16


def parties_in(details):
    """Return who takes part in a repair. The first one answers for the agent."""
    return list(dict.fromkeys((details["terminator"], *details["parties"])))


def who_did(breach):
    """Return the agent for the record of a breach. No agent breaks the rules' own."""
    return None if breach["rule"] else breach["agent_id"]


def _details(raw):
    """Read what a breach has besides its columns."""
    found = read_object(raw.encode())
    # An older one names everybody only as the operator did.
    found.setdefault("parties", {name: [name] for name in found["affected"]})
    return found


class Breaches:
    """``agent_of`` finds the registration of an agent at a moment, and
    ``standing_then`` the standing that it had then. ``lifts`` makes the ``Lifts`` for
    one look at the data. ``added`` hear the name of each new
    breach, and ``leaving`` can refuse that somebody takes one back. ``withdrawing`` can
    refuse it only if the operator does that."""

    def __init__(self, rules, store, *, put, now, agent_of, standing_then, lifts):
        self._rules = rules
        self._store = store
        self._put = put
        self._now = now
        self._agent_of = agent_of
        self._standing_then = standing_then
        self._lifts = lifts
        self.added, self.leaving, self.withdrawing = [], [], []
        self._keep_shares()

    def _keep_shares(self):
        """Remember what these rules make of the breaches that there are, if it is more.

        KTP-REPAIR lets nothing but later acts lift a ceiling. So what a declaration has
        once taken away does not come back with the next one.
        """
        rules = self._rules
        shares = [
            {"class": name, "delta": delta, "raise": rules.breach_raises[name]}
            for name, delta in rules.breach_deltas.items()
        ]
        with self._store.write() as db:
            db.executemany(
                """UPDATE breaches SET delta = :delta
                   WHERE entry_class = :class AND coalesce(delta, 0) < :delta""",
                shares,
            )
            db.executemany(
                """UPDATE reconciled SET facts = json_set(facts, '$.raise', :raise)
                   WHERE json_extract(facts, '$.raise') < :raise AND breach_id IN (
                       SELECT breach_id FROM breaches WHERE entry_class = :class)""",
                shares,
            )

    def _check(self, body):
        check_object(
            body,
            "the breach",
            *("agent_id", "entry_class", "breached_at", "affected", "reason"),
        )
        if type(body["agent_id"]) is not str:
            raise bad("agent_id: needs a text")
        if body["entry_class"] not in self._rules.breach_classes:
            names = ", ".join(self._rules.breach_classes)
            raise bad(f"entry_class: is one of {names}")
        affected = body["affected"]
        if type(affected) is not list or not affected:
            raise bad("affected: list who was affected and has to agree to a repair")
        if len(affected) > MOST_AFFECTED:
            raise bad(f"affected: a breach names at most {MOST_AFFECTED}")
        for party in affected:
            check_text(party, WORDS, "affected")
        if len(set(affected)) != len(affected):
            raise bad("affected: somebody is listed twice")
        check_text(body["reason"], WORDS, "reason")

    def _parties(self, db, affected, moment):
        """Return who has to agree, each with those for whom they do.

        KTP-REPAIR: the terminator of its lineage attends in the place of an agent.
        """
        found = {}
        for name in affected:
            party = name
            if name.startswith(_AGENT):
                agent = self._agent_of(db, name, moment)
                if agent is None:
                    raise bad(f"affected: {name} was never registered")
                party = agent["metadata"]["owner"]
            found.setdefault(party, []).append(name)
        return found

    def enter(self, body, *, by):
        """Add a breach, and return its name. From now on it bars its lineage."""
        with checked():
            self._check(body)
        breached_at = check_moment(body["breached_at"], "breached_at")
        with self._store.write() as db:
            agent = self._agent_of(db, body["agent_id"], breached_at)
            if agent is None:
                raise unknown_agent()
            now = self._now()
            if breached_at > now:
                raise bad("breached_at: this is in the future")
            parties = self._parties(db, body["affected"], breached_at)
            if len(canonical_json(parties)) > LONGEST_NAMES:
                raise bad("affected: all of these names together are too long")
            return self.add(
                db,
                agent,
                entry_class=body["entry_class"],
                breached_at=breached_at,
                entered_at=now,
                affected=body["affected"],
                parties=parties,
                reason=body["reason"],
                by=by,
            )

    def add(self, db, agent, *, entry_class, breached_at, entered_at, by, **more):
        """Add a breach in the transaction ``db``, and return its name.

        ``agent`` is the registration that it belongs to. ``more`` has ``affected``,
        ``parties`` and ``reason``.
        """
        name = f"breach-{uuid.uuid4()}"
        owner, lineage = agent["metadata"]["owner"], agent["lineage_id"]
        details = {"terminator": owner, **more}
        new = Breached(
            name=name,
            # Library sees it after those of the same moment.
            number=float("inf"),
            agent=agent["agent_id"],
            lineage=lineage,
            entry_class=entry_class,
            breached_at=breached_at,
            standing=wire_standing(self._standing_then(db, agent, breached_at)),
            anchor="",
            delta=self._rules.breach_deltas[entry_class],
            parties=len(parties_in(details)),
            known_until=known_until(db, agent["agent_id"], breached_at),
        )
        others = self._breached(db, agent["agent_id"], lineage)
        cost = self._cost(db, [*others, new], name)
        record = new_record(
            "system_event",
            at=entered_at,
            agent_id=agent["agent_id"],
            reason=more["reason"],
            content={
                "event": "breach_entered",
                "by": by,
                "breach_id": name,
                "entry_class": entry_class,
                "breached_at": write_time(breached_at),
                "lineage_id": lineage,
                "standing_at_breach": cost.entry["standing_at_breach"],
                "terminator": owner,
                "affected": more["affected"],
                "parties": more["parties"],
            },
        )
        db.execute(
            """INSERT INTO breaches (breach_id, anchor, agent_id, lineage_id,
                   entry_class, breached_at, entered_at, standing, delta, known_until,
                   body, record_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                *(name, digest(record), agent["agent_id"], lineage, entry_class),
                *(breached_at, entered_at, new.standing, new.delta, new.known_until),
                canonical_json(details).decode(),
                record["record_id"],
            ),
        )
        self._put(db, record)
        for hear in self.added:
            hear(db, name)
        return name

    def confirmed(self, db, record_id, record_hash):
        """Hear that a record is in the chain. It can be that of a breach."""
        db.execute(
            "UPDATE breaches SET anchor = ?, confirmed_at = ? WHERE record_id = ?",
            (record_hash, self._now(), record_id),
        )

    @staticmethod
    def all(db, name=None):
        """Return every open breach as the operator sees it, or only this one.

        ``anchor`` is None until the breach has its place in the chain, and ``rule`` is
        None if an agent has committed it, and not who made the rules.
        """
        rows = db.execute(
            """SELECT breach_id, agent_id, lineage_id, entry_class,
                      iif(confirmed_at IS NULL, NULL, anchor), breached_at, entered_at,
                      rule, body
               FROM breaches WHERE ?1 IS NULL OR breach_id = ?1 ORDER BY number""",
            (name,),
        ).fetchall()
        names = ("breach_id", "agent_id", "lineage_id", "entry_class", "anchor")
        return [
            {
                **dict(zip(names, plain, strict=True)),
                "breached_at": write_time(breached_at),
                "entered_at": write_time(entered_at),
                "rule": rule and read_object(rule.encode()),
                **_details(raw),
            }
            for *plain, breached_at, entered_at, rule, raw in rows
        ]

    def withdraw(self, name, reason, *, by):
        """Take back a breach that never was one. A reconciliation is not this."""
        with checked():
            check_text(reason, WORDS, "reason")
        with self._store.write() as db:
            for check in self.withdrawing if type(name) is str else ():
                check(db, name)
            self.take_back(db, name, reason, by=by)

    def take_back(self, db, name, reason, *, by):
        """Do that in the transaction ``db``."""
        found = self.all(db, name) if type(name) is str else None
        if not found:
            raise unknown("breach")
        for check in self.leaving:
            check(db, found[0])
        db.execute("DELETE FROM breaches WHERE breach_id = ?", (name,))
        record = new_record(
            "system_event",
            at=self._now(),
            agent_id=who_did(found[0]),
            reason=reason,
            content={"event": "breach_withdrawn", "by": by, "breach_id": name},
        )
        self._put(db, record)

    def listed(self):
        with self._store.read() as db:
            return self.all(db)

    @staticmethod
    def _joined(db, agent, lineage):
        """Return the names of all agents whose breaches depend on each other.

        They share a lineage, or one of them had another lineage before. What a breach
        costs follows from the ones before it, whoever asks.
        """
        agents, lineages = {agent}, {lineage}
        new = agents, lineages
        while any(new):
            query = """SELECT DISTINCT agent_id, lineage_id FROM agent_breaches
                       WHERE agent_id IN (SELECT value FROM json_each(?))
                           OR lineage_id IN (SELECT value FROM json_each(?))"""
            asked = [json.dumps(sorted(names)) for names in new]
            pairs = db.execute(query, asked).fetchall()
            new = (
                {name for name, _ in pairs} - agents,
                {name for _, name in pairs} - lineages,
            )
            agents, lineages = agents | new[0], lineages | new[1]
        return json.dumps(sorted(agents))

    @classmethod
    def _breached(cls, db, agent, lineage):
        """Return each breach on which the cost of one of this agent, or of any other
        one of its lineage, depends."""
        return cls._read(
            db,
            "WHERE b.agent_id IN (SELECT value FROM json_each(?))",
            cls._joined(db, agent, lineage),
        )

    @staticmethod
    def _read(db, which="", *values):
        rows = db.execute(
            f"""SELECT b.breach_id, b.number, b.agent_id, b.lineage_id, b.entry_class,
                       b.breached_at, b.standing, b.anchor, b.delta, b.known_until,
                       b.body, r.anchored_at, coalesce(r.acts_until, 0),
                       coalesce(r.measured_until, 0), r.facts
                FROM agent_breaches AS b LEFT JOIN reconciled AS r
                    ON r.breach_id = b.breach_id AND r.anchor IS NOT NULL
                {which}""",
            values,
        )
        found = []
        for *plain, raw, closed_at, acts, measured, facts in rows.fetchall():
            facts = facts and read_object(facts.encode())
            # What people are called can be forgotten. How many they were stays.
            parties = facts["parties"] if facts else len(parties_in(_details(raw)))
            found.append(Breached(*plain, parties, closed_at, acts, measured, facts))
        return found

    def _cost(self, db, breaches, name):
        """Return what one of these breaches costs."""
        found = costs(breaches, self._rules, self._lifts(db))
        return next(cost for cost in found if cost.name == name)

    def cost(self, db, name, **closed):
        """Return what one breach costs, among all of its lineage. With ``facts`` and
        ``closed_at`` this is what it would cost after such a repair."""
        query = "SELECT agent_id, lineage_id FROM breaches WHERE breach_id = ?"
        agent, lineage = db.execute(query, (name,)).fetchone()
        breaches = [
            replace(breach, **closed) if breach.name == name else breach
            for breach in self._breached(db, agent, lineage)
        ]
        return self._cost(db, breaches, name)

    def weigh_again(self, db, agent, since, change):
        """Do a change that takes something from what an agent has done. Return the lower
        standing for each of its breaches from a moment on that it had lost by that.

        No breach becomes cheaper by a change, or by other rules than there were.
        """
        rows = db.execute(
            """SELECT breach_id, lineage_id, breached_at, standing FROM agent_breaches
               WHERE agent_id = ? AND breached_at >= ? ORDER BY number""",
            (agent, since),
        ).fetchall()

        def then():
            for _, lineage, at, _ in rows:
                registered = self._agent_of(db, agent, at, lineage=lineage)
                yield wire_standing(self._standing_then(db, registered, at))

        before = list(then())
        change()
        lower = {
            name: now
            for (name, *_, known), old, now in zip(rows, before, then(), strict=True)
            if now < min(old, known)
        }
        db.executemany(
            "UPDATE breaches SET standing = ? WHERE breach_id = ?",
            [(standing, name) for name, standing in lower.items()],
        )
        return lower

    def all_costs(self, db):
        """Return what each breach costs, by its name."""
        return self._all_costs(db, self._lifts(db))

    def _all_costs(self, db, lifts):
        found, left = {}, self._read(db)
        while left:
            agents, lineages, size = {left[0].agent}, {left[0].lineage}, 0
            while size != (size := len(agents) + len(lineages)):
                for breach in left:
                    if breach.agent in agents or breach.lineage in lineages:
                        agents.add(breach.agent)
                        lineages.add(breach.lineage)
            joined = [breach for breach in left if breach.agent in agents]
            left = [breach for breach in left if breach.agent not in agents]
            found |= {cost.name: cost for cost in costs(joined, self._rules, lifts)}
        return found

    def _lowering(self, db, agent, lineage, lifts):
        """Return what each breach costs that lowers this agent, in their order."""
        breaches = self._breached(db, agent, lineage)
        names = {
            breach.name
            for breach in breaches
            if breach.agent == agent or breach.lineage == lineage
        }
        found = costs(breaches, self._rules, lifts)
        return [cost for cost in found if cost.name in names]

    def known(self, db, agent, lineage):
        """Return the breaches that lower this agent, in the form of ``Evidence``, and
        the ceiling of its standing, or None without any."""
        lifts = self._lifts(db)
        found = self._lowering(db, agent, lineage, lifts)
        return [lifts.entry(agent, cost) for cost in found], lifts.ceiling(agent, found)

    @staticmethod
    def barred(db):
        """Return the lineages that have an open breach."""
        query = """SELECT DISTINCT lineage_id FROM agent_breaches
                   WHERE breach_id NOT IN (
                       SELECT breach_id FROM reconciled WHERE anchor IS NOT NULL)
                   ORDER BY lineage_id"""
        return [lineage for (lineage,) in db.execute(query)]

    def limit(self, db, agent, lineage):
        """Return whether a breach bars this agent, and the ceiling of its standing.
        That is None without any breach."""
        lifts = self._lifts(db)
        found = self._lowering(db, agent, lineage, lifts)
        return any(cost.is_open for cost in found), lifts.ceiling(agent, found)

    def ceilings(self, db, lineages):
        """Return the ceiling of each of these agents, or None. ``lineages`` has the
        lineage of each. This judges every breach once, for a look at all agents."""
        lifts, by_agent, by_lineage = self._lifts(db), {}, {}
        for name, cost in self._all_costs(db, lifts).items():
            by_agent.setdefault(cost.breach.agent, {})[name] = cost
            by_lineage.setdefault(cost.breach.lineage, {})[name] = cost
        found = {
            agent: {**by_agent.get(agent, {}), **by_lineage.get(lineage, {})}
            for agent, lineage in lineages.items()
        }
        return {
            agent: lifts.ceiling(agent, costs.values())
            for agent, costs in found.items()
        }
