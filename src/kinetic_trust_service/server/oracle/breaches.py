"""The breaches in the zone, and what follows from them for its agents.

An operator enters each one, and it stays open until its reconciliation is in the audit
chain. ``repairs`` has what people say for that. Afterwards the breach still lowers the
standing. KTP-REPAIR attaches it to the lineage, so that no other name and no new
registration sheds it.
"""

import uuid
from dataclasses import replace

import rfc8785

from ..common.documents import read_object
from ..common.forms import WORDS, check_object, check_text
from ..common.records import new_record, write_time
from ..common.rules import digest
from .costs import Breached, costs, wire_standing
from .entries import bad, check_moment, checked, unknown, unknown_agent

__all__ = ["BREACH_ANCHORS", "BREACH_SHARES", "BREACH_TABLES", "Breaches", "parties_in"]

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
    # What the rules declared when somebody entered the breach.
    "ALTER TABLE breaches ADD COLUMN delta REAL",
    "CREATE INDEX breach_agents ON breaches (agent_id)",
    "CREATE INDEX breach_lineages ON breaches (lineage_id)",
)

_AGENT = "agent:"
# So many with names so long that one record can still name them all, several times.
_MOST_AFFECTED = 100
_LONGEST_NAMES = 2**16


def parties_in(details):
    """Return who takes part in a repair. The first one answers for the agent."""
    return list(dict.fromkeys((details["terminator"], *details["parties"])))


def _details(raw):
    """Read what a breach has besides its columns."""
    found = read_object(raw.encode())
    # An older one names everybody only as the operator did.
    found.setdefault("parties", {name: [name] for name in found["affected"]})
    return found


class Breaches:
    """``agent_of`` finds the registration of an agent at a moment, and
    ``standing_of`` the standing that follows from it."""

    def __init__(self, rules, store, *, put, now, agent_of, standing_of):
        self._rules = rules
        self._store = store
        self._put = put
        self._now = now
        self._agent_of = agent_of
        self._standing_of = standing_of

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
        if len(affected) > _MOST_AFFECTED:
            raise bad(f"affected: a breach names at most {_MOST_AFFECTED}")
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
            if len(rfc8785.dumps(parties)) > _LONGEST_NAMES:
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
            entry_class=entry_class,
            breached_at=breached_at,
            standing=wire_standing(self._standing_of(agent)),
            anchor="",
            delta=self._rules.breach_deltas[entry_class],
            parties=len(parties_in(details)),
        )
        others = self._breached(db, agent["agent_id"], lineage)
        cost = self._cost([*others, new], name)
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
                   entry_class, breached_at, entered_at, standing, delta, body,
                   record_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                *(name, digest(record), agent["agent_id"], lineage, entry_class),
                *(breached_at, entered_at, new.standing, new.delta),
                rfc8785.dumps(details).decode(),
                record["record_id"],
            ),
        )
        self._put(db, record)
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

        ``anchor`` is None until the breach has its place in the chain.
        """
        rows = db.execute(
            """SELECT breach_id, agent_id, lineage_id, entry_class,
                      iif(confirmed_at IS NULL, NULL, anchor), breached_at, entered_at,
                      body
               FROM breaches WHERE ?1 IS NULL OR breach_id = ?1 ORDER BY number""",
            (name,),
        ).fetchall()
        names = ("breach_id", "agent_id", "lineage_id", "entry_class", "anchor")
        return [
            {
                **dict(zip(names, plain, strict=True)),
                "breached_at": write_time(breached_at),
                "entered_at": write_time(entered_at),
                **_details(raw),
            }
            for *plain, breached_at, entered_at, raw in rows
        ]

    def withdraw(self, name, reason, *, by):
        """Take back a breach that never was one. A reconciliation is not this."""
        with checked():
            check_text(reason, WORDS, "reason")
        with self._store.write() as db:
            query = "SELECT agent_id FROM breaches WHERE breach_id = ?"
            found = db.execute(query, (name,)).fetchone()
            if found is None:
                raise unknown("breach")
            db.execute("DELETE FROM breaches WHERE breach_id = ?", (name,))
            self._put(
                db,
                new_record(
                    "system_event",
                    at=self._now(),
                    agent_id=found[0],
                    reason=reason,
                    content={"event": "breach_withdrawn", "by": by, "breach_id": name},
                ),
            )

    def listed(self):
        with self._store.read() as db:
            return self.all(db)

    @staticmethod
    def _breached(db, agent, lineage):
        """Return the breaches of an agent and of every other one of its lineage."""
        rows = db.execute(
            """SELECT b.breach_id, b.number, b.entry_class, b.breached_at, b.standing, b.anchor,
                      b.delta, b.body, r.anchored_at, r.facts
               FROM breaches AS b LEFT JOIN reconciled AS r
                   ON r.breach_id = b.breach_id AND r.anchor IS NOT NULL
               WHERE b.agent_id = ? OR b.lineage_id = ?""",
            (agent, lineage),
        )
        found = []
        for *plain, raw, closed_at, facts in rows.fetchall():
            facts = facts and read_object(facts.encode())
            # What people are called can be forgotten. How many they were stays.
            parties = facts["parties"] if facts else len(parties_in(_details(raw)))
            found.append(Breached(*plain, parties, closed_at, facts))
        return found

    def _cost(self, breaches, name):
        """Return what one of these breaches costs."""
        found = costs(breaches, self._rules)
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
        return self._cost(breaches, name)

    def all_costs(self, db):
        """Return what each breach costs, by its name."""
        found = {}
        query = "SELECT DISTINCT agent_id, lineage_id FROM breaches"
        for agent, lineage in db.execute(query).fetchall():
            for cost in costs(self._breached(db, agent, lineage), self._rules):
                found.setdefault(cost.name, {})[agent, lineage] = cost
        query = "SELECT breach_id, agent_id, lineage_id FROM breaches"
        # The breach of an agent can count for another lineage, which it came from.
        return {name: found[name][*whose] for name, *whose in db.execute(query)}

    def known(self, db, agent, lineage):
        """Return the breaches that lower this agent, in the form of ``Evidence``."""
        found = costs(self._breached(db, agent, lineage), self._rules)
        return [cost.entry for cost in found]

    @staticmethod
    def barred(db):
        """Return the lineages that have an open breach."""
        query = """SELECT DISTINCT lineage_id FROM breaches WHERE breach_id NOT IN (
                       SELECT breach_id FROM reconciled WHERE anchor IS NOT NULL)
                   ORDER BY lineage_id"""
        return [lineage for (lineage,) in db.execute(query)]

    def limit(self, db, agent, lineage):
        """Return whether a breach bars this agent, and the ceiling of its standing.
        That is None without any breach."""
        found = list(costs(self._breached(db, agent, lineage), self._rules))
        ceiling = min((cost.ceiling for cost in found), default=None)
        return any(cost.is_open for cost in found), ceiling
