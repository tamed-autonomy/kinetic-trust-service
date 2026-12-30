"""The reconciliation of a breach: the record that closes it, and what comes later.

KTP-REPAIR closes a breach by its record in the audit chain. That one names who took
part, who acknowledged the breach, which harm remains, and who verified it. It stays open
to everybody whom the breach affected, and never becomes cheaper for the agent.
"""

import rfc8785
from kinetic_trust_library.v3.repair import nonattendance_breach_lineages

from ..common.documents import read_object
from ..common.records import new_record, read_time, write_time
from ..repair.statements import UNDECLARED, UNREPAIRABLE, agents_of, parties_of
from .account import AWAY, counted
from .agents import Agents
from .breaches import parties_in, who_did
from .costs import DECLARED, project
from .entries import conflict

__all__ = ["CLOSING_TABLES", "RAISE_TABLES", "Closings"]

CLOSING_TABLES = (
    """CREATE TABLE reconciled (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        breach_id TEXT NOT NULL UNIQUE
            REFERENCES breaches (breach_id) ON DELETE CASCADE,
        record_id TEXT NOT NULL UNIQUE,
        repairer INTEGER NOT NULL,
        facts TEXT NOT NULL,
        anchor TEXT,
        anchored_at INTEGER,
        raised_at INTEGER,
        forgotten INTEGER NOT NULL DEFAULT 0
    )""",
)
RAISE_TABLES = (
    # When somebody said after a repair that harm remains. It does not say who.
    """CREATE TABLE harm_raised (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        breach_id TEXT NOT NULL REFERENCES breaches (breach_id) ON DELETE CASCADE,
        raised_at INTEGER NOT NULL
    )""",
    "CREATE INDEX harm_raised_breaches ON harm_raised (breach_id)",
    """INSERT INTO harm_raised (breach_id, raised_at)
       SELECT breach_id, raised_at FROM reconciled WHERE raised_at IS NOT NULL
       ORDER BY number""",
    "ALTER TABLE reconciled DROP COLUMN raised_at",
    *counted("harm_raised"),
)

_DAY = 86_400_000
# What stays of a breach when nobody needs to know any more who took part.
_NOBODY = {"terminator": None, "affected": [], "parties": {}, "reason": None}


def _written(value):
    return rfc8785.dumps(value).decode()


def _word(harm):
    """Return what the evidence says about the harm that one party told, or None."""
    if harm is None:
        return UNDECLARED
    return UNREPAIRABLE if harm["residual_harm"] == UNREPAIRABLE else DECLARED


class Closings:
    """``kept_days`` says for how long the names in a reconciliation are needed, and
    ``agent_of`` finds the registration of an agent at a moment. ``ended`` ends every
    test of an agent."""

    def __init__(
        self,
        rules,
        store,
        *,
        put,
        clock,
        calendar,
        breaches,
        broken,
        agent_of,
        ended,
        kept_days,
    ):
        self._rules = rules
        self._store = store
        self._put = put
        self._now = clock.milliseconds
        self._clock = clock
        self._calendar = calendar
        self._breaches = breaches
        self._broken = broken
        self._agent_of = agent_of
        self._ended = ended
        self._kept = max(kept_days * _DAY, rules.rest_seconds * 1000)

    @staticmethod
    def _find(db, name):
        query = """SELECT anchor, anchored_at, facts, forgotten FROM reconciled
                   WHERE breach_id = ?"""
        return db.execute(query, (name,)).fetchone()

    def is_closed(self, db, name):
        """Whether there is a record for a breach, in the chain or on its way."""
        return self._find(db, name) is not None

    def listed(self, db):
        """Return how each breach was closed that is not open any more, by its name."""
        costs = self._breaches.all_costs(db)
        rows = db.execute(
            """SELECT breach_id, anchor, anchored_at FROM reconciled
               WHERE anchor IS NOT NULL"""
        )
        return {
            name: {
                "anchor": anchor,
                "at": write_time(anchored_at),
                # The repair of a rule costs no agent anything.
                "delta": costs[name].delta if name in costs else None,
                "ceiling": costs[name].ceiling if name in costs else None,
            }
            for name, anchor, anchored_at in rows
        }

    def _record(self, db, breach, **content):
        """Add a record of this repair, and return its name."""
        record = new_record(
            "reconciliation",
            at=self._now(),
            agent_id=who_did(breach),
            content=content,
        )
        self._put(db, record)
        return record["record_id"]

    def _judge(self, order, cost, *, acknowledged, silent, unrepaired, signed):
        """Let Library decide with the names of everybody. It has to accept this."""
        parties, entry = parties_of(order), cost.entry
        entry_class = order["breach"]["entry_class"]
        found = project(
            {
                "breach_anchor": entry["breach_anchor"],
                "record_breach_anchor": order["breach"]["anchor"],
                "breaching_terminator": order["seeker"],
                "required_parties": parties,
                "record_parties": parties,
                "acknowledged_by": acknowledged["person"],
                "residual_harm": UNDECLARED if silent else DECLARED,
                "verifier": signed["person"],
                "oracle": self._store.owner,
                "independent_of": signed["independent_of"],
                # It closes nothing before the Flight Recorder has confirmed it.
                "current_anchor_verified": True,
                "anchored_at": self._now() // 1000,
                "breached_at": entry["breached_at"],
                "declined_parties": silent,
                "open_to": list(order["affected"]),
                "route_followed": signed["route_followed"],
                "route_published": bool(self._rules.repair_route),
                "standing_at_breach": entry["standing_at_breach"],
                "declared_delta": self._rules.breach_deltas[entry_class],
                "previous_delta": entry["previous_delta"],
                "hard_entry": True,
                "unrepaired_declared": bool(unrepaired),
                "declared_unrepaired_raise": self._rules.breach_raises[entry_class],
            }
        )
        if not found.record_valid:
            raise conflict(f"Library does not accept this repair: {found.reason}")

    @staticmethod
    def _check_route(order, silent, signed):
        """KTP-REPAIR: a repair without somebody counts only after the route."""
        if silent and not signed["route_followed"]:
            raise conflict(
                f"{', '.join(silent)} did not take part. That stops no repair if the "
                f"route was followed: {order['route']}. The verifier has to confirm it"
            )

    def close(self, db, breach, order, *, acknowledged, harms, signed, by):
        """Put the reconciliation on its way, and return the names of new breaches.

        ``harms`` are the counting statements of affected parties about their harm, by
        person. ``signed`` is that of the verifier.
        """
        name, people = breach["breach_id"], parties_in(breach)
        silent = [person for person in order["affected"] if person not in harms]
        unrepaired = [person for person, harm in harms.items() if harm["unrepaired"]]
        self._check_route(order, silent, signed)
        facts = {
            "parties": len(people),
            "harm": {
                str(people.index(person) + 1): _word(harms.get(person))
                for person in order["affected"]
            },
            "raise": self._raise_for(breach) if unrepaired else None,
            # Who says that harm remains, by the number that they have in "harm".
            "remains": sorted(people.index(person) + 1 for person in unrepaired),
            "route_followed": signed["route_followed"],
        }
        said = {"acknowledged": acknowledged, "silent": silent, "signed": signed}
        if breach["rule"]:
            content = self._close_rules(db, breach, order, facts, **said)
        else:
            self._judge(
                order, self._breaches.cost(db, name), unrepaired=unrepaired, **said
            )
            cost = self._breaches.cost(db, name, facts=facts, closed_at=self._now())
            content = {
                "event": "breach_reconciled",
                "lineage_id": breach["lineage_id"],
                "standing_at_breach": cost.entry["standing_at_breach"],
                "delta": cost.delta,
                "ceiling": cost.ceiling,
            }
        record = self._record(
            db,
            breach,
            **content,
            by=by,
            breach_id=name,
            breach_anchor=breach["anchor"],
            order_id=order["order_id"],
            parties=parties_of(order),
            acknowledged_by=acknowledged["person"],
            residual_harm={
                person: harms[person]["residual_harm"]
                if person in harms
                else UNDECLARED
                for person in order["affected"]
            },
            unrepaired=sorted(unrepaired),
            verifier=signed,
            route_followed=signed["route_followed"],
            open_to=list(order["affected"]),
        )
        db.execute(
            """INSERT INTO reconciled (breach_id, record_id, repairer, facts)
               VALUES (?, ?, ?, ?)""",
            (name, record, self._repairer(db, breach), _written(facts)),
        )
        return self._enter_absences(db, breach, order, silent, by=by)

    def _close_rules(self, db, breach, order, facts, **said):
        """Judge a change of the rules, and return what only its record says."""
        if not self._broken.judge(db, breach, order, **said):
            raise conflict(
                "Library does not accept this change as a repair of the rules. Order it "
                "again: a repair behind it can be gone"
            )
        # Breaches from before count no more.
        facts["since"] = self._broken.since(db)
        return {
            "event": "rules_amended",
            "pattern": breach["rule"]["pattern"],
            "amendment": order["amendment"],
        }

    def _raise_for(self, breach):
        """Return what harm that is not repaired costs. For the rules that is nothing."""
        return self._rules.breach_raises.get(breach["entry_class"], 0)

    @staticmethod
    def _repairer(db, breach):
        """Return the number of who answers for the agent, instead of a name.

        KTP-REPAIR counts how much one of them repairs in which time.
        """
        query = """SELECT repairer FROM reconciled JOIN breaches USING (breach_id)
                   WHERE json_extract(body, '$.terminator') = ? LIMIT 1"""
        found = db.execute(query, (breach["terminator"],)).fetchone()
        if found is None:
            query = "SELECT coalesce(max(number), 0) + 1 FROM reconciled"
            found = db.execute(query).fetchone()
        return found[0]

    def _enter_absences(self, db, breach, order, silent, *, by):
        """KTP-REPAIR: whoever answers for an agent that was harmed has to take part.
        If the route was followed and they did not, that is a breach of its lineage.

        Library accepts no repair with somebody ``silent`` without the route.
        """
        now, entered = self._now(), {}
        for person in silent:
            if person == order["seeker"]:
                # They were there, because they acknowledged the breach.
                continue
            for agent in self._asked_of(db, breach, order, person):
                (lineage,) = nonattendance_breach_lineages(
                    seeking_lineage=breach["lineage_id"],
                    seeker_attended=True,
                    affected_agent_lineage=agent["lineage_id"],
                    affected_terminator_attended=False,
                    route_followed=True,
                )
                if lineage in entered:
                    continue
                entered[lineage] = self._breaches.add(
                    db,
                    agent,
                    entry_class=AWAY,
                    breached_at=now,
                    entered_at=now,
                    affected=[order["seeker"]],
                    parties={order["seeker"]: [order["seeker"]]},
                    reason=f"Nobody took part for {agent['agent_id']} in the repair of "
                    f"{breach['breach_id']}",
                    by=by,
                )
                db.execute(
                    "INSERT INTO absences VALUES (?, ?)",
                    (entered[lineage], order["order_id"]),
                )
        return list(entered.values())

    def _asked_of(self, db, breach, order, person):
        """Return each agent for which somebody has to take part, as it was registered
        when that became their duty."""
        names = agents_of(order["affected"], person)
        if not breach["rule"]:
            at = read_time(breach["breached_at"])
            return [self._agent_of(db, name, at) for name in names]
        # The agent can have another owner and another lineage by now.
        found = [
            self._agent_of(db, name, at)
            for (owner, _), (name, at) in sorted(
                self._broken.bound(db, breach, order["affected"]).items()
            )
            if owner == person and name in names
        ]
        if {agent["agent_id"] for agent in found} != set(names):
            raise conflict(
                "Not everybody whom the order names was bound by these rules, because a "
                "breach has been withdrawn since. A new one has to replace it"
            )
        return found

    def amend(self, db, breach, signed, *, by):
        """Add what an affected party says after the reconciliation. Return whether the
        breach costs the agent more than before.

        It counts as if they had said it then. It can make the breach more expensive,
        and never cheaper. KTP-REPAIR closes nothing to them, and nothing by them.
        """
        name, person = breach["breach_id"], signed["person"]
        anchor, anchored_at, raw, _ = self._find(db, name)
        if anchor is None:
            raise conflict(
                "The Flight Recorder has not confirmed the reconciliation yet. After "
                "that it can be amended"
            )
        facts = read_object(raw.encode())
        number = parties_in(breach).index(person) + 1
        facts["harm"][str(number)] = _word(signed)
        remains = set(facts.get("remains", ()))
        dearer = signed["unrepaired"] and facts["raise"] is None
        if signed["unrepaired"]:
            facts["raise"] = max(facts["raise"] or 0, self._raise_for(breach))
            if number not in remains:
                db.execute(
                    "INSERT INTO harm_raised (breach_id, raised_at) VALUES (?, ?)",
                    # A wrong clock can have dated the repair ahead of this.
                    (name, max(self._now(), anchored_at)),
                )
            remains.add(number)
        else:
            remains.discard(number)
        facts["remains"] = sorted(remains)
        db.execute(
            "UPDATE reconciled SET facts = ? WHERE breach_id = ?",
            (_written(facts), name),
        )
        costs = {}
        if not breach["rule"]:
            cost = self._breaches.cost(db, name)
            costs = {"delta": cost.delta, "ceiling": cost.ceiling}
        self._record(
            db,
            breach,
            **costs,
            event="reconciliation_amended",
            by=by,
            breach_id=name,
            breach_anchor=breach["anchor"],
            amends=anchor,
            party=person,
            residual_harm=signed["residual_harm"],
            unrepaired=signed["unrepaired"],
        )
        return dearer and bool(costs)

    def confirmed(self, db, record_id, record_hash):
        """Hear that a record is in the chain. If it is a reconciliation, its breach is
        closed from now on.

        The record can come into the chain while nobody trusts the clock here. KTP-REPAIR
        wants a test of readiness from after the repair, so all others end, also those
        that somebody has begun.
        """
        query = """SELECT breach_id, agent_id, lineage_id, entered_at
                   FROM reconciled JOIN breaches USING (breach_id)
                   WHERE reconciled.record_id = ?"""
        found = db.execute(query, (record_id,)).fetchone()
        if found is None:
            return
        name, agent, lineage, entered_at = found
        db.execute(
            "UPDATE reconciled SET anchor = ?, anchored_at = ? WHERE breach_id = ?",
            (record_hash, max(self._clock.known(), entered_at), name),
        )
        for each in {agent, *Agents.in_lineage(db, lineage)}:
            self._ended(db, each)

    def correct(self):
        """Bring back to now every time that a wrong clock has put into the future.

        That can happen without time servers, until an operator sets the clock back.
        Library refuses an account in which something has not happened yet.
        """
        if not self._clock.read().healthy:
            return
        now, moments = self._now(), ("breached_at", "entered_at")
        late = "SELECT breach_id FROM {} WHERE max({}, {}) > ?"
        queries = (
            late.format("breaches", *moments),
            late.format("reconciled", "anchored_at", "0"),
            late.format("harm_raised", "raised_at", "0"),
            late.format("reconciled", "json_extract(facts, '$.since')", "0"),
        )
        with self._store.read() as db:
            names = {name for each in queries for (name,) in db.execute(each, (now,))}
            agents, rules = Agents.late(db, now), self._broken.since(db) > now
        if not names and not agents and not rules:
            return
        with self._store.write() as db:
            for table, columns in (
                ("breaches", moments),
                ("reconciled", ("anchored_at",)),
                ("harm_raised", ("raised_at",)),
            ):
                for column in columns:
                    db.execute(
                        f"UPDATE {table} SET {column} = ?1 WHERE {column} > ?1", (now,)
                    )
            db.execute(
                """UPDATE reconciled SET facts = json_set(facts, '$.since', ?1)
                   WHERE json_extract(facts, '$.since') > ?1""",
                (now,),
            )
            Agents.correct(db, now)
            # In the same moment, so that no breach gets under other rules.
            self._broken.correct(db, now)
            content = {"event": "times_corrected", "breaches": sorted(names)}
            content["agents"] = agents
            self._put(db, new_record("system_event", at=now, content=content))

    def forget(self):
        """Remove who took part in old repairs, and what they said.

        KTP-REPAIR: this does not open the breach again. What it costs stays as well.
        """
        if not self._clock.read().healthy or self._calendar.pause() is not None:
            return
        self._calendar.remember()
        query = """SELECT breach_id FROM reconciled
                   WHERE NOT forgotten AND anchored_at < ?"""
        until = (self._now() - self._kept,)
        with self._store.read() as db:
            if db.execute(query, until).fetchone() is None:
                return
        with self._store.write() as db:
            for (name,) in db.execute(query, until).fetchall():
                for change in (
                    "DELETE FROM repairs WHERE breach_id = ?",
                    "DELETE FROM party_keys WHERE breach_id = ?",
                    "UPDATE reconciled SET forgotten = 1 WHERE breach_id = ?",
                ):
                    db.execute(change, (name,))
                db.execute(
                    "UPDATE breaches SET body = ? WHERE breach_id = ?",
                    (_written(_NOBODY), name),
                )
        self._store.untidy = True
