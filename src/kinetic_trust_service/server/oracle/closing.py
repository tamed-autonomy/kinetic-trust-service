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
from .account import AWAY
from .breaches import parties_in
from .costs import DECLARED, project
from .entries import conflict

__all__ = ["CLOSING_TABLES", "Closings"]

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
    ``agent_of`` finds the registration of an agent at a moment."""

    def __init__(self, rules, store, *, put, now, breaches, agent_of, kept_days):
        self._rules = rules
        self._store = store
        self._put = put
        self._now = now
        self._breaches = breaches
        self._agent_of = agent_of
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
                "delta": costs[name].delta,
                "ceiling": costs[name].ceiling,
            }
            for name, anchor, anchored_at in rows
        }

    def _record(self, db, breach, **content):
        """Add a record of this repair, and return its name."""
        record = new_record(
            "reconciliation",
            at=self._now(),
            agent_id=breach["agent_id"],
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
        if found.reason == "REPAIR_ROUTE":
            raise conflict(
                f"{', '.join(silent)} did not take part. That stops no repair if the "
                f"route was followed: {order['route']}. The verifier has to confirm it"
            )
        if not found.record_valid:
            raise conflict(f"Library does not accept this repair: {found.reason}")

    def close(self, db, breach, order, *, acknowledged, harms, signed, by):
        """Put the reconciliation on its way, and return the names of new breaches.

        ``harms`` are the counting statements of affected parties about their harm, by
        person. ``signed`` is that of the verifier.
        """
        name, entry_class = breach["breach_id"], breach["entry_class"]
        silent = [person for person in order["affected"] if person not in harms]
        unrepaired = [person for person, harm in harms.items() if harm["unrepaired"]]
        self._judge(
            order,
            self._breaches.cost(db, name),
            acknowledged=acknowledged,
            silent=silent,
            unrepaired=unrepaired,
            signed=signed,
        )
        people = parties_in(breach)
        facts = {
            "parties": len(people),
            "harm": {
                str(people.index(person) + 1): _word(harms.get(person))
                for person in order["affected"]
            },
            "raise": self._rules.breach_raises[entry_class] if unrepaired else None,
            "route_followed": signed["route_followed"],
        }
        cost = self._breaches.cost(db, name, facts=facts, closed_at=self._now())
        record = self._record(
            db,
            breach,
            event="breach_reconciled",
            by=by,
            breach_id=name,
            breach_anchor=breach["anchor"],
            order_id=order["order_id"],
            lineage_id=breach["lineage_id"],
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
            standing_at_breach=cost.entry["standing_at_breach"],
            delta=cost.delta,
            ceiling=cost.ceiling,
        )
        db.execute(
            """INSERT INTO reconciled (breach_id, record_id, repairer, facts)
               VALUES (?, ?, ?, ?)""",
            (name, record, self._repairer(db, breach), _written(facts)),
        )
        return self._enter_absences(db, breach, order, silent, by=by)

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
        now, moment, entered = self._now(), read_time(breach["breached_at"]), {}
        for person in silent:
            if person == order["seeker"]:
                # They were there, because they acknowledged the breach.
                continue
            for name in agents_of(order["affected"], person):
                # The duty is that of who answered for it at the time of the breach.
                agent = self._agent_of(db, name, moment)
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
                    reason=f"Nobody took part for {name} in the repair of "
                    f"{breach['breach_id']}",
                    by=by,
                )
                db.execute(
                    "INSERT INTO absences VALUES (?, ?)",
                    (entered[lineage], order["order_id"]),
                )
        return list(entered.values())

    def amend(self, db, breach, signed, *, by):
        """Add what an affected party says after the reconciliation.

        It counts as if they had said it then. It can make the breach more expensive,
        and never cheaper. KTP-REPAIR closes nothing to them, and nothing by them.
        """
        name, person = breach["breach_id"], signed["person"]
        anchor, _, raw, _ = self._find(db, name)
        if anchor is None:
            raise conflict(
                "The Flight Recorder has not confirmed the reconciliation yet. After "
                "that it can be amended"
            )
        facts, raised = read_object(raw.encode()), None
        number = str(parties_in(breach).index(person) + 1)
        facts["harm"][number] = _word(signed)
        if signed["unrepaired"]:
            if facts["raise"] is None:
                raised = self._now()
            share = self._rules.breach_raises[breach["entry_class"]]
            facts["raise"] = max(facts["raise"] or 0, share)
        db.execute(
            """UPDATE reconciled SET facts = ?, raised_at = coalesce(raised_at, ?)
               WHERE breach_id = ?""",
            (_written(facts), raised, name),
        )
        cost = self._breaches.cost(db, name)
        self._record(
            db,
            breach,
            event="reconciliation_amended",
            by=by,
            breach_id=name,
            breach_anchor=breach["anchor"],
            amends=anchor,
            party=person,
            residual_harm=signed["residual_harm"],
            unrepaired=signed["unrepaired"],
            delta=cost.delta,
            ceiling=cost.ceiling,
        )
        return raised is not None

    def confirmed(self, db, record_id, record_hash):
        """Hear that a record is in the chain. If it is a reconciliation, its breach is
        closed from now on."""
        db.execute(
            """UPDATE reconciled SET anchor = ?, anchored_at = max(?, (
                   SELECT entered_at FROM breaches
                   WHERE breaches.breach_id = reconciled.breach_id))
               WHERE record_id = ?""",
            (record_hash, self._now(), record_id),
        )

    def forget(self):
        """Remove who took part in old repairs, and what they said.

        KTP-REPAIR: this does not open the breach again. What it costs stays as well.
        """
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
