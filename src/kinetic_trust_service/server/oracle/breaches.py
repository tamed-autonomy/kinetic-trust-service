"""The breaches in the zone, and what follows from them for its agents.

An operator enters each one. Nobody can reconcile a breach with these programs yet, so
one stays open until the operator withdraws it as a mistake. KTP-REPAIR attaches it to
the lineage, so that no other name and no new registration sheds it.
"""

import uuid
from collections import Counter

import rfc8785
from kinetic_trust_library import wire_number
from kinetic_trust_library.v3.api import wire_bound
from kinetic_trust_library.v3.repair import project_breach_ceiling

from ..common.documents import read_object
from ..common.forms import WORDS, check_object, check_text
from ..common.records import new_record, write_time
from ..common.rules import digest
from .entries import bad, check_moment, checked, unknown, unknown_agent

__all__ = ["BREACH_TABLES", "Breaches", "wire_standing"]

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

_AWAY = "seeking-without-attendance"


def wire_standing(standing):
    """Return a standing as a record can carry it, and never a higher one."""
    return wire_number(wire_bound(standing, up=False))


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
        for party in affected:
            check_text(party, WORDS, "affected")
        if len(set(affected)) != len(affected):
            raise bad("affected: somebody is listed twice")
        check_text(body["reason"], WORDS, "reason")

    def enter(self, body, *, by):
        """Add a breach, and return its name. From now on it bars its lineage."""
        with checked():
            self._check(body)
        breached_at = check_moment(body["breached_at"], "breached_at")
        agent, entry_class = body["agent_id"], body["entry_class"]
        name = f"breach-{uuid.uuid4()}"
        with self._store.write() as db:
            found = self._agent_of(db, agent, breached_at)
            if found is None:
                raise unknown_agent()
            standing, now = wire_standing(self._standing_of(found)), self._now()
            if breached_at > now:
                raise bad("breached_at: this is in the future")
            terminator, lineage = found["metadata"]["owner"], found["lineage_id"]
            rows = [
                *self._rows(db, agent, lineage),
                # Library sees it after those of the same moment.
                (breached_at, float("inf"), entry_class, standing),
            ]
            ((at_breach, _),) = (
                costs
                for (_, number, *_), costs in self._costs(rows)
                if number == float("inf")
            )
            record = new_record(
                "system_event",
                at=now,
                agent_id=agent,
                reason=body["reason"],
                content={
                    "event": "breach_entered",
                    "by": by,
                    "breach_id": name,
                    "entry_class": entry_class,
                    "breached_at": write_time(breached_at),
                    "lineage_id": lineage,
                    "standing_at_breach": at_breach,
                    "terminator": terminator,
                    "affected": body["affected"],
                },
            )
            details = {
                "terminator": terminator,
                "affected": body["affected"],
                "reason": body["reason"],
            }
            db.execute(
                """INSERT INTO breaches (breach_id, anchor, agent_id, lineage_id,
                       entry_class, breached_at, entered_at, standing, body)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    *(name, digest(record), agent, lineage),
                    *(entry_class, breached_at, now, standing),
                    rfc8785.dumps(details).decode(),
                ),
            )
            self._put(db, record)
        return name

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
            rows = db.execute(
                """SELECT breach_id, agent_id, lineage_id, entry_class, breached_at,
                          entered_at, body
                   FROM breaches ORDER BY number"""
            ).fetchall()
        found = []
        for name, agent, lineage, entry_class, breached_at, entered_at, raw in rows:
            details = read_object(raw.encode())
            found.append(
                {
                    "breach_id": name,
                    "agent_id": agent,
                    "lineage_id": lineage,
                    "entry_class": entry_class,
                    "breached_at": write_time(breached_at),
                    "entered_at": write_time(entered_at),
                    "affected": details["affected"],
                    "reason": details["reason"],
                }
            )
        return found

    @staticmethod
    def _rows(db, agent, lineage):
        """Return the breaches of an agent and of every other one of its lineage."""
        return db.execute(
            """SELECT breached_at, number, entry_class, standing, anchor, body
               FROM breaches WHERE agent_id = ? OR lineage_id = ?""",
            (agent, lineage),
        ).fetchall()

    def _costs(self, rows):
        """Yield each breach with the standing then, and the largest reduction before.

        The order of the acts decides, and not the order in which they were entered.
        """
        before, ceiling = 0, None
        for row in sorted(rows, key=lambda row: row[:2]):
            standing, delta = row[3], self._rules.breach_deltas[row[2]]
            if ceiling is not None:
                standing = min(standing, ceiling)
            yield row, (standing, before)
            ceiling = wire_standing(
                project_breach_ceiling(
                    standing,
                    declared_delta=delta,
                    previous_delta=before,
                    hard_entry=True,
                )
            )
            before = max(before, delta)

    def known(self, db, agent, lineage):
        """Return the breaches that bar this agent, in the form of ``Evidence``."""
        found = []
        for row, (standing, before) in self._costs(self._rows(db, agent, lineage)):
            breached_at, _, entry_class, _, anchor, raw = row
            details = read_object(raw.encode())
            parties = dict.fromkeys((details["terminator"], *details["affected"]))
            found.append(
                {
                    "breach_anchor": anchor,
                    "entry_class": entry_class,
                    "standing_at_breach": standing,
                    "previous_delta": before,
                    "breached_at": breached_at // 1000,
                    "breaching_terminator": details["terminator"],
                    "required_parties": list(parties),
                    # Nobody can bring a reconciliation to these programs yet.
                    "record_facts": None,
                }
            )
        return found

    def ledger(self, db, *, now, owners):
        """Return the zone's own account, in the form of ``Evidence``.

        KTP-REPAIR counts a breach in the window in which it enters the audit chain.
        What was open before the last whole window is stock, and the rest has arrived.
        """
        rows = db.execute(
            """SELECT anchor, lineage_id, entry_class, entered_at
               FROM breaches ORDER BY number"""
        ).fetchall()
        classes = self._rules.breach_classes
        none = dict.fromkeys(classes, 0)
        windows = self._rules.windows(now // 1000)
        last = windows[-1][0] * 1000
        stock = Counter(row[2] for row in rows if row[3] < last)
        arrivals = {}
        for _, lineage, entry_class, entered_at in rows:
            if entered_at >= last:
                arrivals.setdefault(lineage, Counter())[entry_class] += 1
        counted = []
        for start, end in windows:
            open_then = {row[2] for row in rows if row[3] < end * 1000}
            counted.append(
                {
                    "starts_at": start,
                    "ends_at": end,
                    "backlog_positive": bool(open_then),
                    "backlog_by_class": {name: name in open_then for name in classes},
                    "records": [],
                }
            )
        head = digest([row[0] for row in rows])
        away = sum(row[2] == _AWAY for row in rows)
        return {
            "ledger_head": head,
            "window_ledger_head": head,
            "accountable_roots": len(owners),
            "consequential": True,
            # KTP-REPAIR has no measure for how many breaches come from others. This
            # one is ours: the share of those that came from seeking repair.
            "reproduction_at_idle": (
                {"n": str(away), "d": str(len(rows))} if rows else 0
            ),
            "prior_hard_times": [],
            "capacity_windows": counted,
            "current": {
                "prior_stock": stock.total(),
                "prior_stock_by_class": {**none, **stock},
                "arrivals": [
                    {"lineage": lineage, "counts": dict(counts)}
                    for lineage, counts in sorted(arrivals.items())
                ],
                # With open breaches and no reconciliation the zone has shown no
                # capacity. Then there is no breach index, and no excess to carry.
                "prior_banked_excess": 0,
                "prior_bank_by_class": none,
                "retired_excess": 0,
                "retired_excess_by_class": none,
            },
        }
