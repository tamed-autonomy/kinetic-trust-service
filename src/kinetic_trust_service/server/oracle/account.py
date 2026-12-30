"""The zone's own account of its breaches and of their repairs.

KTP-REPAIR asks a zone to weigh what it has to repair against what it has shown that it
can. Library does the bookkeeping, from every breach that there ever was. That takes a
while, so the Oracle keeps the result until something changes.
"""

from collections import Counter
from fractions import Fraction
from typing import NamedTuple

from kinetic_trust_library.v3.ambient_ledger import (
    LedgerBreach,
    LedgerRepair,
    compose_ambient_ledger,
)

from ..common.documents import read_object
from ..common.rules import digest

__all__ = ["ACCOUNT_TABLES", "AWAY", "Account", "counted"]

AWAY = "seeking-without-attendance"
# This package's choice. With fewer breaches, a single one that came from a repair says
# little about the zone, and must not stop it.
_FEWEST = 10


def counted(table):
    """Return the triggers that count every change of a table as one of a breach."""
    return tuple(
        f"CREATE TRIGGER {table}_{act.lower()} AFTER {act} ON {table} "
        "BEGIN UPDATE breach_changes SET number = number + 1; END"
        for act in ("INSERT", "UPDATE", "DELETE")
    )


ACCOUNT_TABLES = (
    # Goes up with every change of a breach or of a repair.
    "CREATE TABLE breach_changes (number INTEGER NOT NULL)",
    "INSERT INTO breach_changes VALUES (0)",
    *counted("breaches"),
    *counted("reconciled"),
    # Every profile for the account, with the second from which it counted.
    """CREATE TABLE ambient_profiles (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        since INTEGER NOT NULL,
        body BLOB NOT NULL
    )""",
)


def _essence(raw):
    """Return what a profile says about breaches, apart from its version."""
    found = read_object(raw)
    for name in ("version", "normalizer"):
        del found[name]
    return found


class _Row(NamedTuple):
    """A breach, and the record of its repair as soon as that is in the chain."""

    anchor: str
    lineage: str
    entry_class: str
    entered_at: int
    rule: str | None
    number: int | None
    record: str | None
    anchored_at: int | None
    repairer: int | None
    facts: str | None
    raised: str | None

    def raised_at(self):
        """Return in which seconds somebody said that harm remains."""
        times = self.raised.split(",") if self.raised else ()
        return tuple(sorted({int(time) // 1000 for time in times}))

    def breach(self):
        repair = self.record and LedgerRepair(
            anchor=self.record,
            repairer=f"repairer-{self.repairer}",
            anchored_at=self.anchored_at // 1000,
            order=self.number,
            current_anchor_verified=True,
            raised=self.raised_at(),
        )
        return LedgerBreach(
            lineage=self.lineage,
            entry_class=self.entry_class,
            entered_at=self.entered_at // 1000,
            repair=repair,
        )


class Account:
    """``known`` gives milliseconds since 1970 that have surely come."""

    def __init__(self, rules, store, *, known):
        self._rules = rules
        self._store = store
        self._composed = None
        self._keep_profile(known() // 1000)

    def _keep_profile(self, now):
        """Remember the rules about repairs, if they are others than the last time.

        An excess counts by the rules of its time. New ones must not clear it.
        """
        raw = self._rules.policy.ambient
        query = """SELECT number, since, body FROM ambient_profiles
                   ORDER BY number DESC LIMIT 1"""
        with self._store.write() as db:
            # Such a time came from a wrong clock, so those rules never counted.
            db.execute("DELETE FROM ambient_profiles WHERE since > ?", (now,))
            last = db.execute(query).fetchone()
            if last is not None and _essence(last[2]) == _essence(raw):
                return
            if last is not None and last[1] == now:
                # The one before did not last a second.
                db.execute("DELETE FROM ambient_profiles WHERE number = ?", (last[0],))
            db.execute(
                "INSERT INTO ambient_profiles (since, body) VALUES (?, ?)", (now, raw)
            )

    @staticmethod
    def _earlier(db):
        """Return the former profiles, each with the second from which the next one
        counted."""
        query = "SELECT since, body FROM ambient_profiles ORDER BY number"
        rows = db.execute(query).fetchall()
        following = [since for since, _ in rows[1:]]
        return tuple(
            (body, since) for (_, body), since in zip(rows, following, strict=False)
        )

    def ledger(self, db, *, now, owners):
        """Return the account in the form of ``Evidence``. ``owners`` are those who
        answer for an agent now."""
        (changes,) = db.execute("SELECT number FROM breach_changes").fetchone()
        start = self._rules.windows(now // 1000)[0][0]
        key = changes, start
        composed = self._composed
        if composed is None or composed[0] != key:
            composed = self._composed = key, self._compose(db, start, now)
        return {
            **composed[1],
            "accountable_roots": len(owners),
            "consequential": True,
        }

    def _compose(self, db, start, now):
        rows = [
            _Row(*row)
            for row in db.execute(
                """SELECT b.anchor, b.lineage_id, b.entry_class, b.entered_at,
                          b.rule, r.number, r.anchor, r.anchored_at, r.repairer,
                          r.facts, (SELECT group_concat(raised_at)
                                    FROM harm_raised AS h
                                    WHERE h.breach_id = r.breach_id)
                   FROM breaches AS b LEFT JOIN reconciled AS r
                       ON r.breach_id = b.breach_id AND r.anchor IS NOT NULL
                   ORDER BY b.number"""
            )
        ]
        head = digest([[row.anchor, row.record, row.facts] for row in rows])
        return {
            "ledger_head": head,
            "window_ledger_head": head,
            "reproduction_at_idle": self._reproduction(rows, start * 1000),
            **compose_ambient_ledger(
                self._rules.policy.ambient,
                tuple(row.breach() for row in rows if row.rule is None),
                evaluated_at=now // 1000,
                earlier_profiles=self._earlier(db),
            ),
        }

    @staticmethod
    def _reproduction(rows, start):
        """Return how many further breaches come from one, in the time that counts.

        KTP-REPAIR says what to measure and gives no formula. This one is ours.
        """
        entered = Counter(row.entry_class for row in rows if row.entered_at >= start)
        raised = sum(
            any(time * 1000 >= start for time in row.raised_at()) for row in rows
        )
        broken = sum(row.rule is not None and row.entered_at >= start for row in rows)
        further = entered[AWAY] + raised + broken
        found = Fraction(further, max(_FEWEST, entered.total(), further))
        if not found:
            return 0
        return {"n": str(found.numerator), "d": str(found.denominator)}
