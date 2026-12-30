"""Rules that are broken themselves, because breaches under them recur.

KTP-REPAIR applies to the rules of a zone as it does to its agents. If breaches of one
kind recur, or if the zone enters one of the tiers in which its repairs do not keep up,
who made the rules has committed a breach. The Oracle enters that by itself, and keeps
which breaches led to it. So each of them belongs to the rules under which it happened,
whatever the zone declares later. The repair of rules is an amendment: other rules, with
the repairs that led to them.
"""

import uuid
from math import inf

import rfc8785
from kinetic_trust_library.v3.rule_repair import project_rule_repairs

from ..common.documents import moment
from ..common.records import new_record, read_time
from ..common.rules import ALGORITHM, digest
from ..repair.statements import UNDECLARED, parties_of
from .agents import Agents
from .breaches import MOST_AFFECTED
from .costs import DECLARED
from .entries import conflict

__all__ = ["RULE_TABLES", "TIER", "BrokenRules"]

RULE_TABLES = (
    # What is broken if these are the rules. All others are breaches of an agent.
    "ALTER TABLE breaches ADD COLUMN rule TEXT",
    "CREATE VIEW agent_breaches AS SELECT * FROM breaches WHERE rule IS NULL",
    # Every definition of the rules, with the moment from which it counted.
    """CREATE TABLE definitions (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        since INTEGER NOT NULL,
        definition TEXT NOT NULL
    )""",
    # The breaches behind each of the rules. ``later`` are those that came when it was
    # entered already.
    """CREATE TABLE led_to (
        breach_id TEXT NOT NULL REFERENCES breaches (breach_id) ON DELETE CASCADE,
        rules_id TEXT NOT NULL REFERENCES breaches (breach_id) ON DELETE CASCADE,
        later INTEGER NOT NULL,
        PRIMARY KEY (breach_id, rules_id)
    ) WITHOUT ROWID""",
    "CREATE INDEX led_to_rules ON led_to (rules_id)",
    # Each tier since the zone left the normal one, with the breach that it is.
    """CREATE TABLE seen_tier (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        tier TEXT NOT NULL,
        breach_id TEXT REFERENCES breaches (breach_id) ON DELETE CASCADE
    )""",
)

# The pattern that a tier is. Every other pattern has the name of a class of breaches.
TIER = "tier"
_CLASS = "broken-rule"
_NORMAL = "normal"
_TIERS = (_NORMAL, "reserve-gone", "debt-growth", "crisis")
# So many breaches or repairs fit into one record. The newest ones say the most.
MOST_NAMED = 1000
# So long can the names in an order be, and its record can still hold them.
LONGEST_NAMES = 2**18
# What was broken, in a query in which ``r`` is a breach of the rules.
_PATTERN = "json_extract(r.rule, '$.pattern')"
_DEFINITION = "json_extract(r.rule, '$.definition')"


def _written(value):
    return rfc8785.dumps(value).decode()


class BrokenRules:
    """``agent_of`` finds the registration of an agent at a moment, and ``tier`` returns
    the one in which the zone is now, or None if nobody knows."""

    def __init__(self, rules, store, *, put, clock, breaches, agent_of, tier):
        self._rules = rules
        self._store = store
        self._put = put
        self._clock = clock
        self._now = clock.milliseconds
        self._agent_of = agent_of
        self._tier = tier
        self._keep_definition(clock.known())
        breaches.added.append(self._came_later)
        breaches.leaving.append(self._check_withdrawal)

    def _keep_definition(self, now):
        """Remember from when on these rules count."""
        definition = self._rules.definition
        with self._store.write() as db:
            # Such a time came from a wrong clock.
            db.execute("DELETE FROM definitions WHERE since > ?", (now,))
            query = "SELECT definition FROM definitions ORDER BY number DESC LIMIT 1"
            if db.execute(query).fetchone() != (definition,):
                db.execute(
                    "INSERT INTO definitions (since, definition) VALUES (?, ?)",
                    (now, definition),
                )

    def look(self):
        """Enter every breach of the rules that is due."""
        if not self._clock.read().healthy:
            return
        tier, now = self._tier(), self._now()
        with self._store.read() as db:
            wrong = self.since(db) > now
            due = self._recurring(db) or self._is_new(db, tier)
        if wrong:
            self._keep_definition(now)
        if not due:
            return
        with self._store.write() as db:
            for pattern, names in self._recurring(db):
                self._enter(db, pattern, names)
            if self._is_new(db, tier):
                self._change_tier(db, tier)

    def _open(self, db, pattern):
        """Return the breach of the rules of now by a pattern that is not repaired, or
        None."""
        query = f"""SELECT breach_id FROM breaches AS r
                    WHERE {_PATTERN} = ? AND {_DEFINITION} = ? AND breach_id NOT IN (
                        SELECT breach_id FROM reconciled WHERE anchor IS NOT NULL)"""
        found = db.execute(query, (pattern, self._rules.definition)).fetchone()
        return found and found[0]

    def _start(self):
        """Return since when breaches count together."""
        return self._rules.windows(self._now() // 1000)[0][0] * 1000

    @staticmethod
    def since(db):
        """Return the moment from which the rules of now count."""
        query = "SELECT since FROM definitions ORDER BY number DESC LIMIT 1"
        return db.execute(query).fetchone()[0]

    def _counting(self, db, entry_class):
        """Return the breaches of a class that count now for the rules of now.

        One that led to a breach of other rules belongs to those. If the zone goes back
        to them, it counts again.
        """
        rows = db.execute(
            f"""SELECT breach_id FROM agent_breaches AS b
                WHERE entered_at >= :start AND entry_class = :pattern
                    AND NOT EXISTS (
                        SELECT 1 FROM led_to JOIN breaches AS r
                            ON r.breach_id = led_to.rules_id
                        WHERE led_to.breach_id = b.breach_id
                            AND {_PATTERN} = :pattern
                            AND {_DEFINITION} <> :definition)
                ORDER BY number""",
            {
                "start": self._start(),
                "pattern": entry_class,
                "definition": self._rules.definition,
            },
        )
        return [name for (name,) in rows]

    def _recurring(self, db):
        """Return each class of which there are too many, with its breaches."""
        found = []
        for entry_class in self._rules.breach_classes:
            names = self._counting(db, entry_class)
            if len(names) >= self._rules.repair["recurrence"] and not self._open(
                db, entry_class
            ):
                found.append((entry_class, names))
        return found

    @staticmethod
    def _seen(db):
        query = "SELECT tier FROM seen_tier ORDER BY number DESC LIMIT 1"
        found = db.execute(query).fetchone()
        return found[0] if found else _NORMAL

    def _is_back(self, db):
        """Whether the zone went back to rules that a tier has broken, and is still not
        in the normal one."""
        query = f"""SELECT 1 FROM seen_tier JOIN breaches AS r USING (breach_id)
                    WHERE {_DEFINITION} = ?"""
        found = db.execute(query, (self._rules.definition,)).fetchone()
        return found is not None and self._open(db, TIER) is None

    def _is_new(self, db, tier):
        if tier is None:
            return False
        return tier != self._seen(db) or tier != _NORMAL and self._is_back(db)

    def _change_tier(self, db, tier):
        """Remember another tier. A higher one breaks the rules, if a tier has not broken
        them already."""
        before, name = self._seen(db), self._open(db, TIER)
        higher = _TIERS.index(tier) > _TIERS.index(before)
        if tier == _NORMAL:
            db.execute("DELETE FROM seen_tier")
        else:
            if name is None and (higher or self._is_back(db)):
                name = self._enter(db, TIER, self._behind_tier(db), tier)
            db.execute(
                "INSERT INTO seen_tier (tier, breach_id) VALUES (?, ?)", (tier, name)
            )
        if tier != before:
            content = {"event": "tier_changed", "before": before, "now": tier}
            content["breach_id"] = name
            self._put(db, new_record("system_event", at=self._now(), content=content))

    def _behind_tier(self, db):
        """Return the breaches behind the tier of now. It does not matter which rules
        there were, because a tier can begin at the end of a window."""
        rows = db.execute(
            """SELECT breach_id FROM agent_breaches
               WHERE entered_at >= ? OR breach_id IN (
                   SELECT breach_id FROM led_to
                   WHERE rules_id IN (SELECT breach_id FROM seen_tier))
               ORDER BY number""",
            (self._start(),),
        )
        return [name for (name,) in rows]

    @staticmethod
    def led_to(db, name):
        """Return the breaches that led to one of the rules, the oldest one first."""
        query = """SELECT breach_id FROM led_to JOIN breaches USING (breach_id)
                   WHERE rules_id = ? ORDER BY number"""
        return [found for (found,) in db.execute(query, (name,))]

    @staticmethod
    def _came_later(db, name):
        """Hear of a new breach of an agent. If the rules of its time are broken already
        in this way, and it is none from after their repair, it belongs to that."""
        db.execute(
            f"""INSERT INTO led_to
                SELECT b.breach_id, r.breach_id, 1
                FROM breaches AS b JOIN breaches AS r
                    ON {_PATTERN} IN (b.entry_class, :tier)
                LEFT JOIN reconciled AS c ON c.breach_id = r.breach_id
                WHERE b.breach_id = :name
                    AND {_DEFINITION} = coalesce(
                        (SELECT definition FROM definitions
                         WHERE since <= b.breached_at ORDER BY number DESC LIMIT 1),
                        (SELECT definition FROM definitions ORDER BY number LIMIT 1))
                    AND (c.breach_id IS NULL
                        OR b.breached_at < json_extract(c.facts, '$.since'))""",
            {"name": name, "tier": TIER},
        )

    def _check_withdrawal(self, db, breach):
        """Refuse to take back a breach of the rules while what led to it stands.

        The Oracle has counted that itself, so only a breach that never was one can make
        it wrong. That a pattern is over, or that a tier has ended, repairs nothing.
        """
        rule = breach["rule"]
        if rule is None:
            return
        query = """SELECT count(*) FROM led_to
                   WHERE rules_id = ? AND (NOT later OR ? <> ?)"""
        values = breach["breach_id"], rule["pattern"], TIER
        if db.execute(query, values).fetchone()[0] >= rule["needed"]:
            raise conflict(
                "The breaches that led to this still stand. Withdraw those of them first "
                "that never happened. If they did, only other rules repair this"
            )

    def _reason(self, pattern, names, tier):
        """Say what in the rules let it happen."""
        repair = self._rules.repair
        if pattern == TIER:
            return (
                f"The zone is in the tier {tier}, after {len(names)} breaches. The rules "
                f"declare a capacity of {repair['capacity']} repairs in "
                f"{repair['window_seconds']} seconds, and a criticality of "
                f"{repair['criticality']}"
            )
        return (
            f"The rules let {len(names)} breaches of the class {pattern} happen since "
            f"{moment(self._start() // 1000)}"
        )

    def _enter(self, db, pattern, names, tier=None):
        """Add a breach of the rules, and return its name."""
        name, now = f"breach-{uuid.uuid4()}", self._now()
        zone, reason = self._rules.zone, self._reason(pattern, names, tier)
        # Who is affected follows when somebody orders the repair.
        details = {"terminator": zone, "affected": [], "parties": {}, "reason": reason}
        rule = {
            "pattern": pattern,
            "definition": self._rules.definition,
            # With fewer it would be none.
            "needed": len(names)
            if pattern == TIER
            else self._rules.repair["recurrence"],
        }
        record = new_record(
            "system_event",
            at=now,
            reason=reason,
            content={
                "event": "rules_broken",
                "breach_id": name,
                "pattern": pattern,
                "terminator": zone,
                "rules_version": self._rules.version,
                "definition": rule["definition"],
                "breaches": names[-MOST_NAMED:],
                "count": len(names),
            },
        )
        db.execute(
            """INSERT INTO breaches (breach_id, anchor, agent_id, lineage_id,
                   entry_class, breached_at, entered_at, standing, body, record_id, rule)
               VALUES (?1, '', ?2, ?2, ?3, ?4, ?4, 0, ?5, ?6, ?7)""",
            (
                *(name, zone, _CLASS, now, _written(details)),
                *(record["record_id"], _written(rule)),
            ),
        )
        db.executemany(
            "INSERT INTO led_to VALUES (?, ?, 0)", [(each, name) for each in names]
        )
        self._put(db, record)
        return name

    @staticmethod
    def _repairs_behind(db, breach):
        """Return the anchors of the repairs that led to a change, the newest ones."""
        rows = db.execute(
            """SELECT anchor FROM reconciled JOIN led_to USING (breach_id)
               WHERE rules_id = ? AND anchor IS NOT NULL
               ORDER BY anchored_at DESC, reconciled.number DESC LIMIT ?""",
            (breach["breach_id"], MOST_NAMED),
        )
        return [anchor for (anchor,) in rows]

    def _is_broken(self, db, pattern):
        """Whether the rules of now are broken by a pattern, seen already or not."""
        return (
            self._open(db, pattern) is not None
            or pattern in dict(self._recurring(db))
            or pattern == TIER
            and self._is_back(db)
        )

    def amendment(self, db, breach, text):
        """Return what an order says about the change of the rules. ``text`` has the
        words of the operator."""
        before, after = breach["rule"]["definition"], self._rules.definition
        if before == after:
            raise conflict(
                "These are still the same rules. Declare other ones first, because their "
                "change is the repair. Another version alone is none"
            )
        if self._is_broken(db, breach["rule"]["pattern"]):
            raise conflict(
                "The rules of now are broken in the same way, so they repair nothing. "
                "Declare other ones"
            )
        cites = self._repairs_behind(db, breach)
        if not cites:
            raise conflict(
                "None of the breaches that led to this has been repaired. KTP-REPAIR "
                "wants a change of the rules to name the repairs behind it"
            )
        return {"text": text, "before": before, "after": after, "cites": cites}

    @staticmethod
    def _periods(db, breach):
        """Return when the rules of a breach counted since they were broken."""
        rows = db.execute("SELECT since, definition FROM definitions ORDER BY number")
        starts, names = zip(*rows, strict=True)
        entered_at = read_time(breach["entered_at"])
        # They did at that moment, even if a clock that was not sure dates the change
        # before it.
        return [(entered_at, entered_at + 1)] + [
            (max(start, entered_at), end)
            for start, end, name in zip(starts, (*starts[1:], inf), names, strict=True)
            if name == breach["rule"]["definition"] and end > entered_at
        ]

    def bound(self, db, breach):
        """Return whom the broken rules bound, by who answered for them then and by the
        lineage. For each this has one agent, and a moment when it was there.

        KTP-REPAIR: those are the lineages. Who came after the change is none of them,
        and who left before it still is one.
        """
        found = {}
        for period in self._periods(db, breach):
            for agent, owner, lineage, at in Agents.during(db, *period):
                found.setdefault((owner, lineage), (agent, at))
        query = "SELECT agent_id, breached_at FROM breaches WHERE breach_id = ?"
        for name in self.led_to(db, breach["breach_id"]):
            agent, at = db.execute(query, (name,)).fetchone()
            then = self._agent_of(db, agent, at)
            key = then["metadata"]["owner"], then["lineage_id"]
            found.setdefault(key, (agent, at))
        return found

    def bind(self, db, breach):
        """Return a breach of the rules with everybody whom these bound until the change.

        KTP-REPAIR: for each lineage its terminator takes part.
        """
        parties = {}
        for (owner, _), (agent, _) in sorted(self.bound(db, breach).items()):
            parties.setdefault(owner, set()).add(agent)
        parties = {owner: sorted(agents) for owner, agents in parties.items()}
        if len(parties) > MOST_AFFECTED:
            raise conflict(
                f"These rules bound the agents of {len(parties)} people. This version "
                f"can repair rules for at most {MOST_AFFECTED}"
            )
        if len(rfc8785.dumps(parties)) > LONGEST_NAMES:
            number = sum(map(len, parties.values()))
            raise conflict(
                f"These rules bound {number} lineages. The names of one agent for each, "
                "and of their owners, are too long for an order in this version"
            )
        details = {
            "terminator": breach["terminator"],
            "affected": sorted({name for names in parties.values() for name in names}),
            "parties": parties,
            "reason": breach["reason"],
        }
        db.execute(
            "UPDATE breaches SET body = ? WHERE breach_id = ?",
            (_written(details), breach["breach_id"]),
        )
        return {**breach, **details}

    def judge(self, db, breach, order, *, acknowledged, silent, signed):
        """Return whether Library accepts this change of the rules as their repair."""
        rule, change, now = breach["rule"], order["amendment"], self._now() // 1000
        if change["after"] != self._rules.definition:
            raise conflict(
                "The rules have changed again since this order. A new one has to say what "
                "changed, and replace it"
            )
        names, pattern = self.led_to(db, breach["breach_id"]), rule["pattern"]
        query = "SELECT anchored_at FROM reconciled WHERE anchor = ?"
        cited = {
            name: db.execute(query, (name,)).fetchone() for name in change["cites"]
        }
        found = project_rule_repairs(
            {
                "tier_pattern_id": pattern if pattern == TIER else None,
                "patterns": [
                    {
                        "pattern_id": pattern,
                        # A declaration has all of its rules in one profile.
                        "kind": "profile",
                        "profile_digest": change["before"],
                        "definition_digest": change["before"],
                        "occurrences": len(names),
                        "previously_triggered": True,
                        "governing_authority": order["seeker"],
                        "affected_parties": list(order["affected"]),
                        "driving_reconciliation_anchors": change["cites"],
                        "record": {
                            "anchor": breach["anchor"],
                            "pattern_id": pattern,
                            "profile_digest": change["before"],
                            "cause": breach["reason"],
                            "anchored_at": read_time(breach["entered_at"]) // 1000,
                            "current_anchor_verified": True,
                        },
                        "amendment": {
                            # It closes nothing before the Flight Recorder has its record.
                            "anchor": digest(signed),
                            "current_anchor_verified": True,
                            "anchored_at": now,
                            "record_anchor": breach["anchor"],
                            "pattern_id": pattern,
                            "profile_digest": change["before"],
                            "previous_definition_digest": change["before"],
                            "amended_definition_digest": change["after"],
                            # They are declared, and the zone has signed that.
                            "ratified": True,
                            "parties": parties_of(order),
                            "acknowledged_by": acknowledged["person"],
                            "residual_harm": UNDECLARED if silent else DECLARED,
                            "verifier": signed["person"],
                            "oracle": self._store.owner,
                            "independent_of": signed["independent_of"],
                            "declined_parties": silent,
                            "open_to": list(order["affected"]),
                            "route_followed": signed["route_followed"],
                            "route_published": bool(self._rules.repair_route),
                            "cites": change["cites"],
                        },
                    }
                ],
                "reconciliation_records": [
                    {
                        "anchor": anchor,
                        "anchored_at": found[0] // 1000,
                        "current_anchor_verified": True,
                    }
                    for anchor, found in cited.items()
                    # The breach can have been withdrawn since the order.
                    if found is not None
                ],
            },
            recurrence_limit=self._rules.repair["recurrence"],
            tier_record_required=pattern == TIER,
            evaluated_at=now,
            algorithm=ALGORITHM,
        )
        return found.records_complete and found.closed_patterns == (pattern,)
