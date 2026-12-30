"""Rules that are broken themselves, because breaches under them recur.

KTP-REPAIR applies to the rules of a zone as it does to its agents. If breaches of one
kind recur, or if the zone enters one of the tiers in which its repairs do not keep up,
who made the rules has committed a breach. The Oracle enters that by itself. It stops no
agent. Its repair is an amendment: other rules, with the repairs that led to them.
"""

import uuid

import rfc8785
from kinetic_trust_library.v3.rule_repair import project_rule_repairs

from ..common.documents import moment, read_object
from ..common.records import new_record, read_time
from ..common.rules import ALGORITHM, digest
from ..repair.statements import UNDECLARED, parties_of
from .agents import Agents
from .breaches import LONGEST_NAMES, MOST_AFFECTED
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
    # The tier in which the zone was seen last, unless that was none of them.
    """CREATE TABLE seen_tier (
        tier TEXT NOT NULL,
        breach_id TEXT REFERENCES breaches (breach_id) ON DELETE CASCADE
    )""",
)

# The pattern that a tier is. Every other pattern has the name of a class of breaches.
TIER = "tier"
_CLASS = "broken-rule"
_NORMAL = "normal"
_TIERS = (_NORMAL, "reserve-gone", "debt-growth", "crisis")


def _written(value):
    return rfc8785.dumps(value).decode()


class BrokenRules:
    """``agent_of`` finds the registration of an agent at a moment, and ``tier`` returns
    the one in which the zone is now, or None if nobody knows."""

    def __init__(self, rules, store, *, put, clock, agent_of, tier):
        self._rules = rules
        self._store = store
        self._put = put
        self._clock = clock
        self._now = clock.milliseconds
        self._agent_of = agent_of
        self._tier = tier
        self._keep_definition(clock.known())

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
        tier = self._tier()
        with self._store.read() as db:
            due = self._recurring(db) or self._is_new(db, tier)
        if not due:
            return
        with self._store.write() as db:
            for pattern, names in self._recurring(db):
                self._enter(db, pattern, names)
            if self._is_new(db, tier):
                self._change_tier(db, tier)

    @staticmethod
    def _open(db, pattern):
        """Return the breach of the rules by a pattern that is not repaired, or None."""
        query = """SELECT breach_id FROM breaches
                   WHERE json_extract(rule, '$.pattern') = ? AND breach_id NOT IN (
                       SELECT breach_id FROM reconciled WHERE anchor IS NOT NULL)"""
        found = db.execute(query, (pattern,)).fetchone()
        return found and found[0]

    def _start(self, at):
        """Return since when breaches count together at a moment."""
        return self._rules.windows(at // 1000)[0][0] * 1000

    @staticmethod
    def since(db):
        """Return the moment from which the rules of now count."""
        query = "SELECT since FROM definitions ORDER BY number DESC LIMIT 1"
        return db.execute(query).fetchone()[0]

    def _breaches(self, db, pattern, *, at, changed=None):
        """Return the name of each breach that belongs to a pattern at a moment.

        One that happened before the last amendment does not, unless the zone went back
        to the rules from before it. With ``changed``, the moment from which other rules
        counted, this leaves out what happened and was entered later.
        """
        rows = db.execute(
            """SELECT breach_id FROM agent_breaches
               WHERE entered_at >= :start AND :pattern IN (entry_class, :tier)
                   AND breached_at >= coalesce((
                       SELECT max(json_extract(facts, '$.since'))
                       FROM reconciled JOIN breaches USING (breach_id)
                       WHERE json_extract(rule, '$.pattern') = :pattern
                           AND json_extract(rule, '$.definition') <> :definition
                           AND reconciled.anchor IS NOT NULL), 0)
                   AND (:changed IS NULL OR breached_at < :changed
                       OR entered_at <= :at)
               ORDER BY number""",
            {
                "start": self._start(at),
                "pattern": pattern,
                "tier": TIER,
                "definition": self._rules.definition,
                "changed": changed,
                "at": at,
            },
        )
        return [name for (name,) in rows]

    def _recurring(self, db):
        """Return each class of which there are too many, with its breaches."""
        now, found = self._now(), []
        for entry_class in self._rules.breach_classes:
            names = self._breaches(db, entry_class, at=now)
            if len(names) >= self._rules.repair["recurrence"] and not self._open(
                db, entry_class
            ):
                found.append((entry_class, names))
        return found

    @staticmethod
    def _seen(db):
        found = db.execute("SELECT tier FROM seen_tier").fetchone()
        return found[0] if found else _NORMAL

    def _is_new(self, db, tier):
        return tier is not None and tier != self._seen(db)

    def _change_tier(self, db, tier):
        """Remember another tier. A higher one breaks the rules, if they are not broken
        by one already."""
        before, name = self._seen(db), self._open(db, TIER)
        if name is None and _TIERS.index(tier) > _TIERS.index(before):
            name = self._enter(db, TIER, self._breaches(db, TIER, at=self._now()), tier)
        db.execute("DELETE FROM seen_tier")
        if tier != _NORMAL:
            db.execute("INSERT INTO seen_tier VALUES (?, ?)", (tier, name))
        content = {"event": "tier_changed", "before": before, "now": tier}
        content["breach_id"] = name
        self._put(db, new_record("system_event", at=self._now(), content=content))

    def _reason(self, pattern, names, tier):
        """Say what in the rules let it happen."""
        repair = self._rules.repair
        if pattern == TIER:
            return (
                f"The zone entered the tier {tier}, with {len(names)} breaches since "
                f"{moment(self._start(self._now()) // 1000)}. The rules declare a "
                f"capacity of {repair['capacity']} repairs in "
                f"{repair['window_seconds']} seconds, and a criticality of "
                f"{repair['criticality']}"
            )
        return (
            f"The rules let {len(names)} breaches of the class {pattern} happen since "
            f"{moment(self._start(self._now()) // 1000)}"
        )

    def _enter(self, db, pattern, names, tier=None):
        """Add a breach of the rules, and return its name."""
        name, now = f"breach-{uuid.uuid4()}", self._now()
        zone, reason = self._rules.zone, self._reason(pattern, names, tier)
        # Who is affected follows when somebody orders the repair.
        details = {"terminator": zone, "affected": [], "parties": {}, "reason": reason}
        rule = {"pattern": pattern, "definition": self._rules.definition}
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
                "breaches": names,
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
        self._put(db, record)
        return name

    def _led_to(self, db, breach):
        """Return the breaches that led to one of the rules, and all others until these
        changed. That moment can be a few seconds early, if the clock was not sure."""
        entered_at, pattern = read_time(breach["entered_at"]), breach["rule"]["pattern"]
        return self._breaches(db, pattern, at=entered_at, changed=self.since(db))

    @staticmethod
    def _repairs_of(db, names):
        """Return when each repair of these breaches was anchored, by its anchor."""
        rows = [
            db.execute(
                "SELECT anchor, anchored_at FROM reconciled WHERE breach_id = ?",
                (name,),
            ).fetchone()
            for name in names
        ]
        return {row[0]: row[1] for row in rows if row and row[0]}

    def amendment(self, db, breach, text):
        """Return what an order says about the change of the rules. ``text`` has the
        words of the operator."""
        before, after = breach["rule"]["definition"], self._rules.definition
        if before == after:
            raise conflict(
                "These are still the same rules. Declare other ones first, because their "
                "change is the repair. Another version alone is none"
            )
        cites = list(self._repairs_of(db, self._led_to(db, breach)))
        if not cites:
            raise conflict(
                "None of the breaches that led to this has been repaired. KTP-REPAIR "
                "wants a change of the rules to name the repairs behind it"
            )
        return {"text": text, "before": before, "after": after, "cites": cites}

    def bind(self, db, breach):
        """Return a breach of the rules with everybody whom these bound until now.

        KTP-REPAIR: those are the lineages, and for each its terminator takes part.
        """
        bound = {
            (agent["metadata"]["owner"], agent["agent_id"])
            for agent in (read_object(raw.encode()) for raw in Agents.raw(db).values())
        }
        for name in self._led_to(db, breach):
            query = "SELECT agent_id, breached_at FROM breaches WHERE breach_id = ?"
            agent = self._agent_of(db, *db.execute(query, (name,)).fetchone())
            bound.add((agent["metadata"]["owner"], agent["agent_id"]))
        parties = {}
        for owner, agent in sorted(bound):
            parties.setdefault(owner, []).append(agent)
        if len(parties) > MOST_AFFECTED or len(rfc8785.dumps(parties)) > LONGEST_NAMES:
            raise conflict(
                f"These rules bind the agents of {len(parties)} people. This version can "
                f"repair rules for at most {MOST_AFFECTED}, if their names are not too "
                "long"
            )
        details = {
            "terminator": breach["terminator"],
            "affected": sorted({agent for _, agent in bound}),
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
        names, pattern = self._led_to(db, breach), rule["pattern"]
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
                        "anchored_at": anchored_at // 1000,
                        "current_anchor_verified": True,
                    }
                    for anchor, anchored_at in self._repairs_of(db, names).items()
                ],
            },
            recurrence_limit=self._rules.repair["recurrence"],
            tier_record_required=pattern == TIER,
            evaluated_at=now,
            algorithm=ALGORITHM,
        )
        return found.records_complete and found.closed_patterns == (pattern,)
