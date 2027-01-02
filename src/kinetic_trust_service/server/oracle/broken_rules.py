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

from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.rule_repair import project_rule_repairs

from ..common.documents import moment
from ..common.entries import conflict
from ..common.records import new_record, read_time
from ..common.rules import ALGORITHM, digest
from ..repair.statements import UNDECLARED, parties_of
from .agents import Agents
from .breaches import LONGEST_NAMES, MOST_AFFECTED
from .costs import DECLARED

__all__ = ["RULE_TABLES", "TIER", "BrokenRules"]

RULE_TABLES = (
    # What is broken if these are the rules. All others are breaches of an agent.
    "ALTER TABLE breaches ADD COLUMN rule TEXT",
    "CREATE VIEW agent_breaches AS SELECT * FROM breaches WHERE rule IS NULL",
    # Every definition of the rules, with the moment from which it counted, and how many
    # breaches of a class break it.
    """CREATE TABLE definitions (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        since INTEGER NOT NULL,
        definition TEXT NOT NULL,
        recurrence INTEGER NOT NULL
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
    # When the Oracle knew the last time in which tier the zone is. Before this version it
    # never did, and the last time that it stored anything comes closest.
    "CREATE TABLE last_look (seen_at INTEGER NOT NULL)",
    """INSERT INTO last_look
       SELECT 1000 * ifnull(max(value), 0) FROM floors WHERE name = 'clock'""",
)

# The pattern that a tier is. Every other pattern has the name of a class of breaches.
TIER = "tier"
_CLASS = "broken-rule"
_NORMAL = "normal"
_TIERS = (_NORMAL, "reserve-gone", "debt-growth", "crisis")
# So many breaches or repairs fit into one record. The newest ones say the most.
MOST_NAMED = 1000
# What was broken, in a query in which ``r`` is a breach of the rules.
_PATTERN = "json_extract(r.rule, '$.pattern')"
_DEFINITION = "json_extract(r.rule, '$.definition')"
# The rules under which something happened, in a query in which ``b`` is a breach.
_THEN = """coalesce(
    (SELECT definition FROM definitions
     WHERE since <= b.breached_at ORDER BY number DESC LIMIT 1),
    (SELECT definition FROM definitions ORDER BY number LIMIT 1))"""


def _written(value):
    return canonical_json(value).decode()


class BrokenRules:
    """``agent_of`` finds the registration of an agent at a moment, and ``tier`` returns
    the one in which the zone is now, or None if nobody knows. Nothing works before
    ``begin``."""

    def __init__(self, rules, store, *, put, clock, breaches, agent_of, tier):
        self._rules = rules
        self._store = store
        self._put = put
        self._clock = clock
        self._now = clock.milliseconds
        self._agent_of = agent_of
        self._tier = tier
        breaches.added.append(self._came_later)
        breaches.leaving.append(self._check_withdrawal)

    def begin(self, db, now):
        """Remember from when on these rules count."""
        definition = self._rules.definition
        query = "SELECT definition FROM definitions ORDER BY number DESC LIMIT 1"
        if db.execute(query).fetchone() != (definition,):
            db.execute(
                """INSERT INTO definitions (since, definition, recurrence)
                   VALUES (?, ?, ?)""",
                (now, definition, self._rules.repair["recurrence"]),
            )

    def look(self):
        """Enter every breach of the rules that is due."""
        if not self._clock.read().healthy:
            return
        tier = self._tier()
        with self._store.read() as db:
            due = self._recurring(db) or self._is_new(db, tier)
            # Only the window in which that was matters, so one write for each is enough.
            is_late = self._start(self._seen_at(db)) != self._start()
        if due:
            self._enter_due(tier)
        if tier is not None and is_late:
            with self._store.write() as db:
                db.execute("UPDATE last_look SET seen_at = ?", (self._now(),))

    def _enter_due(self, tier):
        with self._store.write() as db:
            for definition, pattern, names in self._recurring(db):
                self._enter(db, definition, pattern, names)
            if self._is_new(db, tier):
                self._change_tier(db, tier)

    @staticmethod
    def _open(db, definition, pattern):
        """Return the breach of some rules by a pattern that is not repaired, or None."""
        query = f"""SELECT breach_id FROM breaches AS r
                    WHERE {_PATTERN} = ? AND {_DEFINITION} = ? AND breach_id NOT IN (
                        SELECT breach_id FROM reconciled WHERE anchor IS NOT NULL)"""
        found = db.execute(query, (pattern, definition)).fetchone()
        return found and found[0]

    def _start(self, now=None):
        """Return since when breaches count together, now or at another moment."""
        now = self._now() if now is None else now
        return self._rules.windows(now // 1000)[0][0] * 1000

    @staticmethod
    def _enough(db, definition):
        """Return how many breaches of a class break some rules, as those declared it."""
        query = "SELECT recurrence FROM definitions WHERE definition = ? LIMIT 1"
        return db.execute(query, (definition,)).fetchone()[0]

    @staticmethod
    def since(db):
        """Return the moment from which the rules of now count."""
        query = "SELECT since FROM definitions ORDER BY number DESC LIMIT 1"
        return db.execute(query).fetchone()[0]

    def _counting(self, db, entry_class):
        """Return the breaches of a class that count now, by the rules under which they
        happened.

        One that led to a breach of the rules already belongs to that. It counts again
        only if the zone goes back to these rules.
        """
        rows = db.execute(
            f"""SELECT breach_id, {_THEN}, (
                    SELECT {_DEFINITION} FROM led_to JOIN breaches AS r
                        ON r.breach_id = led_to.rules_id
                    WHERE led_to.breach_id = b.breach_id AND {_PATTERN} = :pattern)
                FROM agent_breaches AS b
                WHERE entered_at >= :start AND entry_class = :pattern
                ORDER BY number""",
            {"start": self._start(), "pattern": entry_class},
        )
        found = {}
        for name, then, broken in rows:
            if broken in (None, self._rules.definition):
                found.setdefault(then, []).append(name)
        return found

    def _recurring(self, db):
        """Return which rules let too many breaches of a class happen, and which."""
        return [
            (definition, entry_class, names)
            for entry_class in self._rules.breach_classes
            for definition, names in self._counting(db, entry_class).items()
            if len(names) >= self._enough(db, definition)
            and not self._open(db, definition, entry_class)
        ]

    @staticmethod
    def _seen(db):
        query = "SELECT tier FROM seen_tier ORDER BY number DESC LIMIT 1"
        found = db.execute(query).fetchone()
        return found[0] if found else _NORMAL

    def _is_back(self, db):
        """Whether the zone went back to rules that a tier has broken, and has not been
        in the normal one since."""
        query = f"""SELECT 1 FROM seen_tier JOIN breaches AS r USING (breach_id)
                    WHERE {_DEFINITION} = ?"""
        definition = self._rules.definition
        found = db.execute(query, (definition,)).fetchone()
        return found is not None and self._open(db, definition, TIER) is None

    def _is_new(self, db, tier):
        if tier is None:
            return False
        return tier != self._seen(db) or self._is_back(db)

    @staticmethod
    def _seen_at(db):
        return db.execute("SELECT seen_at FROM last_look").fetchone()[0]

    def _change_tier(self, db, tier):
        """Remember another tier. A higher one breaks the rules, if a tier has not broken
        them already."""
        before, definition = self._seen(db), self._rules.definition
        name = self._open(db, definition, TIER)
        higher = _TIERS.index(tier) > _TIERS.index(before)
        if tier == _NORMAL:
            db.execute("DELETE FROM seen_tier")
        else:
            if name is None and (higher or self._is_back(db)):
                names = self._behind_tier(db)
                name = self._enter(db, definition, TIER, names, tier)
            db.execute(
                "INSERT INTO seen_tier (tier, breach_id) VALUES (?, ?)", (tier, name)
            )
        if tier != before:
            content = {"event": "tier_changed", "before": before, "now": tier}
            content["breach_id"] = name
            self._put(db, new_record("system_event", at=self._now(), content=content))

    def _behind_tier(self, db):
        """Return the breaches behind the tier of now. It does not matter which rules
        there were, because a tier can begin at the end of a window. If nobody saw the
        tier for a long time, older breaches can be behind it as well."""
        query = """SELECT breach_id FROM agent_breaches
                   WHERE entered_at >= ? OR breach_id IN (
                       SELECT breach_id FROM led_to
                       WHERE rules_id IN (SELECT breach_id FROM seen_tier))
                   ORDER BY number"""
        start = self._start(min(self._seen_at(db), self._now()))
        return [name for (name,) in db.execute(query, (start,))]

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
                    AND {_DEFINITION} = {_THEN}
                    AND (c.breach_id IS NULL
                        OR b.breached_at < json_extract(c.facts, '$.since'))""",
            {"name": name, "tier": TIER},
        )

    def _check_withdrawal(self, db, breach):
        """Refuse to take back a breach of the rules while what led to it stands.

        The Oracle has counted that itself, so only breaches that never were any can make
        it wrong. That a pattern is over, or that a tier has ended, repairs nothing.
        """
        rule = breach["rule"]
        if rule is None:
            return
        # What came later belongs to a pattern as well, and to a tier until that ends.
        later = rule["pattern"] != TIER or self._seen(db) != _NORMAL
        query = "SELECT count(*) FROM led_to WHERE rules_id = ? AND (NOT later OR ?)"
        (left,) = db.execute(query, (breach["breach_id"], later)).fetchone()
        if left >= rule["needed"]:
            raise conflict(
                "The breaches that led to this still stand. Withdraw those of them first "
                "that never happened. If they did, only other rules repair this"
            )

    def _reason(self, definition, pattern, names, tier):
        """Say what in the rules let it happen."""
        repair = self._rules.repair
        if pattern == TIER:
            return (
                f"The zone is in the tier {tier}, after {len(names)} breaches. The rules "
                f"declare a capacity of {repair['capacity']} repairs in "
                f"{repair['window_seconds']} seconds, and a criticality of "
                f"{repair['criticality']}"
            )
        rules = "The" if definition == self._rules.definition else "Earlier"
        return (
            f"{rules} rules let {len(names)} breaches of the class {pattern} happen since "
            f"{moment(self._start() // 1000)}"
        )

    def _enter(self, db, definition, pattern, names, tier=None):
        """Add a breach of some rules, and return its name."""
        name, now, zone = f"breach-{uuid.uuid4()}", self._now(), self._rules.zone
        reason = self._reason(definition, pattern, names, tier)
        these = definition == self._rules.definition
        # Who is affected follows when somebody orders the repair.
        details = {"terminator": zone, "affected": [], "parties": {}, "reason": reason}
        rule = {
            "pattern": pattern,
            "definition": definition,
            # With fewer it would be none. Nobody can say that of one behind a tier.
            "needed": 1 if pattern == TIER else self._enough(db, definition),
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
                "rules_version": self._rules.version if these else None,
                "definition": definition,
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
        definition = self._rules.definition
        return (
            self._open(db, definition, pattern) is not None
            or (definition, pattern) in [each[:2] for each in self._recurring(db)]
            or pattern == TIER
            and self._is_back(db)
        )

    def _check_change(self, db, pattern):
        if self._is_broken(db, pattern):
            raise conflict(
                "The rules of now are broken in the same way, so they repair nothing. "
                "Declare other ones"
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
        self._check_change(db, breach["rule"]["pattern"])
        cites = self._repairs_behind(db, breach)
        if not cites:
            raise conflict(
                "None of the breaches that led to this has been repaired. KTP-REPAIR "
                "wants a change of the rules to name the repairs behind it"
            )
        return {"text": text, "before": before, "after": after, "cites": cites}

    @staticmethod
    def _broken_at(db, breach):
        """Return when rules were broken: with the last breach that it took, or when the
        zone got into a tier. The Oracle can have heard of that much later.

        After a repair the same breaches count again with the return to these rules.
        """
        rule, name = breach["rule"], breach["breach_id"]
        if rule["pattern"] == TIER:
            return read_time(breach["entered_at"])
        query = """SELECT breached_at FROM led_to JOIN breaches USING (breach_id)
                   WHERE rules_id = ? ORDER BY breached_at LIMIT 1 OFFSET ?"""
        found = db.execute(query, (name, rule["needed"] - 1)).fetchone()
        if found is None:
            raise conflict(
                "Fewer breaches that led to this are left than it takes, so these rules "
                "were never broken. Withdraw this breach"
            )
        query = f"""SELECT min(since) FROM definitions
                    WHERE definition = :definition AND since >= (
                        SELECT max(json_extract(facts, '$.since'))
                        FROM reconciled JOIN breaches AS r USING (breach_id)
                        WHERE breach_id <> :name AND {_PATTERN} = :pattern
                            AND {_DEFINITION} = :definition)"""
        (again,) = db.execute(query, {**rule, "name": name}).fetchone()
        return max(found[0], again or 0)

    def _periods(self, db, breach):
        """Return when the rules of a breach counted since they were broken."""
        rows = db.execute("SELECT since, definition FROM definitions ORDER BY number")
        starts, names = zip(*rows, strict=True)
        broken_at = self._broken_at(db, breach)
        # They did at that moment, even if a clock that was not sure dates the change
        # before it.
        return [(broken_at, broken_at + 1)] + [
            (max(start, broken_at), end)
            for start, end, name in zip(starts, (*starts[1:], inf), names, strict=True)
            if name == breach["rule"]["definition"]
        ]

    def _all_bound(self, db, breach):
        """Return the name, the owner and the lineage of each agent that the rules bound,
        and a moment when it was there."""
        found = [
            agent
            for period in self._periods(db, breach)
            for agent in Agents.during(db, *period)
        ]
        # An absence belongs to a lineage and an owner that the agent had before it. Who
        # that owner was can be forgotten.
        query = """SELECT agent_id, breached_at, lineage_id,
                       json_extract(body, '$.terminator')
                   FROM led_to JOIN breaches USING (breach_id)
                   WHERE rules_id = ? ORDER BY number"""
        for agent, at, lineage, owner in db.execute(query, (breach["breach_id"],)):
            if owner is None:
                then = self._agent_of(db, agent, at, lineage=lineage)
                owner = then["metadata"]["owner"]
            found.append((agent, owner, lineage, at))
        return found

    def bound(self, db, breach, order=None):
        """Return whom the broken rules bound, by who answered for them then and by the
        lineage. For each this has one agent, and a moment when it was there. If an
        ``order`` has named one already, it is that.

        KTP-REPAIR: those are the lineages. Who came after the change is none of them,
        and who left before it still is one.
        """
        agents, found = self._all_bound(db, breach), {}
        if order is not None:
            asked = order["affected"]
            agents.sort(key=lambda each: each[0] not in asked.get(each[1], ()))
        for agent, owner, lineage, at in agents:
            found.setdefault((owner, lineage), (agent, at))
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
        if len(canonical_json(parties)) > LONGEST_NAMES:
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
        self._check_change(db, pattern)
        bound = self.bound(db, breach, order)
        if any(
            agent not in order["affected"].get(owner, ())
            for (owner, _), (agent, _) in bound.items()
        ):
            raise conflict(
                "The broken rules have bound more agents since this order. A new one has "
                "to replace it"
            )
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
            recurrence_limit=rule["needed"],
            tier_record_required=pattern == TIER,
            evaluated_at=now,
            algorithm=ALGORITHM,
        )
        return found.records_complete and found.closed_patterns == (pattern,)
