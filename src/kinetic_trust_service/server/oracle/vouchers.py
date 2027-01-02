"""Who stands behind the agents, and what those people said later.

The operator enters the files that people outside the zone have signed. A withdrawal for
a cause is a breach of the agent as well, until the judge says that there was none.
"""

from dataclasses import dataclass
from types import SimpleNamespace

from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.attestations import (
    DRAFT,
    FALSE,
    FINDING,
    FOR_CAUSE,
    LONGEST,
    WITHOUT_CAUSE,
    check_attestation,
)
from ..common.documents import moment, read_object
from ..common.entries import bad, checked, conflict, unknown, unknown_agent
from ..common.people import alike
from ..common.records import new_record, write_time
from ..common.rules import digest
from ..common.sources import Roots, no_credit_reason
from ..vouch.case import make_case, open_claim

__all__ = ["VOUCHER_TABLES", "Vouchers"]

VOUCHER_TABLES = (
    # ``over`` says why it does not count since ``over_at``, if that is not because of its
    # time or of what somebody said about it.
    """CREATE TABLE attestations (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        attestation_id TEXT NOT NULL UNIQUE,
        agent_id TEXT NOT NULL,
        person TEXT NOT NULL,
        start_time INTEGER NOT NULL,
        end_time INTEGER NOT NULL,
        entered_at INTEGER NOT NULL,
        body TEXT NOT NULL,
        over TEXT,
        over_at INTEGER
    )""",
    "CREATE INDEX attestation_agents ON attestations (agent_id)",
    # ``answers`` is what a finding is about. ``unresolved`` says that there is a record
    # of a cause that nobody has judged.
    """CREATE TABLE attestation_statements (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        attestation_id TEXT NOT NULL REFERENCES attestations (attestation_id),
        kind TEXT NOT NULL,
        digest TEXT NOT NULL,
        answers TEXT,
        body TEXT NOT NULL,
        entered_at INTEGER NOT NULL,
        breach_id TEXT,
        unresolved INTEGER NOT NULL DEFAULT 0
    )""",
    "CREATE INDEX attestation_said ON attestation_statements (attestation_id)",
)

_REPLACED, _CHANGED = "replaced", "agent_changed"
# Something was said about an earlier one of the same person, after this one was signed.
_OVERTAKEN = "overtaken"
# KTP-REPAIR has this class for every zone.
_CLASS = "withdrawal-for-cause"
# How long before the end of an attestation the status says so.
_SOON = 14 * 86_400
_ROW = "attestation_id, agent_id, person, start_time, end_time, body, over"
# Whatever happens to these, they never give credit again, and what was said about them
# stays visible until the end.
_JUDGED = FOR_CAUSE, FINDING
_COUNTS = f"""(over IS NULL OR attestation_id IN (
    SELECT attestation_id FROM attestation_statements WHERE kind IN {_JUDGED}))"""
_CREDIT = ("current", "non_renewable")


@dataclass(frozen=True)
class Voucher:
    """One attestation, with every statement about it."""

    name: str
    agent: str
    person: str
    start: int
    end: int
    over: str | None
    # In the form of ``Evidence``.
    root: dict

    @property
    def said(self):
        return self.root["statements"]

    @property
    def judge(self):
        """Who can judge this one. The rules can name somebody else by now."""
        return self.root["attestation"]["adjudicator"]

    def says(self, *kinds):
        """Tell whether there is a statement of one of these kinds."""
        return any(signed["kind"] in kinds for signed in self.said)

    def judged_after(self, second):
        """Tell whether a statement ends its credit and has a later date than this.

        The clock was ahead when this zone took it. For KTP it does not count yet, but
        it gives no credit back.
        """
        return any(s["kind"] in _JUDGED and s["signed_at"] > second for s in self.said)


def _written(value):
    return canonical_json(value).decode()


def _described(agent):
    """Return what somebody stands behind: who the agent is, and for what."""
    return {
        "agent_id": agent["agent_id"],
        "lineage_id": agent["lineage_id"],
        **agent["metadata"],
    }


class Vouchers:
    """``put`` stores a record with a change. After ``kept_days`` nobody needs to know
    any more who stood behind an agent."""

    def __init__(
        self, rules, store, *, put, clock, agents, breaches, calendar, kept_days
    ):
        self._rules = rules
        self._store = store
        self._put = put
        self._clock = clock
        self._agents = agents
        self._breaches = breaches
        self._attestations = rules.attestations
        self._calendar = calendar
        self._kept = kept_days * 86_400
        agents.changed.append(self._agent_changed)
        breaches.withdrawing.append(self._check_withdrawal)

    def _second(self):
        return self._clock.milliseconds() // 1000

    def _record(self, db, agent, **content):
        """KTP-AUDIT has a type of record that is called "attestation". It is about a
        transaction that went well."""
        at = self._clock.milliseconds()
        self._put(
            db, new_record("system_event", at=at, agent_id=agent, content=content)
        )

    @staticmethod
    def _read(db, which, *values, until=None):
        """Return attestations, with the statements that were there ``until`` then."""
        rows = db.execute(f"SELECT {_ROW} FROM attestations {which}", values).fetchall()
        query = """SELECT body FROM attestation_statements
                   WHERE attestation_id = ? AND entered_at <= ifnull(?, entered_at)
                   ORDER BY number"""
        found = []
        for name, *plain, body, over in rows:
            statements = db.execute(query, (name, until))
            said = [read_object(raw.encode()) for (raw,) in statements]
            root = {"attestation": read_object(body.encode()), "statements": said}
            found.append(Voucher(name, *plain, over, root))
        return found

    def _find(self, db, name):
        which = "WHERE attestation_id = ?"
        found = self._read(db, which, name) if type(name) is str else None
        if not found:
            raise unknown("attestation")
        return found[0]

    def known(self, db, agent):
        """Return who stands behind an agent now, in the form of ``Evidence``.

        If nobody does any more, this is the one that ended last. It says why.
        """
        now = self._second()
        found = self._read(
            db,
            f"WHERE agent_id = ? AND {_COUNTS} AND end_time > ? ORDER BY number",
            *(agent, now),
        ) or self._read(
            db,
            f"""WHERE agent_id = ? AND {_COUNTS}
                ORDER BY end_time DESC, number DESC LIMIT 1""",
            agent,
        )
        return [voucher.root for voucher in found if not voucher.judged_after(now)]

    def known_then(self, db, agent, at):
        """Return who stood behind an agent at a moment, for all that this zone knew."""
        found = self._read(
            db,
            """WHERE agent_id = ? AND entered_at <= ? AND end_time > ?
                   AND (over_at IS NULL OR over_at > ?) ORDER BY number""",
            *(agent, at, at // 1000, at),
            until=at,
        )
        then = at // 1000
        return [voucher.root for voucher in found if not voucher.judged_after(then)]

    def _state(self, voucher):
        """Return in a word of KTP what Library makes of an attestation by itself."""
        # From the third generation on, which every agent here has, its name says it.
        generation = int(voucher.agent.split(":")[2].removesuffix("gen"))
        known = SimpleNamespace(roots=[voucher.root], agent={"generation": generation})
        selection = Roots.of(self._rules.policy, voucher.agent, known).select(
            evaluated_at=self._second()
        )
        if selection.selected is None:
            return no_credit_reason(selection)
        return read_object(selection.selected.projection_bytes)["status"]

    def _outcome(self, voucher):
        """Return what became of one that somebody has judged or withdrawn for a cause.

        This follows from what was said, and not from the keys and the judge that the
        declaration has now.
        """
        findings = {s["finding"] for s in voucher.said if s["kind"] == FINDING}
        if FALSE in findings:
            return FALSE
        if open_claim(voucher.said) is None:
            return f"for_cause_{findings.pop()}"
        if voucher.end <= self._second():
            return "unresolved_lapse"
        return "for_cause_pending"

    def draft(self, agent):
        """Return what somebody needs to stand behind an agent."""
        with self._store.read() as db:
            found = self._agents.find(db, agent) if type(agent) is str else None
        if found is None:
            raise unknown_agent()
        root = self._rules.external_root
        return {
            "draft_version": DRAFT,
            "zone_id": self._rules.zone,
            "agent": _described(found),
            "adjudicator": root["adjudicator"],
            "hop_bound": root["hop_bound"],
        }

    def _check_now(self, signed, *, at, where):
        """Refuse what was signed later than now, or with a key that has ended."""
        if at > self._second():
            raise bad(
                f"{where}: this is in the future. The clock of the computer that signed "
                "it is ahead"
            )
        if not self._attestations.counts(signed, at=self._second()):
            raise bad("signature: this key does not count any more")

    def _check_agent(self, db, signed, registered):
        for name, value in _described(registered).items():
            if signed["agent"][name] != value:
                raise bad(f"agent.{name}: here this is {value!r}")
        since, was_other = self._agents.same_since(
            db, registered["agent_id"], _described
        )
        # A signature has whole seconds, and nobody knows what came first in one. That
        # matters only if the agent was something else before.
        since = -(-since // 1000) if was_other else since // 1000
        if signed["start_time"] < since:
            raise bad(
                "start_time: the agent was removed or has changed since this was "
                "signed. They have to sign another one"
            )

    def enter(self, signed, *, by):
        """Take an attestation, if Library gives the agent credit for it."""
        with checked():
            check_attestation(signed)
        agent, person = signed["agent"]["agent_id"], signed["person"]
        name = signed["attestation_id"]
        start, end = signed["start_time"], signed["end_time"]
        with self._store.write() as db:
            registered = self._agents.find(db, agent)
            if registered is None:
                raise unknown_agent()
            with checked():
                self._attestations.check(agent, signed, ())
            self._check_now(signed, at=start, where="start_time")
            if end <= self._second():
                raise bad("end_time: this attestation has ended")
            self._check_agent(db, signed, registered)
            new = Voucher(
                *(name, agent, person, start, end, None),
                {"attestation": signed, "statements": []},
            )
            state = self._state(new)
            if state != "current":
                raise bad(f"KTP gives no credit for this: {state}")
            query = "SELECT 1 FROM attestations WHERE attestation_id = ?"
            if db.execute(query, (name,)).fetchone():
                raise conflict("There is an attestation with this name already")
            replaced = self._replace(db, new)
            db.execute(
                """INSERT INTO attestations (attestation_id, agent_id, person,
                       start_time, end_time, entered_at, body)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    *(name, agent, person, start, end),
                    *(self._clock.milliseconds(), _written(signed)),
                ),
            )
            self._agents.tell(db, agent)
            self._record(
                db,
                agent,
                event="attestation_entered",
                by=by,
                attestation=signed,
                attestation_digest=digest(signed),
                replaces=replaced,
            )

    def _replace(self, db, new):
        """Let a new one take the place of the last one of its person, and return its
        name. KTP-CORE 5.1 allows several only of different people."""
        which = "WHERE agent_id = ? AND person = ? ORDER BY number"
        others = self._read(db, which, new.agent, new.person)
        for old in others:
            self._check_renewal(old, new)
        now = self._second()
        for old in others:
            if old.over is None and old.end > now:
                self._end(db, old.name, _REPLACED)
                return old.name
        return None

    def _check_renewal(self, old, new):
        """Refuse a new one that the same person could not give after the old one.

        This follows from what they and the judge have said, and not from the keys that
        the declaration has now.
        """
        # What is signed before the end does not count after it either. Otherwise somebody
        # could keep it until then.
        if old.end > new.start:
            if old.says(WITHOUT_CAUSE):
                raise conflict(
                    f"{new.person} has withdrawn {old.name}, so it cannot be renewed. "
                    f"They can sign another one after {moment(old.end)}"
                )
            if open_claim(old.said) is not None:
                raise conflict(
                    f"{new.person} has withdrawn {old.name} for a cause. First "
                    f"{old.judge} has to decide about that"
                )
        if old.start > new.start:
            raise conflict(f"{old.name} is newer than this one")
        for signed in old.said:
            if signed["signed_at"] >= new.start:
                raise conflict(
                    f"{signed['person']} has signed something about {old.name} since "
                    f"this. {new.person} has to sign another one"
                )

    def _end(self, db, name, why):
        db.execute(
            "UPDATE attestations SET over = ?, over_at = ? WHERE attestation_id = ?",
            (why, self._clock.milliseconds(), name),
        )

    def _end_alone(self, db, voucher, why):
        """End one that nothing takes the place of, and record that."""
        self._end(db, voucher.name, why)
        self._record(
            db,
            voucher.agent,
            event="attestation_ended",
            attestation_id=voucher.name,
            why=why,
        )

    def _overtake(self, db, voucher, signed):
        """End a newer one that nobody could enter after this statement.

        So it does not matter which of the two files comes first, and nobody can keep one
        back. ``_check_renewal`` says the same about the other order.
        """
        which = """WHERE agent_id = ? AND person = ? AND attestation_id != ?
                       AND over IS NULL AND end_time > ?"""
        asked = voucher.agent, voucher.person, voucher.name, self._second()
        for newer in self._read(db, which, *asked):
            if signed["kind"] == FOR_CAUSE or newer.start <= signed["signed_at"]:
                self._end_alone(db, newer, _OVERTAKEN)

    def _agent_changed(self, db, agent):
        """End what somebody signed for an agent that is not what they know."""
        registered = self._agents.find(db, agent)
        now = registered and _described(registered)
        which = "WHERE agent_id = ? AND over IS NULL AND end_time > ? ORDER BY number"
        for voucher in self._read(db, which, agent, self._second()):
            if voucher.root["attestation"]["agent"] != now:
                self._end_alone(db, voucher, _CHANGED)

    def state(self, signed, *, by):
        """Take a withdrawal or a finding. Return the name of the breach that a cause
        is, or None."""
        with self._store.write() as db:
            voucher = self._find(db, signed.get("attestation_id"))
            # Before this says anything about the attestation. Whoever asks can be
            # outside the zone.
            _, instrument = self._attestations.read(voucher.agent, voucher.root)
            if instrument is None:
                raise conflict(
                    "The declaration does not fit any more to who signed this "
                    "attestation, so nothing can be said about it now"
                )
            with checked():
                self._attestations.check(
                    voucher.agent, voucher.root["attestation"], [*voucher.said, signed]
                )
            self._check_now(signed, at=signed["signed_at"], where="signed_at")
            kind, breach = signed["kind"], None
            self._check_open(db, voucher, kind)
            _check_turn(voucher.said, signed)
            self._overtake(db, voucher, signed)
            if kind == FOR_CAUSE:
                breach = self._enter_breach(db, voucher, signed, by=by)
            elif kind == FINDING:
                self._check_owner(db, voucher, signed)
                if signed["finding"] != "sustained":
                    self._take_back(db, signed, by=by)
            name = digest(signed)
            db.execute(
                """INSERT INTO attestation_statements
                       (attestation_id, kind, digest, answers, body, entered_at,
                        breach_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    *(voucher.name, kind, name, signed.get("claim_digest")),
                    *(_written(signed), self._clock.milliseconds(), breach),
                ),
            )
            self._agents.tell(db, voucher.agent)
            self._record(
                db,
                voucher.agent,
                event="attestation_statement_entered",
                by=by,
                statement=signed,
                statement_digest=name,
                breach_id=breach,
            )
        return breach

    def _check_open(self, db, voucher, kind):
        """KTP-CORE 5.1: the judge can find something false until the declared end, also
        if there is a newer one. A cause is a breach of the agent in any case."""
        if voucher.end <= self._second():
            raise conflict(
                "This attestation has ended, and KTP takes nothing about it any more"
            )
        if voucher.over == _REPLACED and kind == WITHOUT_CAUSE:
            newer = self._read(
                db,
                """WHERE agent_id = ? AND person = ? ORDER BY number DESC LIMIT 1""",
                *(voucher.agent, voucher.person),
            )
            raise conflict(f"{newer[0].name} has replaced this one")

    def _check_owner(self, db, voucher, finding):
        """KTP-CORE 5.1: the judge is not the agent, and its owner speaks for it. The
        owner can have been somebody else when the cause happened, or can have changed
        since somebody signed the name of the judge."""
        registered = self._agents.find(db, voucher.agent)
        owners = {registered["metadata"]["owner"]} if registered else set()
        for breach in self._breaches.all(db, self._breach_for(db, finding)):
            owners.add(breach["terminator"])
        for owner in owners:
            if alike(owner) == alike(voucher.judge):
                raise conflict(
                    f"{owner} answers for the agent or for this breach, and nobody "
                    "judges their own case"
                )

    def _enter_breach(self, db, voucher, signed, *, by):
        """KTP-REPAIR: the agent has committed it by what gave the cause."""
        at, person = signed["happened_at"] * 1000, voucher.person
        # They signed for what the agent was at the end of this second.
        since, known = voucher.start * 1000 + 999, voucher.root["attestation"]["agent"]
        ended = self._agents.ended(db, voucher.agent, since, _described, known)
        if ended is not None and at >= ended:
            # The breach would be that of a lineage and an owner that they do not know.
            raise conflict(
                "happened_at: the agent had changed by then, and this attestation had "
                "ended with that"
            )
        return self._breaches.add(
            db,
            self._agents.find_then(db, voucher.agent, at),
            entry_class=_CLASS,
            breached_at=at,
            entered_at=self._clock.milliseconds(),
            affected=[person],
            parties={person: [person]},
            reason=signed["reason"],
            by=by,
        )

    @staticmethod
    def _breach_for(db, finding):
        """Return the name of the breach that a finding decides about, or ""."""
        query = "SELECT breach_id FROM attestation_statements WHERE digest = ?"
        found = db.execute(query, (finding["claim_digest"],)).fetchone()
        return found[0] if found is not None else ""

    def _take_back(self, db, finding, *, by):
        """Take back the breach for a cause that was none."""
        if name := self._breach_for(db, finding):
            self._breaches.take_back(db, name, finding["reason"], by=by)

    def _check_withdrawal(self, db, breach):
        """Refuse that the operator takes back what somebody else has signed."""
        query = "SELECT attestation_id FROM attestation_statements WHERE breach_id = ?"
        found = db.execute(query, (breach,)).fetchone()
        if found is not None:
            judge = self._find(db, *found).judge
            raise conflict(
                f"Somebody has signed that there was a cause. Only {judge} can "
                "find that there was none, before the attestation ends. Otherwise this "
                "needs its repair"
            )

    def look(self):
        """Record each cause that nobody has judged before the end.

        KTP-CORE 5.1 wants that. It decides nothing, and takes no breach back.
        """
        if not self._clock.read().healthy:
            return
        query = """SELECT s.number, s.digest, a.attestation_id, a.agent_id
                   FROM attestation_statements AS s
                   JOIN attestations AS a USING (attestation_id)
                   WHERE s.kind = ? AND NOT s.unresolved AND a.end_time <= ?
                       AND s.digest NOT IN (
                           SELECT answers FROM attestation_statements
                           WHERE answers IS NOT NULL)
                   ORDER BY s.number"""
        asked = FOR_CAUSE, self._second()
        with self._store.read() as db:
            if db.execute(query, asked).fetchone() is None:
                return
        with self._store.write() as db:
            for number, claim, name, agent in db.execute(query, asked).fetchall():
                db.execute(
                    "UPDATE attestation_statements SET unresolved = 1 WHERE number = ?",
                    (number,),
                )
                self._record(
                    db,
                    agent,
                    event="attestation_claim_unresolved",
                    attestation_id=name,
                    claim_digest=claim,
                )

    def forget(self):
        """Remove who stood behind an agent long ago, and what was said about that.

        It stays for as long as somebody could still enter an older one of the same
        person, and until nobody needs to know any more who was harmed by a cause.
        """
        if not self._clock.read().healthy or self._calendar.pause() is not None:
            return
        query = """SELECT attestation_id FROM attestations AS a
                   WHERE end_time <= :now - :kept AND :now - :longest >= max(
                       start_time, ifnull((
                           SELECT max(json_extract(body, '$.signed_at'))
                           FROM attestation_statements
                           WHERE attestation_id = a.attestation_id), 0))
                       AND NOT EXISTS (
                           SELECT 1 FROM attestation_statements
                           JOIN breaches USING (breach_id)
                           LEFT JOIN reconciled USING (breach_id)
                           WHERE attestation_id = a.attestation_id
                               AND NOT ifnull(forgotten, 0))"""
        asked = {"now": self._second(), "kept": self._kept, "longest": LONGEST}
        with self._store.read() as db:
            if db.execute(query, asked).fetchone() is None:
                return
        with self._store.write() as db:
            for (name,) in db.execute(query, asked).fetchall():
                for table in ("attestation_statements", "attestations"):
                    db.execute(f"DELETE FROM {table} WHERE attestation_id = ?", (name,))
        self._store.untidy = True

    def case(self, name):
        """Return all that was signed about one attestation, for the judge."""
        with self._store.read() as db:
            root = self._find(db, name).root
        return make_case(**root, key_of=self._key_of)

    def _key_of(self, signed, at):
        key = self._attestations.key_of(signed, at)
        if key is None:
            raise conflict(
                f"The declaration has no key of {signed['person']} any more that signed "
                "this. Without it nobody can check the file"
            )
        return key

    def listed(self):
        """Return every attestation as the operator sees it."""
        with self._store.read() as db:
            found = self._read(db, "ORDER BY number")
        return [
            {
                "attestation_id": voucher.name,
                "agent_id": voucher.agent,
                "person": voucher.person,
                "adjudicator": voucher.judge,
                "institution": voucher.root["attestation"]["institution"],
                "exposure": voucher.root["attestation"]["exposure"],
                "start_time": write_time(voucher.start * 1000),
                "end_time": write_time(voucher.end * 1000),
                "state": self._shown(voucher),
            }
            for voucher in found
        ]

    def _shown(self, voucher):
        """Return why it is over. What the judge has to say about it comes first."""
        if voucher.says(*_JUDGED):
            return self._outcome(voucher)
        return voucher.over or self._state(voucher)

    def warnings(self):
        """Say what somebody has to do about the attestations."""
        now, ends, found = self._second(), {}, []
        with self._store.read() as db:
            living = self._read(db, "WHERE end_time > ? ORDER BY number", now)
        if living and not self._attestations.can_judge(at=now):
            found.append(
                f"no key of {self._attestations.adjudicator} in people counts now, so "
                "nobody can judge whether something attested was false"
            )
        for voucher in living:
            if open_claim(voucher.said) is not None:
                found.append(
                    f"{voucher.judge} has to decide until {moment(voucher.end)} whether "
                    f"{voucher.person} had a cause to withdraw {voucher.name}"
                )
            state = self._state(voucher)
            counts = state in _CREDIT and not voucher.judged_after(now)
            if voucher.over is None and counts:
                last = ends.get(voucher.agent, voucher)
                ends[voucher.agent] = max(last, voucher, key=lambda each: each.end)
            found += self._warned(voucher, state)
        for voucher in ends.values():
            if voucher.end <= now + _SOON:
                found.append(
                    f"{voucher.person} stands behind {voucher.agent} until "
                    f"{moment(voucher.end)}, and nobody does after that"
                )
        return found

    def _warned(self, voucher, state):
        """``state`` is what Library makes of it with the keys and the judge of now."""
        name, person, found = voucher.name, voucher.person, []
        if self._shown(voucher) in (FALSE, "for_cause_rejected"):
            found.append(
                f"{person} attested something false ({name}). KTP lowers the standing "
                "of who does that, and people have none in this zone. Without their "
                "keys in people, nothing that they signed counts"
            )
        waits = voucher.over is None and not voucher.says(FINDING)
        if state == "unverifiable" and (waits or open_claim(voucher.said) is not None):
            found.append(
                f"{name} does not count, because people or rules.external_root in the "
                "declaration do not fit any more to who signed it. As long as that is "
                "so, nobody can withdraw it or judge it"
            )
        if voucher.over is None and not voucher.says(*_JUDGED):
            if voucher.start > self._second():
                found.append(
                    f"{name} does not count before {moment(voucher.start)}. The clock "
                    "was ahead when somebody signed it"
                )
            elif state == "over_hop_bound":
                found.append(
                    f"{name} does not count, because rules.external_root.hop_bound in "
                    "the declaration permits no chain of two"
                )
        return found


def _check_turn(said, signed):
    """Refuse what somebody has said already. A later cause is something new."""
    kind = signed["kind"]
    before = {statement["kind"] for statement in said}
    if kind == FINDING:
        answered = {statement.get("claim_digest") for statement in said}
        if signed["claim_digest"] in answered:
            raise conflict("This was decided already")
    elif kind in before or FOR_CAUSE in before:
        raise conflict(f"{signed['person']} has withdrawn this already")
