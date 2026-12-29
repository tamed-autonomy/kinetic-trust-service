"""The repair of a breach: its order, and what everybody in it says.

KTP-REPAIR wants a record that names who took part, who acknowledged the breach, which
harm remains and who verified all of that. The Oracle makes an order for one breach and
collects the signed statements about it. It says nothing for anybody.
"""

import base64
import os
import uuid

import rfc8785

from ..common.documents import moment, read_object
from ..common.forms import WORDS, check_object, check_text
from ..common.jws import check_over
from ..common.people import People, read_people
from ..common.records import new_record, write_time
from ..common.refusal import Refusal
from ..common.rules import digest
from ..repair.statements import ORDER, STATEMENT, check_statement
from .breaches import AWAY, BREACH_ANCHORS, Breaches
from .entries import bad, checked, unknown

__all__ = ["REPAIR_TABLES", "Repairs"]

REPAIR_TABLES = (
    *BREACH_ANCHORS,
    # Keys of affected parties. Those of everybody else stand in the declaration.
    """CREATE TABLE party_keys (
        breach_id TEXT NOT NULL REFERENCES breaches (breach_id) ON DELETE CASCADE,
        party TEXT NOT NULL,
        entry TEXT NOT NULL,
        PRIMARY KEY (breach_id, party)
    ) WITHOUT ROWID""",
    # The one order for each breach that counts now.
    """CREATE TABLE repairs (
        order_id TEXT PRIMARY KEY,
        breach_id TEXT NOT NULL UNIQUE
            REFERENCES breaches (breach_id) ON DELETE CASCADE,
        body TEXT NOT NULL
    ) WITHOUT ROWID""",
    # Which breach of seeking and not attending is for which order. Each is for one.
    """CREATE TABLE absences (
        breach_id TEXT PRIMARY KEY REFERENCES breaches (breach_id) ON DELETE CASCADE,
        order_id TEXT NOT NULL
    ) WITHOUT ROWID""",
    # ``part`` is seek, acknowledge, or the answer of an affected party.
    """CREATE TABLE statements (
        order_id TEXT NOT NULL REFERENCES repairs (order_id) ON DELETE CASCADE,
        part TEXT NOT NULL,
        person TEXT NOT NULL,
        body TEXT NOT NULL,
        PRIMARY KEY (order_id, part, person)
    ) WITHOUT ROWID""",
)

_ANSWER = "answer"
# These are signed acts of who answers for the agent. What an affected party says is
# nobody's business but that of the repair.
_RECORDED_WHOLE = ("seek", "acknowledge")


def _conflict(text):
    return Refusal(409, "CONFLICT", text)


def _written(value):
    return rfc8785.dumps(value).decode()


class Repairs:
    """``people`` are those whose keys stand in the declaration."""

    def __init__(self, rules, store, *, put, now, people):
        self._rules = rules
        self._store = store
        self._put = put
        self._now = now
        self._people = people

    def _record(self, db, breach, **content):
        self._put(
            db,
            new_record(
                "system_event",
                at=self._now(),
                agent_id=breach["agent_id"],
                content=content,
            ),
        )

    @staticmethod
    def _find_breach(db, name):
        found = Breaches.all(db, name) if type(name) is str else None
        if not found:
            raise unknown("breach")
        return found[0]

    @staticmethod
    def _party_keys(db, breach):
        """Return the entered keys of those who were affected, by their names."""
        query = "SELECT party, entry FROM party_keys WHERE breach_id = ?"
        rows = db.execute(query, (breach["breach_id"],)).fetchall()
        return {party: read_people(read_object(raw.encode())) for party, raw in rows}

    def _keys_of(self, db, breach, person, *, at):
        """Return the keys that count for a person in this repair in this second."""
        if self._people.knows(person):
            return self._people.keys_of(person, at=at)
        entered = self._party_keys(db, breach).get(person, People({}))
        return entered.keys_of(person, at=at)

    def _holder(self, db, breach, x, *, but):
        """Return who else has the key ``x``, or None."""
        entered = self._party_keys(db, breach).values()
        holders = {people.holder(x) for people in (self._people, *entered)}
        return next(iter(sorted(holders - {None, but})), None)

    def add_key(self, body, *, by):
        """Take the public key of somebody who was affected by a breach. Return whose.

        Nobody knows them before. Another key replaces the first, because people lose
        them, and ends what the first one signed.
        """
        with checked():
            check_object(body, "the key", "breach_id", "key")
            key = read_people(body["key"], "key")
        if len(body["key"]) != 1:
            raise bad("key: needs one key")
        ((kid, entry),) = body["key"].items()
        party, name = entry["person"], body["breach_id"]
        if entry["verifies"]:
            raise bad("verifies: somebody who was affected cannot verify the repair")
        jwks = key.keys_of(party, at=self._now() // 1000)
        if not jwks:
            raise bad("this key has ended, or does not count yet")
        with self._store.write() as db:
            breach = self._find_breach(db, name)
            if party not in breach["parties"]:
                raise bad(f"{party} is not among those whom the breach affected")
            if self._people.knows(party):
                raise _conflict(f"the declaration has the keys of {party}")
            other = self._holder(db, breach, entry["x"], but=party)
            if other is not None:
                raise bad(f"this is the key of {other} already")
            known = self._party_keys(db, breach).get(party)
            if known is not None and known.holder(entry["x"]) is not None:
                raise _conflict(f"this key of {party} was entered already")
            db.execute(
                "INSERT OR REPLACE INTO party_keys VALUES (?, ?, ?)",
                (name, party, _written(body["key"])),
            )
            db.execute(
                """DELETE FROM statements WHERE part = ? AND person = ? AND order_id IN
                       (SELECT order_id FROM repairs WHERE breach_id = ?)""",
                (_ANSWER, party, name),
            )
            self._record(
                db,
                breach,
                event="party_key_entered",
                by=by,
                breach_id=name,
                party=party,
                key_id=kid,
                public_key=jwks[kid],
                not_after=entry["not_after"],
            )
        return party

    def order(self, body, *, by):
        """Begin a repair, and return what everybody signs for. It replaces an order
        for the same breach, with all statements about that one."""
        with checked():
            check_object(body, "the order", "breach_id", "verifier")
            check_text(body["verifier"], WORDS, "verifier")
        verifier, now = body["verifier"], self._now()
        with self._store.write() as db:
            breach = self._find_breach(db, body["breach_id"])
            if breach["anchor"] is None:
                raise _conflict("The Flight Recorder has not confirmed this breach yet")
            seeker, parties = breach["terminator"], breach["parties"]
            if verifier in (seeker, *parties):
                raise bad(f"verifier: {verifier} takes part, and cannot verify that")
            at = now // 1000
            if not self._people.keys_of(seeker, at=at):
                raise bad(f"people: no key of {seeker} counts now")
            keys = self._people.keys_of(verifier, at=at, verifies=True)
            if not keys:
                raise bad(
                    f"people: no key of {verifier} counts now and has verifies: true"
                )
            for key in keys.values():
                other = self._holder(db, breach, key["x"], but=verifier)
                if other is not None:
                    raise bad(f"verifier: this is the key of {other}")
            absence = self._explain_absence(db, breach)
            nonce = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=")
            order = {
                "order_version": ORDER,
                "order_id": f"repair-{uuid.uuid4()}",
                "zone_id": self._rules.zone,
                "breach": {
                    name: breach[name]
                    for name in (
                        *("breach_id", "anchor", "agent_id", "lineage_id"),
                        *("entry_class", "breached_at", "reason"),
                    )
                },
                "route": self._rules.repair_route,
                "seeker": seeker,
                "affected": parties,
                "verifier": verifier,
                "nonce": nonce.decode("ascii"),
                "issued_at": at,
            }
            db.execute("DELETE FROM repairs WHERE breach_id = ?", (body["breach_id"],))
            db.execute(
                "INSERT INTO repairs VALUES (?, ?, ?)",
                (order["order_id"], body["breach_id"], _written(order)),
            )
            self._record(
                db,
                breach,
                event="repair_ordered",
                by=by,
                order=order,
                absence=absence,
            )
        return order

    def _explain_absence(self, db, breach):
        """Return the breach that stands for a missed appointment, or None without one.

        KTP-REPAIR: who seeks a repair and does not attend has committed a further
        breach. A new order must not cover that up.
        """
        query = "SELECT order_id FROM repairs WHERE breach_id = ?"
        found = db.execute(query, (breach["breach_id"],)).fetchone()
        until = found and self._absent_since(self._statements(db, found[0]))
        if until is None:
            return None
        query = """SELECT breach_id FROM breaches
                   WHERE lineage_id = ? AND entry_class = ? AND breached_at >= ?
                       AND breach_id NOT IN (SELECT breach_id FROM absences)
                   ORDER BY number LIMIT 1"""
        away = db.execute(query, (breach["lineage_id"], AWAY, until * 1000)).fetchone()
        if away is None:
            raise _conflict(
                f"{breach['terminator']} asked for a repair and did not take part "
                f"until {moment(until)}. Enter that first, as a breach of the class "
                f"{AWAY}"
            )
        db.execute("INSERT INTO absences VALUES (?, ?)", (away[0], found[0]))
        return away[0]

    @staticmethod
    def _statements(db, order_id):
        """Return what was said about an order, by its part and its person."""
        query = "SELECT part, person, body FROM statements WHERE order_id = ?"
        return {
            (part, person): read_object(raw.encode())
            for part, person, raw in db.execute(query, (order_id,)).fetchall()
        }

    @staticmethod
    def _part(statements, part):
        """Return what the one who answers for the agent said, or None."""
        return next((s for (p, _), s in statements.items() if p == part), None)

    def _absent_since(self, statements):
        """Return the second until which somebody wanted to come and did not."""
        sought = self._part(statements, "seek")
        if sought is None or self._part(statements, "acknowledge") is not None:
            return None
        until = sought["attend_until"]
        return until if until < self._now() // 1000 else None

    def enter(self, signed, *, by):
        """Take one signed statement, if everything about it is right."""
        name, now = signed.get("order_id"), self._now()
        with self._store.write() as db:
            query = "SELECT body FROM repairs WHERE order_id = ?"
            found = db.execute(query, (name,)).fetchone() if type(name) is str else None
            if found is None:
                raise _conflict("There is no open order for this statement")
            order = read_object(found[0].encode())
            with checked():
                check_statement(signed, order)
            if signed["signed_at"] > now // 1000:
                raise bad(
                    "signed_at: this is in the future. The clock of the computer that "
                    "signed it is ahead"
                )
            breach = self._find_breach(db, order["breach"]["breach_id"])
            statements = self._statements(db, name)
            self._check_turn(signed, order, statements)
            self._check_signature(db, breach, signed, now // 1000)
            kind, person = signed["kind"], signed["person"]
            part = kind if kind in _RECORDED_WHOLE else _ANSWER
            db.execute(
                "INSERT OR REPLACE INTO statements VALUES (?, ?, ?, ?)",
                (name, part, person, _written(signed)),
            )
            more = {"statement": signed} if kind in _RECORDED_WHOLE else {}
            self._record(
                db,
                breach,
                event="repair_statement_entered",
                by=by,
                breach_id=breach["breach_id"],
                kind=kind,
                statement_digest=digest(signed),
                **more,
            )

    def _check_turn(self, signed, order, statements):
        """Refuse what comes too early, too late, or twice."""
        kind, person, seeker = signed["kind"], signed["person"], order["seeker"]
        sought = self._part(statements, "seek")
        if kind != "seek" and sought is None:
            raise _conflict(f"Enter first the seek statement of {seeker}")
        if kind in _RECORDED_WHOLE:
            if self._part(statements, kind) is not None:
                raise _conflict(f"{person} has said this already")
            if kind == "acknowledge" and signed["signed_at"] > sought["attend_until"]:
                raise _conflict(
                    f"{person} wanted to take part until "
                    f"{moment(sought['attend_until'])}, and signed later"
                )
            return
        before = statements.get((_ANSWER, person))
        if before is not None and signed["signed_at"] <= before["signed_at"]:
            raise _conflict(f"There is a newer statement of {person}, or this one")

    def _check_signature(self, db, breach, signed, now):
        """The key has to count now, and at the time that stands in the statement."""
        person, kid = signed["person"], signed["key_id"]
        then = self._keys_of(db, breach, person, at=signed["signed_at"])
        key = self._keys_of(db, breach, person, at=now).get(kid)
        if (
            key is None
            or kid not in then
            or not check_over(signed, key, kid=kid, kind=STATEMENT)
        ):
            raise bad(f"signature: this is none of {person} with a key that counts")

    def listed(self):
        """Return every open breach, with who still has no key, and its repair."""
        with self._store.read() as db:
            found = Breaches.all(db)
            for breach in found:
                query = "SELECT order_id, body FROM repairs WHERE breach_id = ?"
                row = db.execute(query, (breach["breach_id"],)).fetchone()
                people = dict.fromkeys((breach["terminator"], *breach["parties"]))
                at = self._now() // 1000
                breach["without_key"] = [
                    person
                    for person in people
                    if not self._keys_of(db, breach, person, at=at)
                ]
                breach["repair"] = row and self._state(
                    read_object(row[1].encode()), self._statements(db, row[0])
                )
        return found

    def warnings(self):
        return [
            f"{breach['terminator']} did not take part in the repair of "
            f"{breach['breach_id']}"
            for breach in self.listed()
            if breach["repair"] and breach["repair"]["absent"]
        ]

    def _state(self, order, statements):
        sought = self._part(statements, "seek")
        answers = {
            person: statements.get((_ANSWER, person), {}).get("kind")
            for person in order["affected"]
        }
        return {
            "order_id": order["order_id"],
            "issued_at": write_time(order["issued_at"] * 1000),
            "verifier": order["verifier"],
            "seek": sought and write_time(sought["attend_until"] * 1000),
            "acknowledged": self._part(statements, "acknowledge") is not None,
            "absent": self._absent_since(statements) is not None,
            "answers": answers,
        }
