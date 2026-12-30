"""The repair of a breach: its order, and what everybody in it says.

KTP-REPAIR wants a record that names who took part, who acknowledged the breach, which
harm remains and who verified all of that. The Oracle makes an order for one breach and
collects the signed statements about it. It says nothing for anybody. ``closing`` makes
the record from them.
"""

import base64
import os
import unicodedata
import uuid

import rfc8785

from ..common.documents import moment, read_object
from ..common.forms import WORDS, check_object, check_text
from ..common.jws import check_over
from ..common.people import read_people
from ..common.records import new_record, write_time
from ..common.rules import digest
from ..repair.review import make_review
from ..repair.statements import ORDER, STATEMENT, agents_of, check_statement
from .account import AWAY
from .agents import AGENT_VERSIONS, Agents
from .breaches import BREACH_ANCHORS, Breaches, parties_in, who_did
from .entries import bad, checked, conflict, unknown

__all__ = ["REPAIR_TABLES", "Repairs"]

REPAIR_TABLES = (
    *AGENT_VERSIONS,
    *BREACH_ANCHORS,
    # Keys of affected parties. Those of everybody else stand in the declaration. The
    # newest one of a party counts, and none of the others ever again.
    """CREATE TABLE party_keys (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        breach_id TEXT NOT NULL REFERENCES breaches (breach_id) ON DELETE CASCADE,
        party TEXT NOT NULL,
        x TEXT NOT NULL,
        entry TEXT NOT NULL,
        UNIQUE (breach_id, party, x)
    )""",
    "CREATE INDEX party_key_values ON party_keys (x)",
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
# What Library's review has of a key.
_KEY = ("alg", "crv", "kty", "x")
# This package's choice: KTP-REPAIR wants a verifier who is independent at the date of
# the record, and nobody can promise that for long.
_VERIFIED_SECONDS = 86_400
# These are signed acts of who answers for the agent. What an affected party says is
# nobody's business but that of the repair.
_RECORDED_WHOLE = ("seek", "acknowledge")
_PARTS = (*_RECORDED_WHOLE, "verify")


def _alike(name):
    """Return the same text for names that somebody could take for each other."""
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", name).casefold())


def _written(value):
    return rfc8785.dumps(value).decode()


class Repairs:
    """``people`` are those whose keys stand in the declaration."""

    def __init__(self, rules, store, *, put, now, people, closings, broken):
        self._rules = rules
        self._broken = broken
        self._closings = closings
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
                agent_id=who_did(breach),
                content=content,
            ),
        )

    @staticmethod
    def _find_breach(db, name):
        found = Breaches.all(db, name) if type(name) is str else None
        if not found:
            raise unknown("breach")
        return found[0]

    def _find_open(self, db, name):
        """Return a breach that somebody can still reconcile."""
        found = self._find_breach(db, name)
        if self._closings.is_closed(db, name):
            raise conflict("There is a reconciliation of this breach, so it is closed")
        return found

    def _keys_of(self, db, breach, person, *, at, verifies=False):
        """Return the keys that count for a person in this repair in this second."""
        if self._people.knows(person) or verifies:
            return self._people.keys_of(person, at=at, verifies=verifies)
        query = """SELECT entry FROM party_keys WHERE breach_id = ? AND party = ?
                   ORDER BY number DESC LIMIT 1"""
        found = db.execute(query, (breach["breach_id"], person)).fetchone()
        if found is None:
            return {}
        entered = read_people(read_object(found[0].encode())).keys_of(person, at=at)
        # The declaration can say later that it is the key of somebody else.
        return {
            kid: key
            for kid, key in entered.items()
            if self._people.holder(key["x"]) is None
        }

    def _holder(self, db, x, *, but):
        """Return who else has or had the key ``x``, or None."""
        rows = db.execute("SELECT party FROM party_keys WHERE x = ?", (x,)).fetchall()
        holders = {self._people.holder(x), *(party for (party,) in rows)}
        return next(iter(sorted(holders - {None, but})), None)

    def add_key(self, body, *, by):
        """Take the public key of somebody who was affected by a breach. Return whose.

        Nobody knows them before. Another key replaces the first, because people lose
        them, and ends what the first one signed. That one cannot come back.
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
            if party == breach["terminator"]:
                raise bad(
                    f"{party} answers for the agent, so their key belongs in the "
                    "declaration"
                )
            if self._people.knows(party):
                raise conflict(f"the declaration has the keys of {party}")
            other = self._holder(db, entry["x"], but=party)
            if other is not None:
                raise bad(f"this is the key of {other} already")
            query = """SELECT 1 FROM party_keys
                       WHERE breach_id = ? AND party = ? AND x = ?"""
            if db.execute(query, (name, party, entry["x"])).fetchone():
                raise conflict(f"this key of {party} was entered already")
            db.execute(
                """INSERT INTO party_keys (breach_id, party, x, entry)
                   VALUES (?, ?, ?, ?)""",
                (name, party, entry["x"], _written(body["key"])),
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

    def _check_verifier(self, db, breach, verifier, *, at):
        """KTP-REPAIR: the verifier is independent of every party at the date of the
        record. This finds only those who are one of them, maybe by another name."""
        names = {breach["agent_id"], breach["lineage_id"], breach["terminator"]}
        # KTP-REPAIR: and it is never the Oracle.
        names.add(self._store.owner)
        for party, others in breach["parties"].items():
            names |= {party, *others}
        names |= Agents.owners_of(db, sorted(names), breach["lineage_id"])
        if _alike(verifier) in map(_alike, names):
            raise bad(f"verifier: {verifier} takes part, and cannot verify that")
        if not self._people.keys_of(verifier, at=at, verifies=True):
            raise bad(f"people: no key of {verifier} counts now and has verifies: true")
        for x in self._people.values_of(verifier):
            other = self._holder(db, x, but=verifier)
            if other is not None:
                raise bad(f"verifier: this is the key of {other}")

    def _order_that_stays(self, db, breach, verifier, text):
        """Return the order that there is, or None if a new one can take its place."""
        query = "SELECT order_id, body FROM repairs WHERE breach_id = ?"
        found = db.execute(query, (breach["breach_id"],)).fetchone()
        # Nobody can sign for one any more after a missed appointment.
        if found is None or self._absent_since(self._statements(db, found[0])):
            return None
        order = read_object(found[1].encode())
        if order["verifier"] != verifier:
            raise conflict(
                f"There is an order already, for {order['verifier']} to verify. A new "
                "one has to replace it, and ends all statements about it"
            )
        if text is not None and order["amendment"]["text"] != text:
            raise conflict(
                "There is an order already, with other words about the change of the "
                "rules. A new one has to replace it, and ends all statements about it"
            )
        return order

    def order(self, body, *, by):
        """Begin a repair, and return what everybody signs for.

        With ``replace`` it ends an order for the same breach, and all statements about
        that one. Without, it returns that one again, because a file can get lost.
        ``amendment`` says what has changed, if this is about the rules.
        """
        with checked():
            members = "breach_id", "verifier", "replace"
            check_object(body, "the order", *members, optional=("amendment",))
            check_text(body["verifier"], WORDS, "verifier")
            text = body.get("amendment")
            if text is not None:
                check_text(text, WORDS, "amendment")
        if type(body["replace"]) is not bool:
            raise bad("replace: can be true or false")
        verifier, now = body["verifier"], self._now()
        with self._store.write() as db:
            breach = self._find_open(db, body["breach_id"])
            if (text is None) != (breach["rule"] is None):
                raise bad(
                    "amendment: says what has changed in the rules, and is only for a "
                    "breach of the class broken-rule"
                )
            if not body["replace"]:
                order = self._order_that_stays(db, breach, verifier, text)
                if order is not None:
                    return order
            if breach["anchor"] is None:
                raise conflict(
                    "The Flight Recorder has not confirmed this breach yet. It never "
                    "will if an earlier version of these programs entered it: withdraw "
                    "it, and enter it again"
                )
            seeker, at = breach["terminator"], now // 1000
            if not self._people.keys_of(seeker, at=at):
                raise bad(f"people: no key of {seeker} counts now")
            more = {}
            if breach["rule"]:
                more["amendment"] = self._broken.amendment(db, breach, text)
                breach = self._broken.bind(db, breach)
            self._check_verifier(db, breach, verifier, at=at)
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
                "affected": breach["parties"],
                "verifier": verifier,
                "nonce": nonce.decode("ascii"),
                "issued_at": at,
                **more,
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
        # Who made the rules has no lineage that could commit it.
        if until is None or breach["rule"]:
            return None
        query = """SELECT breach_id FROM breaches
                   WHERE lineage_id = ? AND entry_class = ? AND breached_at >= ?
                       AND breach_id NOT IN (SELECT breach_id FROM absences)
                   ORDER BY number LIMIT 1"""
        away = db.execute(query, (breach["lineage_id"], AWAY, until * 1000)).fetchone()
        if away is None:
            raise conflict(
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

    def _counting(self, db, breach, statements):
        """Return those that still count. One ends when its key does not belong to its
        person any more, because of another entered key or of the declaration."""
        return {
            where: signed
            for where, signed in statements.items()
            if self._is_signed(db, breach, signed, at=signed["signed_at"])
        }

    @staticmethod
    def _part(statements, part):
        """Return what the one who answers for the agent said, or None."""
        return next((s for (p, _), s in statements.items() if p == part), None)

    def _absent_since(self, statements):
        """Return the second until which somebody wanted to come and did not.

        This takes all statements. No change of a key makes somebody absent, and none
        lets a missed appointment disappear.
        """
        sought = self._part(statements, "seek")
        if sought is None or self._part(statements, "acknowledge") is not None:
            return None
        until = sought["attend_until"]
        return until if until < self._now() // 1000 else None

    def enter(self, signed, *, by):
        """Take one signed statement, if everything about it is right.

        That of the verifier closes the breach as soon as the Flight Recorder has the
        record. Return the names of the breaches that somebody committed by not taking
        part, and whether this makes anything more expensive.
        """
        name, now = signed.get("order_id"), self._now()
        with self._store.write() as db:
            query = "SELECT body FROM repairs WHERE order_id = ?"
            found = db.execute(query, (name,)).fetchone() if type(name) is str else None
            if found is None:
                raise conflict("There is no open order for this statement")
            order = read_object(found[0].encode())
            with checked():
                check_statement(signed, order)
            if signed["signed_at"] > now // 1000:
                raise bad(
                    "signed_at: this is in the future. The clock of the computer that "
                    "signed it is ahead"
                )
            breach = self._find_breach(db, order["breach"]["breach_id"])
            kind, person = signed["kind"], signed["person"]
            closed = self._closings.is_closed(db, breach["breach_id"])
            if closed and kind != "harm":
                raise conflict("This breach is closed. What can come now is harm")
            counting = self._check_turn(db, breach, signed, order)
            # The key has to count now, and at the time that stands in the statement.
            for at in (now // 1000, signed["signed_at"]):
                if not self._is_signed(db, breach, signed, at=at):
                    raise bad(
                        f"signature: this is none of {person} with a key that counts"
                    )
            part = kind if kind in _PARTS else _ANSWER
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
            if closed:
                return [], self._closings.amend(db, breach, signed, by=by)
            if kind != "verify":
                return [], False
            new = self._closings.close(
                db,
                breach,
                order,
                acknowledged=self._part(counting, "acknowledge"),
                harms={
                    person: said
                    for (_, person), said in counting.items()
                    if said["kind"] == "harm"
                },
                signed=signed,
                by=by,
            )
            return new, bool(new)

    def _check_turn(self, db, breach, signed, order):
        """Refuse what comes too early, too late, or twice. Return what counts of all
        that was said before."""
        kind, person, seeker = signed["kind"], signed["person"], order["seeker"]
        statements = self._statements(db, order["order_id"])
        sought = self._part(statements, "seek")
        if kind == "seek":
            if sought is not None:
                raise conflict(f"{person} has said this already")
            return {}
        if sought is None:
            raise conflict(f"Enter first the seek statement of {seeker}")
        if signed["signed_at"] < sought["signed_at"]:
            raise conflict(
                f"{person} signed this before {seeker} asked for the repair. One of "
                "the two clocks can be wrong"
            )
        counting = self._counting(db, breach, statements)
        if kind == "verify":
            self._check_verification(db, breach, signed, order, counting)
            return counting
        if kind == "acknowledge":
            if self._part(counting, kind) is not None:
                raise conflict(f"{person} has said this already")
            if signed["signed_at"] > sought["attend_until"]:
                raise conflict(
                    f"{person} wanted to take part until "
                    f"{moment(sought['attend_until'])}, and signed later"
                )
            return counting
        before = counting.get((_ANSWER, person))
        if before is not None and signed["signed_at"] <= before["signed_at"]:
            raise conflict(f"There is a newer statement of {person}, or this one")
        return counting

    def _check_verification(self, db, breach, signed, order, counting):
        now, verifier = self._now() // 1000, signed["person"]
        review = self._review(db, breach, order, counting)
        if signed["review_digest"] != digest(review):
            raise conflict(
                f"{verifier} signed another review. Somebody said something else since, "
                "or a key does not count any more. Send the new review"
            )
        if signed["signed_at"] < now - _VERIFIED_SECONDS:
            raise conflict(f"{verifier} signed this more than 24 hours ago")
        self._check_verifier(db, breach, verifier, at=now)

    def _is_signed(self, db, breach, signed, *, at):
        """Whether the signature is that of a key which counts in this second."""
        kid, person = signed["key_id"], signed["person"]
        verifies = signed["kind"] == "verify"
        key = self._keys_of(db, breach, person, at=at, verifies=verifies).get(kid)
        return key is not None and check_over(signed, key, kid=kid, kind=STATEMENT)

    def _review(self, db, breach, order, counting):
        """Return what the verifier has to look at, as soon as it is complete."""
        seeker = order["seeker"]
        for part, text in (
            ("seek", "has not asked for this repair yet"),
            ("acknowledge", "has not acknowledged this breach yet"),
        ):
            if self._part(counting, part) is None:
                raise conflict(f"{seeker} {text}, or their key does not count any more")
        found = []
        for signed in counting.values():
            person, at = signed["person"], signed["signed_at"]
            key = self._keys_of(db, breach, person, at=at)[signed["key_id"]]
            entered = not self._people.knows(person)
            found.append((signed, {name: key[name] for name in _KEY}, entered))
        return make_review(order, found)

    def review(self, name):
        """Return the file for the verifier of a breach."""
        with self._store.read() as db:
            breach = self._find_open(db, name)
            query = "SELECT body FROM repairs WHERE breach_id = ?"
            found = db.execute(query, (name,)).fetchone()
            if found is None:
                raise conflict("There is no order for the repair of this breach")
            order = read_object(found[0].encode())
            counting = self._counting(
                db, breach, self._statements(db, order["order_id"])
            )
            return self._review(db, breach, order, counting)

    def listed(self):
        """Return every breach, with who still has no key, its repair, and what its
        reconciliation says as soon as there is one."""
        with self._store.read() as db:
            found, closed = Breaches.all(db), self._closings.listed(db)
            for breach in found:
                query = "SELECT order_id, body FROM repairs WHERE breach_id = ?"
                row = db.execute(query, (breach["breach_id"],)).fetchone()
                at, name = self._now() // 1000, breach["breach_id"]
                breach["closed"] = closed.get(name)
                breach["without_key"] = [
                    person
                    for person in parties_in(breach)
                    if breach["closed"] is None
                    and not self._keys_of(db, breach, person, at=at)
                ]
                breach["repair"] = row and self._state(
                    db, breach, read_object(row[1].encode())
                )
        return found

    def warnings(self):
        found = []
        for breach in self.listed():
            name, repair = breach["breach_id"], breach["repair"]
            if breach["rule"] and breach["closed"] is None:
                found.append(self._duty(breach))
            if repair is None or repair["verified"]:
                continue
            if repair["absent"]:
                found.append(
                    f"{breach['terminator']} did not take part in the repair of {name}"
                )
            found += [
                f"{person} does not take part in the repair of {name} for "
                f"{', '.join(agents)}. If the route was followed, that is another "
                "breach"
                for person, agents in repair["declined_for"].items()
            ]
        return found

    def _duty(self, breach):
        """Say what who made the rules still has to do."""
        name, repair = breach["breach_id"], breach["repair"]
        if repair is None:
            if breach["rule"]["definition"] == self._rules.definition:
                duty = "Declare other rules, and then have that verified"
            else:
                duty = "Now there are other rules. Have that verified"
            return f"{breach['reason']}. {duty}: ktp-admin breach order {name}"
        return (
            f"{breach['reason']}. The repair of these rules was ordered at "
            f"{repair['issued_at']}, and is not finished: ktp-admin breach list"
        )

    def _state(self, db, breach, order):
        statements = self._statements(db, order["order_id"])
        sought = self._part(statements, "seek")
        counting = self._counting(db, breach, statements)
        answers = {
            person: counting.get((_ANSWER, person), {}).get("kind")
            for person in order["affected"]
        }
        return {
            "order_id": order["order_id"],
            "issued_at": write_time(order["issued_at"] * 1000),
            "verifier": order["verifier"],
            "seek": sought and write_time(sought["attend_until"] * 1000),
            "acknowledged": self._part(counting, "acknowledge") is not None,
            "absent": self._absent_since(statements) is not None,
            "verified": self._part(statements, "verify") is not None,
            "answers": answers,
            # KTP-REPAIR: a person never has to take part, but whoever answers for an
            # agent that was harmed does. Who acknowledges the breach was there.
            "declined_for": {
                person: agents
                for person, answer in answers.items()
                if answer == "decline"
                and person != order["seeker"]
                and (agents := agents_of(order["affected"], person))
            },
        }
