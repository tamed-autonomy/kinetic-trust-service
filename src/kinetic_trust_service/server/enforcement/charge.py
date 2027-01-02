"""Who of two Oracles is in charge: one of them at any time, and never both.

KTP-CORE wants a standby that takes over. That one of them is silent cannot decide it,
because it can still be at work, and only the way to it is gone. So this one program
decides. It asks nobody but the Oracle in charge for facts, and takes nothing that the
other one has signed.

This rests on two promises. The Oracle in charge calls no change done before the standby
has it, or before this program knows that the standby misses something. And a standby that
misses something never takes over, unless the operator says so.

Somebody can also put an old copy in the place of a database, on either side. So each of
them says how far its own one is, and this program stores what the one in charge has said.
"""

import uuid
from dataclasses import astuple, dataclass, replace
from threading import Lock

from ..common.clock import steady
from ..common.entries import conflict, unknown
from ..common.mirror import count_missing
from ..common.records import new_record
from ..common.refusal import Refusal

__all__ = ["CHARGE_TABLES", "PLACES", "WISHES", "Charge"]

CHARGE_TABLES = (
    # At most one row. ``number`` rises with each change, so a message that comes late
    # changes nothing. ``complete`` is the standby that has everything, or NULL.
    # ``history`` is that of the one in charge, and ``reached`` is how many changes of it
    # this one has named. If that is 0, whatever it has is right, and it begins this one.
    """CREATE TABLE charge (
        number INTEGER PRIMARY KEY,
        in_charge TEXT NOT NULL,
        complete TEXT,
        history TEXT NOT NULL,
        reached INTEGER NOT NULL
    )""",
)

# An Oracle asks, says whether its standby has everything, or that this one has changes
# that it misses itself, or would begin to work.
WISHES = ("look", "alone", "together", "behind", "take")
# What its database is by its own account: one that never had a standby, that of the
# Oracle in charge, or what that one has sent.
PLACES = ("none", "first", "second")

# KTP-RECOVERY: a node that has missed three reports, or 30 seconds, is lost.
_SILENCE = 30
# This package's choices. One that begins again waits for so long for the other one, if
# that could know more. Each of them asks every second, so what it said is still true
# after a few of them.
_WAIT, _FRESH = 10, 3
_GIVE = "See ktp-admin oracle give"


@dataclass(frozen=True)
class _State:
    number: int = 0
    in_charge: str | None = None
    complete: str | None = None
    history: str | None = None
    reached: int = 0


@dataclass(frozen=True)
class _Claim:
    """What an Oracle has said about itself."""

    at: float
    place: str
    filled: bool
    well: bool
    # The histories that its database goes on from, and its own one, each with a number.
    lines: tuple
    # What was known of the one in charge then, and whether this one has what was known
    # when it asked before. Without that time in between, a change could be on its way.
    known: tuple
    current: bool

    def misses(self, other):
        """Return how many changes the ``other`` one has that this one misses, or None if
        nobody can tell."""
        if other.place == "none":
            return None if other.filled else 0
        return count_missing(self.lines, other.lines)


def _goes_on(lines, history, reached):
    """Tell whether a database with these ``lines`` has at least what the one in charge has
    named. If not, somebody has set it back, or made it anew."""
    return reached == 0 or any(
        each == history and number >= reached for each, number in lines
    )


def _name(ktp_id):
    return ktp_id.rpartition(":")[2]


class Charge:
    """``declared`` are the Oracles of the zone, the main one first.

    ``put`` stores a record with a change, and ``now`` gives the milliseconds. ``stop``
    lets no action be done with facts from before. It is called in the transaction that
    makes the change, and actions are done in such a transaction as well. So is
    ``accept``, if the operator takes an Oracle whatever it has lost. It returns what has
    to be called if nothing comes of that.
    """

    def __init__(
        self,
        store,
        *,
        declared,
        put,
        now,
        stop,
        accept=lambda db, name: lambda: None,
        steady=steady,
    ):
        self._store = store
        self._declared = tuple(declared)
        self._put = put
        self._now = now
        self._stop = stop
        self._accept = accept
        self._steady = steady
        self._lock = Lock()
        self._claims = {}
        # What the standby said last before it had everything.
        self._outdated = None
        self._why = None
        # How often the one in charge would have begun with less than it has named.
        self._refused = 0
        # Since when it would begin, or None if it is at work, and whether it misses
        # changes that the other one has.
        self._starts = None
        self._behind = False
        with store.read() as db:
            names = "number, in_charge, complete, history, reached"
            row = db.execute(f"SELECT {names} FROM charge").fetchone()
            self._state = _State(*(row or ()))
        self._heard = self._began = steady()

    def _alone(self):
        """Tell whether this zone never had a second Oracle."""
        return self._state.in_charge is None and len(self._declared) == 1

    def leader(self):
        """Return whom to ask for facts, or None."""
        if self._alone() and self._why is None:
            return self._declared[0]
        found = self._state.in_charge
        return found if found in self._declared else None

    def problem(self):
        """Say why no Oracle is in charge, or return None."""
        if self.leader() is not None:
            # One message alone can have come late.
            if self._refused > 1:
                return f"{self._say_old()}. {_GIVE}"
            return self._say_behind() if self._behind else None
        if (former := self._state.in_charge) is not None:
            return (
                f"{_name(former)} is in charge, and the zone does not declare it any "
                f"more. {_GIVE}"
            )
        return f"no Oracle is in charge: {self._why or self._missing()}"

    def _say_old(self):
        """KTP-CORE: an old copy must not bring back what was taken away since then."""
        return (
            f"{_name(self._state.in_charge)} has lost changes that it had before, so its "
            "database is an old copy"
        )

    def _say_behind(self):
        """Then both have changes that the other one misses, or the one that has more
        cannot take over now."""
        one, two = _name(self._state.in_charge), _name(self._other())
        more = ", and it went on with that" if self._state.complete is None else ""
        return (
            f"{one} misses changes that {two} has, because its database was an old "
            f"copy{more}. {_GIVE}"
        )

    def _other(self):
        """Return the one that is not in charge, or None."""
        others = [each for each in self._declared if each != self._state.in_charge]
        return others[0] if others else None

    def _missing(self):
        """Say who has not said anything for a while."""
        since = self._steady() - _SILENCE
        missing = [
            _name(each)
            for each in self._declared
            if each not in self._claims or self._claims[each].at < since
        ]
        return missing and f"the zone waits for {' and '.join(missing)}"

    def _newest(self):
        """Return those that have everything that each of them has, or None if nobody
        knows, or if that does not matter."""
        if self._state.in_charge is not None or self._missing():
            return None
        claims = [self._claims[each] for each in self._declared]
        return [
            each
            for each in self._declared
            if all(self._claims[each].misses(other) == 0 for other in claims)
        ]

    def _trouble(self):
        """Say why a complete standby could not take over now, or return None."""
        if self._state.complete is None:
            return None
        claim = self._claims.get(self._state.complete)
        if self._steady() - (claim.at if claim else self._began) >= _SILENCE:
            return f"it has said nothing for {_SILENCE} seconds"
        if claim is None or claim is self._outdated or (claim.well and claim.current):
            return None
        if claim.current:
            return "it has a problem of its own"
        return (
            f"it misses changes that {_name(self._state.in_charge)} had, so its database "
            "can be an old copy"
        )

    def warnings(self):
        """Say that nobody could take over now."""
        state = self._state
        if (trouble := self._trouble()) is not None:
            name = _name(state.complete)
            return [f"{name} has everything, but could not take over now: {trouble}"]
        if state.in_charge is None or state.complete is not None:
            return []
        return [
            f"{_name(each)} misses changes, and cannot take over"
            for each in self._declared
            if each != state.in_charge
        ]

    def shown(self):
        """Return what an operator can see."""
        state = self._state
        return {
            "declared": list(self._declared),
            "number": state.number,
            "in_charge": self.leader(),
            "complete": state.complete,
            "silent_seconds": int(self._steady() - self._heard),
            "why": self.problem(),
            "trouble": self._trouble(),
            "newest": self._newest(),
        }

    def ask(
        self, caller, *, wish, number, place, filled, well, history, changes, former
    ):
        """Hear one of the Oracles, and return how it is then. The caller sees there
        whether it has got what it wished for.

        ``number`` is the last one that it knows. ``place`` and ``filled`` say what its
        database is, and whether that has something. ``well`` says that it can work, and
        ``history`` and ``changes`` how far its database is. ``former`` are the histories
        from which that one goes on, and how far each of them went.
        """
        if caller not in self._declared:
            raise Refusal(
                403, "CALLER_NOT_PERMITTED", "The zone does not declare this Oracle"
            )
        with self._lock:
            if self._state.complete not in (None, *self._declared):
                # One that is not there any more hears of no change from now on.
                self._note(complete=None)
            lines = *former, *([(history, changes)] if history else [])
            claim = self._note_claim(caller, place, filled, well, lines, wish)
            state, waits = self._state, None
            if state.in_charge is None:
                self._choose()
            elif number != state.number:
                # Whoever is in charge has not heard yet what this one has to say to it.
                if caller == state.in_charge and well:
                    self._heard = self._steady()
            elif caller == state.in_charge:
                self._check_age(lines, wish)
                if well:
                    self._heard = self._steady()
                if wish == "take":
                    waits = self._look_at_start(claim)
                else:
                    self._note_reached(history, changes)
                    self._hear(wish, claim)
            elif (
                wish == "take"
                and self._could_begin(caller)
                and _goes_on(lines, state.history, state.reached)
                and self._steady() - self._heard >= _SILENCE
            ):
                self._change(caller, "silence", keeps=True)
            state = self._state
            # The one in charge does not know yet that this one is an old copy.
            misses = caller == state.complete and not claim.current
            return {
                "number": state.number,
                "in_charge": state.in_charge,
                "complete": None if misses else state.complete,
                "history": state.history,
                "waits": waits is not None,
                "why": waits or self.problem(),
            }

    def _note_claim(self, caller, place, filled, well, lines, wish):
        """Keep what an Oracle says about itself, until it says something else."""
        now, state = self._steady(), self._state
        before, known = self._claims.get(caller), (state.history, state.reached)
        current = _goes_on(lines, *(before.known if before else known))
        claim = _Claim(now, place, filled, well, tuple(lines), known, current)
        self._claims[caller] = claim
        if caller == state.in_charge:
            if wish != "take":
                self._starts = None
            elif self._starts is None or now - before.at > _FRESH:
                self._starts = now
        return claim

    def _check_age(self, lines, wish):
        """KTP-CORE: an old copy must not go on. One that is at work has begun, so it has
        something of the history that it had to begin."""
        reached = max(self._state.reached, wish != "take")
        if not _goes_on(lines, self._state.history, reached):
            # While it is at work, this can only be a message that comes late.
            self._refused += wish == "take"
            raise Refusal(409, "OLD", self._say_old())
        self._refused = 0

    def _look_at_start(self, claim):
        """The one in charge begins again. Its database can be an old copy although this
        program does not know it, if the last changes were not named here. So the other one
        has to be heard first. Return why this one has to wait, or None."""
        name = self._other()
        if name is None or self._state.reached == 0:
            return None
        other, now = self._claims.get(name), self._steady()
        waits = self._state.complete is not None and now - self._starts < _WAIT
        if other is None or now - other.at > _FRESH:
            if self._behind:
                return self._say_behind()
            why = "has not said anything yet"
            return f"{_name(name)} can know more, and {why}" if waits else None
        missing = claim.misses(other) or 0
        # After a crash, the other one can have one more, and nobody was told of that.
        self._behind = missing > 1
        if missing and self._has_all(other, claim):
            self._change(name, "behind", keeps=True)
            return None
        if self._behind:
            return self._say_behind()
        # It can also be the last one after a copy. The other one often just starts, too.
        if missing and waits:
            return f"{_name(name)} can know more, and cannot take over yet"
        return None

    def _could_begin(self, name):
        """Tell whether this one would work, and has all that the zone relies on."""
        claim = self._claims.get(name)
        return (
            claim is not None
            and self._state.complete == name
            and claim.well
            and claim.place == "second"
        )

    def _has_all(self, other, claim):
        """Tell whether the ``other`` one can take over at once from one that says this."""
        return (
            self._could_begin(self._other())
            and self._steady() - other.at <= _FRESH
            and other.misses(claim) == 0
            and _goes_on(other.lines, self._state.history, self._state.reached)
        )

    def _note_reached(self, history, changes):
        """Store how far the one in charge is. If the last such number gets lost, an older
        one is as right."""
        state = replace(self._state, history=history, reached=changes)
        if state != self._state:
            self._store_state(state, wait=history != self._state.history)

    def _choose(self):
        """Let the main one begin, if none of them ever had anything to lose."""
        self._why = None
        if any(claim.place != "none" for claim in self._claims.values()):
            self._why = (
                f"one of them was before, but nobody knows any more which one. {_GIVE}"
            )
        elif not self._missing():
            main, *others = self._declared
            if full := [each for each in others if self._claims[each].filled]:
                self._why = f"{_name(full[0])} has data of its own. {_GIVE}"
            else:
                self._change(main, "first")

    def _hear(self, wish, claim):
        name = self._other()
        self._behind = wish == "behind" and name is not None
        if wish == "alone":
            # Whatever it has said before is on its way with a lower number.
            self._note(complete=None, always=True)
        elif wish == "together" and name is not None:
            self._note(complete=name)
        elif self._behind and (other := self._claims.get(name)) is not None:
            if claim.misses(other) and self._has_all(other, claim):
                self._change(name, "behind", keeps=True)

    def _note(self, *, complete, always=False):
        """Store whether the standby has everything."""
        state = self._state
        if complete == state.complete:
            if always:
                self._store_state(replace(state, number=state.number + 1))
            return
        self._outdated = self._claims.get(complete)
        word = "incomplete" if complete is None else "complete"
        self._keep(
            replace(state, number=state.number + 1, complete=complete),
            event=f"standby_{word}",
            standby=complete or state.complete,
        )

    def _change(self, name, why, *, keeps=False, **more):
        """Whoever is in charge now goes on from where the former one was, if this
        ``keeps`` everything, or otherwise from whatever it has."""
        former = self._state.in_charge
        # A message from before names another history than a new one.
        history, reached = uuid.uuid4().hex, 0
        if keeps and former is not None:
            history, reached = self._state.history, self._state.reached
        elif keeps and (lines := self._claims[name].lines):
            history, reached = lines[-1]
        about = {"history": history, "reached": reached}
        state = _State(self._state.number + 1, name, **about)
        self._keep(
            *(state, True),
            accepts=name if more.get("loses") else None,
            event="oracle_in_charge",
            former=former,
            why=why,
            **more,
        )
        self._heard = self._began = self._steady()
        self._why = self._starts = None
        self._refused, self._behind = 0, False

    def _keep(self, state, stop=False, *, accepts=None, **content):
        """Store it with its record. Only then does anybody hear of it. ``accepts`` is
        the Oracle that counts as it is from now on, or None."""
        about = {"number": state.number, "in_charge": state.in_charge}
        content = {"event": content.pop("event"), **about, **content}
        record = new_record("system_event", at=self._now(), content=content)
        undo = []

        def tell(db):
            self._put(db, record)
            if stop:
                self._stop()
            if accepts is not None:
                undo.append(self._accept(db, accepts))

        try:
            self._store_state(state, tell)
        except BaseException:
            for each in undo:
                each()
            raise

    def _store_state(self, state, tell=lambda db: None, *, wait=True):
        with self._store.write(wait=wait) as db:
            db.execute("DELETE FROM charge")
            db.execute("INSERT INTO charge VALUES (?, ?, ?, ?, ?)", astuple(state))
            tell(db)
        self._state = state

    def give(self, name, reason, *, loses, by):
        """Let the operator say who is in charge."""
        with self._lock:
            found = [each for each in self._declared if _name(each) == name]
            if not found:
                raise unknown("Oracle in the declaration of this zone")
            state = self._state
            if state.in_charge == found[0] and not loses:
                raise conflict(
                    "This Oracle is in charge already. If its database is an old copy, "
                    "and it has to go on with that, say so with --lose-changes"
                )
            safe = self._is_safe(found[0])
            if not safe and not loses:
                raise conflict(
                    "This Oracle can miss changes that the zone relies on. If they may "
                    "be lost, say so with --lose-changes"
                )
            about = {"by": by, "reason": reason, "loses": loses}
            if state.in_charge is None and safe:
                # Nobody knows any more what others had that are not there.
                about["compared_with"] = [
                    each
                    for each in self._declared
                    if each != found[0] and self._claims[each].lines
                ]
            self._change(found[0], "operator", keeps=not loses, **about)

    def _is_safe(self, name):
        """Tell whether nothing is lost with this one."""
        if self._state.in_charge is None:
            return name in (self._newest() or ())
        claim = self._claims.get(name)
        return (
            self._state.complete == name
            and claim is not None
            and claim.current
            and self._state.history in dict(claim.lines)
            and self._steady() - claim.at < _SILENCE
        )
