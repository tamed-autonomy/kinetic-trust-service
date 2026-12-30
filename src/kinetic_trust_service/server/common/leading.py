"""Two programs that do one job: the one in charge, and the one at its side.

A third program, the referee, says who is in charge. The one in charge calls no change
done before the other one has it, or before the referee knows that the other one misses
something. So whoever takes over has every change that anybody was told of.

Every message can be lost, or come late, or be heard while its answer is lost. So this
rests on numbers and not on time: the referee counts what it was told, and the changes
themselves are a chain. The chain begins another history at each start, and whenever the
other one misses something. So if both have gone on from the same place, everybody can see
that, and nobody overwrites what somebody else was told of.
"""

import logging
import uuid
from collections import deque
from contextlib import suppress
from itertools import chain
from threading import Lock, RLock

from .client import CallFailed
from .clock import steady
from .mirror import (
    Following,
    MirrorRefused,
    Rows,
    count_missing,
    digest_of_parts,
    everything,
    go_on,
    lead,
    lines_of,
    note_up_to_date,
    pack,
    position,
)
from .refusal import Refusal
from .store import NotShared

__all__ = ["Leading", "Side"]

_LOG = logging.getLogger("kinetic_trust_service.server")

# KTP-RECOVERY: a node that has missed three reports, or 30 seconds, is lost. The one in
# charge stops before that, so nobody can take over while it still works.
_REPORT_EVERY = 10
_LEASE = 25
# This package's choices. What a standby misses is kept up to so many bytes. After that,
# it gets everything again, in parts of about this size.
_MOST_WAITING = 2**26
_PART = 2**20
# A change with a longer text is not sent. Then the other one needs everything again.
_LARGEST = 2**22
# So many changes are sent while nobody else can write, and not for more seconds.
_LAST, _LAST_SECONDS = 20, 2
# Nobody uses facts that are older than 100 milliseconds, and to give them is a change.
# So a standby that needs longer than this for several changes, one after the other,
# would stop the zone. Then the zone goes on without it for some time.
_SLOW, _OFTEN = 0.05, 3
_REST = 300
# If a change has waited for longer than this, and in vain, those behind it are refused
# at once for as long. Or a program with many of them could not end.
_PATIENCE = 1
# What a change needs besides its text.
_EXTRA = 200
_TRIES = 3

_TROUBLE = (CallFailed, MirrorRefused, Refusal)


def _name(ktp_id):
    return ktp_id.rpartition(":")[2]


def _say(error):
    return error.message if isinstance(error, Refusal) else str(error)


def _is_too_large(change):
    return len(change["changes"]) > _LARGEST


def _describe(store):
    """Say how far the database is, and from what it goes on. Only what is sure counts."""
    with store.read() as db:
        now = position(db)
    *before, (history, changes) = lines_of(now) or [["", 0]]
    return {
        "place": now["place"],
        "history": history,
        "changes": changes,
        "former": before,
    }


def _read_clock(store):
    """Return the last time that the program has stored, in seconds. It does so all the
    time, so nothing that happens from now on is older."""
    return store.floor("clock")[0]


def _new_history():
    return uuid.uuid4().hex


class _Later(Exception):
    """The other one cannot take anything now."""


class Side:
    """A program that is not in charge, or does not know it yet.

    ``referee`` passes a question on, and returns the answer. ``filled`` tells whether
    this one has data of its own, and ``well`` whether it could work.
    """

    def __init__(self, store, own, *, name, referee, filled, well, steady=steady):
        self.following = Following(store, own)
        self._store = store
        self._name = name
        self._referee = referee
        self._filled = filled
        self._well = well
        self._steady = steady
        self._number = 0
        self._leader = self._complete = None
        self._why = "nobody has said yet who is in charge"

    def turn(self):
        """Ask who is in charge. Return the answer if it is this one."""
        state = _describe(self._store)
        filled = state["place"] == "none" and self._filled()
        if state["place"] == "none" and not filled:
            # A copy of it must not look as if nobody had anything.
            note_up_to_date(self._store, 0)
        question = {
            # The referee knows whether the time for that has come.
            "wish": "take",
            "number": self._number,
            "filled": filled,
            "well": self._well(),
            **state,
        }
        # The referee can have heard this long before its answer comes.
        asked, at = self._steady(), _read_clock(self._store)
        try:
            reply = self._referee(question)
        except _TROUBLE as error:
            self._leader = self._complete = None
            self._why = f"nobody says who is in charge: {_say(error)}"
            return None
        self._number = reply["number"]
        self._leader, self._complete = reply["in_charge"], reply["complete"]
        if self._complete == self._name:
            note_up_to_date(self._store, at)
        if reply["in_charge"] == self._name:
            if question["number"] != reply["number"]:
                # The referee looks whether this database is an old copy, but only at a
                # question that cannot be from before.
                return self.turn()
            if not reply["waits"]:
                return {**reply, "asked": asked}
            self._leader, self._why = None, reply["why"]
            return None
        if reply["in_charge"] is None:
            self._why = reply["why"]
        elif filled:
            self._why = (
                f"{_name(reply['in_charge'])} is in charge, and this one has data of its "
                "own, which would be lost"
            )
        else:
            self._why = None
            self.following.begin()
        return None

    def problem(self):
        """Say why this one follows nobody, or return None."""
        return self._why

    def shown(self):
        """Return what an operator can see."""
        return {
            "in_charge": False,
            "follows": self._leader,
            "complete": self._complete == self._name,
        }


class Leading:
    """The part of the program in charge that shares its changes.

    ``standby`` asks the other program, which can be None. It has a ``name``, and the
    methods of ``Following``. ``reply`` is what ``Side.turn`` has returned, and ``note``
    hears of each record that this one takes over.

    ``turn`` has to be called every second or so. When ``lost`` is true, somebody else is
    in charge, and this one can store nothing any more that both have.
    """

    def __init__(
        self, store, own, *, name, standby, referee, note, reply, well, steady=steady
    ):
        self._store = store
        self._own = own
        self._name = name
        self._standby = standby
        self._referee = referee
        self._well = well
        self._steady = steady
        self.lost = False
        self._number, self._complete = reply["number"], reply["complete"]
        self._confirmed = reply["asked"]
        # How far this one was when the referee has heard it last.
        self._told = None
        # One question after the other, so that the last answer is the newest.
        self._telling = RLock()
        # Whether the referee can believe that the standby has everything. Something from
        # before can still be on its way, so it counts until the referee has said no.
        self._together = standby is not None
        self._failure = "it was not asked yet"
        # Why nobody knows whether a complete standby is still there.
        self._unheard = None
        # How long the standby has needed for each of the last changes, if that was long,
        # and until when nobody asks it.
        self._slow = []
        self._rests_until = self._refuses_until = steady()
        # Whether the standby has changes that this one misses, which then was an old copy,
        # and whether this one has looked at all.
        self._old = self._compared = False
        self._db = self._rows = None
        # The last change, what stands for it, and whether the standby misses it. That is
        # known only when the next one begins.
        self._last = None
        self._queue, self._size = deque(), 0
        self._guard = Lock()
        with store.write() as db:
            history, counts = reply["history"], standby is not None
            lead(db, history=history, note=note, counts=counts)
        # The next change begins this history, if it is not that of the database.
        self._history = _new_history()
        store.share(self)

    # What the store calls. It lets only one transaction happen at a time.

    def attach(self, db):
        self._db = db
        if self._standby is not None:
            self._rows = Rows(db, self._own)

    def begin(self):
        if self._rows is not None:
            self._rows.forget()
            self._settle()

    def end(self, db, *, wait):
        """Give this change to the standby, or let the referee know that it misses it."""
        changes = self._rows.take() if self._rows is not None else ()
        if not changes:
            return
        # Without a word from the referee, another one could be in charge by now.
        silent = self._steady() - self._confirmed > _LEASE
        if self.lost or self._old or silent or self._steady() < self._refuses_until:
            raise NotShared
        now = position(db)
        same = now["history"] == self._history
        change = {
            "history": self._history,
            "number": now["number"] + 1 if same else 1,
            "before": now["digest"],
            "wait": wait,
            "changes": pack(changes),
        }
        after = go_on(db, change)
        self._last = change, after, False
        if self._together:
            began = self._steady()
            try:
                if _is_too_large(change):
                    raise _Later("a change was too large for one message")
                self._check_pace()
                self._standby.take(change)
                self._note_pace(self._steady() - began)
                self._compared = True
                return
            except (*_TROUBLE, _Later) as error:
                self._failure = _say(error)
            if not self._compared:
                self._look_first(now)
            try:
                self._go_alone()
            except NotShared:
                if self._steady() - began > _PATIENCE:
                    self._refuses_until = self._steady() + _PATIENCE
                raise
        self._last = change, after, True

    def _look_first(self, own):
        """The standby has not taken the first change. If it has more than this one, going
        on alone would be wrong."""
        try:
            self._compare(self._standby.state(), own)
        except _Later:
            raise NotShared from None
        except _TROUBLE:
            # It is away. The referee has waited for it.
            pass

    def _compare(self, state, own):
        """Never go on if the standby has changes that somebody was told of and that this
        one misses. After a crash it can have one more, but nobody was told of that."""
        self._old = (count_missing(lines_of(own), lines_of(state)) or 0) > 1
        self._compared = True
        if self._old:
            with suppress(*_TROUBLE):
                self._ask("behind")
            raise _Later("it has changes that this one misses")

    def _note_pace(self, seconds):
        self._slow = [*self._slow, seconds] if seconds > _SLOW else []

    def _check_pace(self):
        if len(self._slow) >= _OFTEN:
            most, self._slow = max(self._slow), []
            self._rests_until = self._steady() + _REST
            raise _Later(
                "it is too slow for decisions in time. For one change it has needed "
                f"{most * 1000:.0f} milliseconds"
            )

    def _settle(self):
        """Keep the last change for the standby, if that misses it."""
        if self._last is None:
            return
        (change, digest, missed), self._last = self._last, None
        if position(self._db)["digest"] != digest:
            # It never happened, but the standby can have it. So the next change must not
            # look as if it was the same one.
            self._history = _new_history()
        elif missed:
            with self._guard:
                if _is_too_large(change):
                    self._forget_queue()
                    return
                self._queue.append((change, digest))
                self._size += len(change["changes"]) + _EXTRA
                while self._size > _MOST_WAITING:
                    self._remove_first()

    def _remove_first(self):
        change, _ = self._queue.popleft()
        self._size -= len(change["changes"]) + _EXTRA

    def _forget_queue(self):
        self._queue.clear()
        self._size = 0

    # What it says to the referee.

    def _ask(self, wish):
        with self._telling:
            # The referee can have heard this long before its answer comes.
            asked, about = self._steady(), _describe(self._store)
            reply = self._referee(
                {
                    "wish": wish,
                    "number": self._number,
                    "filled": False,
                    "well": self._well() and not self._old,
                    **about,
                }
            )
            self._number, self._complete = reply["number"], reply["complete"]
            # If the operator has given it the charge anew, it has to begin anew, too.
            lines = *about["former"], (about["history"], about["changes"])
            again = reply["history"] not in dict(lines)
            self.lost = self.lost or again or reply["in_charge"] != self._name
            self._confirmed, self._told = asked, about

    def _go_alone(self):
        """Go on without the standby, if the referee knows it. Otherwise nothing more can
        be done, because the other one could take over with a hole."""
        for _ in range(_TRIES):
            with self._telling:
                before = self._number
                try:
                    self._ask("alone")
                except _TROUBLE as error:
                    self._failure = _say(error)
                    raise NotShared from None
                if self.lost:
                    raise NotShared
                # Whatever is still on its way has a lower number, and counts no more.
                if self._complete is None and self._number > before:
                    self._together = False
                    # The standby can have the change that is made just now, but none of
                    # those after it.
                    self._history = _new_history()
                    name = _name(self._standby.name)
                    _LOG.warning("%s misses changes: %s", name, self._failure)
                    return
        raise NotShared

    def _say_together(self):
        """Let the referee know that the standby has everything. Nobody can write now."""
        self._unheard = None
        # The referee can hear this although its answer is lost.
        self._together = True
        for _ in range(_TRIES):
            if self._complete == self._standby.name:
                return
            self._ask("together")

    def turn(self):
        """Report, and give the standby what it misses."""
        if self.lost:
            return
        before, at = self._confirmed, _read_clock(self._store)
        due = self._report()
        if self._confirmed != before and not (self.lost or self._old):
            # Another one can be in charge later, and then this one misses what follows.
            note_up_to_date(self._store, at)
        if self._standby is None or self.lost:
            return
        try:
            unsure = not self._compared or self._complete != self._standby.name
            if self._together and (due or unsure):
                self._check()
            if not self._together and self._steady() >= self._rests_until:
                self._catch_up()
        except (*_TROUBLE, _Later) as error:
            self._failure = self._unheard = _say(error)

    def _report(self):
        """Do this if it is time, and return whether it was. The referee also has to know
        how far this one is, so that it notices an old copy later."""
        due = self._steady() - self._confirmed >= _REPORT_EVERY
        if due or _describe(self._store) != self._told:
            try:
                self._ask("behind" if self._old else "look")
            except _TROUBLE as error:
                _LOG.warning("nobody confirms who is in charge: %s", _say(error))
        return due

    def _check(self):
        """Look whether the standby still has everything."""
        with self._store.write() as db:
            state, own = self._standby.state(), position(db)
            self._compare(state, own)
            if state["digest"] == own["digest"]:
                self._say_together()
            else:
                self._failure = "it has something else"
                self._go_alone()

    def _catch_up(self):
        state = self._standby.state()
        if state["busy"]:
            raise _Later("it is just taking everything")
        if state["place"] != "second":
            raise _Later("it does not follow this one yet")
        with self._store.write() as db:
            own = position(db)
        self._compare(state, own)
        if state["version"] != own["version"]:
            raise _Later("its tables are of another version")
        reached = state["digest"]
        if not self._skip(reached, own["digest"]):
            reached = self._fill(reached)
        while len(self._queue) > _LAST:
            reached = self._pass_on()
            self._report()
        with self._store.write() as db:
            until = self._steady() + _LAST_SECONDS
            while self._queue:
                if self._steady() > until:
                    raise _Later("it needs too long for the changes that it misses")
                reached = self._pass_on()
            if reached != position(db)["digest"]:
                raise _Later("it misses something that is not kept any more")
            self._say_together()

    def _skip(self, reached, own):
        """Drop what the standby has already. Return whether the rest is all it misses."""
        with self._guard:
            if any(change["before"] == reached for change, _ in self._queue):
                while self._queue[0][0]["before"] != reached:
                    self._remove_first()
                return True
            if reached != own:
                return False
            # It had everything, and only its last answer was lost.
            self._forget_queue()
            return True

    def _pass_on(self):
        """Send the oldest change that waits, and return what stands for all that the
        standby has then. It refuses one that does not go on from where it is."""
        with self._guard:
            change, digest = first = self._queue[0]
        self._standby.take(change)
        with self._guard:
            if self._queue and self._queue[0] is first:
                self._remove_first()
        return digest

    def _fill(self, reached):
        """Send everything, as it is at one moment, and return what stands for it."""
        with self._store.read() as db:
            with self._store.write():
                # The first look decides which moment the reader sees.
                now = position(db)
                with self._guard:
                    self._forget_queue()
            content = digest_of_parts(self._send_parts(db))
        names = "former", "history", "number", "sure", "digest"
        about = {name: now[name] for name in names}
        self._standby.filled(content=content, instead_of=reached, **about)
        return now["digest"]

    def _send_parts(self, db):
        """Send all that ``db`` shows, and return each part once it is there."""
        # The first part ends what was not completed, so there always is one.
        parts = chain([[]], everything(db, self._own, size=_PART))
        for number, part in enumerate(parts):
            text = pack(part)
            self._standby.fill(number, text)
            yield text
            self._report()

    # What everybody can know.

    def problem(self):
        """Say why this one may not work now, or return None."""
        if self.lost:
            return "another one is in charge"
        if self._old:
            return (
                f"{_name(self._name)} misses changes that {_name(self._standby.name)} "
                "has, so its database was an old copy. See ktp-admin oracle give"
            )
        silent = self._steady() - self._confirmed
        if self._standby is not None and silent > _LEASE:
            return f"that this one is in charge was not confirmed for {_LEASE} seconds"
        return None

    def _is_complete(self):
        return self._standby is not None and self._complete == self._standby.name

    def warnings(self):
        if self._standby is None:
            return []
        name = _name(self._standby.name)
        if not self._is_complete():
            return [f"{name} misses changes, and cannot take over: {self._failure}"]
        if self._unheard is None:
            return []
        return [f"nobody knows whether {name} could take over now: {self._unheard}"]

    def shown(self):
        """Return what an operator can see."""
        return {
            "in_charge": not self.lost,
            "standby": self._standby and self._standby.name,
            "complete": self._is_complete(),
        }
