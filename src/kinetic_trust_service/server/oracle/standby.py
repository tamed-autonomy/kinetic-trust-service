"""The Oracle that is not in charge: it stores what the other one does, and waits.

KTP-CORE wants a standby that takes over by itself, and names no protocol. So this is
this package's choice. The enforcement point says who is in charge, and the one in charge
sends each change before it counts. See ``common/leading.py`` for why nothing gets lost.
"""

import asyncio
from functools import partial

from ..common.client import CallFailed, Link
from ..common.leading import Side
from ..common.mirror import MirrorRefused, are_lines, position
from ..common.program import Program
from ..common.refusal import Refusal
from ..common.waiting import Waiting
from ..common.web import Response, Route, json_response
from .progress import Progress

__all__ = ["OWN", "Other", "Standby", "has_data", "referee"]

# What only one of the two has. Each has a name, keys and a clock of its own, and a place
# of its own in the chain of the Flight Recorder. Nobody asks for facts about a proof
# that another Oracle has signed, and a proof lasts ten seconds.
OWN = frozenset(
    {
        *("owner", "floors", "signing_keys", "receipts", "witness", "unnamed"),
        *("proofs", "runs"),
    }
)
# An Oracle with a row in one of these is not new.
_DATA = (
    *("agents", "former_agents", "breaches", "attestations", "soul_answers"),
    "restrictions",
)

_PAGE = "/v1/standby"
_CHARGE = "/v1/charge"
# This package's choices. The operator or an agent waits for the first, and nobody for the
# second.
_SHORT, _LONG = 2, 5
# So often each of them looks who is in charge, in seconds.
_PAUSE = 1
# The longest text of a change, or of a part of everything, with a sign before each quote.
_LARGEST = 2**24
# What the other Oracle may do here. It sends every change by itself.
_LIMITS = {"requests": 10_000, "data": 2**26, "receive_seconds": 10}

_OTHER = frozenset({"oracle"})


def _check(reply, status):
    """Return the ``reply`` if it is the expected one."""
    if reply.status != status:
        raise CallFailed(f"it answers {reply.status} {reply.code()}")
    return reply


def _read(reply, **types):
    """Return an answer that has exactly these members, each of one of its types."""
    found = _check(reply, 200).json()
    if found.keys() != types.keys() or any(
        type(found[name]) not in allowed for name, allowed in types.items()
    ):
        raise CallFailed("the answer is not of the expected form")
    return found


def referee(ask):
    """Return the function that asks the enforcement point who is in charge."""

    def pass_on(question):
        reply = ask("POST", _CHARGE, question, seconds=_SHORT, again=True)
        text = str, type(None)
        names = "in_charge", "complete", "history", "why"
        more = dict.fromkeys(names, text)
        return _read(reply, number=(int,), waits=(bool,), **more)

    return pass_on


class Other:
    """The standby, for the Oracle in charge. Each question can be asked again."""

    def __init__(self, name, ask):
        self.name = name
        self._ask = ask

    def state(self):
        reply = self._ask("GET", _PAGE, seconds=_SHORT)
        texts = dict.fromkeys(("place", "history", "digest"), (str,))
        numbers = dict.fromkeys(("number", "sure", "version"), (int,))
        found = _read(reply, **texts, **numbers, former=(list,), busy=(bool,))
        if not are_lines(found["former"]):
            raise CallFailed("the answer is not of the expected form")
        return found

    def _send(self, page, body, seconds):
        reply = self._ask("POST", _PAGE + page, body, seconds=seconds, again=True)
        _check(reply, 204)

    def take(self, change):
        self._send("/changes", change, _SHORT)

    def fill(self, part, text):
        self._send("/filling", {"part": part, "changes": text}, _LONG)

    def filled(self, **about):
        self._send("/filled", about, _LONG)


def has_data(store):
    """Tell whether this Oracle knows anything that somebody has told it."""
    with store.read() as db:
        return any(
            db.execute(f"SELECT EXISTS (SELECT 1 FROM {table})").fetchone()[0]
            for table in _DATA
        )


class Standby:
    """The program and its ``routes``. It ends when this Oracle is in charge.

    ``lead`` gets the answer that says so, and returns the program that comes next.
    """

    def __init__(self, directory, zone_directory, *, ask, upgrades, purposes, lead):
        self.program = program = Program(
            directory,
            zone_directory,
            kind="oracle",
            upgrades=upgrades,
            ask=ask,
            purposes=purposes,
            limits_for={"oracle": _LIMITS},
        )
        try:
            self._make(program, lead)
        except BaseException:
            program.close()
            raise

    def _make(self, program, lead):
        # What follows from a receipt is stored by the one in charge. As long as that can
        # be this one, its records wait. Otherwise, the other one sends them as well.
        program.outbox.holds = lambda db: position(db)["place"] != "second"
        # Nobody has stored anything in this run yet.
        program.ends.append(Progress(program.store).leave)
        self._lead = lead
        self.reply = None
        self._well = False
        waiting = Waiting()
        program.ends.append(waiting.close)
        ask_pep = waiting.link(Link(partial(program.client, "pep")))
        self.side = Side(
            program.store,
            OWN,
            name=program.ktp_id,
            referee=referee(ask_pep),
            filled=partial(has_data, program.store),
            well=lambda: self._well,
        )
        program.charge = self.side.shown
        program.checks.append(self.side.problem)
        program.tasks.append(self._wait)
        body = {"callers": _OTHER, "body": _LARGEST}
        self.routes = (
            Route("GET", _PAGE, self._show, callers=_OTHER),
            Route("POST", f"{_PAGE}/changes", self._take, **body),
            Route("POST", f"{_PAGE}/filling", self._fill, **body),
            Route("POST", f"{_PAGE}/filled", self._end_filling, callers=_OTHER),
            Route("*", "*", self._refuse, malformed=True),
        )

    async def _wait(self):
        """Ask who is in charge, until it is this one."""
        while True:
            self.reply = await asyncio.to_thread(self._turn)
            if self.reply is not None:
                return
            await asyncio.sleep(_PAUSE)

    def _turn(self):
        # That comes from the other one, like everything that is missing here because of
        # it. As long as nobody has confirmed it, this one does not take over by itself.
        self.program.restored.read()
        self._well = not self.program.problems(besides=self.side.problem)
        return self.side.turn()

    def follow_up(self):
        """Return the program that comes next, or None."""
        return self.reply and self._lead(self.reply)

    def _check_other(self, request):
        if request.caller.ktp_id != self.program.other:
            raise Refusal(
                403, "CALLER_NOT_PERMITTED", "The zone does not declare this Oracle"
            )

    async def _show(self, request):
        self._check_other(request)
        return json_response(await asyncio.to_thread(self.side.following.state))

    async def _store(self, function, *arguments, **more):
        try:
            await asyncio.to_thread(partial(function, *arguments, **more))
        except MirrorRefused as error:
            raise Refusal(400, "BAD_REQUEST", str(error)) from None
        return Response(204)

    async def _take(self, request):
        self._check_other(request)
        change = request.members(
            history=str, number=int, before=str, wait=bool, changes=str
        )
        return await self._store(self.side.following.take, change)

    async def _fill(self, request):
        self._check_other(request)
        part = request.members(part=int, changes=str)
        return await self._store(
            self.side.following.fill, part["part"], part["changes"]
        )

    async def _end_filling(self, request):
        self._check_other(request)
        texts = dict.fromkeys(("content", "instead_of", "history", "digest"), str)
        about = request.members(**texts, number=int, sure=int, former=list)
        if not are_lines(about["former"]):
            raise Refusal(400, "BAD_REQUEST", "former: these are no histories")
        return await self._store(self.side.following.filled, **about)

    async def _refuse(self, request):
        """The caller has to ask the other one. This one would not know the latest."""
        raise Refusal(503, "NOT_IN_CHARGE", "This Oracle is not in charge")
