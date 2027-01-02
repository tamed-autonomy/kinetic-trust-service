"""Tell the enforcement point at once that something was taken away.

It asks for new facts before each request, and uses them for a moment only. So a
change counts very soon in any case. An enforcement point that confirms a stop has
also dropped the facts that it already had.

KTP's software profile permits nothing if nobody knows how long a stop takes. So the
Oracle measures each one, and sends one about nobody from time to time.
"""

import asyncio
import logging
import math
from contextlib import suppress

from ..common.client import CallFailed
from ..common.clock import steady
from ..common.records import new_record

__all__ = ["CONFIRMED", "STOP_HEADER", "Stops"]

STOP_HEADER = "X-KTP-Stop"
CONFIRMED, _UNCONFIRMED = "complete", "unconfirmed"

_PATH = "/v1/stops"
# The operator waits for this, and the change itself is stored already.
_LONGEST_WAIT = 2
# No agent can have this name.
_NOBODY = "nobody"
# After a trouble the next one follows in as many seconds.
_SOON = 1
_LOG = logging.getLogger(__name__)


def _run_in(reply):
    match reply.json():
        case {"known_run": str() as run}:
            return run
    raise CallFailed("it does not say which run it knows")


class Stops:
    """``pep`` is the link to the enforcement point. Many stops can come at once.

    ``progress`` says how far the memory of this Oracle has come, ``longest`` how many
    milliseconds a stop may take, and ``every`` in how many seconds that is measured
    again.
    """

    def __init__(
        self, pep, store, *, put, now, progress, longest, every, steady=steady
    ):
        self._pep = pep
        self._store = store
        self._put = put
        self._now = now
        self._progress = progress
        self._longest = longest
        self._every = every
        self._steady = steady
        self._last = None
        # When that one began, and whether another one has to follow it soon.
        self._began = -math.inf
        self._trouble = asyncio.Event()
        # When each one began that nobody has confirmed yet, on both clocks.
        self._open = ()

    @property
    def last(self):
        """Return how long the last one took, in milliseconds, and when that was. It is
        None before the first one, and there is a None in it if nobody has confirmed that,
        or not in the time that a stop may take."""
        now = self._steady()
        for began, at in self._open:
            # One that has ended meanwhile says more than an older one.
            if began >= self._began and (now - began) * 1000 > self._longest:
                return {"took_ms": None, "measured_at": at}
        return self._last

    async def watch(self):
        """Know at any time how long a stop takes."""
        while True:
            await self.probe()
            # A real one can take too long as well, and then nobody can do anything.
            with suppress(TimeoutError):
                async with asyncio.timeout(self._every):
                    await self._trouble.wait()
                await asyncio.sleep(_SOON)

    async def probe(self):
        """Send a stop that changes nothing, in the way of all others. Return whether it
        was confirmed."""
        return await self._send({"event": "probe", "agent_id": _NOBODY}) is None

    def warnings(self):
        """Say that nobody can do anything because a stop would come too late."""
        if (last := self.last) is None:
            return []
        if (took := last["took_ms"]) is None:
            return [
                "no action can be done: the enforcement point has not confirmed the last "
                "stop"
            ]
        if took > self._longest:
            return [
                f"no action can be done: the last stop took {took} ms, and the rules "
                f"allow {self._longest}"
            ]
        return []

    async def tell(self, event, agent=None):
        """Send a stop for one agent, or for all. Return the header that says how it
        went. The change has to be stored before, because the answer to the next
        question already has to include it."""
        stop = {"event": event, "agent_id": agent}
        why = await self._send(stop)
        if why is None:
            return {STOP_HEADER: CONFIRMED}
        _LOG.warning("the enforcement point has not confirmed %s: %s", event, why)
        try:
            await asyncio.to_thread(self._note, stop, why)
        except Exception:
            # The operator still has to hear that nobody confirmed it.
            _LOG.exception("this could not be recorded")
        return {STOP_HEADER: _UNCONFIRMED}

    async def _send(self, stop):
        """Return why nobody confirmed the stop, or None. Measure how long that took."""
        at, began = self._now(), self._steady()
        self._open = (*self._open, one := (began, at))
        try:
            reply = await self._ask(stop, began + _LONGEST_WAIT)
            why = None if reply.status == 204 else f"it answers {reply.status}"
        except CallFailed as error:
            why = str(error)
        finally:
            self._open = tuple(each for each in self._open if each is not one)
        took = math.ceil((self._steady() - began) * 1000)
        if began < self._began:
            # A newer one has ended before this one, and says more.
            return why
        self._began = began
        self._last = {"took_ms": took if why is None else None, "measured_at": at}
        if why is None and took <= self._longest:
            self._trouble.clear()
        else:
            self._trouble.set()
        return why

    async def _ask(self, stop, until):
        """Send it. Hearing of a stop twice changes nothing."""
        former = None
        for _ in range(2):
            if (seconds := until - self._steady()) <= 0:
                raise CallFailed("there was no time to say what became of a former run")
            reply = await self._pep.ask(
                *("POST", _PATH, {**stop, "state": self._progress.now(former)}),
                seconds=seconds,
                again=True,
            )
            if reply.status != 200:
                break
            # It knows another run of this Oracle, and has to hear what became of that.
            former = _run_in(reply)
        return reply

    def _note(self, stop, why):
        content = {"event": "stop_unconfirmed", "stop": stop["event"], "why": why}
        record = new_record(
            "system_event", at=self._now(), agent_id=stop["agent_id"], content=content
        )
        with self._store.write() as db:
            self._put(db, record)
