"""Tell the enforcement point at once that something was taken away.

It asks for new facts before each request, and uses them for a moment only. So a
change counts very soon in any case. An enforcement point that confirms a stop has
also dropped the facts that it already had.
"""

import asyncio
import logging

from ..common.client import CallFailed
from ..common.records import new_record

__all__ = ["CONFIRMED", "STOP_HEADER", "Stops"]

STOP_HEADER = "X-KTP-Stop"
CONFIRMED, _UNCONFIRMED = "complete", "unconfirmed"

_PATH = "/v1/stops"
# The operator waits for this, and the change itself is stored already.
_LONGEST_WAIT = 2
_LOG = logging.getLogger(__name__)


class Stops:
    """``connect`` makes a client for the enforcement point.

    One is enough for all stops. The enforcement point allows each program only a few
    connections, and many stops can come at once.
    """

    def __init__(self, connect, store, *, put, now):
        self._connect = connect
        self._store = store
        self._put = put
        self._now = now
        self._client = None

    async def hold(self):
        """Run as long as the program does, and end the connection then."""
        try:
            await asyncio.Event().wait()
        finally:
            if self._client is not None:
                await self._client.close()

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
        """Return why nobody confirmed the stop, or None."""
        try:
            if self._client is None:
                self._client = self._connect()
            # Hearing of a stop twice changes nothing.
            reply = await self._client.ask(
                "POST", _PATH, stop, seconds=_LONGEST_WAIT, again=True
            )
        except CallFailed as error:
            return str(error)
        except Exception as error:
            _LOG.exception("a stop could not be sent")
            return type(error).__name__
        return None if reply.status == 204 else f"it answers {reply.status}"

    def _note(self, stop, why):
        content = {"event": "stop_unconfirmed", "stop": stop["event"], "why": why}
        record = new_record(
            "system_event", at=self._now(), agent_id=stop["agent_id"], content=content
        )
        with self._store.write() as db:
            self._put(db, record)
