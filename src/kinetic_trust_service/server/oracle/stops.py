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
    """``pep`` is the link to the enforcement point. Many stops can come at once."""

    def __init__(self, pep, store, *, put, now):
        self._pep = pep
        self._store = store
        self._put = put
        self._now = now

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
            # Hearing of a stop twice changes nothing.
            reply = await self._pep.ask(
                "POST", _PATH, stop, seconds=_LONGEST_WAIT, again=True
            )
        except CallFailed as error:
            return str(error)
        return None if reply.status == 204 else f"it answers {reply.status}"

    def _note(self, stop, why):
        content = {"event": "stop_unconfirmed", "stop": stop["event"], "why": why}
        record = new_record(
            "system_event", at=self._now(), agent_id=stop["agent_id"], content=content
        )
        with self._store.write() as db:
            self._put(db, record)
