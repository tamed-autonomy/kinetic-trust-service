"""Who may start a piece of work now, and who has to wait or to come again."""

import asyncio
import time
from contextlib import asynccontextmanager

from .refusal import too_much

__all__ = ["Allowance", "Turns"]


class Allowance:
    """How much more one caller may use now, of what comes back all the time.

    After ``seconds`` without any use, the whole ``amount`` is there again.
    """

    def __init__(self, amount, *, seconds=1):
        self._amount = amount
        self._rate = amount / seconds
        self._left = amount
        self._at = time.monotonic()

    def take(self, amount=1):
        now = time.monotonic()
        self._left = min(self._amount, self._left + (now - self._at) * self._rate)
        self._at = now
        if self._left < amount:
            return False
        self._left -= amount
        return True


class Turns:
    """Let callers do heavy work one after the other.

    Python calculates one thing at a time, so more at once would only make everybody
    late. Nobody can fill the queue: each caller is in it once, and may come only
    ``amount`` times in ``seconds``. For work that only waits for somebody else, more
    callers than one can have their turn ``at_once``.
    """

    def __init__(self, amount, *, seconds, at_once=1):
        self._amount = amount
        self._seconds = seconds
        self._turn = asyncio.Semaphore(at_once)
        self._present = set()
        # One for each certificate that ever came, and the operator makes those.
        self._allowances = {}

    def _allowed(self, caller):
        if caller not in self._allowances:
            self._allowances[caller] = Allowance(self._amount, seconds=self._seconds)
        return self._allowances[caller].take()

    @asynccontextmanager
    async def take(self, caller):
        """Wait for the turn of ``caller``, or raise Refusal at once."""
        if caller in self._present or not self._allowed(caller):
            raise too_much()
        self._present.add(caller)
        try:
            async with self._turn:
                yield
        finally:
            self._present.discard(caller)
