"""Ask another program from a thread that has to wait for the answer.

A change is stored in a thread, and it must not count before others have it. That thread
cannot use the event loop of the program: whatever holds up the loop would hold up the
change, and the other way round. So these questions have a loop of their own.
"""

import asyncio
from concurrent.futures import CancelledError
from threading import Lock, Thread

from .client import CallFailed

__all__ = ["Waiting"]

# How much longer than the link itself this waits.
_MORE = 1


class Waiting:
    """One loop in a thread, for all links of a program that threads use."""

    def __init__(self):
        self._loop = asyncio.new_event_loop()
        self._links = []
        self._lock = Lock()
        self._closed = False
        self._thread = Thread(target=self._run, name="ktp-waiting", daemon=True)
        self._thread.start()

    def _run(self):
        try:
            self._loop.run_forever()
        finally:
            self._loop.close()

    def link(self, link):
        """Return a function that asks like ``link.ask``, but waits. Whatever goes wrong
        is a CallFailed."""
        self._links.append(link)

        def ask(*question, seconds, **more):
            coroutine = link.ask(*question, seconds=seconds, **more)
            with self._lock:
                if self._closed:
                    coroutine.close()
                    raise CallFailed("this program ends")
                asked = asyncio.run_coroutine_threadsafe(coroutine, self._loop)
            try:
                return asked.result(seconds + _MORE)
            except TimeoutError:
                asked.cancel()
                raise CallFailed("no answer in time") from None
            except CancelledError:
                raise CallFailed("this program ends") from None

        return ask

    def close(self):
        """End every connection. Whoever still waits hears that it failed."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            ended = asyncio.run_coroutine_threadsafe(self._end(), self._loop)
        ended.result()
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()

    async def _end(self):
        others = asyncio.all_tasks() - {asyncio.current_task()}
        for task in others:
            task.cancel()
        await asyncio.gather(*others, return_exceptions=True)
        for link in self._links:
            await link.close()
