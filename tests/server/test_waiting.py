"""A thread asks another program, and waits for the answer."""

import asyncio
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from kinetic_trust_service.server.common.client import CallFailed
from kinetic_trust_service.server.common.waiting import Waiting


class FakeLink:
    """Answers with what it was asked, after ``pause`` seconds."""

    def __init__(self, pause=0):
        self.pause, self.loops, self.closed = pause, set(), 0
        self.ended = 0

    async def ask(self, *question, **more):
        self.loops.add(id(asyncio.get_running_loop()))
        try:
            await asyncio.sleep(self.pause)
        except asyncio.CancelledError:
            self.ended += 1
            raise
        if question[0] == "FAIL":
            raise CallFailed("no")
        return question, more

    async def close(self):
        self.closed += 1


class WaitingCase(unittest.TestCase):
    def setUp(self):
        self.link = FakeLink()
        self.waiting = Waiting()
        self.addCleanup(self.waiting.close)
        self.ask = self.waiting.link(self.link)

    def test_an_answer(self):
        found = self.ask("GET", "/v1/standby", seconds=2)
        self.assertEqual(found, (("GET", "/v1/standby"), {"seconds": 2}))
        with self.assertRaisesRegex(CallFailed, "^no$"):
            self.ask("FAIL", "/", seconds=2)

    def test_several_threads_use_one_connection(self):
        """A connection belongs to one event loop. Nobody waits for the others."""
        self.link.pause = 0.5
        began = time.monotonic()
        with ThreadPoolExecutor(8) as pool:
            found = pool.map(lambda n: self.ask("GET", n, seconds=2), range(8))
            self.assertEqual([question[1] for question, _ in found], list(range(8)))
        # One after the other, they would take four seconds.
        self.assertLess(time.monotonic() - began, 3.5)
        self.assertEqual(len(self.link.loops), 1)

    def test_no_answer_at_all(self):
        """The link has a limit of its own. This is for one that does not keep it."""
        self.link.pause = 60
        with self.assertRaisesRegex(CallFailed, "in time"):
            self.ask("GET", "/", seconds=-0.9)
        # Nobody needs the answer any more, so the question ends as well.
        until = time.monotonic() + 5
        while not self.link.ended and time.monotonic() < until:
            time.sleep(0.01)
        self.assertEqual(self.link.ended, 1)

    def test_the_end(self):
        """Whoever still asks then hears that it failed."""
        self.link.pause = 60
        with ThreadPoolExecutor(1) as pool:
            asked = pool.submit(self.ask, "GET", "/", seconds=30)
            while not self.link.loops:
                time.sleep(0.01)
            began = time.monotonic()
            self.waiting.close()
            with self.assertRaises(CallFailed):
                asked.result(5)
        self.assertLess(time.monotonic() - began, 5)
        self.assertEqual((self.link.ended, self.link.closed), (1, 1))
        with self.assertRaisesRegex(CallFailed, "ends"):
            self.ask("GET", "/", seconds=1)
        self.waiting.close()
        self.assertEqual(self.link.closed, 1)
        names = [thread.name for thread in threading.enumerate()]
        self.assertNotIn("ktp-waiting", names)


if __name__ == "__main__":
    unittest.main()
