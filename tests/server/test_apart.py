"""Work with a disk that may never answer."""

import asyncio
import threading
import unittest

from kinetic_trust_service.server.common.apart import apart


class Apart(unittest.IsolatedAsyncioTestCase):
    async def test_what_the_work_returns_or_raises(self):
        self.assertEqual(await apart(lambda: 5, name="a disk"), 5)

        def fail():
            raise OSError("no disk")

        with self.assertRaisesRegex(OSError, "no disk"):
            await apart(fail, name="a disk")

    async def test_an_answer_that_nobody_waits_for_any_more(self):
        """It comes too late, and that is no trouble."""
        troubles, answer = [], threading.Event()
        asyncio.get_running_loop().set_exception_handler(
            lambda loop, about: troubles.append(about)
        )
        waiting = asyncio.create_task(apart(answer.wait, name="a slow disk"))
        await asyncio.sleep(0)
        (thread,) = [
            each for each in threading.enumerate() if each.name == "a slow disk"
        ]
        waiting.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await waiting
        answer.set()
        await asyncio.to_thread(thread.join)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertEqual(troubles, [])


if __name__ == "__main__":
    unittest.main()
