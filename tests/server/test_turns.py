"""Who may start a piece of work, and when."""

import asyncio
import unittest
from unittest.mock import patch

from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.turns import Allowance, Turns

TIME = "kinetic_trust_service.server.common.turns.time.monotonic"


class Steady:
    """A clock that the test sets."""

    def __init__(self, test):
        self.now = 1000.0
        clock = patch(TIME, lambda: self.now)
        clock.start()
        test.addCleanup(clock.stop)


class Allowing(unittest.TestCase):
    def setUp(self):
        self.clock = Steady(self)

    def test_it_comes_back_evenly(self):
        allowance = Allowance(4, seconds=8)
        self.assertEqual([allowance.take() for _ in range(5)], [True] * 4 + [False])
        self.clock.now += 1.9
        self.assertFalse(allowance.take())
        self.clock.now += 0.2
        self.assertTrue(allowance.take())
        self.assertFalse(allowance.take())

    def test_nobody_saves_more_than_all_of_it(self):
        allowance = Allowance(2)
        self.clock.now += 100
        self.assertEqual([allowance.take() for _ in range(3)], [True, True, False])


class Waiting(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.clock = Steady(self)
        self.turns = Turns(3, seconds=10)
        self.running, self.most, self.done = 0, 0, []
        self.go = asyncio.Event()

    async def work(self, caller):
        async with self.turns.take(caller):
            self.running += 1
            self.most = max(self.most, self.running)
            await self.go.wait()
            self.done.append(caller)
            self.running -= 1

    async def begin(self, *callers):
        tasks = [asyncio.create_task(self.work(caller)) for caller in callers]
        for _ in range(5):
            await asyncio.sleep(0)
        return tasks

    async def test_one_after_the_other(self):
        tasks = await self.begin("a", "b", "c")
        self.go.set()
        await asyncio.gather(*tasks)
        self.assertEqual(self.done, ["a", "b", "c"])
        self.assertEqual(self.most, 1)

    async def test_several_at_once(self):
        """For work that only waits for somebody else."""
        self.turns = Turns(3, seconds=10, at_once=2)
        tasks = await self.begin("a", "b", "c")
        self.assertEqual(self.running, 2)
        self.go.set()
        await asyncio.gather(*tasks)
        self.assertEqual((self.most, len(self.done)), (2, 3))

    async def test_nobody_waits_twice(self):
        """Otherwise one caller could make the queue long for everybody."""
        for first in ("a", "b"):
            with self.subTest(first=first):
                self.go.clear()
                tasks = await self.begin("a", "b")
                with self.assertRaises(Refusal) as caught:
                    await self.work(first)
                refusal = caught.exception
                self.assertEqual((refusal.status, refusal.code), (429, "RATE_LIMITED"))
                self.assertEqual(refusal.headers, {"Retry-After": "1"})
                self.go.set()
                await asyncio.gather(*tasks)
                self.clock.now += 100
                await self.work(first)

    async def test_nobody_comes_too_often(self):
        self.go.set()
        for _ in range(3):
            await self.work("a")
        with self.assertRaises(Refusal):
            await self.work("a")
        # That is no matter for the others.
        await self.work("b")
        self.clock.now += 4
        await self.work("a")

    async def test_an_error_ends_a_turn(self):
        with self.assertRaises(ValueError):
            async with self.turns.take("a"):
                raise ValueError
        self.go.set()
        await self.work("a")

    async def test_somebody_who_leaves_the_queue_can_come_again(self):
        first, second = await self.begin("a", "b")
        second.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await second
        self.go.set()
        await first
        await self.work("b")
        self.assertEqual(self.done, ["a", "b"])


if __name__ == "__main__":
    unittest.main()
