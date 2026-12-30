"""Time that a program may trust."""

import asyncio
import logging
import struct
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from kinetic_trust_service.server.common.clock import (
    _STEADY,
    TimeServerFailed,
    TrustedClock,
    ask_time_server,
)

NOW = 1_800_000_000
MODULE = "kinetic_trust_service.server.common.clock"
_ERA = 2_208_988_800  # seconds from 1900 to 1970


class ClockCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.wall, self.steady = float(NOW), 100.0
        times = SimpleNamespace(
            time=lambda: self.wall, clock_gettime=lambda which: self.steady
        )
        patcher = patch(f"{MODULE}.time", times)
        patcher.start()
        self.addCleanup(patcher.stop)
        logging.getLogger("kinetic_trust_service.server").setLevel(logging.CRITICAL)
        self.addCleanup(
            logging.getLogger("kinetic_trust_service.server").setLevel, logging.NOTSET
        )

    def later(self, seconds, *, wall=None):
        """Let time pass. ``wall`` is what the computer's clock makes of it."""
        self.steady += seconds
        self.wall += seconds if wall is None else wall

    def clock(self, *offsets, floor=0):
        """Return a clock whose servers answer with these offsets, or None."""
        self.offsets = list(offsets)

        async def ask(number):
            if self.offsets[number] is None:
                raise TimeServerFailed("silent")
            return self.offsets[number]

        return TrustedClock(range(len(offsets)), floor=floor, ask=ask)

    def assertTrusted(self, clock, expected=True):
        reading = clock.read()
        self.assertEqual((reading.time, reading.healthy), (int(self.wall), expected))


class WithoutServers(ClockCase):
    async def test_the_computers_clock_counts(self):
        clock = self.clock()
        self.assertTrusted(clock)
        self.later(86_400 * 30)
        self.assertTrusted(clock)
        self.assertFalse(clock.checked)

    async def test_records_need_milliseconds(self):
        clock = self.clock()
        self.later(0.25)
        self.assertEqual(clock.milliseconds(), NOW * 1000 + 250)

    async def test_ordinary_drift_is_allowed(self):
        clock = self.clock()
        self.later(86_400, wall=86_400 * 0.9995)
        self.assertTrusted(clock)

    async def test_a_clock_that_was_set_back_is_not_trusted(self):
        clock = self.clock()
        self.assertTrusted(clock)
        self.later(10, wall=-50)
        self.assertTrusted(clock, False)
        self.later(60)
        self.assertTrusted(clock, False)

    async def test_many_small_set_backs_count_as_one_large_one(self):
        clock = self.clock()
        for _ in range(10):
            self.later(10, wall=9.5)
            clock.read()
        self.assertTrusted(clock, False)

    async def test_a_clock_that_was_set_forward_is_not_trusted(self):
        """Its time would be stored, and the right time would be too early for good."""
        clock = self.clock()
        self.assertTrusted(clock)
        self.later(10, wall=86_400 * 1000)
        self.assertTrusted(clock, False)
        self.assertEqual(clock.latest, NOW)
        self.later(10, wall=20 - 86_400 * 1000)
        self.assertTrusted(clock)

    async def test_a_wrong_clock_does_not_become_right_with_the_time(self):
        clock = self.clock()
        for _ in range(3000):
            self.later(300)
            clock.read()
        self.later(5, wall=-600)
        self.assertTrusted(clock, False)
        for _ in range(3000):
            self.later(300)
            clock.read()
        self.assertGreater(self.wall, clock.latest)
        self.assertTrusted(clock, False)

    async def test_a_small_correction_is_forgotten_with_the_time(self):
        clock = self.clock()
        for _ in range(10):
            self.later(1000, wall=1000.9)
            clock.read()
        self.assertTrusted(clock)

    async def test_the_steady_clock_goes_on_while_the_computer_sleeps(self):
        self.assertIn(
            _STEADY,
            (
                getattr(time, "CLOCK_BOOTTIME", None),
                time.CLOCK_MONOTONIC_RAW if sys.platform == "darwin" else None,
            ),
        )

    async def test_time_never_runs_behind_what_was_seen_before(self):
        """Also across a restart."""
        clock = self.clock(floor=NOW + 5)
        self.assertTrusted(clock, False)
        self.later(4)
        self.assertTrusted(clock, False)
        self.later(1)
        self.assertTrusted(clock)
        self.assertEqual(clock.latest, NOW + 5)
        self.later(0, wall=-1)
        self.assertTrusted(clock, False)

    async def test_an_untrusted_time_is_not_remembered(self):
        clock = self.clock(floor=NOW + 5)
        clock.read()
        self.assertEqual(clock.latest, NOW + 5)

    async def test_there_is_always_a_time_that_has_come(self):
        """What a wrong clock shows is not one. The last one that was right is."""
        clock = self.clock(floor=NOW - 60)
        self.wall += 0.25
        self.assertEqual(clock.known(), NOW * 1000 + 250)
        self.later(10)
        self.assertTrusted(clock)
        for wall in (86_400, -86_400, -10):
            self.later(5, wall=wall)
            self.assertEqual(clock.known(), (NOW + 10) * 1000)
        behind = self.clock(floor=NOW + 10**6)
        self.assertEqual(behind.known(), (NOW + 10**6) * 1000)


class WithServers(ClockCase):
    async def test_only_time_servers_confirm_a_clock(self):
        alone = self.clock()
        self.assertTrusted(alone)
        self.assertFalse(alone.confirmed())
        clock = self.clock(0)
        self.assertFalse(clock.confirmed())
        await clock.check()
        self.assertTrue(clock.confirmed())
        self.later(1, wall=86_400)
        self.assertFalse(clock.confirmed())

    async def test_nothing_is_trusted_before_the_first_check(self):
        clock = self.clock(0.1, -0.2, 0.3)
        self.assertTrusted(clock, False)
        await clock.check()
        self.assertTrusted(clock)
        self.assertTrue(clock.checked)

    async def test_most_of_the_servers_that_answer_must_agree(self):
        for offsets, trusted in (
            ((0, 0, 60), True),
            ((0, 60, 60), False),
            ((0, 60), False),
            ((0, None, None), True),
            ((60, None, None), False),
            ((None, None, None), False),
            ((1.0, -1.0), True),
            ((1.1,), False),
            ((-1.1,), False),
        ):
            with self.subTest(offsets=offsets):
                clock = self.clock(*offsets)
                await clock.check()
                self.assertTrusted(clock, trusted)

    async def test_a_wrong_clock_is_noticed_later_too(self):
        clock = self.clock(0)
        await clock.check()
        self.offsets = [5]
        await clock.check()
        self.assertTrusted(clock, False)
        self.offsets = [0]
        await clock.check()
        self.assertTrusted(clock)

    async def test_an_hour_without_an_answer_ends_the_trust(self):
        clock = self.clock(0)
        await clock.check()
        self.offsets = [None]
        self.later(3600)
        await clock.check()
        self.assertTrusted(clock)
        self.later(1)
        self.assertTrusted(clock, False)
        self.offsets = [0]
        await clock.check()
        self.assertTrusted(clock)

    async def test_a_jump_ends_the_trust_until_the_next_check(self):
        for jump in (-30, 30):
            clock = self.clock(0)
            await clock.check()
            self.later(10, wall=10 + jump)
            with self.subTest(jump=jump):
                self.assertTrusted(clock, False)
                self.assertTrue(clock.due)
                self.offsets = [None]
                await clock.check()
                self.assertTrusted(clock, False)
                self.offsets = [0]
                await clock.check()
                self.assertTrusted(clock)

    async def test_a_clock_that_is_known_to_be_wrong_is_checked_as_usual(self):
        clock = self.clock(0)
        await clock.check()
        self.later(10, wall=40)
        self.offsets = [-30]
        await clock.check()
        self.assertTrusted(clock, False)
        self.assertFalse(clock.due)
        self.later(300)
        self.assertTrue(clock.due)

    async def test_a_jump_forward_is_not_remembered(self):
        """Otherwise the right time would count as too early afterwards."""
        clock = self.clock(0)
        await clock.check()
        self.assertTrusted(clock)
        self.later(1, wall=86_400)
        self.assertTrusted(clock, False)
        self.later(1, wall=-86_398)
        await clock.check()
        self.assertTrusted(clock)

    async def test_a_jump_during_a_check_spoils_the_check(self):
        """One server answers before the jump, and the other one never does."""
        for jump in (-60, 60):
            clock = self.clock(0, None)
            answer = clock._ask

            async def ask(number, jump=jump, answer=answer):
                if number == 1:
                    self.later(1, wall=1 + jump)
                return await answer(number)

            clock._ask = ask
            await clock.check()
            with self.subTest(jump=jump):
                self.assertTrusted(clock, False)
                self.assertTrue(clock.due)
                clock._ask = answer
                await clock.check()
                self.assertTrusted(clock)
                self.assertFalse(clock.due)

    async def test_a_mistake_of_the_program_is_no_silence(self):
        async def ask(server):
            raise ZeroDivisionError

        with self.assertRaises(ZeroDivisionError):
            await TrustedClock([1], ask=ask).check()

    async def test_when_a_check_is_due(self):
        clock = self.clock(0)
        self.assertTrue(clock.due)
        await clock.check()
        self.assertFalse(clock.due)
        self.later(299)
        self.assertFalse(clock.due)
        self.later(1)
        self.assertTrue(clock.due)
        self.offsets = [None]
        await clock.check()
        self.assertFalse(clock.due)
        self.later(30)
        self.assertTrue(clock.due)
        self.assertFalse(self.clock().due)


class Server(asyncio.DatagramProtocol):
    """A time server that answers as a test tells it."""

    def __init__(self, change, now, delay):
        self.change = change
        self.now = now
        self.delay = delay

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        moment = struct.pack(">II", self.now + 7 + _ERA & 0xFFFFFFFF, 0)
        reply = bytearray(b"\x24\x02" + bytes(22) + data[40:48] + moment + moment)
        answer = self.change(reply)
        if answer is not None:
            asyncio.get_running_loop().call_later(
                self.delay, self.transport.sendto, bytes(answer), address
            )


class Asking(unittest.IsolatedAsyncioTestCase):
    async def ask(self, change=lambda reply: reply, *, now=NOW, delay=0, wait=0.2):
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: Server(change, now, delay), local_addr=("127.0.0.1", 0)
        )
        self.addCleanup(transport.close)
        port = transport.get_extra_info("sockname")[1]
        times = SimpleNamespace(time=lambda: now + 0.0, monotonic=time.monotonic)
        with patch(f"{MODULE}.time", times):
            return await ask_time_server({"host": "127.0.0.1", "port": port}, wait=wait)

    async def test_the_offset_of_an_honest_server(self):
        self.assertAlmostEqual(await self.ask(), 7, delta=0.1)

    async def test_half_of_the_way_counts(self):
        """The server's time is some 0.2 of 0.4 seconds old when it arrives."""
        self.assertAlmostEqual(await self.ask(delay=0.4, wait=2), 6.8, delta=0.1)

    async def test_the_number_of_seconds_starts_again_in_2036(self):
        first = 2**32 - _ERA
        for now in (first - 3, first + 86_400):
            with self.subTest(now=now):
                self.assertAlmostEqual(await self.ask(now=now), 7, delta=0.1)

    async def test_an_answer_that_proves_nothing_is_refused(self):
        def changed(position, value):
            def change(reply):
                reply[position : position + len(value)] = value
                return reply

            return change

        for name, change in {
            "to another question": changed(24, bytes(8)),
            "a server without time": changed(0, b"\xe4"),
            "a question": changed(0, b"\x23"),
            "stratum 0": changed(1, b"\0"),
            "stratum 16": changed(1, b"\x10"),
            "no time": changed(40, bytes(8)),
            "short": lambda reply: reply[:47],
            "silence": lambda reply: None,
        }.items():
            with self.subTest(name=name), self.assertRaises(TimeServerFailed):
                await self.ask(change)

    async def test_an_unknown_host_is_a_failure(self):
        with self.assertRaises(TimeServerFailed):
            await ask_time_server({"host": "nowhere.invalid", "port": 123}, wait=0.5)


if __name__ == "__main__":
    unittest.main()
