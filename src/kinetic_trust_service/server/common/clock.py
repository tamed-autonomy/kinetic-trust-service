"""Time that a program may trust: compared with the past and with time servers."""

import asyncio
import logging
import math
import os
import struct
import time
from threading import Lock

from ...v3.clock import ClockReading

__all__ = ["TimeServerFailed", "TrustedClock", "ask_time_server"]

_LOG = logging.getLogger("kinetic_trust_service.server")
# The numbers are this package's choice. No RFC names any.
_TOLERANCE = 1  # second, plus one part in a thousand for ordinary drift
_CHECK_EVERY = 300
_TRY_AGAIN = 30
_LONGEST_SILENCE = 3600

_PACKET = struct.Struct(">BB22x8sII8s")
_SINCE_1900 = 2_208_988_800


class TimeServerFailed(Exception):
    """The server gave no usable answer."""


class _Asking(asyncio.DatagramProtocol):
    def __init__(self):
        self.answer = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, address):
        if not self.answer.done():
            self.answer.set_result((data, time.monotonic()))

    def error_received(self, error):
        if not self.answer.done():
            self.answer.set_exception(error)


async def ask_time_server(server, *, wait=2):
    """Return how many seconds this computer is behind the server (SNTP).

    The answer is not signed. Whoever controls the network can make a right clock
    look wrong, which stops the program. Only together with a wrong clock could
    such an answer make a wrong time look right.
    """
    loop = asyncio.get_running_loop()
    question = os.urandom(8)
    transport = None
    try:
        async with asyncio.timeout(wait):
            transport, asking = await loop.create_datagram_endpoint(
                _Asking, remote_addr=(server["host"], server["port"])
            )
            wall, sent = time.time(), time.monotonic()
            transport.sendto(b"\x23" + bytes(39) + question)
            data, received = await asking.answer
    except (OSError, TimeoutError) as error:
        raise TimeServerFailed(type(error).__name__) from None
    finally:
        if transport is not None:
            transport.close()
    if len(data) < 48:
        raise TimeServerFailed("the answer is too short")
    first, stratum, echo, _, _, answered = _PACKET.unpack(data[:48])
    seconds, fraction = struct.unpack(">II", answered)
    if (
        echo != question
        or first & 7 != 4  # an answer of a server
        or first >> 6 == 3  # which knows the time
        or not 1 <= stratum <= 15
        or not (seconds or fraction)
    ):
        raise TimeServerFailed("the answer is no time")
    here = wall + (received - sent) / 2
    there = seconds - _SINCE_1900 + fraction / 2**32
    # The number starts again in 2036. Take the closest moment.
    return (there - here + 2**31) % 2**32 - 2**31


class TrustedClock:
    """The computer's clock, trusted only while nothing speaks against it.

    It must not run behind ``floor``, the last time that the program stored, or
    behind any time that it gave before. It must keep step with the steady clock.
    If the zone has time servers, most of those that answer must agree with it to a
    second, and one must have answered in the last hour.
    """

    def __init__(self, servers=(), *, floor=0, ask=ask_time_server):
        self._servers = tuple(servers)
        self._ask = ask
        self._lock = Lock()
        self._start = time.time(), time.monotonic()
        self._agreed = not self._servers
        self._next = -math.inf
        self.latest = floor
        self.checked = False

    def _drift(self, wall, steady):
        """Return how far the clock went ahead of the steady clock, if too far."""
        passed = steady - self._start[1]
        drift = wall - self._start[0] - passed
        return drift if abs(drift) > _TOLERANCE + passed / 1000 else 0

    def _is_healthy(self, wall, steady):
        drift = self._drift(wall, steady)
        if int(wall) < self.latest or drift < 0 or not self._agreed:
            return False
        # The steady clock stands still while a computer sleeps. Without a time
        # server, nobody can tell that from a clock that was set forward.
        return not self._servers or (
            not drift and steady - self._start[1] <= _LONGEST_SILENCE
        )

    def read(self):
        with self._lock:
            wall, steady = time.time(), time.monotonic()
            healthy = self._is_healthy(wall, steady)
            if healthy:
                self.latest = int(wall)
            return ClockReading(int(wall), healthy)

    @property
    def due(self):
        """Tell whether the time servers should be asked now."""
        if not self._servers:
            return False
        with self._lock:
            wall, steady = time.time(), time.monotonic()
            return steady >= self._next or (
                self._agreed and self._drift(wall, steady) != 0
            )

    async def check(self):
        """Ask every time server, and decide whether the clock is right."""
        answers = await asyncio.gather(
            *(self._ask(server) for server in self._servers), return_exceptions=True
        )
        offsets = []
        for server, answer in zip(self._servers, answers, strict=True):
            if isinstance(answer, TimeServerFailed):
                _LOG.warning("no time from %s: %s", server, answer)
            elif isinstance(answer, BaseException):
                raise answer
            else:
                offsets.append(answer)
        close = sum(abs(offset) <= _TOLERANCE for offset in offsets)
        with self._lock:
            wall, steady = time.time(), time.monotonic()
            self._next = steady + (_CHECK_EVERY if offsets else _TRY_AGAIN)
            if not offsets:
                return
            self.checked = True
            self._agreed = 2 * close > len(offsets)
            if self._agreed:
                self._start = wall, steady
            else:
                _LOG.error("the clock disagrees with the time servers: %s", offsets)
