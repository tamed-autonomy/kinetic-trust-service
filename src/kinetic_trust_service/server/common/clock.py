"""Time that a program may trust: compared with the past and with time servers."""

import asyncio
import logging
import math
import os
import struct
import sys
import time
from threading import Lock

from ...v3.clock import ClockReading

__all__ = ["TimeServerFailed", "TrustedClock", "ask_time_server", "steady"]

_LOG = logging.getLogger("kinetic_trust_service.server")
# The numbers are this package's choice. No RFC names any.
_TOLERANCE = 1  # second
_DRIFT = 1 / 1000  # of the time that passed
_CHECK_EVERY = 300
_TRY_AGAIN = 30
_LONGEST_SILENCE = 3600

# A clock that nobody sets, and that goes on while the computer sleeps. Python's
# own monotonic clock stands still then.
if sys.platform == "darwin":
    _STEADY = time.CLOCK_MONOTONIC_RAW
else:
    _STEADY = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)

_PACKET = struct.Struct(">BB22x8sII8s")
_SINCE_1900 = 2_208_988_800


def steady():
    """Return seconds that never jump, and that also pass while the computer sleeps."""
    return time.clock_gettime(_STEADY)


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
    One that jumped is not trusted until it is set back to where it was, until the
    time servers agree with it, or until the program starts again. If the zone has
    time servers, most of those that answer must agree with it to a second, and one
    must have answered in the last hour.
    """

    def __init__(self, servers=(), *, floor=0, ask=ask_time_server):
        self._servers = tuple(servers)
        self._ask = ask
        self._lock = Lock()
        self._last = time.time(), steady()
        self._ahead = 0
        self._agreed = not self._servers
        self._agreed_at = self._last[1]
        self._next = -math.inf
        self.latest = floor
        self.checked = False

    def _step(self):
        """Read both clocks, and add up how far the computer's one went ahead."""
        wall, at = time.time(), steady()
        passed = at - self._last[1]
        ahead = self._ahead + wall - self._last[0] - passed
        self._last = wall, at
        if self._in_step():
            # Every clock drifts a little. This is only for one that is in step. A
            # wrong one must not become right because time passes.
            ahead -= math.copysign(min(abs(ahead), passed * _DRIFT), ahead)
        self._ahead = ahead
        return wall, at

    def _in_step(self):
        return abs(self._ahead) <= _TOLERANCE

    def _look(self):
        """Return the time of the computer, and whether it can be trusted."""
        wall, at = self._step()
        healthy = (
            self._agreed
            and self._in_step()
            and int(wall) >= self.latest
            and not (self._servers and at - self._agreed_at > _LONGEST_SILENCE)
        )
        if healthy:
            self.latest = int(wall)
        return wall, healthy

    def read(self):
        with self._lock:
            wall, healthy = self._look()
            return ClockReading(int(wall), healthy)

    def known(self):
        """Return milliseconds that have surely come: now, or the last trusted time."""
        with self._lock:
            wall, healthy = self._look()
            return int(wall * 1000) if healthy else self.latest * 1000

    def confirmed(self):
        """Tell whether time servers agree with this clock, and not only itself."""
        return bool(self._servers) and self.read().healthy

    def milliseconds(self):
        """Return the time as records need it. Only ``read`` tells if it counts."""
        with self._lock:
            return int(self._step()[0] * 1000)

    @property
    def due(self):
        """Tell whether the time servers should be asked now."""
        if not self._servers:
            return False
        with self._lock:
            _, at = self._step()
            return at >= self._next or (self._agreed and not self._in_step())

    async def check(self):
        """Ask every time server, and decide whether the clock is right."""
        with self._lock:
            self._step()
            before = self._ahead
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
            _, at = self._step()
            if abs(self._ahead - before) > _TOLERANCE:
                # The answers are about a clock that has jumped in the meantime.
                self._next = at
                return
            self._next = at + (_CHECK_EVERY if offsets else _TRY_AGAIN)
            if not offsets:
                return
            self.checked = True
            self._agreed = 2 * close > len(offsets)
            if self._agreed:
                self._ahead = 0
                self._agreed_at = at
            else:
                _LOG.error("the clock disagrees with the time servers: %s", offsets)
