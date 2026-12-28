"""Trusted time for the local adapters, in whole seconds."""

import logging
import time
from dataclasses import dataclass
from threading import Lock
from typing import Protocol

__all__ = ["Clock", "ClockReading", "ForwardClock", "SimulatedClock", "SystemClock"]

_LOG = logging.getLogger("kinetic_trust_service.v3")


@dataclass(frozen=True)
class ClockReading:
    time: int
    healthy: bool


class Clock(Protocol):
    """Tell the time, and whether that time can be trusted."""

    def read(self) -> ClockReading: ...


class SystemClock:
    """The operating system's clock.

    It reads as unhealthy while it lags the steady clock, which shows that it was
    set back. It cannot show that the time was wrong from the start: a product
    needs an authenticated time source.
    """

    def __init__(self):
        self._lock = Lock()
        self._last = time.time(), time.monotonic()
        self._lag = 0

    def read(self):
        with self._lock:
            wall, steady = time.time(), time.monotonic()
            last_wall, last_steady = self._last
            self._last = wall, steady
            # The lag adds up, so that many small set-backs count as one large one.
            # Allow one second, and one part in a thousand, for ordinary drift.
            passed = (steady - last_steady) * 0.999
            self._lag = max(0, self._lag + passed - (wall - last_wall))
            return ClockReading(int(wall), self._lag <= 1)


@dataclass
class SimulatedClock:
    """A clock that a test moves by hand."""

    time: int = 1000
    healthy: bool = True

    def advance(self, seconds):
        self.time += seconds

    def read(self):
        return ClockReading(self.time, self.healthy)


class ForwardClock:
    """Read another clock, and trust it only while it moves forward.

    KTP-ENFORCE forbids a rollback from restoring expired authority. A clock that
    fails, answers with something other than a reading, or reads earlier than it
    already has, is unhealthy.
    """

    def __init__(self, clock):
        self._clock = clock
        self._lock = Lock()
        self._latest = 0

    def read(self):
        with self._lock:
            try:
                reading = self._clock.read()
                now, healthy = reading.time, reading.healthy
            except Exception as error:
                _LOG.warning("clock is unavailable: %s", type(error).__name__)
                return ClockReading(self._latest, False)
            if type(now) is not int:
                return ClockReading(self._latest, False)
            if healthy is not True or now < self._latest:
                return ClockReading(now, False)
            self._latest = now
            return ClockReading(now, True)
