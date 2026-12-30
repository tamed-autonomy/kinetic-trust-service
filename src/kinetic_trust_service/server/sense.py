"""The side of a sensor: it reports what it has measured.

    async with Sensor(identity, declaration) as sensor:
        await sensor.report("anomaly", 12)

The Oracle decides what a reading means, and how long it counts. So its time is the one
of the measurement, and never the one of the report.
"""

import time

from .common.certificates import component_id
from .common.client import Refused
from .common.member import Member
from .common.records import write_time

__all__ = ["Sensor"]


class Sensor(Member):
    """One sensor of a zone, as its certificate names it."""

    kind = "sensor"

    def __init__(self, identity, declaration):
        super().__init__(identity, declaration)
        self._feeds = {
            feed.name: (feed, signal)
            for signal in declaration.rules.signals.values()
            for feed in signal.feeds
            if component_id("sensor", declaration.zone, feed.sensor) == self.ktp_id
        }
        self._oracle = self._link("oracle", identity, declaration)

    def find(self, feed):
        """Return a feed of this sensor and its signal, as the rules declare them."""
        if feed not in self._feeds:
            raise ValueError(f"the rules have no feed {feed} for {self.ktp_id}")
        return self._feeds[feed]

    async def report(self, feed, value, *, observed_at=None):
        """Send one reading: a number, or one of the words that the rules declare.

        ``observed_at`` is when it was so, in milliseconds since 1970. Without it, that
        is now. The Oracle refuses a reading that is not newer than the one it has.
        """
        _, signal = self.find(feed)
        signal.reading(value)
        if observed_at is None:
            observed_at = time.time_ns() // 10**6
        body = {"timestamp": write_time(observed_at), "value": value}
        reply = await self._oracle.ask("POST", f"/v1/sensors/{feed}/readings", body)
        if reply.status != 202:
            raise Refused("the Oracle", reply)
