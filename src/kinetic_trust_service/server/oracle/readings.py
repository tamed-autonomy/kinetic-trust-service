"""The newest reading of each sensor feed.

It stays in memory only. A reading says what was true a moment ago, and after a
restart that moment is over. Until its next report a feed counts as silent.
"""

import uuid
from threading import Lock

from kinetic_trust_library.v3.sensor_config import effective_stale_threshold

from ..common.certificates import component_id
from ..common.entries import bad, check_moment, checked, unknown
from ..common.forms import check_object
from ..common.records import write_time
from ..common.refusal import Refusal

__all__ = ["Readings"]

_LONGEST_BATCH = 1000


class Readings:
    def __init__(self, rules, *, now):
        self._now = now
        self._lock = Lock()
        self._newest = {}
        self._feeds = {}
        self._patience = {}
        for name, signal in rules.signals.items():
            for feed in signal.feeds:
                sensor = component_id("sensor", rules.zone, feed.sensor)
                self._feeds[feed.name] = name, signal, sensor
                self._patience[feed.name] = effective_stale_threshold(
                    {"refresh_interval_ms": feed.interval_ms}
                )
        self._order = {feed: place for place, feed in enumerate(self._feeds)}

    def newest(self):
        """Return the newest reading of each feed, in the form of ``Evidence``."""
        with self._lock:
            return {
                feed: {name: reading} for feed, (name, reading) in self._newest.items()
            }

    def patience(self, feed):
        """Return after how many milliseconds without a reading a feed is silent."""
        return self._patience[feed]

    def is_before(self, feed, other):
        """Return whether the rules prefer a feed to another one of its signal."""
        return self._order[feed] < self._order[other]

    def listed(self):
        """Return every feed: who reports it, whether that one is silent, and which feed
        counts for the same signal now, or None."""
        newest, now = self.newest(), self._now()
        found = []
        for feed, (name, _, sensor) in sorted(self._feeds.items()):
            reading = newest.get(feed, {}).get(name)
            at = reading and reading["observed_at_ms"]
            found.append(
                {
                    "feed": feed,
                    "signal": name,
                    "sensor": sensor,
                    "observed_at": at and write_time(at),
                    "silent": at is None or now - at > self._patience[feed],
                }
            )
        counts = {}
        for feed in sorted(found, key=lambda each: self._order[each["feed"]]):
            if not feed["silent"]:
                counts.setdefault(feed["signal"], feed["feed"])
        return [{**feed, "counts_now": counts.get(feed["signal"])} for feed in found]

    def _signal(self, feed, by):
        name, signal, sensor = self._feeds.get(feed, (None, None, None))
        if sensor is None or sensor != by:
            raise unknown("feed for this sensor")
        return name, signal

    def add(self, feed, body, *, by):
        """Keep a reading if it is the newest, and return its own name."""
        name, signal = self._signal(feed, by)
        with checked():
            check_object(
                body,
                "the reading",
                "timestamp",
                "value",
                optional=("confidence", "metadata"),
            )
        observed = check_moment(body["timestamp"], "timestamp")
        if type(body.get("metadata", {})) is not dict:
            raise bad("metadata: needs an object")
        # KTP-TRANSPORT shows a confidence, and does not say what follows from it. So
        # a reading counts whole or not at all.
        confidence = body.get("confidence", 1)
        if type(confidence) not in (int, float) or confidence != 1:
            raise bad("confidence: only a reading that its sensor is sure of counts")
        try:
            value = signal.reading(body["value"])
        except ValueError as error:
            raise bad(f"value: {error}") from None
        if observed > self._now():
            raise bad("timestamp: this is in the future")
        reading = {
            **value,
            "observed_at_ms": observed,
            "observation_id": f"reading-{uuid.uuid4()}",
        }
        with self._lock:
            _, known = self._newest.get(feed, (None, None))
            if known is not None and observed <= known["observed_at_ms"]:
                raise Refusal(
                    409, "CONFLICT", "There is a newer reading, or this one again"
                )
            self._newest[feed] = name, reading
        return reading["observation_id"]

    def add_all(self, feed, body, *, by):
        """Take several readings. Return how many were accepted, and how many not."""
        self._signal(feed, by)
        with checked():
            check_object(body, "the batch", "readings")
        readings = body["readings"]
        if type(readings) is not list:
            raise bad("readings: needs a list")
        if len(readings) > _LONGEST_BATCH:
            raise bad(f"readings: has at most {_LONGEST_BATCH} entries")
        if any(type(reading) is not dict for reading in readings):
            raise bad("readings: each one is an object")
        accepted = 0
        for reading in readings:
            try:
                self.add(feed, reading, by=by)
            except Refusal:
                continue
            accepted += 1
        return accepted, len(readings) - accepted
