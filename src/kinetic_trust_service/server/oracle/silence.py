"""Tell the Flight Recorder when a sensor falls silent, and when it reports again.

Library decides whether a backup can stand in for a silent feed. If one does, every
decision goes on as before. So without this, nobody would notice that the next silence
stops the zone.
"""

from ..common.records import new_record

__all__ = ["SILENCE_TABLES", "Silence"]

# The feeds that the Flight Recorder knows to be silent.
SILENCE_TABLES = ("CREATE TABLE silent_feeds (feed TEXT PRIMARY KEY)",)


class Silence:
    """``put`` stores a record with a change."""

    def __init__(self, readings, store, *, put, clock):
        self._readings = readings
        self._store = store
        self._put = put
        self._clock = clock
        # Since when this Oracle can take readings, as far as it knows.
        self._began = None

    def look(self):
        """Record each feed that has changed since the last look."""
        if not self._clock.read().healthy:
            # No reading is taken now, and the time says nothing.
            self._began = None
            return
        now = self._clock.milliseconds()
        if self._began is None:
            # No reading survives a start. So every feed has its usual time from here on.
            self._began = now
        feeds = {each["feed"]: each for each in self._readings.listed()}
        with self._store.read() as db:
            known = {name for (name,) in db.execute("SELECT feed FROM silent_feeds")}
        silent = {name for name, each in feeds.items() if each["silent"]}
        waiting = {
            name
            for name in silent - known
            if now - self._began <= self._readings.patience(name)
        }
        fell, reports = silent - known - waiting, known - silent
        if not fell and not reports:
            return
        with self._store.write() as db:
            for name in sorted(fell):
                db.execute("INSERT INTO silent_feeds VALUES (?)", (name,))
                last = {"last_reading": feeds[name]["observed_at"]}
                self._record(db, "feed_silent", feeds[name], now, **last)
            for name in sorted(reports):
                db.execute("DELETE FROM silent_feeds WHERE feed = ?", (name,))
                # The declaration can have lost it meanwhile.
                if name in feeds:
                    self._record(db, "feed_reports", feeds[name], now)

    def _record(self, db, event, feed, now, **more):
        about = {name: feed[name] for name in ("feed", "signal", "sensor")}
        content = {"event": event, **about, **more, "counts_now": feed["counts_now"]}
        self._put(db, new_record("system_event", at=now, content=content))

    def warnings(self):
        """Say which feeds are silent now, and what that means."""
        silent = [feed for feed in self._readings.listed() if feed["silent"]]
        alone = [feed["feed"] for feed in silent if feed["counts_now"] is None]
        found = [f"no current reading: {', '.join(alone)}"] if alone else []
        for feed in silent:
            name, counts = feed["feed"], feed["counts_now"]
            if counts is None:
                continue
            if self._readings.is_before(name, counts):
                what = f"{counts} stands in for it"
            else:
                what = f"it is a backup for {counts}"
            found.append(f"the feed {name} of {feed['sensor']} is silent, and {what}")
        return found
