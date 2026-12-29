"""Whether the date can be right, for a program that deletes by it.

A clock that is a year ahead when a program starts would delete everything of a whole
year. So after a long pause nothing is deleted until time servers agree with the clock,
or until an operator says what date it is.
"""

from .forms import DeclarationRefused
from .records import write_time

__all__ = ["Calendar"]

_DAY = 86_400_000
# After so many days without a look, the date could as well be wrong.
_LONGEST_PAUSE = 31


class Calendar:
    """``now`` gives milliseconds, and ``sure`` tells if somebody else confirms them."""

    def __init__(self, store, *, now, sure):
        self._store = store
        self._now = now
        self._sure = sure

    def _known(self):
        return self._store.floor("retention")[0] * 1000

    def remember(self):
        """Keep that this date counted."""
        # In seconds, as the clock's own floor. The operator can set back both.
        self._store.raise_floor("retention", self._now() // 1000)

    def pause(self):
        """Return the last time that counted, if it is too long ago to go on."""
        known = self._known()
        long_ago = 0 < known < self._now() - _LONGEST_PAUSE * _DAY
        return known if long_ago and not self._sure() else None

    def check(self, date):
        """Refuse any date but that of today. Return what a record says about it."""
        now = self._now()
        # The operator's calendar can be a day ahead of UTC, or behind it.
        near = {write_time(now + days * _DAY)[:10] for days in (-1, 0, 1)}
        if date not in near:
            raise DeclarationRefused(f"date: here it is {write_time(now)[:10]}")
        before = write_time(self._known())
        return {"event": "date_confirmed", "date": date, "before": before}

    def warnings(self):
        known = self.pause()
        if known is None:
            return []
        return [
            f"nothing is deleted now, because the last known date is "
            f"{write_time(known)[:10]}: confirm that it is "
            f"{write_time(self._now())[:10]}"
        ]
