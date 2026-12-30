"""Dates that a wrong clock has given, and the first moment that somebody trusts.

Without time servers nobody notices a clock that is ahead, until an operator sets it
right and starts the program again. Library refuses an account in which something has not
happened yet. So these dates come back to now. They keep their order, because who had to
repair what, and under which rules, follows from what came first.
"""

from ..common.records import new_record

__all__ = ["DATED", "Dates"]

# So many names of each kind fit into one record.
MOST_NAMED = 500

_SAID = "attestations"
_SINCE = "json_extract(facts, '$.since')"
# Every date in milliseconds that counts for a breach or its repair: the table, what names
# the row, what the record calls it, the date, and how to write that.
DATED = (
    ("breaches", "breach_id", "breaches", "breached_at", "breached_at = ?"),
    ("breaches", "breach_id", "breaches", "entered_at", "entered_at = ?"),
    ("reconciled", "breach_id", "breaches", "anchored_at", "anchored_at = ?"),
    (
        *("reconciled", "breach_id", "breaches", _SINCE),
        "facts = json_set(facts, '$.since', ?)",
    ),
    ("harm_raised", "breach_id", "breaches", "raised_at", "raised_at = ?"),
    ("agents", "agent_id", "agents", "registered_at", "registered_at = ?"),
    ("agents", "agent_id", "agents", "since", "since = ?"),
    ("former_agents", "agent_id", "agents", "registered_at", "registered_at = ?"),
    ("former_agents", "agent_id", "agents", "until", "until = ?"),
    ("definitions", "number", None, "since", "since = ?"),
    ("attestations", "attestation_id", _SAID, "entered_at", "entered_at = ?"),
    ("attestations", "attestation_id", _SAID, "over_at", "over_at = ?"),
    ("attestation_statements", "attestation_id", _SAID, "entered_at", "entered_at = ?"),
    ("acts", "decision_id", "acts", "decided_at", "decided_at = ?"),
)


def _moved(dates, now):
    """Return a new date for each that has to move, the oldest one first. ``dates`` are
    different ones, and the latest comes first.

    Library sees only seconds. So all dates of one second move together, and keep their
    places in it. What is in different seconds stays there, one right after the other,
    because nobody knows whether the wrong clock made it longer. All are before now,
    because other rules can begin in this moment. So one from just before now can move
    as well, to make room.
    """
    moved, place, last = [], None, None
    for date in dates:
        second, rest = divmod(date, 1000)
        if second != last:
            latest = (now - 1 - rest) // 1000 if place is None else place - 1
            if second <= latest:
                break
            last, place = second, latest
        moved.append((date, place * 1000 + rest))
    return dict(reversed(moved))


class Dates:
    """``hears`` are told in the same transaction, with the first moment since the start
    of the program that somebody trusts. What counts from now on counts from then."""

    def __init__(self, store, *, put, clock, hears):
        self._store = store
        self._put = put
        self._clock = clock
        self._hears = hears
        self._settled = False

    def settle(self):
        """Put every date in order as soon as somebody trusts the clock.

        That comes before anything else that has a date. Afterwards the clock cannot go
        back: without a new start nobody would trust it any more.
        """
        if self._settled or not self._clock.read().healthy:
            return
        with self._store.write() as db:
            now = self._clock.milliseconds()
            self._correct(db, now)
            for hear in self._hears:
                hear(db, now)
        self._settled = True

    def _correct(self, db, now):
        # There can be very many acts, and almost always all of this is right.
        latest = " UNION ALL ".join(
            f"SELECT max({date}) AS date FROM {t}" for t, _, _, date, _ in DATED
        )
        (last,) = db.execute(f"SELECT max(date) FROM ({latest})").fetchone()
        if last is None or last <= now:
            return
        every = " UNION ".join(
            f"SELECT {date} AS date FROM {t}" for t, _, _, date, _ in DATED
        )
        dates = db.execute(
            f"SELECT date FROM ({every}) WHERE date IS NOT NULL ORDER BY date DESC"
        )
        moved = _moved((date for (date,) in dates), now)
        late = {kind: set() for _, _, kind, _, _ in DATED if kind is not None}
        for table, key, kind, date, change in DATED:
            rows = db.execute(
                f"SELECT {date}, {key} FROM {table} WHERE {date} >= ? ORDER BY 1",
                (min(moved),),
            ).fetchall()
            # The oldest one first, so that no two of an agent are the same in between.
            db.executemany(
                f"UPDATE {table} SET {change} WHERE {key} = ? AND {date} = ?",
                [(moved[old], name, old) for old, name in rows],
            )
            if kind is not None:
                late[kind] |= {name for old, name in rows if old > now}
        content = {kind: sorted(names)[:MOST_NAMED] for kind, names in late.items()}
        content["event"] = "times_corrected"
        content["count"] = {kind: len(names) for kind, names in late.items()}
        self._put(db, new_record("system_event", at=now, content=content))
