"""How far the memory of each Oracle had come when this program last heard of it.

KTP-CORE: an old copy must not bring back what was taken away since then. An Oracle says
with each answer and each stop how far it is, and how far that run of it had come of
which this program has heard last. If that is less than before, somebody has put an old
database in the place of its own one, and nothing that it says counts until the right one
is back. A restored Oracle has another name, and begins anew.
"""

from dataclasses import astuple, dataclass, replace

from ..common.records import new_record

__all__ = ["REACHED_TABLES", "Reached"]

REACHED_TABLES = (
    # ``run`` is the newest one of this Oracle, and ``revision`` its highest number.
    # ``stops`` only counts.
    """CREATE TABLE reached (
        oracle TEXT PRIMARY KEY,
        run TEXT NOT NULL,
        revision INTEGER NOT NULL,
        lost INTEGER NOT NULL,
        stops INTEGER NOT NULL DEFAULT 0
    ) WITHOUT ROWID""",
)
# No database gets so far.
_NEVER = 2**53 - 1


@dataclass(frozen=True)
class _State:
    run: str
    revision: int
    # Whether the Oracle had less than that when it was heard last.
    lost: bool = False

    def is_in(self, heard):
        """Say whether a database with the ``heard`` state has all of this one, or return
        None if it does not say that."""
        if heard["run"] == self.run:
            return heard["revision"] >= self.revision
        former = heard["former"]
        if former is None or former["run"] != self.run:
            return None
        return (former["revision"] or 0) >= self.revision


class Reached:
    """``leader`` returns the name of the Oracle that is asked, or None. ``put`` stores a
    record with a change, and ``now`` gives the milliseconds."""

    def __init__(self, store, *, leader, put, now):
        self._store = store
        self._leader = leader
        self._put = put
        self._now = now
        with store.read() as db:
            rows = db.execute("SELECT oracle, run, revision, lost FROM reached")
            self._states = {
                name: _State(run, revision, bool(lost))
                for name, run, revision, lost in rows
            }

    def known(self):
        """Return who is asked now, and what is known of that one. An answer to a later
        question has to have at least that."""
        name = self._leader()
        return name, self._states.get(name)

    def hear(self, db, name, heard):
        """Note what an Oracle says about itself, if that is news. If it does not say what
        became of the run that this program knows, return the name of that run."""
        known = self._states.get(name)
        newest = _State(heard["run"], heard["revision"])
        if known is None:
            self._note(db, name, newest, heard)
            return None
        has = known.is_in(heard)
        if has:
            # What is missing in this run stays missing.
            lost = known.lost and known.run == newest.run
            known = replace(newest, lost=lost)
        elif has is False and known.run != newest.run:
            known = replace(known, lost=True)
        # Otherwise another message was faster than this one, or nobody knows.
        self._note(db, name, known, heard)
        return known.run if has is None else None

    def stop(self, db, name, heard):
        """``hear`` the same from a stop. This is a change each time, so the disk gets
        it. Otherwise one about nothing would be faster than all others, and the Oracle
        measures them with that."""
        asks = self.hear(db, name, heard)
        db.execute("UPDATE reached SET stops = stops + 1 WHERE oracle = ?", (name,))
        return asks

    def take(self, db, asked, heard):
        """Say whether an answer can count. ``asked`` is what ``known`` returned before
        the question."""
        name, before = asked
        has = before is None or before.is_in(heard)
        if has is False and name not in self._states:
            # Meanwhile, the operator has said to forget what the question rests on.
            return False
        if has is False and heard["run"] == before.run:
            # Somebody has written into its database. All later runs of it seem to have
            # everything, because its numbers go on.
            lost = replace(self._states[name], revision=_NEVER, lost=True)
            self._note(db, name, lost, heard)
        elif self.hear(db, name, heard) is not None:
            # By now this program knows another run, of which this answer says nothing.
            return False
        return bool(has) and not self._states[name].lost

    def forget(self, db, name):
        """Take this Oracle as it is. Only the operator can say that. Return what has to
        be called if the transaction fails."""
        db.execute("DELETE FROM reached WHERE oracle = ?", (name,))
        # Before the next message can store it again.
        former = self._states.pop(name, None)

        def remember():
            if former is not None:
                self._states[name] = former

        return remember

    def _note(self, db, name, state, heard):
        # If the transaction fails, this program has heard it all the same, and stores it
        # with the next one.
        self._states[name] = state
        found = db.execute(
            "SELECT run, revision, lost FROM reached WHERE oracle = ?", (name,)
        ).fetchone()
        if found == astuple(state):
            return
        db.execute(
            "INSERT OR REPLACE INTO reached (oracle, run, revision, lost) "
            "VALUES (?, ?, ?, ?)",
            (name, *astuple(state)),
        )
        if state.lost != bool(found and found[-1]):
            content = {
                "event": "oracle_set_back" if state.lost else "oracle_has_all_again",
                "oracle": name,
                "had": found and {"run": found[0], "revision": found[1]},
                "has": heard,
            }
            self._put(db, new_record("system_event", at=self._now(), content=content))

    def problem(self):
        """Say that nothing counts which the Oracle says, or return None."""
        name, state = self.known()
        if state is None or not state.lost:
            return None
        return (
            f"{name.rpartition(':')[2]} has lost changes that it had before, so its "
            "database is an old copy. Put the right one back and start it, or restore a "
            "copy under a new name"
        )
