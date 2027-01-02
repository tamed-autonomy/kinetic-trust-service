"""When each supervisor was last there.

KTP's software profile lets an action wait for somebody's agreement only if they can be
reached. KTP does not say how anybody knows that. Here, whoever has asked for the open
questions a short time ago, or has answered one, can be reached.
"""

from ..common.clock import steady
from ..common.execution import is_recent
from ..common.supervisors import LEVELS

__all__ = ["Presence"]


class Presence:
    """``supervisors`` are those of the zone, or None. Whoever was there counts for
    ``longest`` seconds. ``now`` gives the milliseconds, and ``steady`` seconds that do not
    jump if somebody sets the clock.

    A program that has just started knows of nobody. Supervisors ask again and again.
    """

    def __init__(self, supervisors, *, longest, now, steady=steady):
        self._asked = {level: () for level in LEVELS}
        if supervisors is not None:
            self._asked = {level: supervisors.asked(level, None) for level in LEVELS}
        self._declared = {name for names in self._asked.values() for name in names}
        self._longest = longest
        self._now = now
        self._steady = steady
        self._seen = {}

    def saw(self, caller):
        # An agent asks for its questions in the same way, and is no supervisor.
        if caller.ktp_id in self._declared:
            self._seen[caller.ktp_id] = self._now(), self._steady()

    def there(self):
        """Return for each level since when nobody was away whom it needs, or None."""
        return {level: self._oldest(names) for level, names in self._asked.items()}

    def warnings(self):
        """Say which level nobody can give, and because of whom."""
        found = []
        for level, names in self._asked.items():
            away = [name for name in names if not self._is_there(name)]
            if away:
                found.append(
                    f"no action with the level {level} can be done: in the last "
                    f"{self._longest} seconds, these have not looked for questions: "
                    f"{', '.join(away)}"
                )
        return found

    def _when(self, name):
        """Return when somebody was there, or None if that cannot count any more. The
        clock can have been wrong then, and right since."""
        if name not in self._seen:
            return None
        at, began = self._seen[name]
        over = self._steady() - began >= self._longest
        return None if over or at > self._now() else at

    def _is_there(self, name):
        """Say whether a decision of this moment would count on that."""
        seen = self._when(name)
        return seen is not None and is_recent(self._now() // 1000, seen, self._longest)

    def _oldest(self, names):
        seen = [self._when(name) for name in names]
        return None if not seen or None in seen else min(seen)
