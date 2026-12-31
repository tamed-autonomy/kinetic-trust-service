"""What an agent has done after a refusal, as the enforcement point tells it."""

from ..common.entries import check_moment, checked, unknown_agent
from ..common.forms import WORDS, check_object, check_text

__all__ = ["BYPASSED_TABLES", "Bypassed"]

BYPASSED_TABLES = (
    """CREATE TABLE bypassed (
        bypass_id TEXT PRIMARY KEY,
        breach_id TEXT NOT NULL
    ) WITHOUT ROWID""",
)

# KTP-REPAIR has this class for every zone.
_CLASS = "act-outside-decision"


class Bypassed:
    """``agent_of`` finds the registration of an agent at a moment."""

    def __init__(self, rules, store, *, now, breaches, agent_of):
        self._rules = rules
        self._store = store
        self._now = now
        self._breaches = breaches
        self._agent_of = agent_of

    def enter(self, body, *, by):
        """Enter the breach, and return its name. KTP-CORE 7.6 wants that.

        Whoever asks again about the same bypass gets the same name, also if the
        operator has taken the breach back since. An agent can go around the same
        refusal more than once, and each time is a breach.
        """
        texts = "bypass_id", "decision_id", "agent_id"
        with checked():
            check_object(body, "the bypass", *texts, "decided_at")
            for name in texts:
                check_text(body[name], WORDS, name)
        bypass = body["bypass_id"]
        at = check_moment(body["decided_at"], "decided_at")
        with self._store.write() as db:
            query = "SELECT breach_id FROM bypassed WHERE bypass_id = ?"
            if found := db.execute(query, (bypass,)).fetchone():
                return found[0]
            agent = self._agent_of(db, body["agent_id"], at)
            if agent is None:
                raise unknown_agent()
            now, zone = self._now(), self._rules.zone
            name = self._breaches.add(
                db,
                agent,
                entry_class=_CLASS,
                # Nobody knows more than that it was after the refusal. The clock of
                # the other computer can be a little ahead.
                breached_at=min(at, now),
                entered_at=now,
                affected=[zone],
                parties={zone: [zone]},
                reason=f"The agent did what {body['decision_id']} had refused",
                by=by,
            )
            db.execute("INSERT INTO bypassed VALUES (?, ?)", (bypass, name))
        return name
