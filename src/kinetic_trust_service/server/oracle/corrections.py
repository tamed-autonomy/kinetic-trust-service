"""What the operator sees of the acts of an agent, and how one is taken back.

KTP-IDENTITY: no time takes anything from the history of an agent. It can change when
somebody shows that a claim in it was wrong. That is recorded with who says so and why,
and the first record stays as it was. This can only take something away.
"""

from ..common.entries import checked, conflict, unknown, unknown_agent
from ..common.forms import WORDS, check_object, check_text
from ..common.records import new_record, write_time
from .costs import wire_standing
from .histories import told

__all__ = ["Corrections"]

# So many acts are shown.
_SHOWN = 100


def _shown_total(transactions, total):
    record = total.record()
    return {
        "transactions": transactions,
        "acts": record["acts"],
        "score": record["score"],
    }


class Corrections:
    """``put`` stores a record with a change."""

    def __init__(self, store, *, put, now, agents, acts, breaches):
        self._store = store
        self._put = put
        self._now = now
        self._agents = agents
        self._acts = acts
        self._breaches = breaches

    def shown(self, agent):
        """Return what the operator said about an agent and, apart from that, what it
        has done here since its registration."""
        with self._store.read() as db:
            found = self._agents.find(db, agent)
            if found is None:
                raise unknown_agent()
            done = self._acts.now(db, agent)
            latest = self._acts.latest(db, agent, _SHOWN)
        said = told(found)
        nothing = dict.fromkeys(("friction", "friction_category", "action_risk"))
        return {
            "agent_id": agent,
            "told": _shown_total(found["transaction_count"], said),
            "observed": _shown_total(done.transactions, done.total),
            "resilience": wire_standing(
                said.plus(done.total).resilience().contribution
            ),
            "latest": [
                {
                    "decision_id": decision,
                    "decided_at": write_time(decided_at),
                    **{name: (act or nothing)[name] for name in nothing},
                    # What an act has earned waits for the receipt of its record.
                    "counts": corrected_at is None and is_complete,
                    "corrected_at": corrected_at and write_time(corrected_at),
                }
                for decision, decided_at, act, is_complete, corrected_at in latest
            ],
        }

    def enter(self, body, *, by):
        """Take back an act, and return the name of its agent.

        Then it was none, also when a breach happened after it. So that breach can cost
        more now.
        """
        with checked():
            check_object(body, "the correction", "decision_id", "reason")
            for name in ("decision_id", "reason"):
                check_text(body[name], WORDS, name)
        decision = body["decision_id"]
        with self._store.write() as db:
            act = self._acts.find(db, decision)
            if act is None:
                raise unknown("act")
            if act.corrected_at is not None:
                raise conflict("This act was taken back already")
            now = self._now()
            lowered = self._breaches.weigh_again(
                db,
                act.agent,
                act.decided_at,
                lambda: self._acts.take_back(db, act.number, at=now),
            )
            record = new_record(
                "system_event",
                at=now,
                agent_id=act.agent,
                reason=body["reason"],
                content={
                    "event": "act_corrected",
                    "by": by,
                    "decision_id": decision,
                    "attestation": act.record_id,
                    # The standing that the agent had at each of these.
                    "breaches": lowered,
                },
            )
            self._put(db, record)
            self._agents.tell(db, act.agent)
        return act.agent
