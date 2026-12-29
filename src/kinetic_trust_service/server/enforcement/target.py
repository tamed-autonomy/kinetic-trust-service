"""The protected data of this version: a small store of reports.

It lies in the enforcement point's own database. So an effect, the end of the
request's name and the record of the decision are stored together, or none of them.
"""

__all__ = ["REPORT_TABLES", "size_of", "write_report"]

REPORT_TABLES = (
    """
    CREATE TABLE reports (
        number INTEGER PRIMARY KEY,
        replay_domain TEXT NOT NULL,
        request_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        resource TEXT NOT NULL,
        parameters TEXT NOT NULL,
        written_at INTEGER NOT NULL,
        decision_id TEXT NOT NULL,
        UNIQUE (replay_domain, request_id)
    )
    """,
)


def size_of(action):
    """Return how much an action writes, by each limit that this store knows."""
    return {"max_bytes": len(action.parameters)}


def write_report(db, attempt, *, replay_domain, at, decision_id):
    """Do the action. ``at`` counts seconds."""
    action = attempt.action
    db.execute(
        """INSERT INTO reports (replay_domain, request_id, agent_id, resource,
                                parameters, written_at, decision_id)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            replay_domain,
            attempt.request_id,
            attempt.agent,
            action.resource,
            action.parameters.decode(),
            at,
            decision_id,
        ),
    )
