"""The protected data of this version: a small store of reports.

It lies in the enforcement point's own database. So an effect, the end of the
request's name and the record of the decision are stored together, or none of them.
"""

import json
from dataclasses import dataclass

from ..common.rules import ALGORITHM
from ..common.sources import digest_of

__all__ = [
    "REPORT_TABLES",
    "Found",
    "digests_for",
    "find_reports",
    "is_taken",
    "reports_after",
    "say_done",
    "size_of",
    "write_report",
]

REPORT_TABLES = (
    """
    CREATE TABLE reports (
        number INTEGER PRIMARY KEY,
        replay_domain TEXT NOT NULL,
        request_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        resource TEXT NOT NULL,
        parameters TEXT NOT NULL,
        written_at INTEGER NOT NULL,
        decision_id TEXT NOT NULL,
        UNIQUE (replay_domain, request_id)
    )
    """,
    "CREATE INDEX by_request ON reports (agent_id, request_id)",
)


_COLUMNS = (
    *("replay_domain", "request_id", "agent_id", "operation", "resource"),
    *("parameters", "written_at", "decision_id"),
)
# No report of this program has a longer value. Of others, nobody reads more.
_LONGEST = 2**20
# SQLite takes any value in a column. As bytes, each of them can be read.
_READ = ", ".join(
    f"""typeof({name}), length(CAST({name} AS BLOB)),
        substr(CAST({name} AS BLOB), 1, {_LONGEST})"""
    for name in _COLUMNS
)


@dataclass(frozen=True)
class Found:
    """One report as it is there now, whoever wrote it."""

    number: int
    # Each value as a text.
    values: dict
    digest: str
    size: int


def _digest(number, values):
    """Return the digest of a report.

    Each value has its type, its length and its text. A database keeps these digests,
    so this never changes.
    """
    return digest_of(json.dumps([number, *values]).encode(), ALGORITHM)


def _text(size, raw):
    # SQLite has no part of an empty value.
    return None if size is None else (raw or b"").decode("utf-8", "surrogateescape")


def _found(number, *raw):
    values = [
        (kind, size, _text(size, part))
        for kind, size, part in zip(raw[::3], raw[1::3], raw[2::3], strict=True)
    ]
    texts = [text for *_, text in values]
    return Found(
        number,
        dict(zip(_COLUMNS, texts, strict=True)),
        _digest(number, values),
        sum(map(len, filter(None, texts))),
    )


def digests_for(db, decision_id):
    """Return the digest of every report that names this decision."""
    rows = db.execute(
        f"SELECT number, {_READ} FROM reports WHERE decision_id = ?", (decision_id,)
    )
    return [_found(*row).digest for row in rows]


def reports_after(db, number, most=-1):
    """Yield reports from this number on, at most so many."""
    rows = db.execute(
        f"""SELECT number, {_READ} FROM reports WHERE number >= ?
            ORDER BY number LIMIT ?""",
        (number, most),
    )
    return (_found(*row) for row in rows)


def is_taken(db, request_id, replay_domain):
    """Say whether there is a report with this name, whoever wrote it."""
    query = "SELECT 1 FROM reports WHERE replay_domain = ? AND request_id = ?"
    return db.execute(query, (replay_domain, request_id)).fetchone() is not None


def size_of(parameters):
    """Return how much an action does here: it writes one report, with this content, into
    one store."""
    return {
        "effectBytes": len(parameters),
        "affectedObjects": 1,
        "fanoutTargets": 1,
    }


def write_report(db, attempt, *, replay_domain, at, decision_id):
    """Do the action. ``at`` counts seconds. Return the digest of the report."""
    values = {
        "replay_domain": replay_domain,
        "request_id": attempt.request_id,
        "agent_id": attempt.agent,
        "operation": attempt.action.operation,
        "resource": attempt.action.resource,
        "parameters": attempt.parameters.decode(),
        "written_at": at,
        "decision_id": decision_id,
    }
    added = db.execute(
        f"""INSERT INTO reports ({", ".join(_COLUMNS)})
            VALUES ({", ".join(f":{name}" for name in _COLUMNS)})""",
        values,
    )
    return _digest(added.lastrowid, [_as_stored(values[name]) for name in _COLUMNS])


def _as_stored(value):
    text = str(value)
    return "integer" if type(value) is int else "text", len(text.encode()), text


def say_done(request_id, *, decision_id, operation, parameters, replay_domain):
    """Return what an agent hears about a request that was done.

    It says what was done, because an agent can use a name twice by mistake.
    """
    return {
        "request_id": request_id,
        "decision_id": decision_id,
        "outcome": "written",
        "operation": operation,
        "parameters_digest": digest_of(parameters, ALGORITHM),
        "replay_domain": replay_domain,
    }


def find_reports(db, *, agent, names):
    """Return what the agent heard about its requests with these names, the last one
    first. A new replay domain lets an agent use a name again."""
    rows = db.execute(
        """SELECT request_id, decision_id, operation, CAST(parameters AS BLOB),
                  replay_domain
           FROM reports
           WHERE agent_id = ? AND request_id IN (SELECT value FROM json_each(?))
           ORDER BY number DESC""",
        (agent, json.dumps(names)),
    )
    return [
        say_done(
            request_id,
            decision_id=decision_id,
            operation=operation,
            parameters=parameters,
            replay_domain=replay_domain,
        )
        for request_id, decision_id, operation, parameters, replay_domain in rows
    ]
