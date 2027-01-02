"""What each agent has earned at any moment, through all of its registrations.

A registration without a break has one history, with a number that never changes. In it,
each act has the total of all acts up to it. Nobody writes such a total again. An act
that was taken back is taken off whenever somebody asks.

What the operator says about the time before can change, and with a new registration it
begins anew. So each registration also keeps the most that the agent had before it.
"""

import json
from dataclasses import dataclass
from decimal import localcontext
from functools import lru_cache

from kinetic_trust_library.v3.api import (
    SoftwareResilienceTotal,
    add_software_resilience,
)
from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.documents import read_object

__all__ = [
    "FOREVER",
    "HISTORY_TABLES",
    "NOTHING",
    "Registration",
    "add",
    "between",
    "begin",
    "earned",
    "gone",
    "highest",
    "last_act",
    "once_earned",
    "read",
    "registration",
    "taken_back",
    "told",
    "written",
]

FOREVER = 2**63 - 1
NOTHING = SoftwareResilienceTotal()
_REMEMBERED = 2**12
# As KTP-IDENTITY calls the stress, the worst first. Below these nothing is earned.
_CATEGORIES = "CRISIS", "SEVERE", "HIGH", "ELEVATED"


@lru_cache(maxsize=_REMEMBERED)
def read(raw):
    return SoftwareResilienceTotal.read(read_object(raw.encode()))


@lru_cache(maxsize=_REMEMBERED)
def _total_of(acts):
    return add_software_resilience(NOTHING, json.loads(acts))


def told(agent):
    """Return the total of what the operator said about an agent at its registration."""
    return _total_of(json.dumps(agent["resilience_history"]))


def written(total):
    return canonical_json(total.record()).decode()


def add(total, name, act):
    """Return a total with one more act, which has this name."""
    return add_software_resilience(total, [{"attestation_id": name, **act}])


def _more(one, other):
    return max(one, other, key=lambda total: total.score)


def _count_older(db):
    """Give every registration from before this version what it needs here."""
    rows = db.execute(
        """SELECT 'former_agents', agent_id, registered_at, body FROM former_agents
           UNION ALL SELECT 'agents', agent_id, coalesce(since, registered_at), body
           FROM agents ORDER BY 2, 3, 1 DESC"""
    )
    most = {}
    for table, agent, start, raw in rows.fetchall():
        total, before = told(read_object(raw.encode())), most.get(agent, NOTHING)
        db.execute(
            f"""UPDATE {table} SET told = ?, most = ? WHERE agent_id = ?
                AND {"registered_at" if table == "former_agents" else "?4"} = ?4""",
            (written(total), written(before), agent, start),
        )
        most[agent] = _more(before, total)
        if table == "agents":
            query = "UPDATE agents SET history = ? WHERE agent_id = ?"
            db.execute(query, (_new(db, agent), agent))


HISTORY_TABLES = (
    """CREATE TABLE histories (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id TEXT NOT NULL
    )""",
    # ``told`` is the total of what the operator said, and ``most`` the highest one that
    # the agent had before. A former one without a history is older than all acts here.
    *(
        f"ALTER TABLE {table} ADD COLUMN {column}"
        for table in ("agents", "former_agents")
        for column in ("history INTEGER", "told TEXT", "most TEXT")
    ),
    _count_older,
)


def _new(db, agent):
    query = "INSERT INTO histories (agent_id) VALUES (?)"
    return db.execute(query, (agent,)).lastrowid


@dataclass(frozen=True, slots=True)
class Registration:
    """What a registration means for the resilience of an agent. ``ends`` is the last
    moment that belongs to it."""

    history: int | None
    told: SoftwareResilienceTotal
    most: SoftwareResilienceTotal
    ends: int


def registration(db, agent, moment=None):
    """Return the last registration of an agent that began until a moment, also if it
    was over then. Without a moment, return that of now, or None if there is none."""
    found = db.execute(
        """SELECT history, told, most, coalesce(since, registered_at) FROM agents
           WHERE agent_id = ?""",
        (agent,),
    ).fetchone()
    if found and (moment is None or found[3] <= moment):
        history, said, most, _ = found
        return Registration(history, read(said), read(most), FOREVER)
    if moment is None:
        return None
    found = db.execute(
        """SELECT history, told, most, coalesce(until, 0) FROM former_agents
           WHERE agent_id = ? AND registered_at <= ?
           ORDER BY registered_at DESC LIMIT 1""",
        (agent, moment),
    ).fetchone()
    if found is None:
        return None
    history, said, most, ends = found
    return Registration(history, read(said), read(most), ends)


def begin(db, body, *, anew):
    """Return the ``history``, ``told`` and ``most`` for what the operator says now, as
    they are stored. ``anew`` says that the agent was not registered."""
    agent = body["agent_id"]
    most = highest(db, agent, FOREVER)
    history = _new(db, agent) if anew else registration(db, agent).history
    return history, written(told(body)), written(most)


def last_act(db, history, moment=FOREVER):
    """Return the number, the count and the time of the last act up to a moment. All
    are 0 if there is none."""
    found = db.execute(
        """SELECT number, transactions, decided_at FROM acts
           WHERE history = ? AND decided_at <= ?
           ORDER BY decided_at DESC, number DESC LIMIT 1""",
        (history, moment),
    ).fetchone()
    return found or (0, 0, 0)


def taken_back(db, history, number):
    """Return how many acts up to this number count for nothing any more."""
    query = """SELECT count(*) FROM acts
               WHERE history = ? AND number <= ? AND corrected_at IS NOT NULL"""
    return db.execute(query, (history, number)).fetchone()[0]


def once_earned(db, history, number):
    """Return what was earned up to an act, also by those that were taken back."""
    found = db.execute(
        """SELECT total FROM acts
           WHERE history = ? AND total IS NOT NULL AND number <= ?
           ORDER BY number DESC LIMIT 1""",
        (history, number),
    ).fetchone()
    return read(found[0]) if found else NOTHING


def gone(db, history, number=FOREVER):
    """Return what those acts up to this one had earned that were taken back, or None
    if none was taken back in this history."""
    query = """SELECT gone FROM acts
               WHERE history = ? AND number {} ? AND corrected_at IS NOT NULL
                   AND gone IS NOT NULL
               ORDER BY number {} LIMIT 1"""
    found = db.execute(query.format("<=", "DESC"), (history, number)).fetchone()
    if found:
        return read(found[0])
    later = db.execute(query.format(">", "ASC"), (history, number)).fetchone()
    return NOTHING if later else None


def earned(db, history, number=FOREVER):
    """Return what was earned up to an act, without those that were taken back."""
    total, less = once_earned(db, history, number), gone(db, history, number)
    if less is None or not total.acts:
        return total
    # Nobody knows without a long look which of the others had the worst stress. The
    # first one of the worst kind says enough for Library, and it is never too much.
    return _less(total, less, lambda: _worst(db, history, number))


def _less(total, other, friction):
    if total.acts == other.acts:
        return NOTHING
    with localcontext(prec=100):
        score = total.score - other.score
    return SoftwareResilienceTotal(total.acts - other.acts, score, friction())


def _worst(db, history, number):
    """Return the stress of the first act of the worst kind up to this number."""
    for category in _CATEGORIES:
        found = db.execute(
            """SELECT record_id, act, number FROM acts
               WHERE history = ? AND json_extract(act, '$.friction_category') = ?
                   AND total IS NOT NULL AND corrected_at IS NULL
               ORDER BY number LIMIT 1""",
            (history, category),
        ).fetchone()
        if found and found[2] <= number:
            name, act, _ = found
            return add(NOTHING, name, read_object(act.encode())).maximum_friction
    raise AssertionError("some act has earned this total")


def between(before, now):
    """Return the total of the acts that came after ``before`` in the same history."""
    return _less(now, before, lambda: now.maximum_friction)


def highest(db, agent, moment, last=None):
    """Return the most that an agent has ever had until a moment, whatever was said or
    taken back since. ``last`` returns the number of the last act that counts in a
    history. Without it, their dates say that."""
    found = registration(db, agent, moment)
    if found is None:
        return NOTHING
    if last is None:
        number, *_ = last_act(db, found.history, moment)
    else:
        number = last(found.history)
    return _more(found.most, found.told.plus(once_earned(db, found.history, number)))
