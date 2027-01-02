"""What the operator has restricted: an agent or all of them, one action or every one.

KTP's software profile: a restriction can only make things stricter. No time, no fresh
proof and no restart ends it, but only another word of the same authority about the same
restriction. So it has no end here, and it stays if the agent is registered again.
"""

import json

from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.entries import bad, checked, unknown, unknown_agent
from ..common.forms import WORDS, check_number, check_object, check_text
from ..common.records import new_record, write_time
from ..common.restricted import ASKED, NO_LEVEL
from ..common.rules import SIZES

__all__ = ["RESTRICTION_TABLES", "Restrictions"]

RESTRICTION_TABLES = (
    # Without a name, it is about every agent or every action. Without a level, it only
    # limits the sizes. What is lifted is gone here, and the Flight Recorder has both.
    """CREATE TABLE restrictions (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id TEXT,
        operation TEXT,
        supervision TEXT,
        limits TEXT NOT NULL,
        reason TEXT NOT NULL,
        set_at INTEGER NOT NULL
    )""",
)

_LARGEST = 2**53 - 1
# So many stops have their number in a warning.
_NAMED = 10
_COLUMNS = "number, agent_id, operation, supervision, limits, reason, set_at"


class Restrictions:
    """``is_known`` says whether there is an agent of this name."""

    def __init__(self, rules, store, *, put, now, is_known):
        self._actions = rules.actions
        self._store = store
        self._put = put
        self._now = now
        self._is_known = is_known

    def _check(self, body):
        check_object(
            body,
            "the restriction",
            *("agent_id", "operation", "supervision", "limits", "reason"),
        )
        for name in ("agent_id", "operation"):
            if body[name] is not None:
                check_text(body[name], WORDS, name)
        check_text(body["reason"], WORDS, "reason")
        operation, level, limits = (
            body[name] for name in ("operation", "supervision", "limits")
        )
        if operation is not None and operation not in self._actions:
            raise bad("operation: there is no such action")
        if level is not None and level not in ASKED:
            raise bad(f"supervision: is one of {', '.join(ASKED)}, or nothing")
        check_object(limits, "limits", optional=SIZES)
        if level is None and not limits:
            raise bad("This restricts nothing")
        if level == NO_LEVEL and limits:
            raise bad("limits: what is stopped has none")
        about = self._actions if operation is None else (operation,)
        for name, size in limits.items():
            # A larger one would look as if it granted something.
            granted = max(self._actions[each].limits[name] for each in about)
            check_number(size, granted, f"limits.{name}", lowest=0)

    def _record(self, operation, **members):
        action = operation and self._actions.get(operation)
        return new_record(
            "system_event",
            at=self._now(),
            action=operation,
            resource=action and action.resource,
            **members,
        )

    def enter(self, body, *, by):
        """Restrict something from now on. Return it as the list shows it."""
        with checked():
            self._check(body)
        agent, operation = body["agent_id"], body["operation"]
        said = {name: body[name] for name in ("supervision", "limits")}
        with self._store.write() as db:
            if agent is not None and not self._is_known(db, agent):
                raise unknown_agent()
            row = db.execute(
                f"""INSERT INTO restrictions
                    (agent_id, operation, supervision, limits, reason, set_at)
                    VALUES (?, ?, ?, ?, ?, ?) RETURNING {_COLUMNS}""",
                (
                    *(agent, operation, said["supervision"]),
                    canonical_json(said["limits"]).decode(),
                    *(body["reason"], self._now()),
                ),
            ).fetchone()
            entered = _shown(row)
            content = {
                "event": "restricted",
                "by": by,
                "number": entered["number"],
                **said,
            }
            self._put(
                db,
                self._record(
                    *(operation,),
                    agent_id=agent,
                    reason=body["reason"],
                    content=content,
                ),
            )
        return entered

    def lift(self, body, *, by):
        """End the restriction with this number. Return what it was."""
        with checked():
            check_object(body, "the order", "number", "reason")
            check_number(body["number"], _LARGEST, "number")
            check_text(body["reason"], WORDS, "reason")
        number = body["number"]
        with self._store.write() as db:
            found = db.execute(
                f"DELETE FROM restrictions WHERE number = ? RETURNING {_COLUMNS}",
                (number,),
            ).fetchone()
            if found is None:
                raise unknown("restriction")
            lifted = _shown(found)
            content = {"event": "restriction_lifted", "by": by, "number": number}
            self._put(
                db,
                self._record(
                    *(lifted["operation"],),
                    agent_id=lifted["agent_id"],
                    reason=body["reason"],
                    content=content,
                ),
            )
        return lifted

    def about(self, agent, operation):
        """Return what counts for a request, in the form of ``Found``."""
        with self._store.read() as db:
            rows = db.execute(
                """SELECT number, supervision, limits, set_at FROM restrictions
                   WHERE coalesce(agent_id, ?1) = ?1 AND coalesce(operation, ?2) = ?2
                   ORDER BY number""",
                (agent, operation),
            ).fetchall()
        return [
            {
                "number": number,
                "supervision": level,
                "limits": json.loads(limits),
                "set_at": at,
            }
            for number, level, limits, at in rows
        ]

    def warnings(self):
        """Remind everybody of what is stopped, because that never ends by itself."""
        with self._store.read() as db:
            rows = db.execute(
                "SELECT number FROM restrictions WHERE supervision = ? ORDER BY number",
                (NO_LEVEL,),
            ).fetchall()
        if not rows:
            return []
        names = [str(number) for (number,) in rows[:_NAMED]]
        if len(rows) > _NAMED:
            names.append(f"{len(rows) - _NAMED} more")
        return [
            "the operator has stopped something until somebody lifts it: restriction "
            f"{', '.join(names)}. ktp-admin restriction list shows what and why"
        ]

    def listed(self):
        with self._store.read() as db:
            query = f"SELECT {_COLUMNS} FROM restrictions ORDER BY number"
            return [_shown(row) for row in db.execute(query)]


def _shown(row):
    found = dict(zip(_COLUMNS.split(", "), row, strict=True))
    return {
        **found,
        "limits": json.loads(found["limits"]),
        "set_at": write_time(found["set_at"]),
    }
