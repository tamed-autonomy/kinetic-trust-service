"""What the sovereignty frameworks of the zone answered, as the operator enters it.

KTP-CORE asks them before every action. Nobody can ask a person or a council that
often, so an answer is for one declared action until a stated moment. Without an
answer, or after its end, Library stops the action.
"""

import json
import re

from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.entries import bad, check_moment, checked
from ..common.forms import WORDS, check_object, check_text
from ..common.records import new_record, write_time
from ..common.rules import digest

__all__ = ["CONSTRAINTS", "SOUL_TABLES", "Soul"]

SOUL_TABLES = (
    """CREATE TABLE soul_answers (
        framework TEXT NOT NULL,
        operation TEXT NOT NULL,
        question TEXT NOT NULL,
        answered_at INTEGER NOT NULL,
        until INTEGER NOT NULL,
        state TEXT NOT NULL,
        reason TEXT NOT NULL,
        constraint_body TEXT NOT NULL,
        PRIMARY KEY (framework, operation)
    ) WITHOUT ROWID""",
)

_STATES = ("clear", "veto")
_DAY = 24 * 60 * 60 * 1000
# The last day of an answer is a whole one.
_LONGEST_DAYS = 31
# The schema of KTP for a constraint.
CONSTRAINTS = (
    "tk_label",
    "ocap",
    "care",
    "sacred_land",
    "treaty",
    "lineage",
    "cultural_heritage",
)
_DETAILS = ("constraint_id", "constraint_name", "community", "remediation")
_URI = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*:[^\s\x00-\x1f]{1,900}")


def _one_of(value, values, where):
    if type(value) is not str or value not in values:
        raise bad(f"{where}: is one of {', '.join(values)}")


def _question(action):
    """Return the digest of everything about an action that an answer depends on."""
    question = {
        "method": action.method,
        "path": action.path,
        "resource": action.resource,
        "parameters": json.loads(action.parameters),
        "class": action.action_class,
        "demand": action.demand,
        "limits": action.limits,
        "affected_outside": list(action.affected_outside),
        "irreversibility": action.irreversibility,
        "consequence": action.consequence,
    }
    if action.parameter_range is not None:
        question["parameter_range"] = action.tested["parameter_range"]
    if action.parts is not None:
        question["parts"] = action.tested["parts"]
    return digest(question)


def _read_constraint(state, value):
    if state == "clear":
        if value is not None:
            raise bad("constraint: only a veto has one")
        return None
    with checked():
        check_object(
            value, "constraint", "constraint_type", "authority", optional=_DETAILS
        )
        _one_of(value["constraint_type"], CONSTRAINTS, "constraint.constraint_type")
        check_text(value["authority"], _URI, "constraint.authority")
        for name in _DETAILS:
            if name in value:
                check_text(value[name], WORDS, f"constraint.{name}")
    return {"soul": 1, **value}


class Soul:
    def __init__(self, rules, store, *, put, now):
        self._store = store
        self._put = put
        self._now = now
        self._frameworks = rules.frameworks
        self._actions = rules.actions
        self._questions = {
            name: _question(action) for name, action in rules.actions.items()
        }

    def answer(self, body, *, by):
        """Take the answer of one framework about one action. The newest counts."""
        with checked():
            check_object(
                body,
                "the answer",
                *("framework", "operation", "state", "until", "reason", "constraint"),
            )
            _one_of(body["framework"], self._frameworks, "framework")
            _one_of(body["operation"], tuple(self._actions), "operation")
            _one_of(body["state"], _STATES, "state")
            check_text(body["reason"], WORDS, "reason")
        until, now = check_moment(body["until"], "until"), self._now()
        if not now < until < (now // _DAY + _LONGEST_DAYS + 1) * _DAY:
            raise bad(f"until: is in the future, at most {_LONGEST_DAYS} days from now")
        constraint = _read_constraint(body["state"], body["constraint"])
        operation = body["operation"]
        record = new_record(
            "system_event",
            at=now,
            action=operation,
            resource=self._actions[operation].resource,
            reason=body["reason"],
            content={
                "event": "soul_answered",
                "by": by,
                "framework": body["framework"],
                "state": body["state"],
                "until": write_time(until),
                "constraint": constraint,
            },
        )
        with self._store.write() as db:
            db.execute(
                "INSERT OR REPLACE INTO soul_answers VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    body["framework"],
                    operation,
                    self._questions[operation],
                    now,
                    until,
                    body["state"],
                    body["reason"],
                    canonical_json(constraint).decode(),
                ),
            )
            self._put(db, record)

    def _counting(self, db):
        """Return each answer that counts now."""
        rows = db.execute(
            """SELECT framework, operation, question, until, state, reason,
                      constraint_body
               FROM soul_answers WHERE answered_at <= ?1 AND ?1 < until
               ORDER BY framework, operation""",
            (self._now(),),
        ).fetchall()
        return [
            {
                "framework": framework,
                "operation": operation,
                "state": state,
                "until": write_time(until),
                "reason": reason,
                "constraint": json.loads(constraint),
            }
            for framework, operation, question, until, state, reason, constraint in rows
            if framework in self._frameworks
            and question == self._questions.get(operation)
        ]

    def forget(self):
        """Remove every answer that has ended. One from a wrong future goes too, or it
        would count when its time comes."""
        now = self._now()
        with self._store.write() as db:
            db.execute(
                "DELETE FROM soul_answers WHERE until <= ?1 OR answered_at > ?1", (now,)
            )

    def listed(self):
        with self._store.read() as db:
            return self._counting(db)

    def missing(self):
        """Return the framework and the action of each question without an answer."""
        known = {(each["framework"], each["operation"]) for each in self.listed()}
        return [
            (framework, operation)
            for framework in self._frameworks
            for operation in self._actions
            if (framework, operation) not in known
        ]

    def request(self, operation):
        """Return what an agent sends for this action, for those who are asked."""
        names = ("method", "path", "parameters", "parameter_range", "parts")
        return {name: self._actions[operation].tested[name] for name in names}

    def known(self, db, operation):
        """Return the answers about one action, in the form of ``Evidence``."""
        return {
            answer["framework"]: {
                "state": answer["state"],
                "constraint": answer["constraint"],
            }
            for answer in self._counting(db)
            if answer["operation"] == operation
        }
