"""Readiness tests: the Oracle orders one, an assessor signs it, and it counts a while.

KTP wants a test to be about exactly this software, action and environment. So each
order names them, with a number that nobody could know before. Library decides whether
what comes back is valid, now and at every later use.
"""

import base64
import os
import uuid

from kinetic_trust_library.v3.api import AuthenticatedReadinessContext
from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.documents import read_object
from ..common.entries import bad, checked, unknown, unknown_agent
from ..common.forms import WORDS, check_object, check_text
from ..common.records import new_record, write_time
from ..common.rules import digest
from ..common.refusal import Refusal
from .assessor import ATTESTATION, INSTRUCTIONS

__all__ = ["ASSESSMENT_TABLES", "Assessments"]

ASSESSMENT_TABLES = (
    # A row stays for good, because its epoch must never start again.
    """CREATE TABLE assessments (
        agent_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        ordered TEXT,
        attestation TEXT,
        PRIMARY KEY (agent_id, operation)
    )""",
)


class _Known:
    """Library's source for one check: what the Oracle knows itself."""

    def __init__(self, request, state, keys):
        self._request = request
        self._state = state
        self._keys = keys

    def resolve(self, *, evaluated_at, **scope):
        return AuthenticatedReadinessContext(
            canonical_json(self._request),
            canonical_json({**self._state, "checked_at": evaluated_at}),
            canonical_json(self._keys),
        )


class _Nothing:
    def resolve(self, **scope):
        return None


def _text(value):
    return value if type(value) is str else ""


class Assessments:
    """``agent_of`` finds a registered agent."""

    def __init__(self, rules, store, *, put, now, agent_of):
        self._rules = rules
        self._store = store
        self._put = put
        self._now = now
        self._agent_of = agent_of

    @staticmethod
    def _row(db, agent, operation):
        """Return the epoch, the open order and the test that counts."""
        query = """SELECT epoch, ordered, attestation FROM assessments
                   WHERE agent_id = ? AND operation = ?"""
        epoch, ordered, attestation = db.execute(
            query, (agent, operation)
        ).fetchone() or (0, None, None)
        return (
            epoch,
            ordered and read_object(ordered.encode()),
            attestation and read_object(attestation.encode()),
        )

    @staticmethod
    def _keep(db, agent, operation, epoch, ordered, attestation):
        documents = (
            document and canonical_json(document).decode()
            for document in (ordered, attestation)
        )
        db.execute(
            "INSERT OR REPLACE INTO assessments VALUES (?, ?, ?, ?, ?)",
            (agent, operation, epoch, *documents),
        )

    def _record(self, db, agent, operation, *, reason=None, **content):
        action = self._rules.actions.get(operation)
        self._put(
            db,
            new_record(
                "system_event",
                at=self._now(),
                agent_id=agent,
                action=operation,
                resource=action and action.resource,
                reason=reason,
                content=content,
            ),
        )

    @staticmethod
    def _subject(agent):
        """Return what is tested, from what the operator said about the agent."""
        names = ("agent_id", "lineage_id")
        return {**{name: agent[name] for name in names}, **agent["software"]}

    def begin(self, body, *, by):
        """Order a test. It replaces an order for the same that is still open."""
        with checked():
            check_object(body, "the order", "agent_id", "operation", "assessor")
        agent, operation = body["agent_id"], body["operation"]
        if type(agent) is not str:
            raise bad("agent_id: needs a text")
        if type(operation) is not str or operation not in self._rules.actions:
            raise bad("operation: the rules have no such action")
        action = self._rules.actions[operation]
        if body["assessor"] not in action.assessors:
            names = ", ".join(action.assessors)
            raise bad(f"assessor: this action can be tested by {names}")
        now = self._now() // 1000
        keys = {
            kid: key["not_after"]
            for kid, key in self._rules.assessors.items()
            if key["subject"] == body["assessor"] and now < key["not_after"]
        }
        if not keys:
            raise bad(f"assessor: every key of {body['assessor']} has ended")
        with self._store.write() as db:
            found = self._agent_of(db, agent)
            if found is None:
                raise unknown_agent()
            epoch, _, attestation = self._row(db, agent, operation)
            nonce = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=")
            order = {
                "attestation_version": ATTESTATION,
                "attestation_id": f"attestation-{uuid.uuid4()}",
                "subject": self._subject(found),
                "deployment_profile_digest": self._rules.deployment_digest,
                "readiness_profile_digest": self._rules.readiness_digest,
                "readiness_epoch": epoch + 1,
                "operation_id": operation,
                "scope": action.scope,
                "tested": action.tested,
                "challenge": {
                    "challenge_id": f"challenge-{uuid.uuid4()}",
                    "nonce": nonce.decode("ascii"),
                    "issued_at": now,
                },
                "assessment_spec_digest": action.specification,
                "assessor_id": body["assessor"],
                "required_checks": list(action.required_checks),
                "max_age_seconds": action.max_age_seconds,
                "assessor_keys": keys,
            }
            self._keep(db, agent, operation, epoch, order, attestation)
            # The scope names the content by its digest. No record holds the content.
            recorded = {name: order[name] for name in order if name != "tested"}
            self._record(
                db, agent, operation, event="assessment_ordered", by=by, order=recorded
            )
        return order

    def enter(self, signed, *, by):
        """Take the signed result of an order. From now on it counts, once."""
        subject, challenge = signed.get("subject"), signed.get("challenge")
        agent = _text(subject.get("agent_id")) if type(subject) is dict else ""
        operation = _text(signed.get("operation_id"))
        with self._store.write() as db:
            _, order, _ = self._row(db, agent, operation)
            if (
                order is None
                or type(challenge) is not dict
                or challenge.get("challenge_id") != order["challenge"]["challenge_id"]
            ):
                raise Refusal(409, "CONFLICT", "There is no open order for this test")
            for name in order:
                if name not in INSTRUCTIONS and signed.get(name) != order[name]:
                    raise bad(f"{name} is not as ordered")
            epoch = order["readiness_epoch"]
            found = self._judge(
                self._agent_of(db, agent),
                self._operation(agent, operation),
                epoch,
                signed,
                at=self._now() // 1000,
            )
            if not found.valid:
                raise bad(
                    "this test is not valid: its signature, its assessor, its checks "
                    "or its times are wrong, or the rules have changed since"
                )
            self._keep(db, agent, operation, epoch, None, signed)
            self._record(
                db,
                *(agent, operation),
                event="assessment_entered",
                by=by,
                attestation=signed,
            )
        return {
            "agent_id": agent,
            "operation": operation,
            "readiness_epoch": epoch,
            "until": write_time(found.expires_at * 1000),
        }

    def _operation(self, agent, operation):
        return self._rules.operation(operation, agent=agent, request_id="assessment")

    def _judge(self, agent, operation, epoch, attestation, *, at):
        """Let Library decide whether this test counts for this operation now."""
        source = _Nothing()
        if agent is not None and attestation is not None:
            rules = self._rules
            action = rules.actions[operation["operation"]]
            profile = read_object(rules.readiness)
            digests = {"deployment_profile_digest": rules.deployment_digest}
            source = _Known(
                {
                    **digests,
                    "request_id": operation["request_id"],
                    "subject": self._subject(agent),
                    "operation_id": operation["operation"],
                    "scope": action.scope,
                    "readiness_profile_digest": rules.readiness_digest,
                },
                {
                    **digests,
                    "profile_id": profile["profile_id"],
                    "profile_digest": rules.readiness_digest,
                    "assessor_registry_digest": profile["assessor_registry_digest"],
                    # No program starts with older rules than it has seen.
                    "minimum_profile_version": rules.version,
                    "readiness_epoch": epoch,
                    "active_attestation_digest": digest(attestation),
                    # It was compared with the order before it was stored.
                    "challenge": attestation["challenge"],
                    "status": "active",
                },
                rules.assessors,
            )
        return self._rules.readiness_verifier(source).evaluate(
            canonical_json(attestation or {}),
            actual_operation=operation,
            evaluated_at=at,
            clock_healthy=True,
        )

    def check(self, operation, *, at):
        """Return Library's result for an operation in the second ``at``."""
        with self._store.read() as db:
            agent = self._agent_of(db, operation["actor"])
            row = self._row(db, operation["actor"], operation["operation"])
        epoch, _, attestation = row
        return self._judge(agent, operation, epoch, attestation, at=at)

    def suspend(self, body, *, by):
        """End a test and an open order. Neither counts again."""
        with checked():
            check_object(body, "the suspension", "agent_id", "operation", "reason")
            check_text(body["reason"], WORDS, "reason")
        agent, operation = _text(body["agent_id"]), _text(body["operation"])
        with self._store.write() as db:
            epoch, order, attestation = self._row(db, agent, operation)
            if order is None and attestation is None:
                raise unknown("assessment")
            self._keep(db, agent, operation, epoch + 1, None, None)
            self._record(
                db,
                *(agent, operation),
                reason=body["reason"],
                event="assessment_suspended",
                by=by,
                readiness_epoch=epoch + 1,
            )

    @staticmethod
    def end_all(db, agent):
        """End every test of an agent that is not what it was."""
        db.execute(
            """UPDATE assessments
               SET epoch = epoch + 1, ordered = NULL, attestation = NULL
               WHERE agent_id = ?""",
            (agent,),
        )

    def listed(self):
        """Return every test and every open order of an action that is declared."""
        at, found = self._now() // 1000, []
        with self._store.read() as db:
            query = """SELECT agent_id, operation FROM assessments
                       WHERE ordered IS NOT NULL OR attestation IS NOT NULL
                       ORDER BY agent_id, operation"""
            for agent, operation in db.execute(query).fetchall():
                if operation not in self._rules.actions:
                    continue
                epoch, order, attestation = self._row(db, agent, operation)
                result = self._judge(
                    self._agent_of(db, agent),
                    self._operation(agent, operation),
                    epoch,
                    attestation,
                    at=at,
                )
                until = attestation and write_time(attestation["expires_at"] * 1000)
                found.append(
                    {
                        "agent_id": agent,
                        "operation": operation,
                        "readiness_epoch": epoch,
                        "assessor": attestation and attestation["assessor_id"],
                        "until": until,
                        "counts": result.valid,
                        "ordered": order is not None,
                    }
                )
        return found
