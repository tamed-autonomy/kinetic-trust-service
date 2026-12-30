"""The side of somebody who has to agree to an action before it is done.

    async with Supervisor(identity, declaration) as supervisor:
        for waiting in await supervisor.waiting():
            question = await supervisor.look(waiting.request_id)
            await supervisor.answer(question, favorable=is_fine(question))

The enforcement point asks, and counts the answers. A signature says what somebody
agreed to, so this shows only a question that says all of that openly.
"""

import re
import time
from dataclasses import dataclass

import rfc8785
from kinetic_trust_library import ValidationError
from kinetic_trust_library.v3.demand_operation import digest_demand_operation
from kinetic_trust_library.v3.supervision_evidence import SUPERVISION_KINDS

from .common.certificates import Revocations, component_id
from .common.client import CallFailed, Client, Refused
from .common.names import is_request_id
from .common.records import read_time
from .common.rules import ALGORITHM, digest
from .common.supervisors import fill_in, sign_statement

__all__ = ["Participant", "Question", "Supervisor", "Waiting"]

_PAGE = "/v1/questions"
# The clock of the enforcement point can be so many seconds behind this one.
_SPARE_SECONDS = 5
# And so many before it. Whoever signed for a later time would not know what holds then.
_AHEAD_SECONDS = 60
# The name of a key by RFC 7638, and a digest. Anything else could look like a sentence.
_THUMBPRINT = re.compile("[A-Za-z0-9_-]{43}")
_DIGEST = re.compile("sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class Waiting:
    """An open question in short. Times are seconds since 1970."""

    request_id: str
    agent: str
    operation: str
    level: str
    ends_at: int


@dataclass(frozen=True)
class Question:
    """An action that somebody has to agree to, with the name ``request_id``. The agent
    called it ``first_request_id`` before.

    ``operation`` is the whole request, and ``method`` and ``path`` where it goes.
    ``answers`` has everybody who is asked, and True, False or None for no answer yet.
    ``digest`` names what everybody signs, and is the same as long as that is.
    """

    request_id: str
    first_request_id: str
    agent: str
    operation: dict
    method: str
    path: str
    level: str
    action_risk: float
    e_trust: float
    asked_at: int
    ends_at: int
    answers: dict
    terms: dict

    @property
    def digest(self):
        return digest(self.terms)


def _seconds(text):
    return read_time(text) // 1000


def _read_waiting(body):
    match body:
        case {
            "request_id": str(name),
            "agent_id": str(agent),
            "operation": str(operation),
            "level": str(level),
            "ends_at": str(ends_at),
        }:
            return Waiting(name, agent, operation, level, _seconds(ends_at))
    raise ValueError("a question has another form")


def _read_answers(rows):
    found = []
    for row in rows:
        match row:
            case {"participant": str(name), "favorable": True | False | None as says}:
                found.append((name, says))
            case _:
                raise ValueError("an answer has another form")
    return found


def _read_question(body, rules, supervisors):
    """Return a question, or raise ValueError if it hides anything.

    A statement names only the digest of the request. So the request has to be one that
    the rules of the zone declare, exactly as it stands here.
    """
    match body:
        case {
            "request_id": str(name),
            "first_request_id": str(first),
            "asked_at": str(asked_at),
            "ends_at": str(ends_at),
            "operation": {
                "operation": str(what),
                "actor": str(agent),
                "parameters": parameters,
            } as operation,
            "terms": {
                "level": str(level),
                "cnf_jkt": str(key_id),
                "grant_digest": str(grant),
            } as terms,
            "answers": list(answers),
            "action_risk": int() | float() as risk,
            "e_trust": int() | float() as trust,
        } if (
            is_request_id(first)
            and _THUMBPRINT.fullmatch(key_id)
            and _DIGEST.fullmatch(grant)
        ):
            asked_at, ends_at = _seconds(asked_at), _seconds(ends_at)
        case _:
            raise ValueError("the question has another form")
    if supervisors is None or ends_at - asked_at != supervisors.open_seconds:
        raise ValueError("the question is not open as long as the zone declares")
    if asked_at > time.time() + _AHEAD_SECONDS:
        raise ValueError("the question is from later than the clock here shows")
    action = rules.actions.get(what)
    if action is None or rules.find(action.method, action.path, parameters) != action:
        raise ValueError("the rules do not declare the action of the question")
    if risk != action.demand:
        raise ValueError("the rules declare another risk of this action")
    if operation != rules.operation(
        what, agent=agent, request_id=name, parameters=rfc8785.dumps(parameters)
    ):
        raise ValueError("the question shows another request than it is about")
    expected = {
        "kind": SUPERVISION_KINDS.get(level),
        "level": level,
        "zone_id": rules.zone,
        "exp": ends_at,
        "operation_digest": digest_demand_operation(operation, algorithm=ALGORITHM),
        "actor": agent,
        # Only the enforcement point knows these two, and checks them again.
        "cnf_jkt": key_id,
        "grant_digest": grant,
        "topology_epoch": rules.policy.topology_epoch,
    }
    if terms != expected or None in expected.values():
        raise ValueError("an answer would be about something else than the question")
    answers = _read_answers(answers)
    if tuple(name for name, _ in answers) != supervisors.asked(level, agent):
        raise ValueError("the question asks others than the zone declares")
    return Question(
        request_id=name,
        first_request_id=first,
        agent=agent,
        operation=operation,
        method=action.method,
        path=action.path,
        level=level,
        action_risk=risk,
        e_trust=trust,
        asked_at=asked_at,
        ends_at=ends_at,
        answers=dict(answers),
        terms=terms,
    )


class Participant:
    """Somebody whom the enforcement point can ask, as their certificate names them."""

    # The kind in that certificate.
    kind = None

    def __init__(self, identity, declaration):
        caller = identity.caller()
        if caller.kind != self.kind:
            raise ValueError(f"{caller.ktp_id} is no {self.kind}")
        self.ktp_id = caller.ktp_id
        # The connection keeps the certificate from now, also if the files change.
        self._signer = identity.signer()
        self._rules = declaration.rules
        self._supervisors = declaration.supervisors
        self._enforcer = self._link("pep", identity, declaration)

    @staticmethod
    def _link(kind, identity, declaration):
        """Return a client for a program of the zone."""
        address = declaration.program(kind)
        return Client(
            identity,
            (address["host"], address["port"]),
            component_id(kind, declaration.zone, address["name"]),
            revocations=Revocations(identity.revoked, identity.authority),
            declaration=declaration.tag,
        )

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        await self.close()

    async def close(self):
        await self._enforcer.close()

    async def waiting(self):
        """Return the open questions that wait for an answer of this participant, the
        oldest ones first and 100 at most. For an agent, that is every open one about
        what it wants to do."""
        reply = await self._enforcer.ask("GET", _PAGE)
        if reply.status != 200:
            raise Refused("the enforcement point", reply)
        try:
            return [_read_waiting(each) for each in reply.json()["questions"]]
        except (KeyError, TypeError, ValueError) as error:
            raise CallFailed(f"the answer lists no questions: {error}") from None

    async def look(self, request_id):
        """Return an open question, or None if there is none with this name.

        Raise CallFailed if it does not say openly what it is about.
        """
        reply = await self._enforcer.ask("GET", f"{_PAGE}/{request_id}")
        if reply.status == 404:
            return None
        if reply.status != 200:
            raise Refused("the enforcement point", reply)
        try:
            question = _read_question(reply.json(), self._rules, self._supervisors)
        # Library raises one of its own if a name has not the form that it knows.
        except (ValidationError, ValueError) as error:
            raise CallFailed(str(error)) from None
        if question.request_id != request_id:
            raise CallFailed("the answer is about something else")
        return question

    async def answer(self, question, *, favorable):
        """Sign whether this participant agrees to a question, and send that.

        Nobody can take it back. It counts for this one request, until it ends. After a
        CallFailed, look again: ``answers`` says whether this one has arrived.
        """
        body = fill_in(
            question.terms,
            self.ktp_id,
            favorable=favorable,
            now=max(question.asked_at, int(time.time()) - _SPARE_SECONDS),
        )
        statement = {"statement": sign_statement(body, self._signer)}
        page = f"{_PAGE}/{question.request_id}/statement"
        reply = await self._enforcer.ask("POST", page, statement)
        if reply.status != 204:
            raise Refused("the enforcement point", reply)


class Supervisor(Participant):
    """A supervisor of the zone, which the declaration names."""

    kind = "supervisor"
