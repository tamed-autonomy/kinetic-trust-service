"""The agent's side: it asks for a Trust Proof, and sends requests with it.

    async with Agent(identity, declaration) as agent:
        done = await agent.act("PUT", "/reports/2026", {"text": "All is well."})

It decides nothing. The Oracle says what the agent is trusted with, and the
enforcement point does what it permits.
"""

import asyncio
import time
import uuid
from dataclasses import astuple, dataclass, replace
from types import NoneType

from kinetic_trust_library.v3.canonical_json import canonical_json

from .common.client import CallFailed, Refused
from .common.names import is_request_id
from .common.rules import digest
from .common.supervisors import SELF_CHECK
from .supervise import Participant

__all__ = ["Agent", "Done", "Over", "Refused", "Unknown"]

# A proof that ends sooner than this could end on its way.
_SPARE_SECONDS = 2
# So often an agent looks whether somebody has answered.
_LOOK_SECONDS = 1
# The level can rise while somebody answers, and then others have to agree. This package's
# choice: so many times an agent sends one action.
_ROUNDS = 4
# So many seconds an agent waits for the answer to a contest. The Oracle asks somebody else
# about it, and says so if that takes too long.
_LONGEST_FILING = 15
_steady = time.monotonic


@dataclass(frozen=True)
class Done:
    """The enforcement point did what ``request_id`` asked for.

    ``parameters_digest`` is about their canonical JSON. In another ``replay_domain``
    the same name can be used again. If somebody had to agree to it, the action was done
    with another name than the agent had chosen. Whoever asks with an earlier one gets
    that as ``earlier_request_id``. If this was one part of a report, ``report`` is
    ``finished`` or ``unfinished``: whether the last part is there.
    """

    request_id: str
    decision_id: str
    outcome: str
    operation: str
    parameters_digest: str
    replay_domain: str
    earlier_request_id: str | None = None
    report: str | None = None


class Unknown(CallFailed):
    """The answer got lost, so nobody knows whether ``request_id`` was done.

    Ask for its result again. After ten seconds that is final, because the proof of
    the request has ended by then.
    """

    def __init__(self, request_id, reason):
        super().__init__(f"it is not known whether {request_id} was done: {reason}")
        self.request_id = request_id
        self.reason = reason


class Over(Refused):
    """The question about ``request_id`` ended before everybody had agreed, or another
    one took its place. With this name, the same action is asked about again."""

    def __init__(self, refused, request_id):
        vars(self).update(vars(refused))
        self.args = (f"the question about {request_id} is over",)
        self.request_id = request_id
        self.supervision = None
        self.remedy = f"To ask again, send the same action as {request_id}."


def _read_done(reply):
    try:
        done = Done(**reply.json())
    except TypeError:
        done = None
    if done is not None:
        *others, earlier, report = astuple(done)
        if (
            {*map(type, others)} == {str}
            and type(earlier) in (str, NoneType)
            and report in (None, "finished", "unfinished")
            and done.outcome == "written"
        ):
            return done
    raise CallFailed("the answer does not say what was done")


def _check_name(request_id):
    if not is_request_id(request_id):
        raise ValueError(f"{request_id!r} is no request ID")


class Agent(Participant):
    """One agent of a zone, as its certificate names it. It does one thing at a time."""

    kind = "agent"

    def __init__(self, identity, declaration):
        super().__init__(identity, declaration)
        self._oracle = self._link("oracle", identity, declaration)
        # The newest proof for each action, and when it ends.
        self._proofs = {}
        self._turn = asyncio.Lock()

    async def act(
        self, method, path, parameters, *, request_id=None, review=None, patience=0
    ):
        """Have something done, and say what came of it.

        Raise Refused if it is not permitted, Unknown if nobody knows whether it was
        done, and CallFailed if it was not even asked for.

        Whoever has to ask for the result later, for example because this call can be
        cancelled, chooses the ``request_id``. With the same one, the same thing is
        done once, however often this is called. For another thing it is a ValueError.

        Some actions need more. If the agent itself has to look again, ``review`` is a
        coroutine function that gets the Question, and returns whether the agent still
        wants that. If others have to agree, this waits for them for up to ``patience``
        seconds. Without that, it is Refused, and a later call with the same
        ``request_id`` goes on from there, as long as the question is open. An agent has
        one open question for each action. If it asks for the same one again meanwhile,
        with other content or another name, or if time is over, this raises Over.
        """
        action = self._rules.find(method, path, parameters)
        if action is None:
            raise ValueError(f"the rules do not declare {method} {path} with this")
        name = f"request-{uuid.uuid4()}" if request_id is None else request_id
        _check_name(name)
        what = {
            "request_id": name,
            "operation": action.operation,
            "parameters_digest": digest(parameters),
            "replay_domain": self._rules.replay_domain,
        }
        ends, new = _steady() + patience, request_id is None
        for last in (*[False] * (_ROUNDS - 1), True):
            try:
                async with self._turn:
                    return await self._act(action, parameters, what, new=new)
            except Refused as refused:
                asked = refused.supervision
                if asked is None or last:
                    raise
                what = {**what, "request_id": asked["request_id"]}
                # Nobody else has to wait meanwhile.
                answered = await self._is_answered(
                    action, parameters, what, review, ends
                )
                if answered is None:
                    # Another program of this agent can have sent it by now.
                    async with self._turn:
                        done = await self._look(what["request_id"], what)
                    if done is not None:
                        return done
                    raise Over(refused, what["request_id"]) from None
                if not answered:
                    raise

    async def _is_answered(self, action, parameters, what, review, ends):
        """Get what a refused action still needs, and say whether to send it again. None
        says that nobody can answer any more."""
        name = what["request_id"]
        expected = self._rules.operation(
            action.operation,
            agent=self.ktp_id,
            request_id=name,
            parameters=canonical_json(parameters),
        )
        while (question := await self._look_until(name, ends)) is not None:
            if question.operation != expected:
                raise CallFailed("the question is about another action")
            answers = question.answers.values()
            if None not in answers or False in answers:
                return True
            if question.level == SELF_CHECK:
                if review is None:
                    return False
                wanted = await review(question)
                await self.answer(question, favorable=wanted is True)
                return True
            left = ends - _steady()
            if left <= 0:
                return False
            await asyncio.sleep(min(left, _LOOK_SECONDS))
        return None

    async def _look_until(self, name, ends):
        """Look at a question, again and again if no answer comes. The enforcement point
        can stop and start again while the agent waits."""
        while True:
            try:
                return await self.look(name)
            except (CallFailed, Refused):
                left = ends - _steady()
                if left <= 0:
                    raise
                await asyncio.sleep(min(left, _LOOK_SECONDS))

    async def _act(self, action, parameters, what, *, new):
        """Send the request, and a second time if that can help.

        A request ID counts once, so this never does the work twice. If it is not
        ``new``, it can be that it was done before this call.
        """
        name, lost = what["request_id"], False
        for last in (False, True):
            try:
                return await self._send(action, parameters, what)
            except Unknown as error:
                reason, lost = error.reason, True
            except (CallFailed, Refused) as error:
                if getattr(error, "supervision", None) is not None:
                    # Somebody has to agree first. So nothing was done yet.
                    raise
                reason = error
                if not lost:
                    # The name is still free, unless the proof ended at the last moment.
                    if getattr(error, "status", None) == 401 and not last:
                        continue
                    if new:
                        raise
            done = await self._look(name, what)
            if done is not None:
                return done
            if not lost:
                raise reason
        raise Unknown(name, reason)

    async def _look(self, name, what):
        """Return the result if exactly this was done, or None if nothing was."""
        try:
            done = await self.result(name)
        except (CallFailed, Refused) as error:
            raise Unknown(name, error) from None
        if done is None or done.replay_domain != what["replay_domain"]:
            return None
        if done != replace(done, **{**what, "request_id": done.request_id}):
            raise ValueError(f"{name} is the name of another request, which was done")
        return done

    async def _send(self, action, parameters, what):
        name = what["request_id"]
        proof = await self._get_proof(action.operation)
        headers = {"X-Trust-Proof": proof["jws"], "X-KTP-Request-ID": name}
        try:
            reply = await self._enforcer.ask(
                action.method, action.path, parameters, headers=headers
            )
            if reply.status == 200:
                done = _read_done(reply)
                if done != replace(done, **what):
                    raise CallFailed("the answer is about something else")
                return done
            # Whatever is wrong, a new measurement may see it otherwise.
            self._proofs.pop(action.operation, None)
            refused = Refused("the enforcement point", reply)
            if reply.status == 500:
                raise CallFailed(refused)
        except CallFailed as error:
            raise Unknown(name, error) from None
        raise refused

    async def _get_proof(self, operation):
        """Return a proof for this action that lasts long enough."""
        now = _steady()
        proof, ends = self._proofs.get(operation, (None, now))
        if ends - now >= _SPARE_SECONDS:
            return proof
        wish = {"agent_id": self.ktp_id, "action": operation}
        # Two proofs instead of one change nothing.
        reply = await self._oracle.ask("POST", "/v1/trust-proofs", wish, again=True)
        if reply.status != 201:
            raise Refused("the Oracle", reply)
        match proof := reply.json():
            case {"jws": str(), "valid_for_seconds": int(seconds)}:
                self._proofs[operation] = proof, now + seconds
                return proof
        raise CallFailed("the answer of the Oracle has no proof")

    async def contest(self, name, reason):
        """Say why a breach or a decision about this agent is wrong. Return the contest,
        with ``contest_id`` and ``due_at``, until when there has to be an answer.

        That changes nothing yet, and works also if this agent can do nothing else.
        """
        about = "breach_id" if name.startswith("breach-") else "decision_id"
        reply = await self._oracle.ask(
            "POST",
            "/v1/contests",
            {about: name, "reason": reason},
            seconds=_LONGEST_FILING,
        )
        if reply.status != 201:
            raise Refused("the Oracle", reply)
        return reply.json()

    async def contests(self):
        """Return the ``breaches`` that somebody has entered for this agent, and its
        ``contests`` with the answers."""
        reply = await self._oracle.ask("GET", f"/v1/agents/{self.ktp_id}/contests")
        if reply.status != 200:
            raise Refused("the Oracle", reply)
        return reply.json()

    async def result(self, request_id):
        """Return what came of an earlier request, or None if it was not done. Its name
        is the one that the agent chose, or any that a question gave it later."""
        _check_name(request_id)
        reply = await self._enforcer.ask("GET", f"/v1/requests/{request_id}")
        if reply.status == 404:
            return None
        if reply.status != 200:
            raise Refused("the enforcement point", reply)
        done = _read_done(reply)
        if request_id not in (done.request_id, done.earlier_request_id):
            raise CallFailed("the answer is about something else")
        return done
