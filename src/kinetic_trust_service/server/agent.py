"""The agent's side: it asks for a Trust Proof, and sends requests with it.

    async with Agent(identity, declaration) as agent:
        done = await agent.act("PUT", "/reports/2026", {"text": "All is well."})

It decides nothing. The Oracle says what the agent is trusted with, and the
enforcement point does what it permits.
"""

import asyncio
import re
import time
import uuid
from dataclasses import dataclass

from .common.certificates import Revocations, component_id
from .common.client import CallFailed, Client

__all__ = ["Agent", "Done", "Refused", "Unknown"]

# Longer, or with other letters, it would be part of no path.
_REQUEST_ID = re.compile(r"(?!\.{1,2}$)[A-Za-z0-9._~:-]{1,255}")
# A proof that ends sooner than this could end on its way.
_SPARE_SECONDS = 2
_steady = time.monotonic


@dataclass(frozen=True)
class Done:
    """The enforcement point did what ``request_id`` asked for."""

    request_id: str
    decision_id: str
    outcome: str


class Refused(Exception):
    """The Oracle or the enforcement point says no, and nothing was done.

    ``remedy`` says what to do about it, and ``wait`` how many seconds to stay away.
    Both can be None.
    """

    def __init__(self, server, reply):
        body = reply.json()
        match body:
            # The form of KTP-TRANSPORT, and that of KTP-ENFORCE.
            case {"error": {"code": str(code), "message": str(text)}}:
                self.remedy = None
            case {
                "error": str(code),
                "message": str(text),
                "details": {"remediation": str(remedy)},
            }:
                self.remedy = remedy
            case _:
                raise CallFailed(f"{server}: the answer {reply.status} has no code")
        super().__init__(f"{server} refuses: {code}: {text}")
        self.status, self.code = reply.status, code
        wait = reply.headers.get("retry-after", "")
        self.wait = int(wait) if wait.isdecimal() else None


class Unknown(CallFailed):
    """The answer got lost, so nobody knows whether ``request_id`` was done.

    Ask for its result again. After ten seconds that is final, because the proof of
    the request has ended by then.
    """

    def __init__(self, request_id, reason):
        super().__init__(f"it is not known whether {request_id} was done: {reason}")
        self.request_id = request_id
        self.reason = reason


def _check_name(request_id):
    if not _REQUEST_ID.fullmatch(request_id):
        raise ValueError(f"{request_id!r} is no request ID")


class Agent:
    """One agent of a zone, as its certificate names it. It does one thing at a time."""

    def __init__(self, identity, declaration):
        caller = identity.caller()
        if caller.kind != "agent":
            raise ValueError(f"{caller.ktp_id} is no agent")
        self.agent_id = caller.ktp_id
        self._rules = declaration.rules
        self._oracle, self._enforcer = (
            Client(
                identity,
                (address["host"], address["port"]),
                component_id(kind, declaration.zone, address["name"]),
                revocations=Revocations(identity.revoked, identity.authority),
                declaration=declaration.tag,
            )
            for kind, address in (
                (kind, declaration.program(kind)) for kind in ("oracle", "pep")
            )
        )
        # The newest proof for each action, and when it ends.
        self._proofs = {}
        self._turn = asyncio.Lock()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        await self.close()

    async def close(self):
        await self._oracle.close()
        await self._enforcer.close()

    async def act(self, method, path, parameters, *, request_id=None):
        """Have something done, and say what came of it.

        Raise Refused if it is not permitted, Unknown if nobody knows whether it was
        done, and CallFailed if it was not even asked for.
        """
        action = self._rules.find(method, path, parameters)
        if action is None:
            raise ValueError(f"the rules do not declare {method} {path} with this")
        name = f"request-{uuid.uuid4()}" if request_id is None else request_id
        _check_name(name)
        async with self._turn:
            return await self._act(action, parameters, name)

    async def _act(self, action, parameters, name):
        """Send the request, and a second time if that can help.

        A request ID counts once, so this never does the work twice.
        """
        lost = False
        for last in (False, True):
            try:
                return await self._send(action, parameters, name)
            except Unknown as error:
                reason, lost = error.reason, True
            except (CallFailed, Refused) as error:
                # The name is still free, unless the proof ended at the last moment.
                renew = getattr(error, "status", None) == 401 and not last
                if not lost and not renew:
                    raise
                reason = error
            if lost:
                done = await self._look(name)
                if done is not None:
                    return done
        raise Unknown(name, reason)

    async def _look(self, name):
        try:
            return await self.result(name)
        except (CallFailed, Refused) as error:
            raise Unknown(name, error) from None

    async def _send(self, action, parameters, name):
        proof = await self._get_proof(action.operation)
        headers = {"X-Trust-Proof": proof["jws"], "X-KTP-Request-ID": name}
        try:
            reply = await self._enforcer.ask(
                action.method, action.path, parameters, headers=headers
            )
        except CallFailed as error:
            raise Unknown(name, error) from None
        if reply.status != 200:
            # Whatever is wrong, a new measurement may see it otherwise.
            self._proofs.pop(action.operation, None)
            raise Refused("the enforcement point", reply)
        return Done(**reply.json())

    async def _get_proof(self, operation):
        """Return a proof for this action that lasts long enough."""
        now = _steady()
        proof, ends = self._proofs.get(operation, (None, now))
        if ends - now >= _SPARE_SECONDS:
            return proof
        wish = {"agent_id": self.agent_id, "action": operation}
        reply = await self._oracle.ask("POST", "/v1/trust-proofs", wish)
        if reply.status != 201:
            raise Refused("the Oracle", reply)
        proof = reply.json()
        self._proofs[operation] = proof, now + proof["valid_for_seconds"]
        return proof

    async def result(self, request_id):
        """Return what came of an earlier request, or None if it was not done."""
        _check_name(request_id)
        reply = await self._enforcer.ask("GET", f"/v1/requests/{request_id}")
        if reply.status == 404:
            return None
        if reply.status != 200:
            raise Refused("the enforcement point", reply)
        return Done(**reply.json())
