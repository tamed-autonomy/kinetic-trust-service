"""The Oracle as a program: its pages, and who may use them.

It keeps what the operator and the sensors tell it. It does not sign proofs yet.
"""

import asyncio
import sys

from ..common.program import SIGNING_TABLES, Program
from ..common.start import start
from ..common.web import Refusal, Response, Route, json_response
from .entries import unknown_agent
from .evidence import KNOWLEDGE_TABLES, Knowledge

__all__ = ["UPGRADES", "Oracle", "main"]

UPGRADES = (*SIGNING_TABLES, KNOWLEDGE_TABLES)

# An agent can have a history of 500 acts.
_LARGEST_AGENT = 2**18

_READERS = frozenset({"operator", "auditor"})
_OPERATOR = frozenset({"operator"})
_SENSOR = frozenset({"sensor"})


class Oracle:
    """The program and its ``routes``."""

    def __init__(self, directory, zone_directory, *, ask):
        self.program = Program(
            directory,
            zone_directory,
            kind="oracle",
            upgrades=UPGRADES,
            ask=ask,
            purposes=("trust-proof", "readiness-decision"),
        )
        self.knowledge = Knowledge(
            self.program.declaration.rules,
            self.program.store,
            put=self.program.outbox.put,
            now=self.program.clock.milliseconds,
        )
        self.program.advice.append(self.knowledge.warnings)
        self.routes = (
            *self._agent_routes(),
            *self._sensor_routes(),
            *self._entry_routes(),
        )

    def _agent_routes(self):
        agent = "/v1/agents/{agent_id}"
        return (
            Route("GET", "/v1/agents", self._list_agents, callers=_READERS),
            Route(
                "POST",
                "/v1/agents",
                self._register,
                callers=_OPERATOR,
                body=_LARGEST_AGENT,
            ),
            Route("GET", agent, self._show_agent, callers=_READERS | {"agent"}),
            Route(
                "PATCH",
                agent,
                self._change_agent,
                callers=_OPERATOR,
                body=_LARGEST_AGENT,
            ),
            Route("DELETE", agent, self._remove_agent, callers=_OPERATOR),
        )

    def _sensor_routes(self):
        readings = "/v1/sensors/{sensor_id}/readings"
        return (
            Route("GET", "/v1/sensors", self._list_feeds, callers=_READERS),
            Route("POST", readings, self._take_reading, callers=_SENSOR),
            Route("POST", f"{readings}/batch", self._take_batch, callers=_SENSOR),
        )

    def _entry_routes(self):
        soul, breaches = "/v1/soul", "/v1/breaches"
        tests = "/v1/assessments"
        return (
            Route("GET", soul, self._list_answers, callers=_READERS),
            Route("POST", soul, self._take_answer, callers=_OPERATOR),
            Route("GET", breaches, self._list_breaches, callers=_READERS),
            Route("POST", breaches, self._enter_breach, callers=_OPERATOR),
            Route("POST", f"{breaches}/withdraw", self._withdraw, callers=_OPERATOR),
            Route("GET", tests, self._list_tests, callers=_READERS),
            Route("POST", tests, self._order_test, callers=_OPERATOR),
            Route("POST", f"{tests}/enter", self._enter_test, callers=_OPERATOR),
            Route("POST", f"{tests}/suspend", self._suspend_test, callers=_OPERATOR),
        )

    def _check_time(self):
        """Take nothing with a time that nobody trusts.

        Other problems do not matter here. An operator has to be able to suspend an
        agent while the Flight Recorder is away. The record then waits.
        """
        if not self.program.clock.read().healthy:
            raise Refusal(503, "UNAVAILABLE", "The Oracle does not trust its clock now")

    async def _enter(self, function, *arguments, request):
        """Store what the operator says, with who said it."""
        self._check_time()
        by = request.caller.ktp_id
        return await asyncio.to_thread(function, *arguments, by=by)

    async def _list_agents(self, request):
        found = await asyncio.to_thread(self.knowledge.agents.listed)
        return json_response({"agents": found})

    async def _shown(self, agent):
        found = await asyncio.to_thread(self.knowledge.shown, agent)
        if found is None:
            raise unknown_agent()
        return found

    async def _register(self, request):
        body = request.json()
        await self._enter(self.knowledge.agents.register, body, request=request)
        found = await self._shown(body["agent_id"])
        return json_response(
            {
                "agent_id": found["agent_id"],
                "initial_e_base": found["current_e_base"],
            },
            201,
        )

    async def _show_agent(self, request):
        agent, caller = request.parts["agent_id"], request.caller
        if caller.kind == "agent" and caller.ktp_id != agent:
            raise unknown_agent()
        return json_response(await self._shown(agent))

    async def _change_agent(self, request):
        agent = request.parts["agent_id"]
        await self._enter(
            self.knowledge.agents.change, agent, request.json(), request=request
        )
        return json_response(await self._shown(agent))

    async def _remove_agent(self, request):
        agent = request.parts["agent_id"]
        await self._enter(self.knowledge.agents.remove, agent, request=request)
        return Response(204)

    async def _list_feeds(self, request):
        return json_response({"feeds": self.knowledge.readings.listed()})

    async def _take_reading(self, request):
        self._check_time()
        name = self.knowledge.readings.add(
            request.parts["sensor_id"], request.json(), by=request.caller.ktp_id
        )
        return json_response({"accepted": True, "reading_id": name}, 202)

    async def _take_batch(self, request):
        self._check_time()
        accepted, rejected = await asyncio.to_thread(
            self.knowledge.readings.add_all,
            request.parts["sensor_id"],
            request.json(),
            by=request.caller.ktp_id,
        )
        return json_response(
            {"accepted_count": accepted, "rejected_count": rejected}, 202
        )

    async def _list_answers(self, request):
        soul = self.knowledge.soul
        answers = await asyncio.to_thread(soul.listed)
        missing = await asyncio.to_thread(soul.missing)
        return json_response(
            {
                "answers": answers,
                "missing": [
                    {"framework": framework, "operation": operation}
                    for framework, operation in missing
                ],
            }
        )

    async def _take_answer(self, request):
        body = request.json()
        await self._enter(self.knowledge.soul.answer, body, request=request)
        return json_response(body, 201)

    async def _list_breaches(self, request):
        found = await asyncio.to_thread(self.knowledge.breaches.listed)
        return json_response({"breaches": found})

    async def _enter_breach(self, request):
        name = await self._enter(
            self.knowledge.breaches.enter, request.json(), request=request
        )
        return json_response({"breach_id": name}, 201)

    async def _withdraw(self, request):
        body = request.members(breach_id=str, reason=str)
        name = body["breach_id"]
        await self._enter(
            self.knowledge.breaches.withdraw, name, body["reason"], request=request
        )
        return json_response({"breach_id": name, "status": "withdrawn"})

    async def _list_tests(self, request):
        found = await asyncio.to_thread(self.knowledge.assessments.listed)
        return json_response({"assessments": found})

    async def _order_test(self, request):
        order = await self._enter(
            self.knowledge.assessments.begin, request.json(), request=request
        )
        return json_response(order, 201)

    async def _enter_test(self, request):
        return json_response(
            await self._enter(
                self.knowledge.assessments.enter, request.json(), request=request
            )
        )

    async def _suspend_test(self, request):
        body = request.json()
        await self._enter(self.knowledge.assessments.suspend, body, request=request)
        return json_response(
            {
                "agent_id": body["agent_id"],
                "operation": body["operation"],
                "status": "suspended",
            }
        )


def main(arguments=None):
    return start("ktp-oracle", "oracle", Oracle, UPGRADES, arguments)


if __name__ == "__main__":
    sys.exit(main())
