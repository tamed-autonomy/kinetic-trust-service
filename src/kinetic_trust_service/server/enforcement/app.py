"""The enforcement point as a program.

Agents send it their requests for actions, and there is no other way to the data that
it protects. The Oracle tells it at once when something was taken away.
"""

import asyncio
import sys
from functools import partial

from ..common.client import Link
from ..common.daily import DAILY_TABLES, Daily
from ..common.entries import unknown
from ..common.geometry import GEOMETRY
from ..common.program import SIGNING_FORGET, SIGNING_TABLES, Program
from ..common.refusal import Refusal
from ..common.restored import RESTORED_TABLES
from ..common.start import start
from ..common.web import Response, Route, json_response
from ..common.witness import WITNESS_TABLES
from .acts import ACT_TABLES, Acts
from .bypasses import BYPASS_TABLES, Bypasses
from .gate import ENFORCEMENT_TABLES, Gate
from .observing import OBSERVING_TABLES, Observing
from .questions import QUESTION_TABLES, Questions

__all__ = ["FORGET", "UPGRADES", "Enforcer", "main"]

UPGRADES = (
    *SIGNING_TABLES,
    ENFORCEMENT_TABLES,
    (*OBSERVING_TABLES, *BYPASS_TABLES),
    ACT_TABLES,
    DAILY_TABLES,
    QUESTION_TABLES,
    WITNESS_TABLES,
    RESTORED_TABLES,
)

# What must not count in a restored enforcement point. Its requests need a new replay
# domain, and the answers to its questions belong to the former one. The names that led
# from one question to the next stay, because they still show what was done.
FORGET = (
    *SIGNING_FORGET,
    "DELETE FROM answers",
    "DELETE FROM questions",
)

_READERS = frozenset({"operator", "auditor"})
_OPERATOR = frozenset({"operator"})
_ORACLE = frozenset({"oracle"})
_AGENT = frozenset({"agent"})
# An agent sees its own questions, and answers one if it has to look at itself again.
_ASKED = frozenset({"supervisor", "agent"})

_QUESTION = "/v1/questions/{request_id}"


class Enforcer:
    """The program and its ``routes``."""

    def __init__(self, directory, zone_directory, *, ask):
        self.program = Program(
            directory,
            zone_directory,
            kind="pep",
            upgrades=UPGRADES,
            ask=ask,
            purposes=(GEOMETRY,),
        )
        program, rules = self.program, self.program.declaration.rules
        kept = program.declaration.body["records"]["kept"]["authorization_decision"]
        shared = {"put": program.outbox.put, "clock": program.clock}
        acts = Acts(program.store)
        self.observing = observing = Observing(
            rules, program.store, boundary=program.ktp_id, acts=acts, **shared
        )
        self.bypasses = Bypasses(
            *(rules, program.store),
            boundary=program.ktp_id,
            kept_days=kept["days"],
            **shared,
        )
        daily = Daily(
            *(program.store, program.declaration.daily_requests),
            **shared,
        )
        self.questions = Questions(
            *(rules, program.store),
            supervisors=program.declaration.supervisors,
            authority=program.identity.authority,
            revoked=program.revocations.contains,
            **shared,
        )
        self.oracle = Link(partial(program.client, "oracle"))
        self.gate = Gate(
            *(rules, program.store),
            **shared,
            keys=program.keys,
            oracle=self.oracle.ask,
            questions=self.questions,
            observing=observing,
            daily=daily,
            # An attempt while something waits for its explanation has a record.
            problems=partial(program.problems, besides=self.bypasses.problem),
            unexplained=self.bypasses.is_open,
        )
        program.outbox.watchers += [observing.confirmed, acts.confirmed]
        program.checks += [self.bypasses.altered, self.bypasses.problem]
        program.advice += [acts.warnings, daily.warnings]
        program.jobs += [self.bypasses.look, self.bypasses.forget, daily.close]
        program.jobs.append(self.questions.tidy)
        program.tasks += [
            self.oracle.hold,
            partial(self.bypasses.tell, self.oracle.ask),
            partial(acts.tell, self.oracle.ask),
        ]
        self.routes = (
            Route("GET", "/v1/bypasses", self._list_bypasses, callers=_READERS),
            Route("POST", "/v1/bypasses/close", self._close, callers=_OPERATOR),
            Route("POST", "/v1/stops", self._stop, callers=_ORACLE),
            Route("GET", "/v1/requests/{request_id}", self._result, callers=_AGENT),
            Route("GET", "/v1/decisions/{decision_id}", self._whose, callers=_ORACLE),
            Route("GET", "/v1/questions", self._list_questions, callers=_ASKED),
            Route("GET", _QUESTION, self._show_question, callers=_ASKED),
            Route("POST", f"{_QUESTION}/statement", self._answer, callers=_ASKED),
            # Every attempt has to be known, whatever its path looks like.
            Route("*", "*", self.gate.enforce, malformed=True),
        )

    async def _stop(self, request):
        """Confirm that nothing from before counts any more."""
        match request.json():
            case {"event": str(), "agent_id": str() | None as agent, **more} if (
                not more
            ):
                await self.gate.stop(agent)
                return Response(204)
        raise Refusal(400, "BAD_REQUEST", "The body has exactly: event, agent_id")

    async def _list_bypasses(self, request):
        found = await asyncio.to_thread(self.bypasses.listed)
        return json_response({"bypasses": found})

    async def _close(self, request):
        """Take the word of the operator for what a bypass was."""
        body = request.members(number=int, reason=str)
        await asyncio.to_thread(
            partial(
                self.bypasses.close,
                *(body["number"], body["reason"]),
                by=request.caller.ktp_id,
            )
        )
        return json_response({"number": body["number"], "status": "closed"})

    async def _list_questions(self, request):
        found = await asyncio.to_thread(self.questions.listed, request.caller)
        return json_response({"questions": found})

    async def _show_question(self, request):
        """Return everything that somebody needs to know before they agree."""
        name = request.parts["request_id"]
        return json_response(
            await asyncio.to_thread(self.questions.shown, request.caller, name)
        )

    async def _answer(self, request):
        """Take what the caller has signed about one exact action."""
        body, name = request.members(statement=str), request.parts["request_id"]
        await asyncio.to_thread(
            self.questions.answer, request.caller, name, body["statement"]
        )
        return Response(204)

    async def _whose(self, request):
        """Say which agent a decision is about, because somebody contests it."""
        name = request.parts["decision_id"]
        agent = await asyncio.to_thread(self.observing.agent_of, name)
        if agent is None:
            raise unknown("decision")
        return json_response({"decision_id": name, "agent_id": agent})

    async def _result(self, request):
        """Say that a request of this agent was done, whose answer may be lost."""
        found = await asyncio.to_thread(
            self.gate.result, request.caller.ktp_id, request.parts["request_id"]
        )
        if found is None:
            raise Refusal(404, "NOT_FOUND", "No request with this ID was done")
        return json_response(found)


def main(arguments=None):
    return start("ktp-enforce", "pep", Enforcer, UPGRADES, arguments)


if __name__ == "__main__":
    sys.exit(main())
