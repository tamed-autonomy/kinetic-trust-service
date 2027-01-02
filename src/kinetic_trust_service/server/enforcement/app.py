"""The enforcement point as a program.

Agents send it their requests for actions, and there is no other way to the data that
it protects. The Oracle tells it at once when something was taken away.
"""

import asyncio
import sys
from functools import partial

from ..common.client import CallFailed, Link
from ..common.daily import DAILY_TABLES, Daily
from ..common.entries import bad, checked, unknown
from ..common.execution import SoftwareProfile, check_state
from ..common.forms import WORDS, check_number, check_object, check_text
from ..common.geometry import GEOMETRY
from ..common.mirror import are_lines
from ..common.program import SIGNING_FORGET, SIGNING_TABLES, Program
from ..common.refusal import Refusal
from ..common.restored import RESTORED_TABLES
from ..common.start import start
from ..common.web import Response, Route, json_response
from ..common.witness import WITNESS_TABLES
from .acts import ACT_TABLES, Acts
from .bypasses import BYPASS_TABLES, Bypasses
from .charge import CHARGE_TABLES, PLACES, WISHES, Charge
from .drafts import DRAFT_TABLES, Drafts
from .gate import ENFORCEMENT_TABLES, Gate
from .observing import OBSERVING_TABLES, Observing
from .presence import Presence
from .questions import QUESTION_TABLES, Questions
from .reached import REACHED_TABLES, Reached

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
    CHARGE_TABLES,
    REACHED_TABLES,
    DRAFT_TABLES,
)

# What must not count in a restored enforcement point. Its requests need a new replay
# domain, and the answers to its questions belong to the former one. The names that led
# from one question to the next stay, because they still show what was done. Another
# Oracle can be in charge by now.
FORGET = (
    *SIGNING_FORGET,
    "DELETE FROM answers",
    "DELETE FROM questions",
    "DELETE FROM charge",
)

_READERS = frozenset({"operator", "auditor"})
_OPERATOR = frozenset({"operator"})
_ORACLE = frozenset({"oracle"})
_AGENT = frozenset({"agent"})
# An agent sees its own questions, and answers one if it has to look at itself again.
_ASKED = frozenset({"supervisor", "agent"})

_QUESTION = "/v1/questions/{request_id}"


class _Oracles:
    """The links to all of them. Only the one in charge is asked."""

    def __init__(self, charge, links):
        self._charge = charge
        self._links = links

    async def ask(self, *question, of=None, **more):
        """Ask the Oracle with the name ``of``, or the one in charge."""
        name = of or self._charge.leader()
        if name is None:
            raise CallFailed("no Oracle is in charge")
        return await self._links[name].ask(*question, **more)

    async def hold(self):
        await asyncio.gather(*(link.hold() for link in self._links.values()))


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
        self.drafts = drafts = Drafts(
            rules, program.store, waits=lambda: program.restored.is_open, **shared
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
        links = {
            program.component("oracle", address): Link(
                partial(program.client, "oracle", address=address)
            )
            for address in program.declaration.programs("oracle")
        }
        self.charge = Charge(
            program.store,
            declared=links,
            put=program.outbox.put,
            now=program.clock.milliseconds,
            stop=lambda: self.gate.count_stop(),
            accept=lambda db, name: self.reached.forget(db, name),
        )
        self.oracle = _Oracles(self.charge, links)
        self.reached = Reached(
            program.store,
            leader=self.charge.leader,
            put=program.outbox.put,
            now=program.clock.milliseconds,
        )
        supervisors = program.declaration.supervisors
        self.presence = Presence(
            supervisors,
            longest=rules.execution.supervision_max_age,
            now=program.clock.milliseconds,
        )
        self.gate = Gate(
            *(rules, program.store),
            **shared,
            keys=program.keys,
            oracle=self.oracle.ask,
            questions=self.questions,
            observing=observing,
            drafts=drafts,
            daily=daily,
            software=SoftwareProfile(rules, supervisors),
            reached=self.reached,
            there=self.presence.there,
            # An attempt while something waits for its explanation has a record.
            problems=partial(program.problems, besides=self.bypasses.problem),
            unexplained=self.bypasses.is_open,
        )
        program.outbox.watchers += [observing.confirmed, acts.confirmed]
        program.checks += [
            self.bypasses.altered,
            self.bypasses.problem,
            self.charge.problem,
            self.reached.problem,
        ]
        program.advice += [acts.warnings, daily.warnings, self.charge.warnings]
        program.advice.append(self.presence.warnings)
        program.jobs += [self.bypasses.look, self.bypasses.forget, daily.close]
        program.jobs += [self.questions.tidy, drafts.tidy]
        program.tasks += [
            self.oracle.hold,
            partial(self.bypasses.tell, self.oracle.ask),
            partial(acts.tell, self.oracle.ask),
        ]
        self.routes = (
            Route("GET", "/v1/bypasses", self._list_bypasses, callers=_READERS),
            Route("POST", "/v1/bypasses/close", self._close, callers=_OPERATOR),
            Route("POST", "/v1/stops", self._stop, callers=_ORACLE),
            Route("GET", "/v1/charge", self._show_charge, callers=_READERS),
            Route("POST", "/v1/charge", self._hear_oracle, callers=_ORACLE),
            Route("POST", "/v1/charge/give", self._give_charge, callers=_OPERATOR),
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
            case {
                "event": str(),
                "agent_id": str() | None as agent,
                "state": dict() as state,
                **more,
            } if not more:
                with checked():
                    check_state(state, "state")
                oracle = request.caller.ktp_id
                run = await self.gate.stop(agent, oracle=oracle, state=state)
                # The stop counts in any case.
                return (
                    Response(204) if run is None else json_response({"known_run": run})
                )
        raise Refusal(
            400, "BAD_REQUEST", "The body has exactly: event, agent_id, state"
        )

    def _check_time(self):
        """Who is in charge is recorded, and every record has a time."""
        if not self.program.clock.read().healthy:
            raise Refusal(503, "UNAVAILABLE", "The clock is not trusted now")

    async def _show_charge(self, request):
        return json_response(self.charge.shown())

    async def _hear_oracle(self, request):
        """Say who is in charge, after what this Oracle has to say about it."""
        self._check_time()
        body = request.json()
        with checked():
            names = ("wish", "number", "place", "filled", "well", "history", "changes")
            check_object(body, "the question", *names, "former")
            for name in ("number", "changes"):
                check_number(body[name], 2**53, name, lowest=0)
            if body["history"] != "":
                check_text(body["history"], WORDS, "history")
        if body["wish"] not in WISHES or body["place"] not in PLACES:
            raise bad("wish and place: each has a few words")
        if {type(body["filled"]), type(body["well"])} != {bool}:
            raise bad("filled and well: each is true or false")
        if type(body["former"]) is not list or not are_lines(body["former"]):
            raise bad("former: a list of histories, each with a number")
        ask = partial(self.charge.ask, request.caller.ktp_id, **body)
        return json_response(await asyncio.to_thread(ask))

    async def _give_charge(self, request):
        """Let the operator say who is in charge, if nobody else can."""
        self._check_time()
        body = request.members(oracle=str, reason=str, loses=bool)
        with checked():
            check_text(body["reason"], WORDS, "reason")
        give = partial(
            *(self.charge.give, body["oracle"], body["reason"]),
            loses=body["loses"],
            by=request.caller.ktp_id,
        )
        await asyncio.to_thread(give)
        return json_response(self.charge.shown())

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
        self.presence.saw(request.caller)
        found = await asyncio.to_thread(self.questions.listed, request.caller)
        return json_response({"questions": found})

    async def _show_question(self, request):
        """Return everything that somebody needs to know before they agree."""
        self.presence.saw(request.caller)
        name = request.parts["request_id"]
        return json_response(
            await asyncio.to_thread(self.questions.shown, request.caller, name)
        )

    async def _answer(self, request):
        """Take what the caller has signed about one exact action."""
        self.presence.saw(request.caller)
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
