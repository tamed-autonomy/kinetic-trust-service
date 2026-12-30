"""The Oracle as a program: its pages, and who may use them.

It keeps what the operator and the sensors tell it. From this it signs proofs for the
agents, and gives the enforcement point what it needs for each request.
"""

import asyncio
import sys
from dataclasses import replace
from functools import partial

from cryptography.hazmat.primitives import serialization
from kinetic_trust_library.v3._jws_keys import public_key

from ..common.client import Link
from ..common.daily import DAILY_TABLES, Daily
from ..common.entries import bad, checked, unknown_agent
from ..common.forms import check_number, check_object
from ..common.program import SIGNING_FORGET, SIGNING_TABLES, Program
from ..common.proof_check import DECISION, PROOF
from ..common.records import write_time
from ..common.restored import RESTORED_TABLES
from ..common.start import start
from ..common.turns import Turns
from ..common.web import Refusal, Response, Route, json_response
from ..common.witness import WITNESS_TABLES
from ..repair.review import LARGEST_STATEMENT
from .acts import ACT, ACT_TABLES
from .bypassed import BYPASSED_TABLES
from .evidence import (
    AMENDING_TABLES,
    KNOWLEDGE_TABLES,
    RECONCILING_TABLES,
    VOUCHER_TABLES,
    Knowledge,
)
from .facts import Facts
from .measuring import MEASURING_TABLES, Measuring
from .proofs import LONGEST_PROOF, PROOF_TABLES, Proofs
from .repairs import REPAIR_TABLES
from .stops import Stops

__all__ = ["FORGET", "UPGRADES", "Oracle", "main"]

UPGRADES = (
    *SIGNING_TABLES,
    KNOWLEDGE_TABLES,
    (*MEASURING_TABLES, *PROOF_TABLES),
    REPAIR_TABLES,
    RECONCILING_TABLES,
    AMENDING_TABLES,
    VOUCHER_TABLES,
    BYPASSED_TABLES,
    ACT_TABLES,
    DAILY_TABLES,
    WITNESS_TABLES,
    RESTORED_TABLES,
)

# What must not count in a restored Oracle without being entered again. Every agent
# sleeps, because nobody knows whether it had to since the copy. No framework has answered,
# and nobody has a proof. The tests of the agents end, but their numbers go on, far beyond
# those that the former Oracle can have used.
FORGET = (
    *SIGNING_FORGET,
    "UPDATE agent_dormancy SET hibernating = 1, recovering_since = NULL",
    """INSERT OR IGNORE INTO agent_dormancy
       SELECT agent_id, :zone, 1, NULL, registered_at / 1000 FROM agents""",
    "DELETE FROM agent_reading",
    "DELETE FROM agent_score",
    "DELETE FROM soul_answers",
    "DELETE FROM proofs",
    """UPDATE assessments
       SET epoch = epoch + 1000000, ordered = NULL, attestation = NULL""",
)

# An agent can have a history of 500 acts.
_LARGEST_AGENT = 2**18

_READERS = frozenset({"operator", "auditor"})
_OPERATOR = frozenset({"operator"})
_SENSOR = frozenset({"sensor"})
_AGENT = frozenset({"agent"})
_ATTESTOR = frozenset({"attestor"})
_ENFORCER = frozenset({"pep"})

# KTP allows an agent to ask for up to ten seconds. It can get less.
_LONGEST_WISH = 10
# In as many seconds an agent needs one proof for each action. This is how many more it
# can ask for, because refusals and lost answers count as well.
_MORE_PROOFS = 10


class Oracle:
    """The program and its ``routes``."""

    def __init__(self, directory, zone_directory, *, ask):
        self.program = Program(
            directory,
            zone_directory,
            kind="oracle",
            upgrades=UPGRADES,
            ask=ask,
            purposes=(PROOF, DECISION, ACT),
        )
        program, rules = self.program, self.program.declaration.rules
        kept = program.declaration.body["records"]["kept"]["reconciliation"]
        tools = {"put": program.outbox.put, "now": program.clock.milliseconds}
        self.knowledge = Knowledge(
            rules,
            program.store,
            put=program.outbox.put,
            clock=program.clock,
            people=program.declaration.people,
            kept_days=kept["days"],
        )
        program.outbox.watchers += self.knowledge.hears
        measuring = Measuring(rules, program.store, self.knowledge, **tools)
        daily = Daily(
            *(program.store, program.declaration.daily_requests),
            put=program.outbox.put,
            clock=program.clock,
        )
        self.proofs = Proofs(
            *(rules, program.store, measuring),
            keys=program.keys,
            daily=daily,
            **tools,
        )
        self.facts = Facts(rules, measuring, self.proofs, keys=program.keys)
        self.pep = Link(partial(program.client, "pep"))
        self.stops = Stops(self.pep, program.store, **tools)
        self._turns = Turns(
            2 * len(rules.actions) + _MORE_PROOFS, seconds=_LONGEST_WISH
        )
        program.tasks.append(self.pep.hold)
        program.advice += [self.knowledge.warnings, daily.warnings]
        program.jobs += [self.proofs.forget, daily.close, *self.knowledge.jobs]
        program.tell_revocation = partial(self.stops.tell, "key_revoked")
        self.routes = (
            *self._proof_routes(),
            *self._agent_routes(),
            *self._sensor_routes(),
            *self._entry_routes(),
            *self._attestation_routes(),
        )

    def _proof_routes(self):
        proofs = "/v1/trust-proofs"
        proof = f"{proofs}/{{proof_id}}"
        return (
            Route("GET", "/.well-known/ktp-zone", self._show_zone),
            Route("POST", proofs, self._issue, callers=_AGENT),
            Route("POST", f"{proof}/refresh", self._refresh, callers=_AGENT),
            Route("DELETE", proof, self._revoke, callers=_AGENT | _OPERATOR),
            Route("GET", f"{proof}/evidence", self._show_behind, callers=_ENFORCER),
            Route("POST", "/v1/facts", self._tell_facts, callers=_ENFORCER),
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
                "GET", f"{agent}/acts", self._show_acts, callers=_READERS | {"agent"}
            ),
            Route(
                "PATCH",
                agent,
                self._change_agent,
                callers=_OPERATOR,
                body=_LARGEST_AGENT,
            ),
            Route("DELETE", agent, self._remove_agent, callers=_OPERATOR),
            Route("POST", "/v1/acts", self._hear_of_acts, callers=_ENFORCER),
            Route("POST", "/v1/acts/correct", self._correct_act, callers=_OPERATOR),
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
            Route("POST", f"{breaches}/key", self._enter_key, callers=_OPERATOR),
            Route("POST", f"{breaches}/order", self._order_repair, callers=_OPERATOR),
            Route("POST", f"{breaches}/review", self._review, callers=_OPERATOR),
            Route(
                "POST",
                f"{breaches}/statement",
                self._enter_statement,
                callers=_OPERATOR,
                body=LARGEST_STATEMENT,
            ),
            Route("GET", tests, self._list_tests, callers=_READERS),
            Route("POST", tests, self._order_test, callers=_OPERATOR),
            Route("POST", f"{tests}/enter", self._enter_test, callers=_OPERATOR),
            Route("POST", f"{tests}/suspend", self._suspend_test, callers=_OPERATOR),
            Route("POST", "/v1/date", self._confirm_date, callers=_OPERATOR),
            Route("POST", "/v1/bypasses", self._hear_of_bypass, callers=_ENFORCER),
        )

    def _attestation_routes(self):
        page = "/v1/attestations"
        return (
            Route("GET", page, self._list_attestations, callers=_READERS),
            Route("POST", page, self._enter_attestation, callers=_OPERATOR),
            Route("POST", f"{page}/draft", self._draft_one, callers=_OPERATOR),
            Route("POST", f"{page}/case", self._show_case, callers=_OPERATOR),
            Route(
                "POST",
                f"{page}/statement",
                self._enter_what_was_said,
                callers=_OPERATOR | _ATTESTOR,
            ),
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

        def enter():
            self.knowledge.settle()
            return function(*arguments, by=request.caller.ktp_id)

        return await asyncio.to_thread(enter)

    async def _work(self, function, *arguments, **more):
        """Do what others rely on, if nothing at all is wrong with this program."""

        def work():
            if self.program.problems():
                raise Refusal(503, "UNAVAILABLE", "The Oracle cannot do this now")
            self.knowledge.settle()
            return function(*arguments, **more)

        return await asyncio.to_thread(work)

    async def _told(self, response, event, agent=None):
        """Tell the enforcement point, and say in the answer whether it confirmed."""
        headers = await self.stops.tell(event, agent)
        return replace(response, headers=headers)

    async def _show_zone(self, request):
        """Say what somebody who comes here first needs, in the form of KTP-ZONES.

        KTP-TRANSPORT wants the release and the profile apart from each other. This is
        a hint. What counts is the declaration, which every program has.
        """
        program = self.program
        key = program.keys.current(PROOF)
        if key is None:
            raise Refusal(503, "UNAVAILABLE", "The Oracle has no key yet")
        pem = public_key(key.jwk).public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return json_response(
            {
                "zone_id": program.declaration.zone,
                "ktp_release": "v3.0.0",
                "transport_profiles": ["ktp-json-jws-v1"],
                "trust_oracle": {
                    "url": program.declaration.url("oracle"),
                    "public_key": pem.decode("ascii"),
                    "quorum": "1-of-1",
                },
                "requirements": {"soul_enforcement": True},
                "federation": {"mode": "closed", "trusted_zones": []},
            }
        )

    @staticmethod
    def _wish(request, *members):
        """Return what an agent asks for, and for how many seconds."""
        body = request.json()
        with checked():
            more = ("validity_seconds", "include_context")
            check_object(body, "the wish", *members, optional=more)
            seconds = body.get("validity_seconds", LONGEST_PROOF)
            check_number(seconds, _LONGEST_WISH, "validity_seconds")
        # A proof always has the context, because KTP allows none without it.
        if type(body.get("include_context", True)) is not bool:
            raise bad("include_context: can be true or false")
        return body, seconds

    async def _issue(self, request):
        body, seconds = self._wish(request, "agent_id", "action")
        if body["agent_id"] != request.caller.ktp_id:
            raise unknown_agent()
        issue = partial(self.proofs.issue, body["agent_id"], body["action"])
        return await self._measured(issue, request, seconds)

    async def _refresh(self, request):
        _, seconds = self._wish(request)
        agent, name = request.caller.ktp_id, request.parts["proof_id"]
        refresh = partial(self.proofs.refresh, agent, name)
        return await self._measured(refresh, request, seconds)

    async def _measured(self, issue, request, seconds):
        """Give an agent a proof, one agent after the other."""
        async with self._turns.take(request.caller.ktp_id):
            return json_response(await self._work(issue, seconds=seconds), 201)

    async def _revoke(self, request):
        name, caller = request.parts["proof_id"], request.caller
        only = caller.ktp_id if caller.kind == "agent" else None
        revoke = partial(self.proofs.revoke, agent=only)
        agent, changed = await self._enter(revoke, name, request=request)
        if only is not None and not changed:
            return Response(204)
        return await self._told(Response(204), "proof_revoked", agent)

    async def _show_behind(self, request):
        name = request.parts["proof_id"]
        return json_response(await self._work(self.proofs.behind, name))

    async def _tell_facts(self, request):
        return json_response(await self._work(self.facts.about, request.json()))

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

    @staticmethod
    def _agent_of(request):
        """Return the agent that somebody asks about. An agent sees only itself."""
        agent, caller = request.parts["agent_id"], request.caller
        if caller.kind == "agent" and caller.ktp_id != agent:
            raise unknown_agent()
        return agent

    async def _show_agent(self, request):
        return json_response(await self._shown(self._agent_of(request)))

    async def _show_acts(self, request):
        """Show what an agent has done, with what the operator said about before."""
        shown, agent = self.knowledge.corrections.shown, self._agent_of(request)
        return json_response(await asyncio.to_thread(shown, agent))

    async def _correct_act(self, request):
        """Take back an act. The proofs from before that end with it."""
        body = request.json()
        agent = await self._enter(
            self.knowledge.corrections.enter, body, request=request
        )
        done = {"decision_id": body["decision_id"], "agent_id": agent}
        return await self._told(json_response(done), "agent_changed", agent)

    async def _change_agent(self, request):
        agent = request.parts["agent_id"]
        await self._enter(
            self.knowledge.agents.change, agent, request.json(), request=request
        )
        # First, because the agent can be gone again before it is shown.
        told = await self.stops.tell("agent_changed", agent)
        return json_response(await self._shown(agent), headers=told)

    async def _remove_agent(self, request):
        agent = request.parts["agent_id"]
        await self._enter(self.knowledge.agents.remove, agent, request=request)
        return await self._told(Response(204), "agent_removed", agent)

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
                    {
                        "framework": framework,
                        "operation": operation,
                        "request": soul.request(operation),
                    }
                    for framework, operation in missing
                ],
            }
        )

    async def _take_answer(self, request):
        body = request.json()
        await self._enter(self.knowledge.soul.answer, body, request=request)
        entered = json_response(body, 201)
        if body["state"] == "clear":
            return entered
        return await self._told(entered, "soul_vetoed")

    async def _list_breaches(self, request):
        found = await asyncio.to_thread(self.knowledge.repairs.listed)
        account = await asyncio.to_thread(self.knowledge.account)
        return json_response({"breaches": found, "account": account})

    async def _enter_breach(self, request):
        name = await self._enter(
            self.knowledge.breaches.enter, request.json(), request=request
        )
        # It stops every agent, not only this one.
        return await self._told(
            json_response({"breach_id": name}, 201), "breach_entered"
        )

    async def _hear_of_bypass(self, request):
        """Take from the enforcement point what a refused agent did all the same."""
        name = await self._enter(
            self.knowledge.bypassed.enter, request.json(), request=request
        )
        return await self._told(
            json_response({"breach_id": name}, 201), "breach_entered"
        )

    async def _hear_of_acts(self, request):
        """Take from the enforcement point what the agents have done."""
        enter, keys = self.knowledge.acts.enter, self.program.keys
        await self._work(enter, request.json(), keys=keys)
        return Response(204)

    async def _withdraw(self, request):
        body = request.members(breach_id=str, reason=str)
        name = body["breach_id"]
        await self._enter(
            self.knowledge.breaches.withdraw, name, body["reason"], request=request
        )
        return json_response({"breach_id": name, "status": "withdrawn"})

    async def _enter_key(self, request):
        body = request.json()
        party = await self._enter(self.knowledge.repairs.add_key, body, request=request)
        return json_response({"breach_id": body["breach_id"], "party": party}, 201)

    async def _order_repair(self, request):
        order = await self._enter(
            self.knowledge.repairs.order, request.json(), request=request
        )
        return json_response(order, 201)

    async def _enter_statement(self, request):
        signed = request.json()
        new, dearer = await self._enter(
            self.knowledge.repairs.enter, signed, request=request
        )
        names = ("breach_id", "kind", "person")
        entered = {name: signed[name] for name in names}
        response = json_response({**entered, "new_breaches": new}, 201)
        if not dearer:
            return response
        # A ceiling is lower, or there is another breach.
        return await self._told(response, "breach_entered")

    async def _review(self, request):
        """Give the operator the file for the verifier."""
        name = request.members(breach_id=str)["breach_id"]
        review = await asyncio.to_thread(self.knowledge.repairs.review, name)
        return json_response(review)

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
        agent = body["agent_id"]
        found = {
            "agent_id": agent,
            "operation": body["operation"],
            "status": "suspended",
        }
        return await self._told(json_response(found), "test_suspended", agent)

    async def _list_attestations(self, request):
        found = await asyncio.to_thread(self.knowledge.vouchers.listed)
        return json_response({"attestations": found})

    async def _draft_one(self, request):
        agent = request.members(agent_id=str)["agent_id"]
        draft = await asyncio.to_thread(self.knowledge.vouchers.draft, agent)
        return json_response(draft)

    async def _show_case(self, request):
        """Give the operator the file for the judge."""
        name = request.members(attestation_id=str)["attestation_id"]
        case = await asyncio.to_thread(self.knowledge.vouchers.case, name)
        return json_response(case)

    async def _enter_attestation(self, request):
        signed = request.json()
        await self._enter(self.knowledge.vouchers.enter, signed, request=request)
        agent = signed["agent"]["agent_id"]
        entered = {
            "attestation_id": signed["attestation_id"],
            "agent_id": agent,
            "person": signed["person"],
            "end_time": write_time(signed["end_time"] * 1000),
        }
        # It can give less credit than the one that it replaces.
        response = json_response(entered, 201)
        return await self._told(response, "attestation_changed", agent)

    async def _enter_what_was_said(self, request):
        """Take what somebody has signed about an attestation, whoever brings it."""
        signed = request.json()
        async with self._turns.take(request.caller.ktp_id):
            breach = await self._enter(
                self.knowledge.vouchers.state, signed, request=request
            )
        names = ("attestation_id", "kind", "person")
        entered = {name: signed[name] for name in names}
        response = json_response({**entered, "breach_id": breach}, 201)
        if breach is None:
            agent = signed["agent_id"]
            return await self._told(response, "attestation_changed", agent)
        # It stops every agent, not only this one.
        return await self._told(response, "breach_entered")

    async def _confirm_date(self, request):
        body = request.members(date=str)
        await self._enter(self.knowledge.confirm, body["date"], request=request)
        return json_response(body)


def main(arguments=None):
    return start("ktp-oracle", "oracle", Oracle, UPGRADES, arguments)


if __name__ == "__main__":
    sys.exit(main())
