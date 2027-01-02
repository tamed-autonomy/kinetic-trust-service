"""The Oracle as a program: its pages, and who may use them.

It keeps what the operator and the sensors tell it. From this it signs proofs for the
agents, and gives the enforcement point what it needs for each request.
"""

import asyncio
import sqlite3
import sys
from contextlib import suppress
from dataclasses import replace
from functools import cache, partial
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from kinetic_trust_library.v3._jws_keys import public_key

from ..common.client import CallFailed, Link
from ..common.daily import DAILY_TABLES, Daily
from ..common.declaration import load_declaration, read_operator_key
from ..common.entries import bad, checked, unknown, unknown_agent
from ..common.files import read_public
from ..common.forms import check_number, check_object
from ..common.keys import KeyRefused
from ..common.leading import Leading
from ..common.mirror import MIRROR_TABLES, UP_TO_DATE, leave, position
from ..common.program import (
    SIGNING_FORGET,
    SIGNING_TABLES,
    Program,
    ProgramRefused,
    after_in,
)
from ..common.execution import SoftwareProfile
from ..common.proof_check import DECISION, EXECUTION, PROOF
from ..common.records import write_time
from ..common.restored import RESTORED_TABLES
from ..common.start import start
from ..common.store import NotShared, Store
from ..common.turns import Turns
from ..common.waiting import Waiting
from ..common.web import Refusal, Response, Route, json_response
from ..common.witness import WITNESS_TABLES, note_change
from ..repair.review import LARGEST_STATEMENT
from .acts import ACT, ACT_TABLES
from .bypassed import BYPASSED_TABLES
from .contests import CONTEST_TABLES, DECISION_ID
from .evidence import (
    AMENDING_TABLES,
    KNOWLEDGE_TABLES,
    RECONCILING_TABLES,
    VOUCHER_TABLES,
    Knowledge,
)
from .facts import Facts
from .measuring import MEASURING_TABLES, Measuring
from .proofs import LONGEST_PROOF, PROOF_TABLES, TRUST_COLUMN, Proofs
from .progress import RUN_TABLES, Progress
from .publishing import Publishing
from .repairs import REPAIR_TABLES
from .restrictions import RESTRICTION_TABLES
from .silence import SILENCE_TABLES
from .standby import OWN, Other, Standby, referee
from .stops import Stops

__all__ = [
    "ALONE",
    "FORGET",
    "UPGRADES",
    "UP_TO_DATE",
    "Oracle",
    "main",
    "open_oracle",
]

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
    (*SILENCE_TABLES, *CONTEST_TABLES),
    MIRROR_TABLES,
    TRUST_COLUMN,
    RUN_TABLES,
    RESTRICTION_TABLES,
)

_PURPOSES = (PROOF, DECISION, EXECUTION, ACT)
# So often the Oracle in charge looks whether it still is, in seconds.
_PAUSE = 1

# What must not count in a restored Oracle without being entered again. Every agent
# sleeps, because nobody knows whether it had to since the copy. No framework has answered,
# and nobody has a proof. The tests of the agents end, but their numbers go on, far beyond
# those that the former Oracle can have used. So do those of the operator's restrictions.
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
    # SQLite has no number for a table that never had a row.
    """INSERT INTO sqlite_sequence (name, seq) SELECT 'restrictions', 0
       WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'restrictions')""",
    "UPDATE sqlite_sequence SET seq = seq + 1000000 WHERE name = 'restrictions'",
)

# What happens before that. It says whether another one could have been in
# charge when the copy was made.
ALONE = leave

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
# So many seconds an agent waits until somebody says whose decision it contests.
_LONGEST_LOOK = 5
# So often an agent can file a contest in as many seconds as above, and so many agents can
# wait for that answer at the same time.
_FILINGS, _AT_ONCE = 10, 10


# The names of the other files, for whoever finds the page of the zone first.
_PUBLISHED = {
    "keys": "keys.json",
    "revoked_keys": "revoked-keys.json",
    "repair": "repair.json",
    "authority": "authority.pem",
    "revoked_certificates": "revoked.pem",
}


def _place_of(directory):
    """Return whether the Oracle there ever had another one at its side, and what it was
    then. One from an older program was always alone, and any other trouble shows when it
    starts."""
    with suppress(sqlite3.Error), Store.look(Path(directory) / "state.db") as db:
        return position(db)["place"]
    return "none"


def open_oracle(directory, zone_directory, *, ask):
    """Return the program that an Oracle starts with.

    If there could be another one, nobody knows at first which of them is in charge. So
    both start as a standby.
    """
    # It can open its files several times. Nobody types a passphrase for each.
    where, ask = (directory, zone_directory), cache(ask)

    def wait():
        return Standby(
            *where, ask=ask, upgrades=UPGRADES, purposes=_PURPOSES, lead=lead
        )

    def lead(reply):
        try:
            return Oracle(*where, ask=ask, reply=reply, after=wait)
        except NotShared:
            # It lost touch with the enforcement point just now.
            return wait()

    key, _ = read_operator_key(zone_directory)
    declaration = load_declaration(
        read_public(Path(zone_directory) / "declaration.json"), key
    )
    if declaration.standby is None and _place_of(directory) == "none":
        return Oracle(*where, ask=ask)
    return wait()


class Oracle:
    """The program and its ``routes``.

    With another Oracle in the zone, ``reply`` is what the enforcement point has said
    about who is in charge, and ``after`` returns the program that follows when that is
    this one no more.
    """

    def __init__(self, directory, zone_directory, *, ask, reply=None, after=None):
        self.program = Program(
            directory,
            zone_directory,
            kind="oracle",
            upgrades=UPGRADES,
            ask=ask,
            purposes=_PURPOSES,
        )
        self._after = after
        try:
            # Nobody has stored anything in this run yet.
            self._progress = Progress(self.program.store)
            self.program.ends.append(self._progress.leave)
            # What follows already writes, so the standby has to hear of it.
            self.leading = self._lead(reply)
            self._make(directory, zone_directory)
        except BaseException:
            self.program.close()
            raise

    def _lead(self, reply):
        """Share every change from now on. Return None if there is no other Oracle."""
        program = self.program
        if reply is None:
            with program.store.write(wait=False) as db:
                if program.other is not None or position(db)["place"] != "none":
                    raise ProgramRefused("another Oracle could be in charge")
                # Another one can have been declared for a while.
                leave(db, 0)
            return None
        self._well = False
        waiting = Waiting()
        program.ends.append(waiting.close)

        def link(kind, **more):
            return waiting.link(Link(partial(program.client, kind, **more)))

        standby = None
        if program.other is not None:
            (address,) = (
                each
                for each in program.declaration.programs("oracle")
                if program.component("oracle", each) == program.other
            )
            standby = Other(program.other, link("oracle", address=address))
        leading = Leading(
            *(program.store, OWN),
            name=program.ktp_id,
            standby=standby,
            referee=referee(link("pep")),
            note=note_change,
            reply=reply,
            well=lambda: self._well,
        )
        program.charge = leading.shown
        program.checks.append(leading.problem)
        program.advice.append(leading.warnings)
        program.tasks.append(self._stay)
        return leading

    async def _stay(self):
        """Say that this Oracle is there, until another one is in charge."""
        while not self.leading.lost:
            await asyncio.to_thread(self._turn)
            await asyncio.sleep(_PAUSE)

    def _turn(self):
        self._well = not self.program.problems(besides=self.leading.problem)
        self.leading.turn()

    def follow_up(self):
        """Return the program that comes next, or None."""
        if self.leading is None or not self.leading.lost:
            return None
        return self._after()

    def _make(self, directory, zone_directory):
        program, rules = self.program, self.program.declaration.rules
        kept = program.declaration.body["records"]["kept"]
        tools = {"put": program.outbox.put, "now": program.clock.milliseconds}
        self.knowledge = Knowledge(
            rules,
            program.store,
            put=program.outbox.put,
            clock=program.clock,
            people=program.declaration.people,
            kept_days=kept["reconciliation"]["days"],
            contests=program.declaration.contests,
            contest_days=kept["system_event"]["days"],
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
        self.pep = Link(partial(program.client, "pep"))
        self.stops = Stops(
            *(self.pep, program.store),
            progress=self._progress,
            longest=rules.execution.longest_stop_ms,
            # One that fails is tried again in time.
            every=rules.execution.stop_max_age / 3,
            **tools,
        )
        self.facts = Facts(
            *(rules, measuring, self.proofs),
            keys=program.keys,
            profile=SoftwareProfile(rules, program.declaration.supervisors),
            progress=self._progress,
            stop=lambda: self.stops.last,
        )
        self._turns = Turns(
            2 * len(rules.actions) + _MORE_PROOFS, seconds=_LONGEST_WISH
        )
        self._filings = Turns(_FILINGS, seconds=_LONGEST_WISH, at_once=_AT_ONCE)
        program.tasks += [self.pep.hold, self.stops.watch]
        program.advice += [self.knowledge.warnings, daily.warnings]
        program.advice.append(self.stops.warnings)
        program.jobs += [self.proofs.forget, daily.close, *self.knowledge.jobs]
        program.tell_revocation = partial(self.stops.tell, "key_revoked")
        if program.declaration.published is not None:
            publishing = Publishing(
                program.declaration.published,
                self._public_pages,
                identity=program.identity,
                now=program.clock.milliseconds,
                apart_from=(Path(directory), Path(zone_directory)),
            )
            program.advice.append(publishing.warnings)
            program.tasks.append(publishing.keep)
        self.routes = (
            *self._proof_routes(),
            *self._agent_routes(),
            *self._sensor_routes(),
            *self._entry_routes(),
            *self._restriction_routes(),
            *self._contest_routes(),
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

    def _restriction_routes(self):
        page = "/v1/restrictions"
        return (
            Route("GET", page, self._list_restrictions, callers=_READERS),
            Route("POST", page, self._restrict, callers=_OPERATOR),
            Route("POST", f"{page}/lift", self._lift, callers=_OPERATOR),
        )

    def _contest_routes(self):
        contests = "/v1/contests"
        return (
            Route("GET", contests, self._list_contests, callers=_READERS),
            Route("POST", contests, self._contest, callers=_AGENT),
            Route(
                "POST", f"{contests}/answer", self._answer_contest, callers=_OPERATOR
            ),
            Route(
                "GET",
                "/v1/agents/{agent_id}/contests",
                self._show_contests,
                callers=_READERS | _AGENT,
            ),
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

    def _about_zone(self):
        """Return what somebody who comes here first needs, in the form of KTP-ZONES, or
        None without a key.

        KTP-TRANSPORT wants the release and the profile apart from each other. This is
        a hint. What counts is the declaration, which every program has.
        """
        program = self.program
        key = program.keys.current(PROOF)
        if key is None:
            return None
        pem = public_key(key.jwk).public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {
            "zone_id": program.declaration.zone,
            "ktp_release": "v3.0.0",
            "transport_profiles": ["ktp-json-jws-v1"],
            "trust_oracle": {
                "url": program.url,
                "public_key": pem.decode("ascii"),
                "quorum": "1-of-1",
            },
            "requirements": {"soul_enforcement": True},
            "federation": {"mode": "closed", "trusted_zones": []},
        }

    async def _show_zone(self, request):
        found = self._about_zone()
        if found is None:
            raise Refusal(503, "UNAVAILABLE", "The Oracle has no key yet")
        return json_response(found)

    def _public_pages(self):
        """Return what people outside can read, or None while this Oracle cannot work.

        KTP-REPAIR wants the zone to publish how to ask for a repair, and how it stands.
        That is about the whole zone, and names no agent and no breach.
        """
        program, keys = self.program, self.program.keys
        about = self._about_zone()
        if about is None or program.problems():
            return None
        try:
            revoked = keys.revocation_list()
        except KeyRefused:
            return None
        return {
            "ktp-zone": {**about, "published": _PUBLISHED},
            "keys.json": keys.public_list(),
            "revoked-keys.json": revoked,
            "repair.json": {
                "zone_id": program.declaration.zone,
                "profile": program.declaration.body["rules"]["repair"],
                "account": self.knowledge.account(),
            },
        }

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

    async def _list_restrictions(self, request):
        found = await asyncio.to_thread(self.knowledge.restrictions.listed)
        return json_response({"restrictions": found})

    async def _restrict(self, request):
        """Also an action that is under way now has to be decided again."""
        enter = self.knowledge.restrictions.enter
        found = await self._enter(enter, request.json(), request=request)
        return await self._told(
            json_response(found, 201), "restricted", found["agent_id"]
        )

    async def _lift(self, request):
        """Nobody has to hear of it. Each action is decided with what counts then."""
        lift = self.knowledge.restrictions.lift
        return json_response(await self._enter(lift, request.json(), request=request))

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

    async def _list_contests(self, request):
        page = self.knowledge.contests.page
        found = await asyncio.to_thread(page, after_in(request.query))
        return json_response(found)

    async def _show_contests(self, request):
        """Show an agent what is said against it, and what it has said about that. It can
        have a breach and no registration any more."""
        shown, agent = self.knowledge.contests.shown, self._agent_of(request)
        return json_response(await asyncio.to_thread(shown, agent))

    async def _contest(self, request):
        """Take what an agent says, whatever else it cannot do now."""
        agent, body, contests = (
            request.caller.ktp_id,
            request.json(),
            self.knowledge.contests,
        )
        async with self._filings.take(agent):
            about, name = contests.read(body)
            if about == DECISION_ID and await self._decided_about(name) != agent:
                raise unknown("decision")
            found = await self._enter(contests.file, body, request=request)
        return json_response(found, 201)

    async def _decided_about(self, name):
        """Return the agent that a decision is about, or None."""
        try:
            reply = await self.pep.ask(
                "GET", f"/v1/decisions/{name}", seconds=_LONGEST_LOOK, again=True
            )
            match reply.status, reply.json():
                case 200, {"agent_id": str(agent)}:
                    return agent
                case 404, _:
                    return None
        except CallFailed:
            pass
        raise Refusal(
            503,
            "UNAVAILABLE",
            "The enforcement point does not say whose decision it was",
        )

    async def _answer_contest(self, request):
        body = request.json()
        await self._enter(self.knowledge.contests.answer, body, request=request)
        return json_response(body)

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
    return start("ktp-oracle", "oracle", open_oracle, UPGRADES, arguments)


if __name__ == "__main__":
    sys.exit(main())
