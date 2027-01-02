"""Supervisors and agents as programs of their own, with real programs of a zone."""

import asyncio
import json
import re
import time
import unittest
from dataclasses import replace
from unittest.mock import AsyncMock, patch

import rfc8785

from kinetic_trust_service.server import agent as agents
from kinetic_trust_service.server import supervise
from kinetic_trust_service.server.agent import Refused
from kinetic_trust_service.server.agent_command import main as agent_main
from kinetic_trust_service.server.common.client import CallFailed, Client, Reply
from kinetic_trust_service.server.common.declaration import (
    load_declaration,
    read_operator_key,
)
from kinetic_trust_service.server.common.documents import moment
from kinetic_trust_service.server.common.files import write_private
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.rules import ALGORITHM, LONGEST_STOP_MS
from kinetic_trust_service.server.supervise import Supervisor
from kinetic_trust_service.server.supervise_command import main

from kinetic_trust_library.v3.demand_operation import digest_demand_operation

from .enforcing import TEXT
from .oracle import CALM, OTHER
from .supervising import ASSISTED, METACOGNITIVE, REGULATED, demanding
from .test_admin import Commands
from .test_agent import WRITE, AgentCase
from .test_rules import changed
from .test_supervisors import CHECKER, supervision
from .zone import AGENT, REPORT, SECRET

DRIFT = "soul.consistency.behavioral_drift_rate"


def unhurried(rules):
    """Return the rules for a zone in which it does not matter how long a stop takes. On a
    busy computer that is long, and here the level depends on a little trust."""
    rules["execution"]["shares"]["stop"] = 0
    rules["execution"]["longest_stop_ms"] = LONGEST_STOP_MS
    return rules


class SupervisingCase(AgentCase):
    level = ASSISTED

    @property
    def declared(self):
        rules = unhurried(demanding(self.level))
        return {"rules": rules, "supervision": supervision()}

    async def begin(self):
        await super().begin()
        self.checkers = [self.supervisor(f"checker-{number}") for number in (1, 2)]
        for checker in self.checkers:
            # Nobody is asked who cannot be reached.
            self.assertEqual(await checker.waiting(), [])

    def supervisor(self, name, kind="supervisor"):
        directory = self.zone.directory
        declaration = load_declaration(
            (directory / "declaration.json").read_bytes(),
            read_operator_key(directory)[0],
        )
        identity = self.zone.issue(kind, name)
        found = Supervisor(identity, declaration)
        found.identity = identity
        self.addAsyncCleanup(found.close)
        return found

    @staticmethod
    def no_clock():
        body = {"error": {"code": "UNAVAILABLE", "message": "It has no clock"}}
        return Reply(503, {}, json.dumps(body).encode())

    def unavailable(self):
        return Refused("a server", self.no_clock())

    async def asked(self, **more):
        """Let the agent try, and return what the refusal says."""
        refused = await self.refused(*WRITE, **more)
        self.assertEqual(refused.code, "POLICY_VIOLATION")
        return refused.supervision

    async def everybody(self, favorable=True):
        """Let all supervisors answer, as soon as there is a question."""
        for checker in self.checkers:
            name = await self.waits_for(checker)
            await checker.answer(await checker.look(name), favorable=favorable)

    async def waits_for(self, participant):
        """Return the name of the one open question, as soon as there is one."""
        async with asyncio.timeout(60):
            while not (found := await participant.waiting()):
                await asyncio.sleep(0.02)
        (one,) = found
        return one.request_id


class Supervising(SupervisingCase):
    async def test_a_question_and_its_answers(self):
        await self.begin()
        self.assertEqual(await self.checkers[0].waiting(), [])
        asked = await self.asked(request_id="report-1")
        self.assertEqual(asked["level"], ASSISTED)
        first, second = self.checkers
        question = await first.look(asked["request_id"])
        (waiting,) = await first.waiting()
        for name in ("request_id", "agent", "level", "ends_at"):
            self.assertEqual(getattr(waiting, name), getattr(question, name))
        self.assertEqual(waiting.operation, REPORT)
        self.assertEqual(question.request_id, asked["request_id"])
        self.assertEqual(question.first_request_id, "report-1")
        self.assertEqual(question.level, ASSISTED)
        self.assertEqual(question.agent, AGENT)
        self.assertEqual(question.operation["operation"], REPORT)
        self.assertEqual(question.operation["parameters"], TEXT)
        self.assertEqual(question.action_risk, 32)
        self.assertAlmostEqual(question.e_trust, 34.6, places=1)
        self.assertLessEqual(abs(question.asked_at - time.time()), 5)
        self.assertEqual(question.ends_at, question.asked_at + 300)
        self.assertEqual(set(question.answers.values()), {None})
        await first.answer(question, favorable=True)
        self.assertEqual(await first.waiting(), [])
        self.assertEqual((await first.look(question.request_id)).answers[CHECKER], True)
        refused = await self.refused(*WRITE, request_id=asked["request_id"])
        self.assertEqual(refused.supervision, asked)
        await second.answer(question, favorable=True)
        done = await self.agent.act(*WRITE, request_id=asked["request_id"])
        self.assertEqual(done.request_id, asked["request_id"])
        self.assertEqual(self.written(), 1)
        self.assertIsNone(await first.look(asked["request_id"]))
        with self.assertRaises(Refused):
            await second.answer(question, favorable=True)
        first, _, last = await self.recorded(3)
        self.assertEqual(len(last["content"]["agreement"]["statements"]), 2)
        await self.check_signatures(first, last)

    async def test_how_somebody_shows_that_they_are_there(self):
        """Each of these counts, even if there is no such question."""
        await AgentCase.begin(self)
        people = [
            self.supervisor(name) for name in ("checker-1", "checker-2", "approver")
        ]
        page, missing = "/v1/questions", "/v1/questions/report-1"
        statement = {"statement": "x"}
        for person, question, status in zip(
            people,
            (
                ("GET", page),
                ("GET", missing),
                ("POST", f"{missing}/statement", statement),
            ),
            (200, 404, 404),
            strict=True,
        ):
            with self.subTest(question):
                self.assertIn(person.ktp_id, await self.missed())
                reply = await person._enforcer.ask(*question)
                self.assertEqual(reply.status, status)
                self.assertNotIn(person.ktp_id, await self.missed())

    async def missed(self):
        """Return what the operator reads about those who have not looked."""
        status = await self.client("operator").get(f"{self.pep_url}/v1/status")
        return " ".join(status.json()["warnings"])

    async def check_signatures(self, first, last):
        """The Flight Recorder finds who agreed."""
        port = self.body["programs"]["recorder"]["port"]
        reply = await self.client("auditor").post(
            f"https://localhost:{port}/v1/flight-recorder/verify",
            json={
                "start_record_id": first["record_id"],
                "end_record_id": last["record_id"],
            },
        )
        found = reply.json()
        self.assertEqual((found["signatures_valid"], found["problem"]), (True, None))

    async def test_only_those_who_are_asked(self):
        await self.begin()
        asked = await self.asked()
        name = asked["request_id"]
        question = await self.checkers[0].look(name)
        page = f"{self.pep_url}/v1/questions"
        for kind in ("operator", "auditor", "sensor", "oracle"):
            client = self.client(kind)
            for reply in (
                await client.get(page),
                await client.get(f"{page}/{name}"),
                await client.post(f"{page}/{name}/statement", json={"statement": "x"}),
            ):
                with self.subTest(kind=kind):
                    self.assertEqual(reply.status_code, 403)
        for stranger in (self.supervisor("approver"), self.join(identifier=OTHER)):
            with self.subTest(stranger=stranger.ktp_id):
                self.assertEqual(await stranger.waiting(), [])
                self.assertIsNone(await stranger.look(name))
                with self.assertRaises(Refused) as caught:
                    await stranger.answer(question, favorable=True)
                self.assertEqual(caught.exception.status, 404)
        # The agent sees who is asked, but its own word counts for nothing here.
        self.assertEqual((await self.agent.look(name)).terms, question.terms)
        with self.assertRaises(Refused):
            await self.agent.answer(question, favorable=True)
        self.assertEqual(await self.asked(request_id=name), asked)

    async def test_a_supervisor_who_does_not_count_any_more(self):
        """This holds also for what was said before."""
        await self.begin()
        name = (await self.asked())["request_id"]
        await self.everybody()
        self.zone.revoke(self.checkers[1].identity)
        refused = await self.refused(*WRITE, request_id=name)
        self.assertEqual(refused.code, "POLICY_VIOLATION")
        self.assertEqual(self.written(), 0)
        with self.assertRaises((CallFailed, Refused)):
            await self.checkers[1].waiting()

    async def test_a_supervisor_whose_clock_is_a_little_fast(self):
        await self.begin()
        await self.asked()
        with patch.object(supervise, "time") as clock:
            clock.time = lambda: time.time() + 3
            await self.everybody()

    async def test_a_question_from_the_future(self):
        """Whoever signs that would sign for a time that nobody knows yet."""
        await self.begin()
        asked = await self.asked()
        checker = self.checkers[0]
        for behind, fits in ((55, True), (70, False)):
            with self.subTest(behind=behind), patch.object(supervise, "time") as clock:
                clock.time = lambda behind=behind: time.time() - behind
                if fits:
                    self.assertIsNotNone(await checker.look(asked["request_id"]))
                else:
                    with self.assertRaisesRegex(CallFailed, "the clock"):
                        await checker.look(asked["request_id"])

    async def test_a_minute_ahead_is_not_the_future_yet(self):
        await self.begin()
        asked = await self.asked()
        question = await self.checkers[0].look(asked["request_id"])
        with patch.object(supervise, "time") as clock:
            clock.time = lambda: question.asked_at - 60
            self.assertEqual(
                (await self.checkers[0].look(question.request_id)).digest,
                question.digest,
            )

    async def test_only_a_supervisor_can_be_one(self):
        await self.begin()
        with self.assertRaisesRegex(ValueError, "is no supervisor"):
            self.supervisor("somebody", "operator")

    async def test_a_question_that_shows_something_else(self):
        """Nobody signs what they cannot see."""
        await self.begin()
        asked = await self.asked()
        checker, ask = self.checkers[0], self.checkers[0]._enforcer.ask
        good = (await ask("GET", f"/v1/questions/{asked['request_id']}")).json()
        self.assertEqual(good["terms"]["kind"], "consensus")

        def changed(**changes):
            return {**good, **changes}

        def terms(**changes):
            return changed(terms={**good["terms"], **changes})

        def operation(**changes):
            return changed(operation={**good["operation"], **changes})

        def fitting(name=asked["request_id"], parameters=TEXT):
            """Return a question that fits together, but is none for this answer."""
            operation = checker._rules.operation(
                *(REPORT,),
                agent=AGENT,
                request_id=name,
                parameters=rfc8785.dumps(parameters),
            )
            found = digest_demand_operation(operation, algorithm=ALGORITHM)
            return {
                **good,
                "request_id": name,
                "operation": operation,
                "terms": {**good["terms"], "operation_digest": found},
            }

        self.assertEqual(fitting(), good)
        for body in (
            {},
            changed(request_id="another"),
            changed(operation=None),
            changed(answers={}),
            changed(answers=good["answers"][:1]),
            changed(answers=[*good["answers"], good["answers"][0]]),
            changed(answers=[good["answers"][0], good["answers"][0]]),
            changed(answers=[{"participant": "a", "favorable": True}] * 2),
            changed(first_request_id="report-1\nWhoever agrees"),
            changed(first_request_id="r" * 256),
            changed(ends_at="soon"),
            operation(parameters={"text": "Another text"}),
            operation(resource="another"),
            operation(actor="agent:somebody"),
            operation(actor=""),
            operation(actor="nobody at all"),
            operation(operation="urn:another"),
            operation(request_id="another"),
            operation(more=1),
            terms(operation_digest="sha256:" + "0" * 64),
            terms(actor="agent:somebody"),
            terms(zone_id="zone:other"),
            terms(level="stable"),
            terms(level=REGULATED),
            terms(topology_epoch=7),
            changed(action_risk=1),
            changed(asked_at=good["ends_at"]),
            changed(asked_at="2026-01-01T00:00:00.000Z"),
            # Nobody asks for less time than the zone declares.
            changed(
                asked_at=write_time((good["terms"]["exp"] - 200) * 1000),
            ),
            terms(cnf_jkt=None),
            terms(cnf_jkt=7),
            terms(cnf_jkt="Whoever agrees signs nothing"),
            terms(grant_digest=None),
            terms(grant_digest=[]),
            terms(grant_digest="any limits"),
            terms(exp=good["terms"]["exp"] + 1),
            changed(ends_at=good["asked_at"]),
            fitting(name="another"),
            fitting(parameters={"text": "Nobody has declared this text"}),
        ):

            async def answer(*_, _body=body, **more):
                return Reply(200, {}, json.dumps(_body).encode())

            with (
                self.subTest(body=body),
                patch.object(checker._enforcer, "ask", answer),
            ):
                with self.assertRaises(CallFailed):
                    await checker.look(asked["request_id"])
        # Also if the zone, as this one knows it, asks nobody.
        with patch.object(checker, "_supervisors", None):
            with self.assertRaisesRegex(CallFailed, "as long as the zone declares"):
                await checker.look(asked["request_id"])

    async def test_the_enforcement_point_cannot_say_it(self):
        """That is another thing than an answer that nobody can read."""
        await self.begin()
        checker = self.checkers[0]

        async def answer(*_, **more):
            return self.no_clock()

        with patch.object(checker._enforcer, "ask", answer):
            for asking in (checker.waiting(), checker.look("request-1")):
                with self.assertRaisesRegex(Refused, "It has no clock"):
                    await asking


class Reaching(SupervisingCase):
    """Nobody is asked who cannot be reached."""

    async def test_they_look_for_questions(self):
        await self.begin()
        self.enforcer.presence._seen.clear()
        refused = await self.refused(*WRITE)
        self.assertIsNone(refused.supervision)
        self.assertIn("nobody who can give it is there", str(refused))
        await self.checkers[0].waiting()
        # The level needs both of them.
        self.assertIsNone((await self.refused(*WRITE)).supervision)
        await self.checkers[1].waiting()
        await self.asked()

    async def test_whatever_they_ask_for(self):
        await self.begin()
        asked, presence = await self.asked(), self.enforcer.presence
        checker = self.checkers[0]
        name = checker.identity.caller().ktp_id
        question = await checker.look(asked["request_id"])
        for use in (
            checker.waiting(),
            checker.look(asked["request_id"]),
            checker.answer(question, favorable=True),
        ):
            with self.subTest(use.__name__):
                presence._seen.clear()
                await use
                self.assertEqual(set(presence._seen), {name})

    async def test_an_agent_is_no_supervisor(self):
        await self.begin()
        self.enforcer.presence._seen.clear()
        await self.agent.waiting()
        self.assertEqual(self.enforcer.presence._seen, {})


class Waiting(SupervisingCase):
    async def test_the_agent_waits_for_them(self):
        await self.begin()
        others = asyncio.create_task(self.everybody())
        done = await self.agent.act(*WRITE, request_id="report-1", patience=30)
        await others
        self.assertEqual(self.written(), 1)
        self.assertEqual(done.earlier_request_id, None)
        self.assertRegex(done.request_id, "^request-")
        # It is done once, whatever name the agent asks with.
        found = await self.agent.result("report-1")
        self.assertEqual(found.request_id, done.request_id)
        self.assertEqual(found.earlier_request_id, "report-1")
        again = await self.agent.act(*WRITE, request_id="report-1")
        self.assertEqual((again, self.written()), (found, 1))
        with self.assertRaisesRegex(ValueError, "report-1 is the name of"):
            other = {**TEXT, "text": "Another"}
            with patch.object(
                self.agent._rules, "find", return_value=self.declared_action()
            ):
                await self.agent.act(*WRITE[:2], other, request_id="report-1")

    def declared_action(self):
        return self.agent._rules.actions[REPORT]

    async def test_the_result_of_something_else(self):
        await self.begin()
        others = asyncio.create_task(self.everybody())
        await self.agent.act(*WRITE, request_id="report-1", patience=30)
        await others
        reply = await self.agent._enforcer.ask("GET", "/v1/requests/report-1")

        async def answer(*_, **more):
            return reply

        with patch.object(self.agent._enforcer, "ask", answer):
            self.assertIsNotNone(await self.agent.result("report-1"))
            with self.assertRaisesRegex(CallFailed, "something else"):
                await self.agent.result("report-2")
        denied = json.dumps({**reply.json(), "outcome": "denied"}).encode()
        reply = Reply(200, {}, denied)
        with patch.object(self.agent._enforcer, "ask", answer):
            with self.assertRaisesRegex(CallFailed, "what was done"):
                await self.agent.result("report-1")

    async def test_the_first_answer_gets_lost(self):
        """The second one says that somebody has to agree. So nothing was done."""
        await self.begin()
        ask, lost = self.agent._enforcer.ask, ["PUT"]

        async def lossy(method, *others, **more):
            reply = await ask(method, *others, **more)
            if method in lost:
                lost.remove(method)
                raise CallFailed("no answer")
            return reply

        with patch.object(self.agent._enforcer, "ask", lossy):
            asked = await self.asked(request_id="report-1")
        self.assertEqual((lost, asked["level"]), ([], ASSISTED))

    async def test_there_is_always_another_question(self):
        """An agent does not go on for ever, also with much patience."""
        await self.begin()
        asked = {"request_id": "request-1", "level": ASSISTED}
        refused = self.unavailable()
        refused.supervision = asked
        with (
            patch.object(self.agent, "_act", side_effect=refused) as act,
            patch.object(self.agent, "_is_answered", return_value=True),
        ):
            with self.assertRaises(Refused):
                await self.agent.act(*WRITE, patience=30)
        self.assertEqual(act.call_count, 4)

    async def test_answers_that_get_lost(self):
        """The enforcement point can stop and start again while the agent waits."""
        await self.begin()
        look, lost = self.agent.look, [CallFailed("no answer"), self.unavailable()]

        async def lossy(name):
            if lost:
                raise lost.pop(0)
            return await look(name)

        others = asyncio.create_task(self.everybody())
        with patch.object(self.agent, "look", lossy):
            with patch.object(agents, "_LOOK_SECONDS", 0.05):
                await self.agent.act(*WRITE, patience=30)
        await others
        self.assertEqual((lost, self.written()), ([], 1))

    async def test_nobody_can_say_who_has_answered(self):
        await self.begin()
        with patch.object(self.agent, "look", side_effect=CallFailed("no answer")):
            for patience in (0, 0.2):
                with self.assertRaisesRegex(CallFailed, "no answer"):
                    await self.agent.act(*WRITE, patience=patience)

    async def test_nobody_answers_in_time(self):
        await self.begin()
        asked = await self.asked(request_id="report-1", patience=0.1)
        # The next call goes on with the same question.
        self.assertEqual(await self.asked(request_id="report-1"), asked)
        others = asyncio.create_task(self.everybody())
        await self.agent.act(*WRITE, request_id="report-1", patience=30)
        await others
        self.assertEqual(self.written(), 1)

    async def test_another_question_takes_its_place(self):
        """Nobody can agree to the first one any more, so there is nothing to wait for."""
        await self.begin()
        with patch.object(agents, "_LOOK_SECONDS", 0.05):
            waiting = asyncio.create_task(
                self.refused(*WRITE, request_id="report-1", patience=30)
            )
            name = await self.waits_for(self.checkers[0])
            twin = self.join()
            with self.assertRaises(Refused) as caught:
                await twin.act(*WRITE, request_id="report-2")
            refused = await waiting
        self.assertNotEqual(caught.exception.supervision["request_id"], name)
        self.assertIsNone(refused.supervision)
        self.assertIn(f"{name} is over", str(refused))
        self.assertIn(name, refused.remedy)
        self.assertEqual((refused.status, refused.code), (403, "POLICY_VIOLATION"))
        # With that name, it is asked again.
        again = await self.asked(request_id=name)
        self.assertNotEqual(again["request_id"], name)

    async def test_somebody_else_did_it_meanwhile(self):
        """Two programs can work as one agent. Then the question is over as well."""
        await self.begin()
        with patch.object(agents, "_LOOK_SECONDS", 1.5):
            waiting = asyncio.create_task(
                self.agent.act(*WRITE, request_id="report-1", patience=30)
            )
            name = await self.waits_for(self.checkers[0])
            await self.everybody()
            twin = self.join(identity=self.agent.identity)
            done = await twin.act(*WRITE, request_id=name)
            self.assertEqual(await waiting, done)
        self.assertEqual(self.written(), 1)

    async def test_other_actions_do_not_wait(self):
        await self.begin()
        waiting = asyncio.create_task(self.agent.act(*WRITE, patience=30))
        await self.waits_for(self.checkers[0])
        self.assertIsNone(await asyncio.wait_for(self.agent.result("report-9"), 5))
        self.assertFalse(self.agent._turn.locked())
        await self.everybody()
        await waiting

    async def test_somebody_says_no(self):
        """Then nobody waits for the others."""
        await self.begin()

        async def one():
            name = await self.waits_for(self.checkers[0])
            question = await self.checkers[0].look(name)
            await self.checkers[0].answer(question, favorable=False)

        other = asyncio.create_task(one())
        refused = await self.refused(*WRITE, patience=30)
        await other
        self.assertIsNone(refused.supervision)
        self.assertIn("does not agree", str(refused))
        self.assertEqual(self.written(), 0)


class Alone(SupervisingCase):
    """Some actions need only a second look of the agent itself."""

    level = METACOGNITIVE

    async def test_it_still_wants_that(self):
        await self.begin()
        seen = []

        async def review(question):
            seen.append(question)
            return True

        await self.agent.act(*WRITE, review=review)
        self.assertEqual(self.written(), 1)
        (question,) = seen
        self.assertEqual(question.level, METACOGNITIVE)
        self.assertEqual(question.operation["parameters"], TEXT)

    async def test_it_does_not_want_that_any_more(self):
        await self.begin()

        async def review(question):
            return False

        refused = await self.refused(*WRITE, review=review)
        self.assertIsNone(refused.supervision)
        self.assertEqual(self.written(), 0)
        *_, record = await self.recorded(2)
        self.assertEqual(record["reason"], "SUPERVISION_REFUSED")

    async def test_a_new_certificate_on_disk(self):
        """A program shows the one from its start until it starts again. What it signs
        needs the same key."""
        await self.begin()
        await self.agent.result("report-1")
        old, new = self.agent.identity, self.zone.issue("agent", "writer")
        for name in ("certificate", "key"):
            getattr(old, name).write_bytes(getattr(new, name).read_bytes())

        async def review(question):
            return True

        await self.agent.act(*WRITE, review=review)
        self.assertEqual(self.written(), 1)

    async def test_nobody_looks_again(self):
        """To wait does not help."""
        await self.begin()
        asked = await self.asked(patience=30)
        self.assertEqual(asked["asked"], [AGENT])

    async def test_a_question_about_something_else(self):
        await self.begin()

        async def review(question):
            self.fail("this must not be asked")

        look = self.agent.look

        async def other(name):
            found = await look(name)
            return replace(
                found,
                operation={**found.operation, "parameters": {"text": "Another"}},
            )

        with patch.object(self.agent, "look", other):
            with self.assertRaisesRegex(CallFailed, "another action"):
                await self.agent.act(*WRITE, review=review)


class Terminal(Commands, unittest.TestCase):
    main = staticmethod(main)


class AgentTerminal(Commands, unittest.TestCase):
    main = staticmethod(agent_main)


class CommandingCase(SupervisingCase):
    async def begin(self):
        await super().begin()
        self.homes = {}
        for kind, name in (
            *(("supervisor", f"checker-{number}") for number in (1, 2)),
            ("supervisor", "approver"),
            ("agent", "writer"),
        ):
            home = self.zone.issue(kind, name).certificate.parent
            write_private(home / "secret", SECRET)
            self.homes[name] = home
        self.file = self.homes["writer"] / "report.json"
        self.file.write_text(json.dumps(TEXT))
        self.write = "act", "PUT", WRITE[1], self.file

    async def command(self, user, name, *others):
        words = (name, self.zone.directory, "--as", self.homes[user], *others)
        terminal = AgentTerminal() if user == "writer" else Terminal()
        code, printed = await asyncio.to_thread(terminal.run_command, *words)
        self.assertNotIn("Traceback", printed)
        return code, printed

    async def assertSays(self, code, text, user, *words):
        found, printed = await self.command(user, *words)
        self.assertEqual(found, code, printed)
        self.assertRegex(printed, text)
        return printed


class Commanding(CommandingCase):
    async def test_two_supervisors(self):
        await self.begin()
        await self.assertSays(0, "Nothing waits for you", "checker-1", "list")
        printed = await self.assertSays(
            *(1, "(?s)needs somebody who agrees.*checker-1", "writer", *self.write),
            *("--request-id", "report-1"),
        )
        name = await self.waits_for(self.checkers[0])
        self.assertIn(name, printed)
        self.assertIn(f"--request-id {name}", printed)
        await self.assertSays(0, f"{name}  .*{AGENT}", "checker-1", "list")
        printed = await self.assertSays(0, REPORT, "checker-1", "show", name)
        self.assertIn(TEXT["text"], printed)
        self.assertIn(f"{name}, which was report-1 before", printed)
        question = await self.checkers[0].look(name)
        self.assertIn(question.terms["cnf_jkt"], printed)
        self.assertIn(question.terms["grant_digest"], printed)
        ends_at = moment(question.ends_at).replace("Z", ".000Z")
        for line in (
            f"{AGENT} wants to do this until {ends_at}:",
            f"  PUT {WRITE[1]}",
            *(f"  {each} has not answered" for each in question.answers),
        ):
            self.assertIn(f"{line}\n", printed)
        await self.assertSays(
            *(2, "--wait", "writer", *self.write, "--wait", "-1"),
        )
        seen = self.digest_in(printed)
        await self.assertSays(0, "agreed to", "checker-1", "agree", name, seen)
        printed = await self.assertSays(
            1, "answered already", "checker-1", "disagree", name
        )
        self.assertNotIn("Seconds to wait", printed)
        printed = await self.assertSays(0, seen, "checker-2", "show", name)
        self.assertIn(f"  {self.checkers[0].ktp_id} agrees\n", printed)
        # Both see the same.
        await self.assertSays(0, "agreed to", "checker-2", "agree", name, seen)
        await self.assertSays(
            *(0, f"{name} was done", "writer", *self.write, "--request-id", name),
        )
        await self.assertSays(0, f"{name} was done", "writer", "result", "report-1")
        await self.assertSays(1, "no open question", "checker-1", "show", name)
        await self.assertSays(1, "no open question", "checker-1", "agree", name, seen)

    @staticmethod
    def digest_in(printed):
        """Return the digest that a command showed as what somebody signs."""
        return re.search("exactly this: (sha256:[0-9a-f]{64})\n", printed)[1]

    async def test_nobody_signs_what_they_have_not_seen(self):
        await self.begin()
        await self.asked()
        name = await self.waits_for(self.checkers[0])
        await self.assertSays(2, "DIGEST", "checker-1", "agree", name)
        printed = await self.assertSays(
            1,
            "not what you have seen",
            "checker-1",
            "agree",
            name,
            "sha256:" + "0" * 64,
        )
        self.assertIn(TEXT["text"], printed)
        question = await self.checkers[0].look(name)
        self.assertEqual(set(question.answers.values()), {None})
        self.assertEqual(question.digest, self.digest_in(printed))
        # Everything counts that somebody signs.
        for changes in (
            {"exp": 0},
            {"grant_digest": "another"},
            {"cnf_jkt": "another"},
            {"operation_digest": "another"},
        ):
            other = replace(question, terms={**question.terms, **changes})
            with self.subTest(changes=changes):
                self.assertNotEqual(other.digest, question.digest)

    async def test_names_that_a_screen_would_obey(self):
        await self.begin()
        await self.asked()
        checker = self.checkers[0]
        name = await self.waits_for(checker)
        (waiting,), question = await checker.waiting(), await checker.look(name)
        strange = "\x1b[2Jа"
        waiting = replace(
            waiting, **dict.fromkeys(("request_id", "agent", "level"), strange)
        )
        question = replace(
            question,
            **dict.fromkeys(("request_id", "first_request_id", "agent"), strange),
            **dict.fromkeys(("method", "path", "level"), strange),
            answers={strange: None},
        )
        with (
            patch.object(Supervisor, "waiting", AsyncMock(return_value=[waiting])),
            patch.object(Supervisor, "look", AsyncMock(return_value=question)),
        ):
            for words in (("list",), ("show", name)):
                printed = await self.assertSays(0, "u001b", "checker-1", *words)
                with self.subTest(words=words):
                    self.assertNotRegex(printed, "\x1b|а")

    async def test_a_refusal_that_looks_like_a_question(self):
        """What another program says stands in one line, and nothing else does."""
        await self.begin()
        text = "No\nagent:a wants to do this\nWhoever agrees signs exactly this: x"
        refusal = {
            "error": "POLICY_VIOLATION",
            "message": text,
            "details": {"remediation": text},
        }
        other = {"error": {"code": text, "message": ""}}
        checker = "checker-1", "show", "request-1"
        for reply in (
            Reply(400, {}, json.dumps(refusal).encode()),
            Reply(400, {}, json.dumps(other).encode()),
        ):
            with patch.object(Client, "ask", AsyncMock(return_value=reply)):
                printed = await self.assertSays(1, "refuses", *checker)
            with self.subTest(reply=reply):
                self.assertNotRegex(printed, "(?m)^(agent:a|Whoever)")
        failed = CallFailed(text)
        with patch.object(Client, "ask", AsyncMock(side_effect=failed)):
            printed = await self.assertSays(1, "No", *checker)
        self.assertEqual(printed.count("\n"), 1)

    async def test_a_result_that_a_screen_would_obey(self):
        await self.begin()
        strange = "\x1b[2Jа\nreport-1 was not done"
        done = {
            **{"request_id": strange, "decision_id": strange, "outcome": "written"},
            **{"operation": strange, "parameters_digest": "a", "replay_domain": "b"},
            "earlier_request_id": "report-1",
        }
        reply = Reply(200, {}, json.dumps(done).encode())
        with patch.object(Client, "ask", AsyncMock(return_value=reply)):
            printed = await self.assertSays(0, "u001b", "writer", "result", "report-1")
        self.assertNotRegex(printed, "\x1b|а")
        self.assertEqual(printed.count("\n"), 1)

    async def test_somebody_does_not_agree(self):
        await self.begin()
        waiting = asyncio.create_task(
            self.command("writer", *self.write, "--wait", "30")
        )
        name = await self.waits_for(self.checkers[0])
        text = "did not agree to"
        await self.assertSays(0, text, "checker-2", "disagree", name)
        code, printed = await waiting
        self.assertEqual(code, 1)
        self.assertIn("does not agree", printed)


class CommandingAlone(Commanding):
    level = METACOGNITIVE
    test_two_supervisors = test_somebody_does_not_agree = None
    test_nobody_signs_what_they_have_not_seen = None
    test_names_that_a_screen_would_obey = None
    test_a_refusal_that_looks_like_a_question = None
    test_a_result_that_a_screen_would_obey = None

    async def test_an_agent_looks_again(self):
        await self.begin()
        printed = await self.assertSays(
            1, "ktp-agent confirm", "writer", *self.write, "--request-id", "report-1"
        )
        self.assertNotIn("supervisor:", printed)
        name = await self.waits_for(self.agent)
        self.assertIn(f"--request-id {name}", printed)
        printed = await self.assertSays(0, TEXT["text"], "writer", "show", name)
        seen = self.digest_in(printed)
        await self.assertSays(2, "DIGEST", "writer", "confirm", name)
        await self.assertSays(0, "agreed to", "writer", "confirm", name, seen)
        await self.assertSays(
            0, "was done", "writer", *self.write, "--request-id", "report-1"
        )


class Silent(CommandingCase):
    """A sensor says nothing any more, right after the agent has got its proof."""

    @property
    def declared(self):
        # This leaves enough trust for the action when everything speaks against it.
        rules = unhurried(changed(f"actions/{REPORT}/demand", 29))
        (feed,) = rules["sensors"][DRIFT]["feeds"]
        # After three seconds it is silent, and a proof lasts ten.
        feed["interval_ms"] = 600
        return {"rules": rules, "supervision": supervision()}

    async def keep_reporting(self, *but):
        while True:
            for feed in set(CALM) - set(but):
                body = {"timestamp": self.at(), "value": CALM[feed]}
                path = f"/v1/sensors/{feed}/readings"
                await self.do("POST", path, body, kind="sensor", status=202)
            await asyncio.sleep(1)

    async def test_what_nobody_knows_counts_as_the_worst(self):
        await self.begin()
        await self.report()
        known = await self.asked(request_id="report-1")
        proof = await self.issue()
        # That has reported everything as well. Two at once could cross on their way.
        reporting = asyncio.create_task(self.keep_reporting("drift"))
        self.addCleanup(reporting.cancel)
        # The Oracle gives no new one from then on, and this one lasts a little longer.
        await asyncio.sleep(4)
        self.assertFalse(reporting.done(), reporting)
        approver = self.supervisor("approver")
        self.assertEqual(await approver.waiting(), [])
        reply = await self.act(proof, "report-2")
        self.assertEqual(reply.status_code, 403, reply.text)
        asked = reply.json()["details"]["supervision"]
        levels = known["level"], asked["level"]
        self.assertEqual(levels, (METACOGNITIVE, REGULATED))
        name = asked["request_id"]
        self.assertIsNone((await approver.look(name)).e_trust)
        printed = await self.assertSays(0, REPORT, "approver", "show", name)
        self.assertIn("and nobody knows how far the agent can be trusted now", printed)
        await approver.answer(await approver.look(name), favorable=True)
        reply = await self.act(proof, name)
        self.assertEqual(reply.status_code, 200, reply.text)
        *_, record = await self.recorded(3)
        content = record["content"]
        self.assertIsNone(content["live_e_trust"])
        self.assertIs(
            content["execution"]["decision"]["result"]["capacityKnown"], False
        )
        refused = await self.refused(*WRITE, request_id="report-3")
        self.assertEqual(refused.code, "UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
