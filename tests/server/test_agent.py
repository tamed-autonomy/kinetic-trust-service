"""The agent's side: it gets a proof, sends a request, and learns what came of it."""

import asyncio
import json
import unittest
from unittest.mock import patch

from kinetic_trust_service.server import agent as agents
from kinetic_trust_service.server.agent import Agent, Refused, Unknown
from kinetic_trust_service.server.agent_command import main
from kinetic_trust_service.server.common.files import write_private
from kinetic_trust_service.server.common.client import CallFailed, Client, Reply
from kinetic_trust_service.server.common.turns import Turns
from kinetic_trust_service.server.enforcement import gate
from kinetic_trust_service.server.common.declaration import (
    load_declaration,
    read_operator_key,
)

from .enforcing import TEXT
from .oracle import OTHER
from .test_admin import Commands
from .test_enforcement_program import ActingCase
from .test_oracle_issuing import SOUL
from .zone import AGENT, REPORT, SECRET

REPORTS = "/reports/2026"
WRITE = ("PUT", REPORTS, TEXT)


class AgentCase(ActingCase):
    async def begin(self):
        await super().begin()
        await self.report()
        self.agent = self.join()
        self.seen = []

        # What the agent sends, and to whom.
        ask = Client.ask

        async def watched(client, method, path, *arguments, **more):
            if client in (self.agent._oracle, self.agent._enforcer):
                self.seen.append(f"{method} {path}")
            return await ask(client, method, path, *arguments, **more)

        watching = patch.object(Client, "ask", watched)
        watching.start()
        self.addCleanup(watching.stop)

    def join(self, kind="agent", **more):
        directory = self.zone.directory
        declaration = load_declaration(
            (directory / "declaration.json").read_bytes(),
            read_operator_key(directory)[0],
        )
        agent = Agent(self.zone.issue(kind, "somebody", **more), declaration)
        self.addAsyncCleanup(agent.close)
        return agent

    async def refused(self, *request, **more):
        with self.assertRaises(Refused) as caught:
            await self.agent.act(*request, **more)
        return caught.exception

    def losing(self, *calls):
        """Lose the answers to these calls of the enforcement point.

        True means that the request arrived all the same.
        """
        calls, ask = list(calls), self.agent._enforcer.ask

        async def lossy(method, path, *arguments, **more):
            arrives = calls.pop(0) if calls else None
            if arrives is not False:
                reply = await ask(method, path, *arguments, **more)
            if arrives is None:
                return reply
            self.seen.append("lost")
            raise CallFailed("no answer in time")

        return patch.object(self.agent._enforcer, "ask", lossy)


class Acting(AgentCase):
    async def test_an_action(self):
        await self.begin()
        done = await self.agent.act(*WRITE)
        self.assertEqual(self.written(), 1)
        self.assertEqual(done.outcome, "written")
        (record,) = await self.recorded(1)
        self.assertEqual(record["record_id"], done.decision_id)
        self.assertEqual(record["content"]["request_id"], done.request_id)
        self.assertEqual(record["agent_id"], AGENT)

    async def test_a_name_that_the_agent_chose(self):
        await self.begin()
        done = await self.agent.act(*WRITE, request_id="report-1")
        self.assertEqual(done.request_id, "report-1")

    async def test_one_proof_serves_several_requests(self):
        await self.begin()
        for _ in range(3):
            await self.agent.act(*WRITE)
        self.assertEqual(self.seen.count("POST /v1/trust-proofs"), 1)
        self.assertEqual(self.written(), 3)

    async def test_requests_at_once_wait_for_each_other(self):
        """The enforcement point takes one of an agent at a time."""
        await self.begin()
        done = await asyncio.gather(*(self.agent.act(*WRITE) for _ in range(5)))
        self.assertEqual(len({one.request_id for one in done}), 5)
        self.assertEqual(self.seen.count("POST /v1/trust-proofs"), 1)

    async def test_a_new_proof_before_the_old_one_ends(self):
        await self.begin()
        await self.agent.act(*WRITE)
        steady = agents._steady
        for passed, proofs in ((5, 1), (6.5, 2), (11, 2), (100, 3)):
            with self.subTest(passed=passed):
                with patch.object(agents, "_steady", lambda p=passed: steady() + p):
                    await self.agent._get_proof(REPORT)
                self.assertEqual(self.seen.count("POST /v1/trust-proofs"), proofs)

    async def test_what_nobody_declared_is_not_even_sent(self):
        await self.begin()
        for request in (
            ("PUT", "/reports/2027", TEXT),
            ("POST", REPORTS, TEXT),
            ("PUT", REPORTS, {"text": "Something else"}),
        ):
            with self.subTest(request=request):
                with self.assertRaisesRegex(ValueError, "declare"):
                    await self.agent.act(*request)
        self.assertEqual(self.seen, [])

    async def test_each_action_has_its_own_proof(self):
        await self.begin()

        async def ask(method, path, wish):
            proof = {"jws": wish["action"], "valid_for_seconds": 8}
            return Reply(201, {}, json.dumps(proof).encode())

        with patch.object(self.agent._oracle, "ask", ask):
            for action in ("first", "second", "first"):
                proof = await self.agent._get_proof(action)
                self.assertEqual(proof["jws"], action)

    async def test_the_zone_has_another_declaration(self):
        """Then the agent would not know what it asks for."""
        await self.begin()
        self.zone.declare(version=2, programs=self.body["programs"])
        self.agent = self.join()
        with self.assertRaisesRegex(CallFailed, "another declaration"):
            await self.agent.act(*WRITE)


class Answers(unittest.TestCase):
    """What a refusal looks like, whatever the server is."""

    def refused(self, body, **headers):
        return Refused("the Oracle", Reply(403, headers, json.dumps(body).encode()))

    def test_how_long_to_wait(self):
        body = {"error": {"code": "RATE_LIMITED", "message": "Too many"}}
        self.assertIsNone(self.refused(body).wait)
        for text, seconds in (("7", 7), ("Fri, 01 Jan 2027 00:00:00 GMT", None)):
            with self.subTest(text=text):
                found = self.refused(body, **{"retry-after": text})
                self.assertEqual(found.wait, seconds)

    def test_an_answer_without_a_code(self):
        for body in ({}, {"error": {"code": 5, "message": "x"}}, {"error": "x"}):
            with self.subTest(body=body):
                with self.assertRaisesRegex(CallFailed, "403 has no code"):
                    self.refused(body)


class Refusing(AgentCase):
    async def test_a_proof_that_never_counts(self):
        """It tries once more, and then it is refused. Nothing got lost."""
        await self.begin()
        behind = self.oracle.proofs.behind

        def revoked(name):
            return {**behind(name), "revoked": True}

        with patch.object(self.oracle.proofs, "behind", revoked):
            refused = await self.refused(*WRITE)
        self.assertEqual((refused.status, refused.code), (401, "INVALID_TRUST_PROOF"))
        self.assertEqual(self.seen.count(f"PUT {REPORTS}"), 2)
        self.assertEqual(self.written(), 0)

    async def test_a_name_that_is_none(self):
        await self.begin()
        for name in ("a/b", "", "..", "a" * 256):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "no req"):
                await self.agent.act(*WRITE, request_id=name)
        self.assertEqual(self.seen, [])

    async def test_no_result(self):
        """That is no answer to the question whether it was done."""
        await self.begin()
        with patch.object(gate, "find_report", side_effect=OSError):
            with self.assertRaises(Refused) as caught:
                await self.agent.result("report-1")
        self.assertGreaterEqual(caught.exception.status, 500)

    async def test_the_oracle_gives_no_proof(self):
        await self.begin()
        await self.do("POST", SOUL, self.soul("veto"), status=201)
        refused = await self.refused(*WRITE)
        self.assertEqual((refused.status, refused.code), (403, "AUTHZ_SOUL_VETO"))
        self.assertIn("AUTHZ_SOUL_VETO", str(refused))
        self.assertIsNone(refused.remedy)
        self.assertEqual(self.seen, ["POST /v1/trust-proofs"])

    async def test_the_enforcement_point_refuses(self):
        await self.begin()
        await self.agent.act(*WRITE)
        await self.do("POST", SOUL, self.soul("veto"), status=201)
        refused = await self.refused(*WRITE)
        self.assertEqual(
            (refused.status, refused.code), (403, "SOVEREIGNTY_CONSTRAINT")
        )
        self.assertIn("Contact the authority", refused.remedy)
        self.assertIn("sovereignty constraint", str(refused))
        self.assertEqual(self.written(), 1)
        # Whatever was wrong, the next request rests on a new proof.
        await self.do("POST", SOUL, self.soul(), status=201)
        await self.agent.act(*WRITE)
        self.assertEqual(self.seen.count("POST /v1/trust-proofs"), 2)

    async def test_too_many_questions(self):
        await self.begin()
        self.oracle._turns = Turns(1, seconds=60)
        await self.agent.act(*WRITE)
        self.agent._proofs.clear()
        refused = await self.refused(*WRITE)
        self.assertEqual((refused.status, refused.code), (429, "RATE_LIMITED"))
        self.assertGreaterEqual(refused.wait, 1)

    async def test_a_proof_that_does_not_count_any_more(self):
        """The request keeps its name, because a wrong proof does not use it up."""
        await self.begin()
        await self.agent.act(*WRITE)
        ((proof, _),) = self.agent._proofs.values()
        await self.ask("DELETE", f"/v1/trust-proofs/{proof['proof_id']}")
        done = await self.agent.act(*WRITE, request_id="report-2")
        self.assertEqual(done.request_id, "report-2")
        self.assertEqual(self.written(), 2)

    async def test_an_agent_that_nobody_knows(self):
        await self.begin()
        self.agent = self.join(identifier=OTHER)
        refused = await self.refused(*WRITE)
        self.assertEqual((refused.status, refused.code), (404, "TRUST_AGENT_UNKNOWN"))

    async def test_only_an_agent_can_be_one(self):
        await self.begin()
        with self.assertRaisesRegex(ValueError, "agent"):
            self.join("operator")


class Losing(AgentCase):
    """An answer can get lost. The agent has to learn whether the work was done."""

    async def test_the_answer_was_lost(self):
        await self.begin()
        with self.losing(True):
            done = await self.agent.act(*WRITE)
        self.assertEqual(self.written(), 1)
        self.assertEqual(done.outcome, "written")
        (record,) = await self.recorded(1)
        self.assertEqual(record["record_id"], done.decision_id)

    async def test_the_request_was_lost(self):
        await self.begin()
        with self.losing(False):
            await self.agent.act(*WRITE)
        self.assertEqual(self.written(), 1)

    async def test_the_first_request_arrives_late(self):
        """It was not done when the agent asked, but it is when the second one comes."""
        await self.begin()
        ask, waiting = self.agent._enforcer.ask, []

        async def late(method, path, *arguments, **more):
            if method == "PUT" and not waiting:
                waiting.append((method, path, arguments, more))
                raise CallFailed("no answer in time")
            if method == "PUT":
                first = waiting[0]
                await ask(*first[:2], *first[2], **first[3])
            return await ask(method, path, *arguments, **more)

        with patch.object(self.agent._enforcer, "ask", late):
            done = await self.agent.act(*WRITE)
        self.assertEqual((self.written(), done.outcome), (1, "written"))

    async def test_nobody_answers(self):
        await self.begin()
        with self.losing(True, False), self.assertRaises(Unknown) as caught:
            await self.agent.act(*WRITE, request_id="report-1")
        self.assertEqual(caught.exception.request_id, "report-1")
        self.assertIn("report-1", str(caught.exception))
        self.assertEqual((await self.agent.result("report-1")).outcome, "written")

    async def test_the_second_one_is_refused(self):
        """That says nothing about the first one, which can still arrive."""
        await self.begin()
        await self.agent.act(*WRITE)
        await self.do("POST", SOUL, self.soul("veto"), status=201)
        with self.losing(False), self.assertRaises(Unknown) as caught:
            await self.agent.act(*WRITE)
        self.assertIn("SOVEREIGNTY_CONSTRAINT", str(caught.exception))
        self.assertEqual(self.written(), 1)

    async def test_no_proof_came(self):
        """Nothing was sent to the enforcement point, so nothing was done."""
        await self.begin()
        stop, task = self.stopping
        stop.set()
        await task
        with self.assertRaises(CallFailed) as caught:
            await self.agent.act(*WRITE)
        self.assertNotIsInstance(caught.exception, Unknown)

    async def test_a_late_question(self):
        await self.begin()
        done = await self.agent.act(*WRITE, request_id="report-1")
        self.assertEqual(await self.agent.result("report-1"), done)
        self.assertIsNone(await self.agent.result("report-2"))
        # Every letter that a request ID can have.
        done = await self.agent.act(*WRITE, request_id="Aa0._~:-")
        self.assertEqual(await self.agent.result("Aa0._~:-"), done)

    async def test_a_new_replay_domain(self):
        """Work from before it was done all the same."""
        await self.begin()
        done = await self.agent.act(*WRITE, request_id="report-1")
        with self.enforcer.program.store.write() as db:
            db.execute("UPDATE reports SET replay_domain = 'an old one'")
        self.assertEqual(await self.agent.result("report-1"), done)
        again = await self.agent.act(*WRITE, request_id="report-2")
        with self.enforcer.program.store.write() as db:
            db.execute(
                "UPDATE reports SET request_id = 'report-1' WHERE decision_id = ?",
                (again.decision_id,),
            )
        found = await self.agent.result("report-1")
        self.assertEqual(found.decision_id, again.decision_id)

    async def test_nobody_sees_the_work_of_others(self):
        await self.begin()
        await self.agent.act(*WRITE, request_id="report-1")
        self.agent = self.join(identifier=OTHER)
        self.assertIsNone(await self.agent.result("report-1"))
        for kind in ("operator", "auditor", "sensor"):
            reply = await self.client(kind).get(f"{self.pep_url}/v1/requests/report-1")
            self.assertEqual(reply.status_code, 403)


class Terminal(Commands, unittest.TestCase):
    main = staticmethod(main)


class Commanding(AgentCase):
    async def begin(self):
        await super().begin()
        self.home = self.zone.issue("agent", "writer").certificate.parent
        write_private(self.home / "secret", SECRET)
        self.file = self.home / "report.json"
        self.file.write_text(json.dumps(TEXT))
        self.write = ("act", "PUT", REPORTS, self.file)

    async def command(self, name, *others):
        """Return the exit code and what the command printed."""
        words = (name, self.zone.directory, "--as", self.home, *others)
        code, printed = await asyncio.to_thread(Terminal().run_command, *words)
        self.assertNotIn("Traceback", printed)
        return code, printed

    async def assertSays(self, code, text, *words):
        found, printed = await self.command(*words)
        self.assertEqual(found, code, printed)
        self.assertRegex(printed, text)

    async def test_an_action_and_its_result(self):
        await self.begin()
        code, printed = await self.command(*self.write, "--request-id", "report-1")
        self.assertEqual((code, self.written()), (0, 1), printed)
        (record,) = await self.recorded(1)
        name = record["record_id"]
        said = f"report-1 was done, by the decision {name}\\.$"
        self.assertRegex(printed, said)
        await self.assertSays(0, said, "result", "report-1")
        await self.assertSays(1, "report-2 was not done", "result", "report-2")

    async def test_a_refusal(self):
        await self.begin()
        await self.do("POST", SOUL, self.soul("veto"), status=201)
        await self.assertSays(1, "the Oracle refuses: AUTHZ_SOUL_VETO", *self.write)
        await self.do("POST", SOUL, self.soul(), status=201)
        with patch.object(self.oracle.facts, "about", side_effect=OSError):
            text = "(?s)enforcement point refuses: ORACLE_UNAVAILABLE.*later"
            await self.assertSays(1, text, *self.write)
        self.oracle._turns = Turns(1, seconds=60)
        await self.command(*self.write)
        await self.assertSays(1, "Seconds to wait: [1-9]", *self.write)

    async def test_a_mistake(self):
        await self.begin()
        self.file.write_text('{"text": "Something else"}')
        await self.assertSays(1, "the rules do not declare", *self.write)
        self.file.write_text("[")
        await self.assertSays(1, "report.json", *self.write)
        for name in ("a/b", "", "..", "a" * 256):
            with self.subTest(name=name):
                await self.assertSays(1, "no request ID", "result", name)
        self.home = self.zone.issue("operator", "somebody").certificate.parent
        write_private(self.home / "secret", SECRET)
        await self.assertSays(1, "is no agent", "result", "a")
        (self.zone.directory / "declaration.json").unlink()
        await self.assertSays(1, "the zone has no declaration yet", "result", "a")


if __name__ == "__main__":
    unittest.main()
