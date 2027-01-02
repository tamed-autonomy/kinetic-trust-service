"""The agent's side: it gets a proof, sends a request, and learns what came of it."""

import asyncio
import hashlib
import json
import os
import signal
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_service.server import agent as agents
from kinetic_trust_service.server.agent import Agent, Refused, Unknown
from kinetic_trust_service.server.agent_command import main
from kinetic_trust_service.server.common.files import write_private
from kinetic_trust_service.server.common.client import CallFailed, Client, Reply
from kinetic_trust_service.server.common.turns import Turns
from kinetic_trust_service.server.enforcement import questions
from kinetic_trust_service.server.enforcement.target import digests_for
from kinetic_trust_service.server.common.declaration import (
    load_declaration,
    read_operator_key,
)

from .enforcing import TEXT
from .oracle import OTHER
from .test_admin import Commands
from .test_enforcement_program import ActingCase
from .test_oracle_issuing import SOUL
from .zone import AGENT, REPORT, SECRET, ranged_rules, zone_rules

SOURCES = Path(__file__).resolve().parents[2] / "src"
REPORTS = "/reports/2026"
WRITE = ("PUT", REPORTS, TEXT)
# Another action, which nobody has to know for most tests.
SECOND = "urn:ktp:operation:write-second"
WRITE_SECOND = ("PUT", "/reports/2027", {"text": "Something else"})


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

    def join(self, kind="agent", *, identity=None, **more):
        directory = self.zone.directory
        declaration = load_declaration(
            (directory / "declaration.json").read_bytes(),
            read_operator_key(directory)[0],
        )
        identity = identity or self.zone.issue(kind, "somebody", **more)
        agent = Agent(identity, declaration)
        agent.identity = identity
        self.addAsyncCleanup(agent.close)
        return agent

    async def refused(self, *request, **more):
        with self.assertRaises(Refused) as caught:
            await self.agent.act(*request, **more)
        return caught.exception

    def answering(self, change):
        """Let ``change`` return what the agent gets instead of an answer to a PUT."""
        ask = self.agent._enforcer.ask

        async def changed(method, path, *arguments, **more):
            reply = await ask(method, path, *arguments, **more)
            return change(reply) if method == "PUT" else reply

        return patch.object(self.agent._enforcer, "ask", changed)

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

    def rewrite(self, change, done):
        """Change a report as if it was always so. The enforcement point permits nothing
        any more if it finds one that is not what it wrote."""
        name = (done.decision_id,)
        with self.enforcer.program.store.write() as db:
            db.execute(f"UPDATE reports SET {change} WHERE decision_id = ?", name)
            (found,) = digests_for(db, *name)
            query = "UPDATE decisions SET report_digest = ? WHERE decision_id = ?"
            db.execute(query, (found, *name))
        self.enforcer.bypasses.look()
        self.assertIsNone(self.enforcer.bypasses.problem())


class Acting(AgentCase):
    async def test_an_action(self):
        await self.begin()
        done = await self.agent.act(*WRITE)
        self.assertEqual(self.written(), 1)
        self.assertEqual(done.outcome, "written")
        self.assertEqual(done.operation, REPORT)
        text = hashlib.sha256(b'{"text":"All programs are running."}').hexdigest()
        self.assertEqual(done.parameters_digest, f"sha256:{text}")
        (record,) = await self.recorded(1)
        self.assertEqual(record["record_id"], done.decision_id)
        self.assertEqual(record["content"]["request_id"], done.request_id)
        self.assertEqual(record["content"]["replay_domain"], done.replay_domain)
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
        # A slow computer must not change how old the proof is here.
        with patch.object(agents, "_steady", lambda: 0):
            await self.agent.act(*WRITE)
        for passed, proofs in ((5, 1), (6.5, 2), (11, 2), (100, 3)):
            with self.subTest(passed=passed):
                with patch.object(agents, "_steady", lambda p=passed: p):
                    await self.agent._get_proof(REPORT)
                self.assertEqual(self.seen.count("POST /v1/trust-proofs"), proofs)

    async def test_a_proof_ends_as_long_after_the_question(self):
        """An answer can be slow, and the proof is as old as the answer at least."""
        await self.begin()
        ask, now = self.agent._oracle.ask, [0]

        async def slow(*question, **more):
            reply = await ask(*question, **more)
            now[0] += 7
            return reply

        with patch.object(agents, "_steady", lambda: now[0]):
            with patch.object(self.agent._oracle, "ask", slow):
                for _ in range(2):
                    await self.agent._get_proof(REPORT)
        self.assertEqual(self.seen.count("POST /v1/trust-proofs"), 2)

    async def test_an_answer_without_a_proof(self):
        """Nothing was sent to the enforcement point then."""
        await self.begin()
        for body in (
            {},
            {"jws": "a.b.c"},
            {"valid_for_seconds": 8},
            {"jws": None, "valid_for_seconds": 8},
            {"jws": "a.b.c", "valid_for_seconds": "8"},
        ):

            async def ask(*question, _raw=json.dumps(body).encode(), **more):
                return Reply(201, {}, _raw)

            with self.subTest(body=body), patch.object(self.agent._oracle, "ask", ask):
                with self.assertRaisesRegex(CallFailed, "no proof") as caught:
                    await self.agent.act(*WRITE)
                self.assertNotIsInstance(caught.exception, Unknown)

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

        async def ask(method, path, wish, **more):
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


class SendingFreeText(AgentCase):
    """The rules declare a range, so each report can have its own text."""

    declared = {"rules": ranged_rules()}

    async def test_each_report_has_its_own_text(self):
        await self.begin()
        texts = ["The first report.", "Another one é"]
        for text in texts:
            await self.agent.act("PUT", REPORTS, {"text": text})
        with self.enforcer.program.store.read() as db:
            found = db.execute("SELECT parameters FROM reports ORDER BY number")
            self.assertEqual([json.loads(raw)["text"] for (raw,) in found], texts)
        # The range has one test, and one proof was enough.
        self.assertEqual(self.seen.count("POST /v1/trust-proofs"), 1)
        records = await self.recorded(2)
        self.assertEqual(
            [record["content"]["outcome"] for record in records], ["written"] * 2
        )

    async def test_a_used_name_with_another_text(self):
        """What was done under this name says nothing about this text."""
        await self.begin()
        await self.agent.act("PUT", REPORTS, {"text": "First."}, request_id="report-1")
        for lost in ((), (False,)):
            with self.subTest(lost=lost), self.losing(*lost):
                with self.assertRaisesRegex(ValueError, "report-1 is the name of"):
                    await self.agent.act(
                        "PUT", REPORTS, {"text": "Second."}, request_id="report-1"
                    )
        self.assertEqual(self.written(), 1)

    async def test_a_text_outside_of_the_range_is_not_even_sent(self):
        await self.begin()
        for text in ("", "a" * 61, "What?"):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "declare"):
                await self.agent.act("PUT", REPORTS, {"text": text})
        self.assertEqual(self.seen, [])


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

    def test_who_is_asked_under_no_name(self):
        """The agent, or whoever reads that, would send the action with it."""
        for name in ("request-1", "", "..", "a/b", "$(b)", "a\nb", 7):
            asked = {"request_id": name, "level": "assisted", "asked": ["a"]}
            asked["ends_at"] = "2027-01-15T08:05:00.000Z"
            body = {
                "error": "POLICY_VIOLATION",
                "message": "No",
                "details": {"remediation": "Ask", "supervision": asked},
            }
            with self.subTest(name=name):
                found = self.refused(body).supervision
                self.assertEqual(found, asked if name == "request-1" else None)

    def test_a_decision_under_no_name(self):
        """The command shows it, and somebody types it again."""
        body = {"error": {"code": "NOT_FOUND", "message": "x"}}
        self.assertIsNone(self.refused(body).decision_id)
        for name in ("decision-1", "", "a/b", "$(b)"):
            with self.subTest(name=name):
                found = self.refused(body, **{"x-ktp-decision-id": name}).decision_id
                self.assertEqual(found, name if name == "decision-1" else None)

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
        with patch.object(questions, "find_reports", side_effect=OSError):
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


class Repeating(AgentCase):
    """Whoever chose a name may have used it before, for example until a crash."""

    def setUp(self):
        super().setUp()
        rules = zone_rules()
        method, path, parameters = WRITE_SECOND
        rules["actions"][SECOND] = {
            **rules["actions"][REPORT],
            **{"method": method, "path": path, "parameters": parameters},
        }
        self.body = self.zone.declare(version=2, rules=rules)

    async def begin(self):
        await super().begin()
        self.done = await self.agent.act(*WRITE, request_id="report-1")

    async def test_the_same_again(self):
        """It is done already. To say no would mean that nothing was done."""
        await self.begin()
        again = await self.agent.act(*WRITE, request_id="report-1")
        self.assertEqual((again, self.written()), (self.done, 1))

    async def test_the_same_again_although_it_is_forbidden_now(self):
        await self.begin()
        await self.do("POST", SOUL, self.soul("veto"), status=201)
        for _ in range(2):
            # The enforcement point refuses first, and the Oracle after that.
            again = await self.agent.act(*WRITE, request_id="report-1")
            self.assertEqual((again, self.written()), (self.done, 1))
        refused = await self.refused(*WRITE, request_id="report-2")
        self.assertEqual(refused.code, "AUTHZ_SOUL_VETO")

    async def test_the_same_again_while_the_oracle_is_away(self):
        """No proof is needed to learn that it was done before."""
        await self.begin()
        stop, task = self.stopping
        stop.set()
        await task
        self.agent._proofs.clear()
        again = await self.agent.act(*WRITE, request_id="report-1")
        self.assertEqual((again, self.written()), (self.done, 1))
        with self.assertRaises(CallFailed) as caught:
            await self.agent.act(*WRITE, request_id="report-2")
        self.assertNotIsInstance(caught.exception, Unknown)

    async def test_nobody_says_whether_it_was_done_before(self):
        await self.begin()
        await self.do("POST", SOUL, self.soul("veto"), status=201)
        with patch.object(self.agent, "result", side_effect=CallFailed("no answer")):
            with self.assertRaises(Unknown):
                await self.agent.act(*WRITE, request_id="report-1")
            # Nobody can have used a name that was made just now.
            await self.refused(*WRITE)

    async def test_the_name_of_something_else(self):
        """What was done under this name says nothing about this request."""
        await self.begin()
        await self.answer(SECOND)
        await self.assess(SECOND)
        for lost in ((), (False,), (False, None, False)):
            with self.subTest(lost=lost), self.losing(*lost):
                with self.assertRaisesRegex(ValueError, "report-1 is the name of"):
                    await self.agent.act(*WRITE_SECOND, request_id="report-1")
        self.assertEqual(self.written(), 1)

    async def test_the_same_action_with_other_content(self):
        await self.begin()
        self.rewrite("parameters = '{}'", self.done)
        with self.losing(False):
            with self.assertRaisesRegex(ValueError, "report-1 is the name of"):
                await self.agent.act(*WRITE, request_id="report-1")

    async def test_the_name_in_an_old_replay_domain(self):
        """The operator started again with all names, so this is a new request."""
        await self.begin()
        self.rewrite("replay_domain = 'an old one'", self.done)
        with self.enforcer.program.store.write() as db:
            db.execute("UPDATE reservations SET domain = 'an old one'")
        with self.losing(False):
            done = await self.agent.act(*WRITE, request_id="report-1")
        self.assertNotEqual(done.decision_id, self.done.decision_id)
        self.assertEqual(self.written(), 2)


class Losing(AgentCase):
    """An answer can get lost. The agent has to learn whether the work was done."""

    async def test_an_answer_that_says_nothing(self):
        """The work can be done all the same."""
        await self.begin()

        def other(**changes):
            return lambda reply: Reply(
                200, {}, json.dumps({**reply.json(), **changes}).encode()
            )

        failed = {"error": {"code": "INTERNAL_ERROR", "message": "It failed"}}
        for number, change in enumerate(
            (
                lambda reply: Reply(200, {}, b"<html>"),
                lambda reply: Reply(200, {}, b'{"request_id": "x"}'),
                lambda reply: Reply(502, {}, b""),
                lambda reply: Reply(403, {}, b"{}"),
                lambda reply: Reply(500, {}, json.dumps(failed).encode()),
                other(request_id="other"),
                other(operation="other"),
                other(parameters_digest="other"),
                other(replay_domain="other"),
                other(outcome="other"),
                other(more="other"),
            ),
            start=1,
        ):
            with self.subTest(number=number), self.answering(change):
                done = await self.agent.act(*WRITE)
                self.assertEqual((done.outcome, self.written()), ("written", number))
                self.assertEqual(await self.agent.result(done.request_id), done)

    async def test_an_answer_that_says_nothing_and_no_other(self):
        await self.begin()
        with (
            self.answering(lambda reply: Reply(502, {}, b"")),
            patch.object(self.agent, "result", side_effect=CallFailed("no answer")),
            self.assertRaises(Unknown),
        ):
            await self.agent.act(*WRITE)

    async def test_a_result_that_says_nothing(self):
        await self.begin()
        good = {
            **{"request_id": "report-1", "decision_id": "dr-1", "outcome": "written"},
            **{"operation": REPORT, "parameters_digest": "a", "replay_domain": "b"},
        }
        for raw in (
            *(b"<html>", b"{}", b'{"request_id": "report-1"}'),
            json.dumps({**good, "decision_id": 1}).encode(),
            json.dumps({**good, "operation": None}).encode(),
            json.dumps({**good, "earlier_request_id": ["report-1"]}).encode(),
            json.dumps({**good, "report": "nearly"}).encode(),
        ):

            async def ask(*question, _raw=raw):
                return Reply(200, {}, _raw)

            with self.subTest(raw=raw):
                with patch.object(self.agent._enforcer, "ask", ask):
                    with self.assertRaises(CallFailed):
                        await self.agent.result("report-1")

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
        self.rewrite("replay_domain = 'an old one'", done)
        old = replace(done, replay_domain="an old one")
        self.assertEqual(await self.agent.result("report-1"), old)
        again = await self.agent.act(*WRITE, request_id="report-2")
        self.rewrite("request_id = 'report-1'", again)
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


class CommandingCase(AgentCase):
    """An agent that uses the command."""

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


class Commanding(CommandingCase):
    async def test_an_action_and_its_result(self):
        await self.begin()
        code, printed = await self.command(*self.write, "--request-id", "report-1")
        self.assertEqual((code, self.written()), (0, 1), printed)
        (record,) = await self.recorded(1)
        name = record["record_id"]
        said = f"report-1 was done, by the decision {name}: {REPORT}\n$"
        self.assertRegex(printed, said)
        await self.assertSays(0, said, "result", "report-1")
        await self.assertSays(1, "report-2 was not done", "result", "report-2")

    async def test_nobody_knows(self):
        """A script has to see that this is not the same as a no."""
        await self.begin()
        with patch.object(Agent, "act", side_effect=Unknown("report-1", "no answer")):
            await self.assertSays(3, "not known whether report-1 was", *self.write)
        with patch.object(questions, "find_reports", side_effect=OSError):
            await self.assertSays(3, "INTERNAL_ERROR", "result", "report-1")
        with patch.object(Agent, "result", side_effect=CallFailed("no answer")):
            await self.assertSays(3, "no answer", "result", "report-1")
        # This one was not even asked for.
        with patch.object(Agent, "act", side_effect=CallFailed("no answer")):
            await self.assertSays(1, "no answer", *self.write)

    async def test_the_name_is_known_before_anything_is_sent(self):
        """Whoever stops the command has to be able to ask for the result."""
        await self.begin()
        decide, arrived = self.enforcer.gate._decide, asyncio.Event()

        async def slow(case):
            decision = await decide(case)
            arrived.set()
            await asyncio.sleep(3)
            return decision

        words = ("act", self.zone.directory, "--as", self.home, *self.write[1:])
        with patch.object(self.enforcer.gate, "_decide", slow):
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                *("-m", "kinetic_trust_service.server.agent_command"),
                *map(str, words),
                env={**os.environ, "PYTHONPATH": str(SOURCES)},
                # These tests can run in the background, where a shell ignores it.
                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            ended = asyncio.create_task(process.communicate())
            sent = asyncio.create_task(arrived.wait())
            await asyncio.wait({ended, sent}, return_when=asyncio.FIRST_COMPLETED)
            sent.cancel()
            if process.returncode is None:
                process.send_signal(signal.SIGINT)
            printed, said = await ended
        self.assertEqual((process.returncode, printed), (3, b""), said)
        self.assertNotIn(b"Traceback", said)
        name = said.decode().split()[3]
        self.assertRegex(said.decode(), "^The request is request-[0-9a-f-]{36}\n")
        self.assertEqual((await self.agent.result(name)).outcome, "written")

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
