"""The whole way of a contest, from the refusal of an agent to the answer."""

import asyncio
import io
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import AsyncMock, patch

from kinetic_trust_service.server import admin
from kinetic_trust_service.server.agent import Agent
from kinetic_trust_service.server.common.client import CallFailed, Refused, Reply
from kinetic_trust_service.server.common.files import write_private
from kinetic_trust_service.server.common.records import read_time
from kinetic_trust_service.server.oracle import app, contests
from kinetic_trust_service.server.oracle.contest_commands import print_contest

from .oracle import OTHER
from .test_admin import Commands
from .test_agent import WRITE, CommandingCase
from .test_enforcement_program import ActingCase
from .zone import AGENT, SECRET

BOARD = "Write to the board of the zone"
CONTESTS = "/v1/contests"
BREACHES = "/v1/breaches"


class Operator(Commands, unittest.TestCase):
    main = staticmethod(admin.main)


class ContestingCase(CommandingCase):
    declared = {"contests": {"answer_days": 14, "escalation": BOARD}}

    async def begin(self):
        await super().begin()
        self.desk = self.zone.issue("operator", "robin").certificate.parent
        write_private(self.desk / "secret", SECRET)

    async def operate(self, command, *others, check="do", text=()):
        words = ("contest", command, self.zone.directory, "--as", self.desk, *others)
        return await asyncio.to_thread(getattr(Operator(), check), *text, *words)

    async def refuse(self):
        """Let the enforcement point refuse something. Return the decision's name."""
        with patch.object(self.oracle.facts, "about", side_effect=OSError):
            refused = await self.refused(*WRITE)
        self.assertEqual(refused.code, "ORACLE_UNAVAILABLE")
        return refused.decision_id

    async def enter_breach(self):
        body = {
            "agent_id": AGENT,
            "entry_class": "act-outside-decision",
            "breached_at": self.at(),
            "affected": ["zone:test"],
            "reason": "It wrote another report",
        }
        return (await self.do("POST", BREACHES, body, status=201))["breach_id"]

    async def contest(self, status=201, *, kind="agent", name=None, **about):
        reply = await self.ask(
            "POST", CONTESTS, {"reason": "I had asked", **about}, kind=kind, name=name
        )
        self.assertEqual(reply.status_code, status, reply.text)
        return reply.json()


class Knowing(ActingCase):
    """An agent has to know what it can contest."""

    async def test_every_refusal_has_the_name_of_its_record(self):
        await self.begin()
        proof = await self.issue()
        name = {"X-KTP-Request-ID": "request-1"}
        cases = (
            {"headers": name},
            {"path": "/nothing"},
            # These have another form.
            {"headers": {**name, "X-Trust-Proof": proof["jws"]}, "content": b"["},
            {"headers": {"X-Trust-Proof": proof["jws"]}},
        )
        for number, more in enumerate(cases, 1):
            if "content" in more:
                more["json"] = None
            reply = await self.act(proof, **more)
            with self.subTest(more=more):
                self.assertGreaterEqual(reply.status_code, 400)
                newest = (await self.recorded(number))[-1]
                self.assertEqual(
                    reply.headers["x-ktp-decision-id"], newest["record_id"]
                )

    async def test_only_the_oracle_asks_about_a_decision(self):
        await self.begin()
        reply = await self.act(await self.issue())
        name = reply.json()["decision_id"]
        page = f"{self.pep_url}/v1/decisions/{name}"
        for kind in ("agent", "operator", "auditor"):
            reply = await self.client(kind).get(page)
            with self.subTest(kind=kind):
                self.assertEqual(reply.status_code, 403)
        ask = self.oracle.pep.ask
        reply = await ask("GET", f"/v1/decisions/{name}")
        self.assertEqual(reply.json(), {"decision_id": name, "agent_id": AGENT})
        self.assertEqual((await ask("GET", "/v1/decisions/none")).status, 404)


class Filing(ContestingCase):
    async def test_a_refusal(self):
        await self.begin()
        found = await self.contest(decision_id=await self.refuse())
        self.assertEqual(found["agent_id"], AGENT)
        self.assertEqual(found["escalation"], BOARD)
        self.assertEqual(
            read_time(found["due_at"]) - read_time(found["filed_at"]), 14 * 86_400_000
        )
        listed = await self.do("GET", CONTESTS)
        self.assertEqual(listed, {"contests": [found], "next": None})
        listed = await self.do("GET", f"{CONTESTS}?after=1")
        self.assertEqual(listed, {"contests": [], "next": None})
        for wrong in ("after=x", "before=1", "after=-1"):
            await self.do("GET", f"{CONTESTS}?{wrong}", status=400)

    async def test_something_that_was_done(self):
        await self.begin()
        done = await self.agent.act(*WRITE)
        await self.contest(decision_id=done.decision_id)

    async def test_the_decision_about_somebody_else(self):
        await self.begin()
        name = await self.refuse()
        self.client("agent", "stranger", identifier=OTHER)
        for wrong in (
            {"name": "stranger", "decision_id": name},
            {"decision_id": "authorization_decision-none"},
        ):
            found = await self.contest(404, **wrong)
            with self.subTest(wrong=wrong):
                self.assertEqual(found["error"]["message"], "There is no such decision")
        self.assertEqual((await self.do("GET", CONTESTS))["contests"], [])

    async def test_the_enforcement_point_is_away(self):
        """Nobody can tell then whose decision that was. A breach needs no one else."""
        await self.begin()
        name, breach = await self.refuse(), await self.enter_breach()
        await self.oracle.pep._client.close()
        with patch.object(app, "_LONGEST_LOOK", 0.01):
            found = await self.contest(503, decision_id=name)
            self.assertIn("enforcement point", found["error"]["message"])
            await self.contest(breach_id=breach)

    async def test_it_holds_up_nobody_else(self):
        """The enforcement point can be slow. The other agents need their proofs."""
        await self.begin()
        name, go, asked = await self.refuse(), asyncio.Event(), asyncio.Event()
        ask = self.oracle.pep.ask

        async def slow(method, path, *arguments, **more):
            if "/decisions/" in path:
                asked.set()
                await go.wait()
            return await ask(method, path, *arguments, **more)

        with patch.object(self.oracle.pep, "ask", slow):
            contesting = asyncio.create_task(self.contest(decision_id=name))
            await asked.wait()
            await self.agent.act(*WRITE)
            self.assertFalse(contesting.done())
            # It is in the way only of itself.
            await self.contest(429, decision_id=name)
            go.set()
            await contesting

    async def test_the_agent_hears_why_it_could_not_contest(self):
        """So it waits for longer than the Oracle does."""
        await self.begin()
        name = await self.refuse()
        client = self.agent._oracle

        async def silent(*_, seconds, **more):
            await asyncio.sleep(seconds)
            raise CallFailed("no answer in time")

        with (
            patch.object(self.oracle.pep, "ask", silent),
            patch.object(app, "_LONGEST_LOOK", 1),
            patch.object(client, "_seconds", 0.8),
            self.assertRaisesRegex(Refused, "enforcement point"),
        ):
            await self.agent.contest(name, "I had asked")

    async def test_an_agent_that_can_do_nothing(self):
        """KTP-HUMAN: the way to a review never depends on what is contested."""
        await self.begin()
        breach = await self.enter_breach()
        reply = await self.ask("POST", "/v1/trust-proofs", self.wish(), kind="agent")
        self.assertEqual(reply.status_code, 403)
        await self.do("DELETE", f"/v1/agents/{AGENT}", status=204)
        # Nothing works without the Flight Recorder, except this.
        self.oracle.program.checks.append(lambda: "something is wrong")
        await self.contest(breach_id=breach)

    async def test_who_can_do_what(self):
        await self.begin()
        breach = await self.enter_breach()
        for kind in ("operator", "auditor", "sensor"):
            with self.subTest(kind=kind):
                await self.contest(403, kind=kind, breach_id=breach)
        name = (await self.contest(breach_id=breach))["contest_id"]
        answer = {"contest_id": name, "upheld": False, "reason": "No"}
        for kind in ("agent", "auditor"):
            reply = await self.ask("POST", f"{CONTESTS}/answer", answer, kind=kind)
            self.assertEqual(reply.status_code, 403)
        for kind, status in (("agent", 403), ("auditor", 200)):
            reply = await self.ask("GET", CONTESTS, kind=kind)
            self.assertEqual(reply.status_code, status)
        self.client("agent", "stranger", identifier=OTHER)
        page = f"/v1/agents/{AGENT}/contests"
        for kind, who, status in (
            ("agent", None, 200),
            ("agent", "stranger", 404),
            ("auditor", None, 200),
            ("sensor", None, 403),
        ):
            reply = await self.ask("GET", page, kind=kind, name=who)
            with self.subTest(kind=kind, who=who):
                self.assertEqual(reply.status_code, status)
        await self.do("POST", f"{CONTESTS}/answer", answer)

    async def test_nobody_answers_with_a_wrong_clock(self):
        await self.begin()
        breach = await self.enter_breach()
        clock = self.oracle.program.clock
        with patch.object(clock, "latest", int(time.time()) + 1000):
            await self.contest(503, breach_id=breach)


class Commanded(ContestingCase):
    async def test_from_the_refusal_to_the_answer(self):
        await self.begin()
        with patch.object(self.oracle.facts, "about", side_effect=OSError):
            code, printed = await self.command(*self.write)
        self.assertEqual(code, 1)
        name = printed[printed.index("ktp-agent contest with ") :].split()[3]
        words = ("contest", name, "--reason", "The Oracle was only slow")
        await self.assertSays(
            0, rf"(?s)Filed:\ncontest-\S+ .*about {name},.* until 2.*{BOARD}", *words
        )
        await self.assertSays(1, "contested already", *words)
        # Nobody has entered a breach, but this agent has contested something.
        await self.assertSays(0, r"\AWhat this agent has contested:\n", "contests")
        printed = await self.operate("list")
        for text in (AGENT, name, "The Oracle was only slow", "until 2"):
            self.assertIn(text, printed)
        contest = printed.split()[0]
        wrong = ("answer", contest, "--reason", "x")
        await self.operate(*wrong, check="run_command")
        self.assertEqual(
            await self.operate("answer", contest, "--right", "--reason", "Ask again"),
            f"Answered {contest}. That alone corrects nothing.\n",
        )
        self.assertEqual(
            await self.operate("list"), "No contest waits for an answer.\n"
        )
        # The command asks for one part after the other.
        for _ in range(2):
            await self.contest(breach_id=await self.enter_breach())
        with patch.object(contests, "_PART", 1):
            printed = await self.operate("list")
        self.assertEqual(printed.count("no answer yet"), 2)
        self.assertNotIn("No contest", printed)
        self.assertIn(
            "the agent was right: Ask again", await self.operate("list", "--all")
        )
        await self.assertSays(0, "(?s)was right.*Ask again", "contests")

    async def test_a_breach(self):
        await self.begin()
        nothing = "Nobody has entered a breach of this agent"
        await self.assertSays(0, rf"\A{nothing}.*\n\Z", "contests")
        breach = await self.enter_breach()
        code, printed = await self.command("contests")
        self.assertEqual((code, printed.count("\n")), (0, 3))
        self.assertRegex(printed, r"\AWhat somebody has entered")
        await self.assertSays(
            0, f"(?s){breach}.*act-outside-decision.*another report", "contests"
        )
        await self.assertSays(
            0, f"about {breach}", "contest", breach, "--reason", "I had asked"
        )
        await self.assertSays(
            0, "(?s)entered.*has contested:.*I had asked.*no answer yet", "contests"
        )
        code, printed = await self.command("contests")
        self.assertNotIn(nothing, printed)
        contest = (await self.do("GET", CONTESTS))["contests"][0]["contest_id"]
        said = ("answer", contest, "--reason", "The log was wrong")
        await self.operate(
            *said, "--right", check="refused", text=("withdraw the breach first",)
        )
        await self.operate(*said, "--wrong")
        await self.assertSays(0, "was wrong: The log was wrong", "contests")

    async def test_what_the_agent_reads_without_a_date(self):
        """Not even a declaration from before there were contests hides one."""
        about = {"contest_id": "contest-1", "agent_id": AGENT, "breach_id": "breach-1"}
        about |= {"decision_id": None, "reason": "x", "filed_at": "now"}
        about |= dict.fromkeys(("answered_at", "due_at", "escalation"))
        for more, last in (
            ({}, "nobody has declared until when there has to be one"),
            ({"due_at": "then"}, "There has to be one until then"),
            ({"due_at": "then", "escalation": BOARD}, f"if there is none: {BOARD}"),
        ):
            with redirect_stdout(io.StringIO()) as printed:
                print_contest({**about, **more})
            with self.subTest(more=more):
                self.assertTrue(printed.getvalue().endswith(f"{last}\n"))

    async def test_a_breach_whose_reason_is_forgotten(self):
        await self.begin()
        breach = {"breach_id": "breach-1", "entry_class": "a-class", "reason": None}
        found = {"breaches": [{**breach, "breached_at": "then"}], "contests": []}
        with patch.object(Agent, "contests", AsyncMock(return_value=found)):
            code, printed = await self.command("contests")
        self.assertEqual(code, 0)
        self.assertTrue(printed.endswith("breach-1  a-class\n  then: forgotten\n"))

    async def test_an_agent_that_nobody_knows(self):
        await self.begin()
        reply = Reply(404, {}, b'{"error": {"code": "NOT_FOUND", "message": "x"}}')
        with patch.object(self.agent._oracle, "ask", AsyncMock(return_value=reply)):
            with self.assertRaisesRegex(Refused, "NOT_FOUND"):
                await self.agent.contests()

    async def test_a_name_that_is_none(self):
        await self.begin()
        for name, said in (
            *(("a b", "no name"), ("", "no name"), ("..", "no name")),
            *(("contest-1", "no such"), ("breach-1", "no such")),
        ):
            with self.subTest(name=name):
                await self.assertSays(1, said, "contest", name, "--reason", "x")
                # There was no decision, so there is nothing to contest.
                _, printed = await self.command("contest", name, "--reason", "x")
                self.assertNotIn("If that is wrong", printed)


if __name__ == "__main__":
    unittest.main()
