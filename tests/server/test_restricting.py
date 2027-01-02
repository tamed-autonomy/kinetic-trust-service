"""The whole way of a restriction, from the operator's command to a refused agent."""

import asyncio
import unittest

from kinetic_trust_library.v3.canonical_json import canonical_json

from kinetic_trust_service.server import admin
from kinetic_trust_service.server.common.files import write_private

from .enforcing import TEXT
from .oracle import OTHER
from .test_admin import Commands
from .test_agent import WRITE, AgentCase
from .test_oracle import RESTRICTIONS
from .test_oracle_issuing import STOP
from .zone import AGENT, REPORT, SECRET

SIZE = len(canonical_json(TEXT))


class Operator(Commands, unittest.TestCase):
    main = staticmethod(admin.main)


class RestrictingCase(AgentCase):
    async def begin(self):
        await super().begin()
        self.desk = self.zone.issue("operator", "robin").certificate.parent
        write_private(self.desk / "secret", SECRET)

    async def operate(self, command, *others, check="do", text=()):
        words = "restriction", command, self.zone.directory, "--as", self.desk
        return await asyncio.to_thread(
            getattr(Operator(), check), *text, *words, *others
        )

    async def restrict(self, *others, reason="The store is being moved", **more):
        return await self.operate("set", *others, "--reason", reason, **more)


class Restricting(RestrictingCase):
    async def test_from_the_stop_to_the_end_of_it(self):
        await self.begin()
        await self.agent.act(*WRITE)
        printed = await self.restrict("--stop")
        self.assertIn("1  every agent, every action\n  stopped since ", printed)
        refused = await self.refused(*WRITE)
        self.assertEqual(refused.code, "POLICY_VIOLATION")
        self.assertIn("operator has stopped", str(refused))
        printed = await self.operate("list")
        self.assertIn("1  every agent, every action\n  stopped since ", printed)
        self.assertIn(": The store is being moved\n", printed)
        printed = await self.operate("lift", "1", "--reason", "It has been moved")
        self.assertIn("Lifted.", printed)
        self.assertIn("1  every agent, every action\n  stopped since ", printed)
        self.assertIn("There is no restriction.", await self.operate("list"))
        await self.agent.act(*WRITE)
        self.assertEqual(self.written(), 2)
        await self.operate(
            "lift",
            "1",
            "--reason",
            "Again",
            check="refused",
            text=("no such restriction",),
        )

    async def test_sizes_and_levels(self):
        await self.begin()
        about = "--agent", AGENT, "--operation", REPORT
        sizes = "--limit", "effectBytes", SIZE - 1, "--limit", "fanoutTargets", 1
        printed = await self.restrict(*about, *sizes)
        said = f"effectBytes up to {SIZE - 1}, fanoutTargets up to 1"
        self.assertIn(f"1  {AGENT}, {REPORT}\n  since ", printed)
        self.assertIn(f"Z, {said}: The store", printed)
        refused = await self.refused(*WRITE)
        self.assertEqual(refused.code, "POLICY_VIOLATION")
        printed = await self.restrict("--supervision", "assisted", *sizes)
        self.assertIn(f"Z, at least assisted, {said}: The store", printed)
        # Nobody in this zone can agree to anything.
        refused = await self.refused(*WRITE)
        self.assertEqual(refused.code, "POLICY_VIOLATION")
        reasons = [record["reason"] for record in await self.recorded(2)]
        self.assertEqual(
            reasons, ["CONSTRAINTS_EXCEEDED", "SUPERVISION_POLICY_REQUIRED"]
        )

    async def test_what_the_command_does_not_take(self):
        await self.begin()
        for words, text in (
            (("--stop", "--supervision", "assisted"), "not allowed with"),
            (("--supervision", "stable"), "invalid choice"),
        ):
            with self.subTest(words):
                code, printed = await self.restrict(*words, check="run_command")
                self.assertEqual(code, 2)
                self.assertIn(text, printed)
        for words, text in (
            ((), "restricts nothing"),
            (("--limit", "bytes", 1), "bytes"),
            (("--limit", "effectBytes", "x"), "whole number"),
            (("--limit", "effectBytes", 2**40), "effectBytes"),
            (("--limit", "effectBytes", 1, "--limit", "effectBytes", 2), "twice"),
            (("--stop", "--limit", "effectBytes", 1), "has none"),
            (("--stop", "--agent", OTHER), "agent"),
            (("--stop", "--operation", "nothing"), "no such action"),
        ):
            with self.subTest(words):
                await self.restrict(*words, check="refused", text=(text,))
        self.assertEqual(self.oracle.knowledge.restrictions.listed(), [])


class Telling(RestrictingCase):
    """An action that is under way when somebody restricts it is decided again."""

    async def test_the_enforcement_point_hears_of_it(self):
        await self.begin()
        for agent in (None, AGENT):
            before = self.enforcer.gate._stops_for(AGENT)
            body = {
                "agent_id": agent,
                "operation": None,
                "supervision": "silent_veto",
                "limits": {},
                "reason": "The store is being moved",
            }
            reply = await self.ask("POST", RESTRICTIONS, body)
            with self.subTest(agent=agent):
                self.assertEqual(reply.status_code, 201, reply.text)
                self.assertEqual(reply.headers[STOP], "complete")
                self.assertNotEqual(self.enforcer.gate._stops_for(AGENT), before)
        listed = (await self.do("GET", RESTRICTIONS))["restrictions"]
        self.assertEqual([each["agent_id"] for each in listed], [None, AGENT])
        self.assertEqual(listed[-1], reply.json())


if __name__ == "__main__":
    unittest.main()
