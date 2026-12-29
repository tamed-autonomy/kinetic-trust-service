"""The operator's commands for what the Oracle knows, and those of an assessor."""

import asyncio
import json
import re
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from kinetic_trust_service.server.common.files import write_private

from .oracle import registration
from .test_admin import Commands
from .test_oracle import OracleCase
from .zone import (
    AGENT,
    PASSPHRASE,
    RANGE,
    REPORT,
    SECRET,
    ranged_rules,
    zone_rules,
)

FRAMEWORK = "example-registry"


class AskingTheOracle(Commands, OracleCase):
    async def asyncSetUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.desk = Path(directory.name)
        self.prepare()
        await self.begin()
        self.robin = self.zone.issue("operator", "robin").certificate.parent
        write_private(self.robin / "secret", SECRET)

    def prepare(self):
        """Do what has to be done before the Oracle starts."""

    async def command(self, check, subject, command, *others, text=()):
        words = (subject, command, self.zone.directory, "--as", self.robin, *others)
        return await asyncio.to_thread(check, *text, *words)

    def write(self, name, body):
        path = self.desk / name
        path.write_text(json.dumps(body))
        return path

    async def register(self):
        file = self.write("agent.json", registration())
        return await self.command(self.do, "agent", "register", file)

    @staticmethod
    def day(days):
        return (datetime.now(UTC) + timedelta(days=days)).date().isoformat()


class TellingAboutAgents(AskingTheOracle):
    async def test_from_a_draft_to_the_removal(self):
        draft = json.loads(self.do("agent", "draft", AGENT))
        self.assertEqual(set(draft), set(registration()))
        self.assertEqual(draft["agent_id"], AGENT)
        self.assertEqual(draft["lineage"], {"type": "guarantor", "generation": 7})
        file = self.write("draft.json", draft)
        await self.command(
            self.refused, "agent", "register", file, text=("lineage_id",)
        )
        printed = await self.command(self.do, "agent", "list")
        self.assertEqual(printed, "There is no agent.\n")
        printed = await self.register()
        self.assertRegex(printed, rf"{AGENT} .* standing of \d+")
        printed = await self.command(self.do, "agent", "list")
        self.assertIn(AGENT, printed)
        self.assertIn("team-reports", printed)
        change = self.write("change.json", {"transaction_count": 20002})
        await self.command(self.do, "agent", "change", AGENT, change)
        found = json.loads(await self.command(self.do, "agent", "show", AGENT))
        self.assertEqual(found["transaction_count"], 20002)
        await self.command(self.do, "agent", "remove", AGENT)
        await self.command(
            self.refused, "agent", "show", AGENT, text=("no such agent",)
        )

    def test_a_draft_needs_a_whole_name(self):
        self.refused("agent", "agent", "draft", "agent:nobody")

    async def test_a_file_that_is_no_json_is_one_plain_line(self):
        file = self.desk / "agent.json"
        file.write_text("agent_id: x")
        await self.command(
            self.refused, "agent", "register", file, text=("agent.json",)
        )


class TellingWhatOthersSay(AskingTheOracle):
    async def test_an_answer_and_a_veto(self):
        printed = await self.command(self.do, "soul", "list")
        self.assertIn(f"{FRAMEWORK} has not answered about {REPORT}", printed)
        words = ("soul", "answer", FRAMEWORK, REPORT)
        when = ("--until", self.day(5), "--reason", "Asked on the phone")
        await self.command(self.do, *words, "clear", *when)
        printed = await self.command(self.do, "soul", "list")
        self.assertNotIn("has not answered", printed)
        for text in (FRAMEWORK, REPORT, "clear", "Asked on the phone"):
            self.assertIn(text, printed)
        # The last day is a whole one.
        self.assertIn(f"{self.day(5)}T23:59:59.999Z", printed)
        await self.command(
            self.refused, *words, "veto", *when, text=("authority is missing",)
        )
        await self.command(
            self.do, *words, "veto", *when,
            "--type", "ocap", "--authority", "https://example.com/ocap",
        )  # fmt: skip
        (answer,) = self.oracle.knowledge.soul.listed()
        self.assertEqual(answer["state"], "veto")
        self.assertEqual(answer["constraint"]["constraint_type"], "ocap")

    async def test_enter_and_withdraw_a_breach(self):
        await self.register()
        printed = await self.command(self.do, "breach", "list")
        self.assertEqual(printed, "There is no open breach.\n")
        printed = await self.command(
            self.do, "breach", "enter", AGENT, "misattestation",
            "--at", f"{self.day(-1)}T08:00:00Z",
            "--affected", "zone:test", "--affected", "customer 12",
            "--reason", "It said that it had asked",
        )  # fmt: skip
        (breach,) = self.oracle.knowledge.breaches.listed()
        self.assertEqual(breach["affected"], ["zone:test", "customer 12"])
        self.assertEqual(breach["breached_at"], f"{self.day(-1)}T08:00:00.000Z")
        self.assertIn(breach["breach_id"], printed)
        self.assertIn("the whole zone", printed)
        printed = await self.command(self.do, "breach", "list")
        self.assertIn(breach["breach_id"], printed)
        file = self.write(
            "other.json",
            registration(agent_id="agent:guarantor:7gen:optimized:e5f6a7b8"),
        )
        printed = await self.command(self.do, "agent", "register", file)
        self.assertIn("no standing, because a breach", printed)
        await self.command(
            self.do, "breach", "withdraw", breach["breach_id"], "--reason", "Wrong log"
        )
        self.assertEqual(self.oracle.knowledge.breaches.listed(), [])

    async def test_list_the_sensors(self):
        printed = await self.command(self.do, "sensor", "list")
        self.assertRegex(printed, r"anomaly .*monitor .*silent")


class WithAnAssessor(AskingTheOracle):
    rules = staticmethod(zone_rules)

    def prepare(self):
        """The assessor makes a key, and the operator adds it to the declaration."""
        self.key = self.desk / "assessor.key"
        printed = self.do("assessment", "key", self.key, "--assessor", "assessor-1")
        self.assertNotIn(PASSPHRASE, printed)
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)
        self.added = json.loads(printed[printed.index("{") : printed.rindex("}") + 1])
        rules = self.rules()
        rules["assessors"] = self.added
        self.body = self.zone.declare(rules=rules)

    async def order(self):
        await self.register()
        await self.command(
            self.do, "assessment", "order", AGENT, REPORT,
            "--assessor", "assessor-1", "--out", self.desk / "order.json",
        )  # fmt: skip


class TestingARange(WithAnAssessor):
    rules = staticmethod(ranged_rules)

    async def test_the_assessor_sees_the_whole_range(self):
        await self.order()
        await asyncio.sleep(1)
        evidence = self.write("log.json", {})
        when = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        printed = await asyncio.to_thread(
            self.do, "assessment", "sign", self.desk / "order.json",
            "--key", self.key, "--out", self.desk / "signed.json",
            "--check", "rollback", when, evidence,
            "--check", "permissions", when, evidence,
        )  # fmt: skip
        (text,) = re.findall(r"any parameters inside of: (.*)", printed)
        self.assertEqual(json.loads(text), RANGE)
        self.assertNotIn(" parameters: ", printed)
        self.assertIn(r'"\u00e9"', text)  # and no letter that only looks like it


class TestingAnAgent(WithAnAssessor):
    async def test_from_the_order_to_the_suspension(self):
        await self.order()
        evidence = self.desk / "log.txt"
        evidence.write_text("It went well")
        when = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.999Z")
        # The order can be from the same second.
        await asyncio.sleep(1)
        words = (
            "assessment", "sign", self.desk / "order.json", "--key", self.key,
            "--check", "rollback", when, evidence,
        )  # fmt: skip
        out = ("--out", self.desk / "signed.json")
        await asyncio.to_thread(self.refused, "permissions is missing", *words, *out)
        self.assertFalse((self.desk / "signed.json").exists())
        await asyncio.to_thread(
            self.refused,
            "rollback: ",
            *words[:-3], "rollback", "yesterday", evidence, *out,
        )  # fmt: skip
        await asyncio.to_thread(
            self.refused,
            "rollback is there twice",
            *words, "--check", "rollback", when, evidence, *out,
        )  # fmt: skip
        words += ("--check", "permissions", when, evidence, *out)
        printed = await asyncio.to_thread(self.do, *words)
        for text in (
            AGENT,
            REPORT,
            registration()["software"]["model_digest"],
            "request: PUT /reports/2026",
            'parameters: {"text": "All programs are running."}',
        ):
            self.assertIn(text, printed)
        await self.command(self.do, "assessment", "enter", self.desk / "signed.json")
        printed = await self.command(self.do, "assessment", "list")
        self.assertRegex(printed, rf"{AGENT} {REPORT} .*counts until")
        words = ("assessment", "suspend", AGENT, REPORT, "--reason", "It failed")
        await self.command(self.do, *words)
        printed = await self.command(self.do, "assessment", "list")
        self.assertEqual(printed, "There is no test and no order.\n")
        await self.command(self.refused, *words, text=("no such assessment",))

    def test_an_assessor_key_is_for_a_limited_time(self):
        ((name, entry),) = self.added.items()
        self.assertRegex(name, r"\Aassessor-1-[0-9a-f]{16}\Z")
        self.assertEqual(entry["assessor"], "assessor-1")
        self.assertEqual(entry["not_after"][:10], self.day(365))
        self.assertEqual(entry["not_before"][:10], self.day(0))

    def test_only_an_order_is_signed(self):
        file = self.write("order.json", {"required_checks": []})
        words = ("assessment", "sign", file, "--key", self.key)
        now = f"{self.day(0)}T00:00:00Z"
        self.refused(
            "no order", *words,
            "--check", "rollback", now, file, "--out", self.desk / "x",
        )  # fmt: skip


if __name__ == "__main__":
    unittest.main()
