"""Work that goes on, while the programs of a zone run: each step is decided anew."""

import asyncio
import json
import sqlite3
import time
import unittest
from contextlib import closing
from unittest.mock import PropertyMock, patch

from kinetic_trust_service.server.common.client import Refused
from kinetic_trust_service.server.oracle.stops import STOP_HEADER

from .test_agent import AgentCase, CommandingCase
from .test_enforcement_program import REPORTS, ActingCase
from .zone import AGENT, parted_rules


def part(number, *, last=False, report="r-1"):
    return {"report": report, "part": number, "last": last, "text": "Some text."}


class InParts(AgentCase):
    declared = {"rules": parted_rules(parts={"longest_pause_seconds": 2})}

    async def add(self, number, **more):
        return await self.agent.act("PUT", REPORTS, part(number, **more))

    async def records(self, event):
        port = self.body["programs"]["recorder"]["port"]
        reply = await self.client("auditor").get(
            f"https://localhost:{port}/v1/flight-recorder/records",
            params={"record_type": "system_event", "limit": 100},
        )
        found = [entry["record"] for entry in reply.json()["records"]]
        return [each for each in found if each["content"]["event"] == event]

    async def dropped(self):
        """Wait for the record that says that a report was thrown away."""
        async with asyncio.timeout(60):
            while not (found := await self.records("report_dropped")):
                await asyncio.sleep(0.05)
        (record,) = found
        return record

    async def test_an_agent_writes_one(self):
        await self.begin()
        first = await self.add(1)
        self.assertEqual(first.report, "unfinished")
        # This answer gets lost, and the agent still learns that the part is there.
        with self.losing(True):
            second = await self.add(2)
        self.assertEqual(second.report, "unfinished")
        # Without its proof, it needs a new one, and goes on.
        self.agent._proofs.clear()
        third = await self.add(3, last=True)
        self.assertEqual(third.report, "finished")
        found = await self.agent.result(first.request_id)
        self.assertEqual(found.report, "finished")
        self.assertEqual(self.written(), 3)
        records = await self.recorded(3)
        self.assertEqual(
            [record["content"]["part"]["number"] for record in records], [1, 2, 3]
        )
        await self.until(lambda: len(self.told) == 1)

    @property
    def told(self):
        """Return the acts that the Oracle knows."""
        with self.oracle.program.store.read() as db:
            return db.execute("SELECT decision_id FROM acts").fetchall()

    async def test_the_oracle_goes_away_in_the_middle(self):
        """What was permitted before does not carry on, and nothing stays half done."""
        await self.begin()
        proof = await self.issue()
        reply = await self.act(proof, json=part(1))
        self.assertEqual(reply.status_code, 200, reply.text)
        stop, task = self.stopping
        stop.set()
        await task
        # The proof has not ended yet.
        reply = await self.act(proof, "request-2", json=part(2, last=True))
        self.assertEqual(reply.status_code, 503, reply.text)
        record = await self.dropped()
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(record["content"]["why"], "no_part_came")
        self.assertEqual(self.written(), 0)

    async def test_the_operator_changes_the_agent_in_the_middle(self):
        await self.begin()
        await self.add(1)
        await self.do("DELETE", f"/v1/agents/{AGENT}", status=204)
        record = await self.dropped()
        self.assertEqual(record["content"]["why"], "agent_stopped")
        self.assertEqual(self.written(), 0)

    async def test_nothing_is_lost_before_a_restore_is_confirmed(self):
        await self.begin()
        await self.add(1)
        drafts, restored = self.enforcer.drafts, self.enforcer.program.restored
        with patch.object(
            type(restored), "is_open", new_callable=PropertyMock, return_value=True
        ):
            await asyncio.sleep(2)
            await asyncio.to_thread(drafts.tidy)
            self.assertEqual(self.written(), 1)
        await asyncio.to_thread(drafts.tidy)
        self.assertEqual(self.written(), 0)

    async def test_changed_tables_end_nothing(self):
        """The stop is confirmed, and what the agent had sent is thrown away later."""
        await self.begin()
        await self.add(1)
        change = "ALTER TABLE drafts RENAME COLUMN {} TO {}"
        self.change_form(change.format("ends_at", "other"))
        reply = await self.ask("DELETE", f"/v1/agents/{AGENT}")
        self.assertEqual(reply.headers[STOP_HEADER], "complete")
        await asyncio.to_thread(self.enforcer.drafts.tidy)
        with self.assertRaisesRegex(Refused, "UNAVAILABLE"):
            await self.add(2)
        self.change_form(change.format("other", "ends_at"))
        record = await self.dropped()
        self.assertEqual(record["content"]["why"], "agent_stopped")
        self.assertEqual(self.written(), 0)

    def change_form(self, statement):
        with closing(sqlite3.connect(self.others["pep"] / "state.db")) as db, db:
            db.execute(statement)


class Queued(ActingCase):
    async def test_a_proof_that_ends_while_the_request_waits(self):
        """That it was good when the request came says nothing."""
        await self.begin()
        proof = await self.issue()
        ends = time.monotonic() + proof["valid_for_seconds"]
        async with self.enforcer.gate._turns.take("somebody else"):
            waiting = asyncio.create_task(self.act(proof))
            await asyncio.sleep(ends - time.monotonic() + 1)
            self.assertFalse(waiting.done())
            await self.report()
        reply = await waiting
        self.assertEqual(reply.status_code, 401, reply.text)
        self.assertEqual(reply.json()["error"], "INVALID_TRUST_PROOF")
        self.assertEqual(self.written(), 0)
        (record,) = await self.recorded(1)
        self.assertEqual(record["reason"], "RB_PROOF")
        # It was the time, and nothing else.
        reply = await self.act(await self.issue(), "request-2")
        self.assertEqual(reply.status_code, 200, reply.text)


class Commanding(CommandingCase):
    declared = {"rules": parted_rules()}

    async def test_the_command_says_if_it_is_finished(self):
        await self.begin()
        for number, last, said in ((1, False, "next part"), (2, True, "is finished")):
            self.file.write_text(json.dumps(part(number, last=last)))
            name = f"request-{number}"
            await self.assertSays(0, said, *self.write, "--request-id", name)
        await self.assertSays(0, "is finished", "result", "request-1")


if __name__ == "__main__":
    unittest.main()
