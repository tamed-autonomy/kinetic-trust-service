"""The Flight Recorder as a program: who may store, search and check records."""

import asyncio
import time
from unittest.mock import patch

from kinetic_trust_service.server.common.records import (
    new_record,
    read_time,
    write_time,
)
from kinetic_trust_service.server.recorder.app import Recorder
from kinetic_trust_service.server.recorder.chain import CHAIN_TABLES

from .test_program import MODULE, ProgramCase
from .test_records import decision
from .test_web import client_for

RECORDS = "/v1/flight-recorder/records"
VERIFY = "/v1/flight-recorder/verify"


class RecorderCase(ProgramCase):
    def setUp(self):
        super().setUp()
        self.home = self.zone.program("recorder", upgrades=(CHAIN_TABLES,))
        self.clients = {}
        self.last = {}

    async def begin(self):
        self.recorder = Recorder(self.home, self.zone.directory, ask=self.fail)
        # Only the records of the test get numbers here.
        self.recorder._announced = True
        self.addCleanup(self.recorder.program.close)
        self.stopping = await self.start(self.recorder.program, self.recorder.routes)

    async def end(self):
        stop, task = self.stopping
        stop.set()
        await task
        self.recorder.program.close()
        for client in self.clients.values():
            await client.aclose()
        self.clients = {}

    def client(self, kind):
        """Return a caller that says which declaration it follows."""
        if kind not in self.clients:
            client = client_for(self.zone.issue(kind, f"{kind}-1"))
            client.headers["X-KTP-Declaration"] = self.recorder.program.declaration.tag
            self.addAsyncCleanup(client.aclose)
            self.clients[kind] = client
        return self.clients[kind]

    async def post(self, record=None, kind="pep", **headers):
        if kind in self.last:
            headers.setdefault("X-KTP-Last-Receipt", self.last[kind])
        reply = await self.client(kind).post(
            self.url + RECORDS,
            json=new_record("system_event", at=self.at(), content={})
            if record is None
            else record,
            headers=headers,
        )
        if reply.status_code == 202:
            found = reply.json()
            self.last[kind] = f"{found['chain_position']} {found['record_hash']}"
        return reply

    @staticmethod
    def at():
        return int(time.time() * 1000)

    async def find(self, kind="auditor", **query):
        return await self.client(kind).get(self.url + RECORDS, params=query)

    async def check(self, first, last, kind="auditor"):
        return await self.client(kind).post(
            self.url + VERIFY, json={"start_record_id": first, "end_record_id": last}
        )

    def assertRefused(self, reply, status, code):
        self.assertEqual(
            (reply.status_code, reply.json()["error"]["code"]), (status, code)
        )


class Storing(RecorderCase):
    async def test_a_record_gets_a_receipt(self):
        await self.begin()
        record = decision(timestamp=write_time(self.at()))
        reply = await self.post(record)
        self.assertEqual(reply.status_code, 202)
        found = reply.json()
        self.assertRegex(found.pop("record_hash"), r"\Asha256:[0-9a-f]{64}\Z")
        self.assertEqual(
            found,
            {
                "record_id": record["record_id"],
                "chain_position": 1,
                "anchor_pending": True,
            },
        )
        self.assertEqual((await self.post(kind="oracle")).json()["chain_position"], 2)
        (stored, _) = (await self.find()).json()["records"]
        self.assertEqual(stored["record"], record)
        self.assertEqual(stored["sender"], "pep:zone:test:pep-1")
        self.assertLess(abs(read_time(stored["received_at"]) - self.at()), 60_000)

    async def test_the_recorders_own_start_comes_first(self):
        """So the chain shows which records belong to which start."""
        await self.begin()
        self.recorder.program.jobs.remove(self.recorder._announce)
        self.recorder._announced = False
        self.assertRefused(await self.post(), 503, "UNAVAILABLE")
        self.recorder._announce()
        self.assertEqual((await self.post()).json()["chain_position"], 2)
        (first, _) = (await self.find()).json()["records"]
        self.assertEqual(first["record"]["content"]["event"], "program_started")

    async def test_only_the_two_deciding_programs_send_records(self):
        await self.begin()
        for kind in ("agent", "sensor", "auditor", "operator", "recorder"):
            with self.subTest(kind=kind):
                self.assertRefused(
                    await self.post(kind=kind), 403, "CALLER_NOT_PERMITTED"
                )

    async def test_a_record_in_another_form_is_refused(self):
        await self.begin()
        for record in (
            {},
            decision(content=None),
            decision(content={"large": 2**53}),
            {**decision(), "more": 1},
        ):
            with self.subTest(record=record):
                self.assertRefused(await self.post(record), 400, "BAD_REQUEST")

    async def test_a_large_decision_fits(self):
        await self.begin()
        reply = await self.post(decision(carrier="x" * 524_288))
        self.assertEqual(reply.status_code, 202)

    async def test_the_same_record_again_gives_the_same_receipt(self):
        await self.begin()
        record = decision()
        first = await self.post(record)
        del self.last["pep"]
        again = await self.post(record)
        self.assertEqual((again.status_code, again.json()), (202, first.json()))
        self.assertRefused(
            await self.post({**record, "reason": "OTHER"}), 409, "RECORD_CONFLICT"
        )

    async def test_both_sides_notice_what_the_other_one_lost(self):
        await self.begin()
        await self.post()
        self.assertRefused(
            await self.post(**{"X-KTP-Last-Receipt": f"7 sha256:{'0' * 64}"}),
            409,
            "RECORDER_IS_BEHIND",
        )
        self.assertEqual((await self.get("/v1/health", "agent")).status_code, 503)
        await self.end()
        await self.begin()
        del self.last["pep"]
        self.assertRefused(await self.post(), 409, "SENDER_IS_BEHIND")
        self.assertEqual((await self.get("/v1/health", "agent")).status_code, 200)

    async def test_a_receipt_in_another_form_is_refused(self):
        await self.begin()
        right = "1 sha256:" + "0" * 64
        for text in ("", "1", "x" + right, right + "0", "1 sha256:0", "0" + right):
            with self.subTest(text=text):
                self.assertRefused(
                    await self.post(**{"X-KTP-Last-Receipt": text}), 400, "BAD_REQUEST"
                )

    async def test_records_survive_a_restart(self):
        await self.begin()
        await self.post()
        await self.end()
        await self.begin()
        self.assertEqual((await self.post()).json()["chain_position"], 2)

    async def test_nothing_is_stored_at_an_untrusted_time(self):
        """A record without a time that counts could be kept for too long."""
        await self.begin()
        self.recorder.program.clock.latest += 1000
        self.assertRefused(await self.post(), 503, "UNAVAILABLE")
        self.assertRefused(await self.find(), 503, "UNAVAILABLE")


class Reading(RecorderCase):
    async def test_auditors_and_operators_search(self):
        await self.begin()
        await self.post(decision())
        for kind in ("auditor", "operator"):
            with self.subTest(kind=kind):
                reply = await self.find(kind, record_type="authorization_decision")
                self.assertEqual(reply.json()["total_records"], 1)
        for kind in ("agent", "sensor", "oracle", "pep"):
            with self.subTest(kind=kind):
                self.assertRefused(await self.find(kind), 403, "CALLER_NOT_PERMITTED")

    async def test_every_filter_works(self):
        await self.begin()
        for n in range(3):
            await self.post(decision(agent_id=f"agent:{n}", reason=f"R{n}"))
        reply = await self.find(
            agent_id="agent:1",
            result="denied",
            reason="R1",
            record_type="authorization_decision",
            start="2027-01-15T08:00:00Z",
            end="2027-01-15T08:00:00.124Z",
            limit="1",
        )
        found = reply.json()
        self.assertEqual(
            {name: found[name] for name in found if name != "records"},
            {
                "query": {
                    "agent_id": "agent:1",
                    "end": "2027-01-15T08:00:00.124Z",
                    "reason": "R1",
                    "record_type": "authorization_decision",
                    "result": "denied",
                    "start": "2027-01-15T08:00:00.000Z",
                },
                "total_records": 1,
                "returned_records": 1,
                "cursor": None,
            },
        )
        self.assertEqual(found["records"][0]["record"]["reason"], "R1")

    async def test_a_long_result_comes_in_pages(self):
        await self.begin()
        for _ in range(3):
            await self.post(decision())
        first = (await self.find(limit="2")).json()
        self.assertEqual((first["total_records"], first["returned_records"]), (3, 2))
        second = (await self.find(limit="2", cursor=first["cursor"])).json()
        self.assertEqual(
            [r["sequence_number"] for r in first["records"] + second["records"]],
            [1, 2, 3],
        )
        self.assertIsNone(second["cursor"])

    async def test_a_filter_that_nobody_knows_is_refused(self):
        """Without this, a mistake in a name would look like a complete result."""
        await self.begin()
        for query in (
            {"agent": "agent:1"},
            {"start": "yesterday"},
            {"end": "2027"},
            {"limit": "0"},
            {"limit": "101"},
            {"limit": "x"},
            {"limit": "٣"},
            {"result": "maybe"},
            {"record_type": "decision"},
            {"cursor": "1"},
            {"agent_id": ""},
        ):
            with self.subTest(query=query):
                self.assertRefused(await self.find(**query), 400, "BAD_REQUEST")

    async def test_the_chain_can_be_verified(self):
        await self.begin()
        ids = [(await self.post()).json()["record_id"] for _ in range(3)]
        reply = await self.check(ids[1], ids[2])
        self.assertEqual(
            reply.json(),
            {
                "verified": True,
                "records_checked": 2,
                "chain_unbroken": True,
                "signatures_valid": None,
                "anchors_verified": 0,
                "problem": None,
            },
        )
        self.assertRefused(await self.check(ids[1], "fr-other"), 404, "NOT_FOUND")
        self.assertRefused(await self.check(ids[1], ids[0]), 400, "BAD_REQUEST")
        for kind in ("agent", "pep"):
            self.assertRefused(
                await self.check(ids[0], ids[1], kind), 403, "CALLER_NOT_PERMITTED"
            )

    async def test_a_broken_chain_stops_the_recorder(self):
        """KTP-AUDIT: preserve the evidence, and do not try to fix the chain."""
        await self.begin()
        ids = [(await self.post()).json()["record_id"] for _ in range(3)]
        with self.recorder.program.store.write() as db:
            db.execute("UPDATE chain SET sender = 'x' WHERE position = 2")
        found = (await self.check(ids[0], ids[2])).json()
        self.assertEqual(
            (found["verified"], found["chain_unbroken"], found["records_checked"]),
            (False, False, 1),
        )
        self.assertIn("record 2 was changed", found["problem"])
        await self.end()
        await self.begin()
        self.assertRefused(await self.post(), 503, "UNAVAILABLE")
        self.assertRefused(await self.find(), 503, "UNAVAILABLE")
        self.recorder._announced = False
        self.recorder._announce()
        with self.recorder.program.store.read() as db:
            found = db.execute("SELECT count(*) FROM chain").fetchone()
        self.assertEqual(found, (3,))
        self.assertEqual((await self.check(ids[0], ids[0])).status_code, 200)
        self.assertEqual((await self.get("/v1/health", "agent")).status_code, 503)

    async def test_the_chain_is_checked_while_the_program_runs(self):
        with patch(f"{MODULE}._LOOK_EVERY", 0.01):
            await self.begin()
            await self.post()
            with self.recorder.program.store.write() as db:
                db.execute("UPDATE chain SET sender = 'x'")
            self.assertEqual(self.recorder.program.problems(), [])
            self.recorder.chain._next_check = 0
            for _ in range(200):
                if self.recorder.program.problems():
                    break
                await asyncio.sleep(0.01)
        (problem,) = self.recorder.program.problems()
        self.assertIn("record 1 was changed", problem)
