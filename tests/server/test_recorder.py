"""The Flight Recorder as a program: who may store, search and check records."""

import asyncio
import time
from unittest.mock import patch

from kinetic_trust_service.server.common.records import (
    new_record,
    read_time,
    write_time,
)
from kinetic_trust_service.server.recorder.app import UPGRADES, Recorder

from .test_program import MODULE, ProgramCase
from .test_records import decision
from .test_web import client_for

RECORDS = "/v1/flight-recorder/records"
VERIFY = "/v1/flight-recorder/verify"
HOLDS = "/v1/flight-recorder/holds"
DATE = "/v1/flight-recorder/date"
DAY = 24 * 60 * 60 * 1000


class RecorderCase(ProgramCase):
    keeping = False

    def setUp(self):
        super().setUp()
        self.home = self.zone.program("recorder", upgrades=UPGRADES)
        self.clients = {}
        self.last = {}

    async def begin(self):
        self.recorder = Recorder(self.home, self.zone.directory, ask=self.fail)
        # Only the records of the test get numbers here, and only the test deletes.
        self.recorder._announced = True
        if not self.keeping:
            self.recorder.program.jobs.remove(self.recorder._keep)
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
                "contents_deleted": 0,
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


class Keeping(RecorderCase):
    """The declared times and the holds, in the program itself."""

    def hold(self, **more):
        return {
            "agent_id": "agent:a",
            "record_type": None,
            "start": None,
            "end": None,
            "authority": "Court order 12",
            "reason": "A dispute",
            "reviewer": "The head of audit",
            "review_at": write_time(self.at() + 30 * DAY),
            "ends_at": write_time(self.at() + 90 * DAY),
            **more,
        }

    async def ask(self, path, body, kind="operator"):
        return await self.client(kind).post(self.url + path, json=body)

    async def look(self):
        """Let the hourly job run now."""
        self.recorder.retention._next = 0
        await asyncio.to_thread(self.recorder._keep)

    async def positions(self):
        found = (await self.find()).json()["records"]
        return [
            each["sequence_number"] for each in found if each["sender"][:3] == "pep"
        ]

    async def test_the_signed_declaration_decides(self):
        old = [write_time(self.at() - days * DAY) for days in (364, 366)]
        await self.begin()
        ids = []
        for time_ in old:
            ids.append((await self.post(decision(timestamp=time_))).json()["record_id"])
        await self.look()
        self.assertEqual(await self.positions(), [1])
        found = (await self.check(ids[0], ids[1])).json()
        self.assertEqual(
            found,
            {
                # KTP-AUDIT: evidence that is gone must not count as verified.
                "verified": False,
                "records_checked": 2,
                "contents_deleted": 1,
                "chain_unbroken": True,
                "signatures_valid": None,
                "anchors_verified": 0,
                "problem": None,
            },
        )
        (said,) = (
            each["record"]["content"]
            for each in (await self.find(record_type="system_event")).json()["records"]
            if each["record"]["content"]["event"] == "contents_deleted"
        )
        self.assertEqual(said["declaration"], self.recorder.program.declaration.tag)

    async def test_the_job_runs_by_itself(self):
        self.keeping = True
        with patch(f"{MODULE}._LOOK_EVERY", 0.01):
            await self.begin()
            await self.post(decision(timestamp=write_time(self.at() - 366 * DAY)))
            self.recorder.retention._next = 0
            for _ in range(200):
                if not await self.positions():
                    break
                await asyncio.sleep(0.01)
        self.assertEqual(await self.positions(), [])

    async def test_nothing_is_deleted_while_something_is_wrong(self):
        """A broken chain is evidence, and a wrong clock is a wrong reason."""
        await self.begin()
        await self.post(decision(timestamp=write_time(self.at() - 366 * DAY)))
        for change in (
            patch.object(self.recorder, "_announced", False),
            patch.object(self.recorder.program, "problems", lambda: ["x"]),
        ):
            with change:
                await self.look()
            self.assertEqual(await self.positions(), [1])

    async def test_an_operator_places_and_ends_a_hold(self):
        await self.begin()
        await self.post(
            decision(agent_id="agent:a", timestamp=write_time(self.at() - 366 * DAY))
        )
        given = self.hold()
        reply = await self.ask(HOLDS, given)
        self.assertEqual(reply.status_code, 200)
        hold = reply.json()
        self.assertEqual(hold.pop("records"), 1)
        self.assertEqual(
            hold,
            {
                "hold_id": hold["hold_id"],
                **given,
                "by": "operator:zone:test:operator-1",
            },
        )
        for kind in ("auditor", "operator"):
            found = await self.client(kind).get(self.url + HOLDS)
            self.assertEqual(found.json(), {"holds": [hold]})
        await self.look()
        self.assertEqual(await self.positions(), [1])
        body = {"hold_id": hold["hold_id"], "reason": "The case is closed"}
        reply = await self.ask(HOLDS + "/end", body)
        self.assertEqual(reply.json(), {"hold_id": hold["hold_id"], "status": "ended"})
        self.assertRefused(await self.ask(HOLDS + "/end", body), 400, "BAD_REQUEST")
        await self.look()
        self.assertEqual(await self.positions(), [])

    async def test_only_an_operator_changes_what_is_kept(self):
        await self.begin()
        for path in (HOLDS, HOLDS + "/end", DATE):
            for kind in ("auditor", "pep", "agent"):
                with self.subTest(path=path, kind=kind):
                    self.assertRefused(
                        await self.ask(path, {}, kind), 403, "CALLER_NOT_PERMITTED"
                    )
        self.assertRefused(
            await self.client("pep").get(self.url + HOLDS), 403, "CALLER_NOT_PERMITTED"
        )

    async def test_a_wrong_hold_is_refused(self):
        await self.begin()
        for body in ({}, self.hold(reviewer=""), self.hold(more=1)):
            with self.subTest(body=body):
                self.assertRefused(await self.ask(HOLDS, body), 400, "BAD_REQUEST")

    async def test_a_long_pause_shows_and_can_be_ended(self):
        await self.begin()
        store = self.recorder.program.store
        store.raise_floor("retention", (self.at() - 40 * DAY) // 1000)
        await self.post(decision(timestamp=write_time(self.at() - 366 * DAY)))
        await self.look()
        self.assertEqual(await self.positions(), [1])
        status = await self.client("operator").get(self.url + "/v1/status")
        (warning,) = status.json()["warnings"]
        self.assertIn("nothing is deleted now", warning)
        self.assertEqual((await self.get("/v1/health", "agent")).status_code, 200)
        self.assertRefused(
            await self.ask(DATE, {"date": "2020-01-01"}), 400, "BAD_REQUEST"
        )
        date = write_time(self.at())[:10]
        self.assertEqual((await self.ask(DATE, {"date": date})).json(), {"date": date})
        await self.look()
        self.assertEqual(await self.positions(), [])

    async def test_time_servers_end_a_long_pause(self):
        await self.begin()
        program = self.recorder.program
        program.store.raise_floor("retention", (self.at() - 40 * DAY) // 1000)
        await self.post(decision(timestamp=write_time(self.at() - 366 * DAY)))
        with patch.object(program.clock, "confirmed", lambda: True):
            await self.look()
        self.assertEqual(await self.positions(), [])

    async def test_every_change_waits_until_all_is_well(self):
        await self.begin()
        self.recorder.program.jobs.remove(self.recorder._announce)
        with patch.object(self.recorder, "_announced", False):
            for path, body in (
                (HOLDS, self.hold()),
                (HOLDS + "/end", {"hold_id": "x", "reason": "x"}),
                (DATE, {"date": write_time(self.at())[:10]}),
            ):
                self.assertRefused(await self.ask(path, body), 503, "UNAVAILABLE")
