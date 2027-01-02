"""The Flight Recorder as a program: who may store, search and check records."""

import asyncio
import hashlib
import json
import sqlite3
import threading
import time
from base64 import urlsafe_b64encode
from contextlib import closing
from unittest.mock import patch

import rfc8785

from kinetic_trust_service.server.common.records import (
    new_record,
    read_time,
    write_time,
)
from kinetic_trust_service.server.common.restored import add_copy
from kinetic_trust_service.server.recorder.app import UPGRADES, Recorder
from kinetic_trust_service.server.recorder.chain import Report
from kinetic_trust_service.server.recorder.signatures import SignatureReport

from .test_program import MODULE, ProgramCase
from .test_records import decision
from .test_web import client_for

RECORDS = "/v1/flight-recorder/records"
VERIFY = "/v1/flight-recorder/verify"
HOLDS = "/v1/flight-recorder/holds"
CHAIN = "/v1/flight-recorder/chain"
CHAINS = "kinetic_trust_service.server.recorder.chain"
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

    @staticmethod
    def not_announced():
        """Nothing can say meanwhile that the program has started, also not what has
        just begun to do so."""
        never = property(lambda recorder: False, lambda recorder, value: None)
        return patch.object(Recorder, "_announced", never, create=True)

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


class SecondPlace(RecorderCase):
    """The recorder has a witness, too. Nobody else keeps what it does itself."""

    async def begin(self):
        await super().begin()
        self.recorder._announced = False
        await self.until(lambda: self.recorder._announced)

    def seen(self):
        changes = json.loads((self.place / "changes.json").read_bytes())["changes"]
        return [line["event"] for line in changes]

    async def starts(self):
        records = (await self.find(record_type="system_event")).json()["records"]
        contents = [each["record"]["content"] for each in records]
        return [c["witness"] for c in contents if c.get("event") == "program_started"]

    async def test_what_it_does_itself_is_named(self):
        self.place = self.zone.home / "witness"
        self.place.mkdir(mode=0o700)
        self.body["programs"]["recorder"]["witness"] = str(self.place)
        self.zone.declare(version=2, programs=self.body["programs"])
        await self.begin()
        await self.post()
        self.recorder.chain.note({"event": "hold_placed"})
        await self.end()
        self.assertEqual(self.seen(), ["hold_placed"])
        newest = json.loads((self.place / "newest.json").read_bytes())
        self.assertEqual(newest["number"], 3)
        self.last = {}
        await self.begin()
        self.assertEqual(await self.starts(), ["first", "same"])


class Restored(RecorderCase):
    """The recorder came back from a copy, and an operator has to say that all is well."""

    def setUp(self):
        super().setUp()
        with closing(sqlite3.connect(self.home / "state.db")) as db, db:
            add_copy(
                db,
                was="recorder:zone:test:recorder-0",
                copied_at=self.at() - DAY,
                newest=0,
                digest="sha256:b",
                replay_domain=1,
                receipts=[],
                waiting=[],
                lost=None,
                at_most=False,
                missing=[],
                forgotten=False,
            )

    async def begin(self):
        await super().begin()
        self.recorder._announced = False
        await self.until(lambda: self.recorder._announced)

    async def events(self):
        records = (await self.find(record_type="system_event")).json()["records"]
        return [each["record"]["content"].get("event") for each in records]

    async def test_nothing_is_stored_for_others_before(self):
        await self.begin()
        self.assertRefused(await self.post(), 503, "UNAVAILABLE")
        # The copy can be from before the first record.
        self.assertEqual(await self.events(), ["chain_gap", "program_started"])
        reply = await self.client("operator").post(
            f"{self.url}/v1/restored/confirm", json={"reason": "No hold was placed"}
        )
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual((await self.post()).status_code, 202)

    async def test_nobody_confirms_what_cannot_be_recorded(self):
        """The record of the start says that this was restored, so it comes first. And a
        broken chain stays as it is."""
        await self.begin()
        page = f"{self.url}/v1/restored/confirm"
        operator, reason = self.client("operator"), {"reason": "Looked"}
        for why in (
            patch.object(self.recorder, "_announced", False),
            patch.object(self.recorder.chain, "problem", lambda: "it is broken"),
        ):
            with why:
                self.assertRefused(
                    await operator.post(page, json=reason), 503, "UNAVAILABLE"
                )
        self.assertNotIn("restore_confirmed", await self.events())
        self.assertEqual((await operator.post(page, json=reason)).status_code, 200)
        self.assertIn("restore_confirmed", await self.events())

    async def test_there_is_one_gap(self):
        """It starts twice before somebody confirms anything."""
        for _ in range(2):
            await self.begin()
            await self.end()
        await self.begin()
        self.assertEqual(await self.events(), ["chain_gap", *["program_started"] * 3])


class Noting(RecorderCase):
    async def test_a_chain_that_is_broken_stays_as_it_is(self):
        await self.begin()
        self.assertTrue(self.recorder.program.can_record())
        with patch.object(self.recorder.chain, "problem", lambda: "it is broken"):
            self.assertFalse(self.recorder.program.can_record())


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
        with self.not_announced():
            self.assertRefused(await self.post(), 503, "UNAVAILABLE")
        self.recorder._announced = False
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
            decision(content={"large": 1e16}),
            decision(supervision=None),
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
        sent = [decision(agent_id=f"agent:{n}", reason=f"R{n}") for n in range(3)]
        for record in sent:
            await self.post(record)
        name = sent[1]["record_id"]
        reply = await self.find(
            after="1",
            record_id=name,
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
                    "after": 1,
                    "agent_id": "agent:1",
                    "end": "2027-01-15T08:00:00.124Z",
                    "reason": "R1",
                    "record_id": name,
                    "record_type": "authorization_decision",
                    "result": "denied",
                    "start": "2027-01-15T08:00:00.000Z",
                },
                "total_records": 1,
                "returned_records": 1,
                "deleted_records": {},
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
            {"after": "-1"},
            {"after": "x"},
            {"after": "٣"},
            {"after": "9" * 30},
            {"record_id": ""},
            {"record_id": "x" * 1001},
            {"result": "maybe"},
            {"record_type": "decision"},
            {"cursor": "1"},
            {"agent_id": ""},
            # Every search is recorded, so it cannot be of any length.
            {"agent_id": "x" * 1001},
            {"reason": "x" * 1001},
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
                "signatures_checked": 0,
                "signatures_unchecked": 0,
                "first_unchecked": None,
                "decisions_unsigned": 0,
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

    async def test_a_reader_gets_one_thing_after_the_other(self):
        """Nobody keeps the records of the zone waiting with many large checks."""
        await self.begin()
        first = (await self.post()).json()["record_id"]
        begun, go_on = threading.Event(), threading.Event()
        verify = self.recorder.chain.verify

        def slow(*arguments, **more):
            begun.set()
            go_on.wait(10)
            return verify(*arguments, **more)

        with patch.object(self.recorder.chain, "verify", slow):
            running = asyncio.create_task(self.check(first, first))
            await asyncio.to_thread(begun.wait, 10)
            for asked in (self.check(first, first), self.find()):
                reply = await asked
                self.assertRefused(reply, 429, "RATE_LIMITED")
                self.assertEqual(reply.headers["retry-after"], "1")
            self.assertEqual((await self.find("operator")).status_code, 200)
            self.assertEqual((await self.post()).status_code, 202)
            go_on.set()
            self.assertEqual((await running).status_code, 200)
        self.assertEqual((await self.check(first, first)).status_code, 200)
        self.assertRefused(await self.check(first, "fr-other"), 404, "NOT_FOUND")
        self.assertEqual((await self.find()).status_code, 200)

    async def lines(self, kind="auditor", **query):
        return await self.client(kind).get(self.url + CHAIN, params=query)

    async def test_the_chain_can_be_read_without_the_contents(self):
        """KTP-AUDIT: a verifier has to tell a deleted content from a missing one."""
        await self.begin()
        old = write_time(self.at() - 366 * DAY)
        for more in ({"timestamp": old}, {"timestamp": old}, {}):
            await self.post(decision(**more))
        self.recorder.retention._next = 0
        await asyncio.to_thread(self.recorder._keep)
        found = (await self.lines()).json()
        self.assertEqual(
            found["begins_after"], {"chain_position": 0, "record_hash": None}
        )
        self.assertIsNone(found["cursor"])
        lines = found["lines"]
        self.assertEqual([line["sequence_number"] for line in lines], [1, 2, 3, 4])
        self.assertEqual([line["deleted_by"] for line in lines], [4, 4, None, None])
        previous = None
        for line in lines:
            deleted, stated = line.pop("deleted_by"), line.pop("record_hash")
            line = {"format": "ktp-flight-recorder-chain-v1", **line}
            self.assertEqual(line["previous_hash"], previous, deleted)
            previous = "sha256:" + hashlib.sha256(rfc8785.dumps(line)).hexdigest()
            self.assertEqual(stated, previous)
        (said,) = (
            each["record"]["content"]
            for each in (await self.find(record_type="system_event")).json()["records"]
            if each["record"]["content"]["event"] == "chain_read"
        )
        self.assertEqual(
            said,
            {
                "event": "chain_read",
                "by": "auditor:zone:test:auditor-1",
                "first": 1,
                "last": 4,
            },
        )

    async def test_the_lines_come_in_pages(self):
        await self.begin()
        for _ in range(5):
            await self.post()
        with patch(CHAINS + "._LONGEST_LIST", 2):
            found, cursor = [], {}
            for _ in range(4):
                page = (await self.lines(**cursor)).json()
                found += [line["sequence_number"] for line in page["lines"]]
                cursor = {"cursor": page["cursor"]}
        self.assertEqual(found, [1, 2, 3, 4, 5, 6, 7, 8])
        for query in (
            {"cursor": "x"},
            {"cursor": "-1"},
            {"cursor": ""},
            {"limit": "1"},
        ):
            with self.subTest(query=query):
                self.assertRefused(await self.lines(**query), 400, "BAD_REQUEST")
        self.assertRefused(await self.lines("pep"), 403, "CALLER_NOT_PERMITTED")

    async def test_the_lines_say_where_a_shortened_chain_begins(self):
        await self.begin()
        for _ in range(3):
            await self.post(decision(timestamp=write_time(self.at() - 366 * DAY)))
        await asyncio.to_thread(self.recorder.retention.look)
        await asyncio.to_thread(self.recorder.chain.shorten, self.at() + 1)
        found = (await self.lines()).json()
        begins, first = found["begins_after"], found["lines"][0]
        self.assertEqual(begins["chain_position"], 3)
        self.assertEqual(begins["record_hash"], first["previous_hash"])
        self.assertEqual(first["sequence_number"], 4)

    async def test_a_wrong_signature_breaks_no_chain(self):
        """The record is as it came. That is all that the chain promises."""
        await self.begin()
        first = decision(carrier="a.b.c")
        await self.post(first)
        found = (await self.check(first["record_id"], first["record_id"])).json()
        self.assertEqual(
            [
                found[name]
                for name in ("verified", "chain_unbroken", "signatures_valid")
            ],
            [False, True, False],
        )
        self.assertIn("DG_CARRIER_FORMAT", found["problem"])
        # The recorder still works.
        self.assertEqual((await self.post()).status_code, 202)

    async def test_a_signature_with_the_name_of_no_key_is_wrong(self):
        """Or any text would count as one whose key is not here any more."""
        await self.begin()
        segments = (
            {"alg": "ES256", "kid": "a", "typ": "ktp-decision-geometry-v1"},
            {"geometry": {"evaluator": "a", "audience": "a"}},
            {},
        )
        signed = ".".join(
            urlsafe_b64encode(rfc8785.dumps(part)).rstrip(b"=").decode()
            for part in segments
        )
        first = decision(carrier=signed)
        await self.post(first)
        found = (await self.check(first["record_id"], first["record_id"])).json()
        self.assertEqual(
            [
                found[name]
                for name in ("verified", "chain_unbroken", "signatures_valid")
            ],
            [False, True, False],
        )
        self.assertRegex(found["problem"], "DG_CARRIER_KEY")

    async def test_every_signature_has_to_be_checked(self):
        await self.begin()
        first = (await self.post()).json()["record_id"]
        for checked, unchecked, valid in (
            *((2, 0, True), (2, 1, None)),
            *((0, 1, None), (0, 0, None)),
        ):
            with self.subTest(checked=checked, unchecked=unchecked):
                first_unchecked = first if unchecked else None
                signed = SignatureReport(checked, unchecked, 0, None, first_unchecked)
                report = Report(3, None, 0, signed)
                more = {"return_value": report}
                with patch.object(self.recorder.chain, "verify", **more):
                    found = (await self.check(first, first)).json()
                self.assertIs(found["signatures_valid"], valid)
                self.assertIs(found["verified"], not unchecked)
                self.assertEqual(found["signatures_checked"], checked)
                self.assertEqual(found["signatures_unchecked"], unchecked)
                self.assertEqual(found["first_unchecked"], first_unchecked)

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
        self.assertRefused(await self.lines(), 503, "UNAVAILABLE")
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
            self.recorder.chain._next_round = 0
            for _ in range(2000):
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
                "signatures_checked": 0,
                "signatures_unchecked": 0,
                "first_unchecked": None,
                "decisions_unsigned": 1,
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
            for _ in range(2000):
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
        receipt = hold.pop("receipt")
        reply = await self.check(receipt["record_id"], receipt["record_id"])
        self.assertTrue(reply.json()["verified"])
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
        with self.not_announced():
            for path, body in (
                (HOLDS, self.hold()),
                (HOLDS + "/end", {"hold_id": "x", "reason": "x"}),
                (DATE, {"date": write_time(self.at())[:10]}),
            ):
                self.assertRefused(await self.ask(path, body), 503, "UNAVAILABLE")
