"""Records wait with their sender until the Flight Recorder confirms them."""

import asyncio
import json
import logging
import sqlite3
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_service.server.common import outbox
from kinetic_trust_service.server.common.client import CallFailed, Reply
from kinetic_trust_service.server.common.outbox import OUTBOX_TABLES, Outbox
from kinetic_trust_service.server.common.records import new_record
from kinetic_trust_service.server.common.store import NotShared, Store

from .test_records import NOW, decision
from .zone import no_more_threads

OWNER = "oracle:zone:test:oracle-1"
RECORDER = "recorder:zone:test:recorder-1"
START = {"event": "program_started"}


def event(**content):
    return new_record("system_event", at=NOW, content=content)


class FakeRecorder:
    """Confirms what it gets, unless ``answers`` says something else first."""

    def __init__(self):
        self.answers = []
        self.asked = []
        self.closed = False

    async def ask(self, method, path, value, *, headers, again):
        assert (method, path, again) == ("POST", "/v1/flight-recorder/records", True)
        receipt = headers.get("X-KTP-Last-Receipt")
        self.asked.append((value, receipt))
        answer = self.answers.pop(0) if self.answers else {}
        if isinstance(answer, Exception):
            raise answer
        status, body = answer if isinstance(answer, tuple) else (202, answer)
        if status == 202:
            body = {
                "record_id": value["record_id"],
                "chain_position": len(self.asked),
                "record_hash": f"sha256:{len(self.asked):064}",
                "anchor_pending": True,
                **body,
            }
        elif type(body) is str:
            body = {"error": {"code": body, "message": "no"}}
        return Reply(status, {}, json.dumps(body).encode())

    async def close(self):
        self.closed = True


class OutboxCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        log = logging.getLogger("kinetic_trust_service.server")
        log.setLevel(logging.CRITICAL)
        self.addCleanup(log.setLevel, logging.NOTSET)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addAsyncCleanup(no_more_threads)
        self.path = Path(directory.name) / "state.db"
        Store.create(self.path, owner=OWNER, upgrades=(OUTBOX_TABLES,))
        self.now = NOW
        self.recorder = FakeRecorder()
        self.answered = 0
        self.store = None
        self.outbox = self.open()

    def open(self, recorder=RECORDER):
        """Open the outbox as after a restart."""
        if self.store is not None:
            self.store.close()
        self.store = Store(self.path, owner=OWNER, upgrades=(OUTBOX_TABLES,))
        self.addCleanup(self.store.close)
        outbox = Outbox(
            self.store,
            recorder=recorder,
            connect=lambda: self.recorder,
            now=lambda: self.now,
            again=0.01,
        )
        send = outbox._send

        async def counted(*arguments):
            done = await send(*arguments)
            self.answered = len(self.recorder.asked)
            return done

        outbox._send = counted
        return outbox

    def put(self, record=None):
        record = event() if record is None else record
        with self.store.write() as db:
            self.outbox.put(db, record)
        return record

    def waiting(self):
        with self.store.read() as db:
            return db.execute("SELECT count(*) FROM outbox").fetchone()[0]

    async def deliver(self, count):
        """Let the outbox work until it has used so many answers in all."""
        task = asyncio.create_task(self.outbox.deliver())
        for _ in range(2000):
            if task.done() or self.answered >= count:
                break
            await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        self.assertGreaterEqual(self.answered, count)
        self.assertTrue(self.recorder.closed)

    def asked(self):
        return [value["record_id"] for value, _ in self.recorder.asked]


class Delivering(OutboxCase):
    async def test_records_arrive_in_their_order_with_the_last_receipt(self):
        records = [self.put(decision()) for _ in range(3)]
        await self.deliver(3)
        self.assertEqual([value for value, _ in self.recorder.asked], records)
        self.assertEqual(
            [receipt for _, receipt in self.recorder.asked],
            [None, f"1 sha256:{1:064}", f"2 sha256:{2:064}"],
        )
        self.assertEqual(self.waiting(), 0)

    async def test_the_receipt_survives_a_restart(self):
        self.put()
        await self.deliver(1)
        self.outbox = self.open()
        self.put()
        await self.deliver(2)
        self.assertEqual(self.recorder.asked[1][1], f"1 sha256:{1:064}")

    async def test_a_record_that_the_recorder_has_already(self):
        """It names the place that this one got then. The newest receipt stays, because
        the recorder takes nothing from a program that has forgotten one."""
        for _ in range(4):
            self.put()
        self.recorder.answers = [{"chain_position": n} for n in (7, 3, 7, 8)]
        await self.deliver(4)
        self.put()
        await self.deliver(5)
        places = [receipt and receipt.split()[0] for _, receipt in self.recorder.asked]
        self.assertEqual(places, [None, "7", "7", "7", "8"])

    async def test_a_new_recorder_gets_no_receipt_of_another_one(self):
        """After a loss, the operator declares a new recorder with a new name."""
        self.put()
        await self.deliver(1)
        self.outbox = self.open("recorder:zone:test:recorder-2")
        self.put()
        await self.deliver(2)
        self.assertIsNone(self.recorder.asked[1][1])

    async def test_only_what_really_happened_is_recorded(self):
        with self.assertRaises(ZeroDivisionError), self.store.write() as db:
            self.outbox.put(db, event())
            1 / 0
        kept = self.put()
        await self.deliver(1)
        self.assertEqual(self.asked(), [kept["record_id"]])

    async def test_a_record_that_arrives_later_is_sent_too(self):
        task = asyncio.create_task(self.outbox.deliver())
        await asyncio.sleep(0.05)
        self.put()
        for _ in range(2000):
            if not self.waiting():
                break
            await asyncio.sleep(0.01)
        task.cancel()
        self.assertEqual(self.waiting(), 0)

    async def test_an_unconfirmed_record_is_sent_again_and_first(self):
        first, second = self.put(), self.put()
        self.recorder.answers = [
            CallFailed("no answer in time"),
            (503, "UNAVAILABLE"),
            (429, "RATE_LIMITED"),
            {"record_id": second["record_id"]},
            {"chain_position": "1"},
            {"chain_position": 0},
            {"record_hash": "sha256:"},
            {"record_hash": None},
        ]
        await self.deliver(10)
        self.assertEqual(self.asked(), [first["record_id"]] * 9 + [second["record_id"]])
        self.assertEqual({receipt for _, receipt in self.recorder.asked[:9]}, {None})

    async def test_a_crash_before_the_receipt_is_kept_loses_nothing(self):
        record = self.put()
        with self.store.write() as db:
            db.execute(
                "CREATE TRIGGER crash BEFORE INSERT ON receipts "
                "BEGIN SELECT RAISE(ABORT, 'crash'); END"
            )
        with self.assertRaises(sqlite3.Error):
            await self.outbox.deliver()
        self.outbox = self.open()
        self.assertEqual(self.waiting(), 1)
        with self.store.write() as db:
            db.execute("DROP TRIGGER crash")
        await self.deliver(2)
        self.assertEqual(self.asked(), [record["record_id"]] * 2)
        self.assertEqual(self.waiting(), 0)

    async def test_who_wants_to_know_hears_of_each_receipt(self):
        """KTP-REPAIR names a breach by the hash of its record in the chain."""
        heard = []
        self.outbox.watchers.append(lambda db, *told: heard.append(told))
        records = [self.put(), self.put()]
        await self.deliver(2)
        self.assertEqual(
            heard,
            [
                (record["record_id"], f"sha256:{number:064}")
                for number, record in enumerate(records, 1)
            ],
        )

    async def test_nothing_is_sent_as_long_as_nobody_would_hear_of_it(self):
        self.outbox.holds = lambda db: db.execute(
            "SELECT count(*) = 1 FROM outbox"
        ).fetchone()[0]
        first = self.put()
        with patch.object(outbox, "_PAUSE", 0.001):
            task = asyncio.create_task(self.outbox.deliver())
            await asyncio.sleep(0.05)
            self.assertEqual(self.recorder.asked, [])
            self.put()
            # The receipt is only stored a moment after the recorder was asked.
            for _ in range(2000):
                if self.waiting() == 1:
                    break
                await asyncio.sleep(0.01)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self.assertEqual(self.waiting(), 1)
        self.assertEqual(self.asked(), [first["record_id"]])

    async def test_what_follows_from_a_receipt_happens_with_it_or_not_at_all(self):
        def note(db, name, record_hash):
            db.execute("CREATE TABLE noted (name TEXT)")
            raise sqlite3.OperationalError("the disk is full")

        record = self.put()
        self.outbox.watchers.append(note)
        with self.assertRaises(sqlite3.Error):
            await self.outbox.deliver()
        self.assertEqual(self.waiting(), 1)
        with self.store.read() as db:
            for table in ("noted", "receipts"):
                query = "SELECT count(*) FROM sqlite_master WHERE name = ?"
                there = db.execute(query, (table,)).fetchone()[0]
                self.assertEqual(there, table == "receipts")
            self.assertIsNone(db.execute("SELECT 1 FROM receipts").fetchone())
        self.outbox.watchers.clear()
        await self.deliver(2)
        self.assertEqual(self.asked(), [record["record_id"]] * 2)

    async def test_an_answer_that_makes_no_sense_is_a_failure(self):
        self.recorder.answers = [(502, {}), (503, {"error": "x"}), (202, {"x": 1})]
        self.put()
        await self.deliver(3)
        self.assertEqual(self.waiting(), 0)

    async def test_a_recorder_that_is_away_is_asked_quietly(self):
        """For hours, perhaps. Neither the log nor the processor should notice."""
        self.put()
        self.recorder.answers = [CallFailed("away")] * 1000
        started = time.monotonic()
        with self.assertLogs("kinetic_trust_service.server", "ERROR") as logs:
            await self.deliver(5)
        self.assertGreaterEqual(time.monotonic() - started, 0.04)
        self.assertLess(len(self.recorder.asked), 20)
        self.assertEqual(len(logs.output), 1)

    async def test_a_delivered_record_is_gone_from_the_file(self):
        """The recorder decides how long it is kept, and not its sender."""
        self.put(event(text="something personal"))
        files = [self.path, self.path.with_name("state.db-wal")]
        self.store.tidy()
        self.assertTrue(any(b"personal" in f.read_bytes() for f in files))
        await self.deliver(1)
        self.store.tidy()
        self.assertFalse(any(b"personal" in f.read_bytes() for f in files))

    def test_what_the_recorder_would_refuse_is_not_accepted(self):
        for record in (
            {},
            decision(content=None),
            event(text="x" * 2**20),
            event(number=2**53),
            # The recorder could not read this one, and the next ones would wait.
            event(number=1e16),
        ):
            with self.assertRaises(ValueError):
                self.put(record)
        self.assertEqual(self.waiting(), 0)


class Problems(OutboxCase):
    async def test_nothing_happens_before_the_start_is_confirmed(self):
        """This shows an old copy of the database before it does any harm."""
        self.assertIn("start", self.outbox.problem())
        self.put()
        await self.deliver(1)
        self.assertIn("start", self.outbox.problem())
        self.outbox.announce(START)
        self.assertIn("start", self.outbox.problem())
        await self.deliver(2)
        self.assertIsNone(self.outbox.problem())
        self.assertEqual(self.recorder.asked[1][0]["content"], START)
        self.assertEqual(self.recorder.asked[1][0]["record_type"], "system_event")

    async def test_the_start_is_announced_once(self):
        for _ in range(3):
            self.outbox.announce(START)
        self.assertEqual(self.waiting(), 1)
        self.outbox = self.open()
        self.outbox.announce(START)
        self.assertEqual(self.waiting(), 2)

    async def begin(self):
        self.outbox.announce(START)
        await self.deliver(1)

    def test_a_start_that_is_confirmed_at_once_counts(self):
        """Another thread sends a record as soon as it is stored."""
        write, seen = self.store.write, []

        @contextmanager
        def watched():
            with write() as db:
                yield db
            seen.append(self.outbox._start)

        with patch.object(self.store, "write", watched):
            self.outbox.announce(START)
        self.assertEqual(seen, [self.outbox._start])
        self.assertIsNotNone(seen[0])

    def refuse_changes(self, times):
        """Let nothing be stored so many times, because the standby cannot have it."""
        left = [NotShared()] * times

        class Follower:
            def attach(self, db):
                pass

            begin = attach

            def end(self, db, *, wait):
                if left:
                    raise left.pop()

        follower = Follower()
        follower.begin = lambda: None
        self.store.share(follower)

    def test_a_start_that_cannot_be_stored(self):
        self.refuse_changes(1)
        with self.assertRaises(NotShared):
            self.outbox.announce(START)
        self.assertEqual(self.waiting(), 0)
        self.outbox.announce(START)
        self.outbox.announce(START)
        self.assertEqual(self.waiting(), 1)

    async def test_a_receipt_that_cannot_be_stored(self):
        """The record goes again, and the recorder knows it."""
        self.outbox.announce(START)
        self.refuse_changes(2)
        await self.deliver(3)
        (first, *others), before = self.asked(), self.recorder.asked
        self.assertEqual(others, [first, first])
        self.assertEqual([receipt for _, receipt in before], [None] * 3)
        self.assertEqual(self.waiting(), 0)
        self.assertIsNone(self.outbox.problem())

    async def test_a_minute_without_a_confirmation_is_too_long(self):
        await self.begin()
        self.now += 3_600_000
        self.assertIsNone(self.outbox.problem())
        self.recorder.answers = [CallFailed("no answer in time")] * 1000
        self.put()
        await self.deliver(2)
        self.now += 30_000
        self.put()
        self.now += 30_000
        self.assertIsNone(self.outbox.problem())
        self.now += 1
        self.assertIn("60 seconds: no answer in time", self.outbox.problem())
        self.recorder.answers = []
        await self.deliver(len(self.recorder.asked) + 2)
        self.assertIsNone(self.outbox.problem())

    async def test_a_restart_does_not_give_another_minute(self):
        self.put()
        self.now += 60_001
        self.outbox = self.open()
        self.outbox.announce(START)
        self.assertIn("60 seconds", self.outbox.problem())

    async def test_a_loss_on_either_side_stops_the_program_at_once(self):
        await self.begin()
        for code in ("RECORDER_IS_BEHIND", "SENDER_IS_BEHIND", "RECORD_CONFLICT"):
            with self.subTest(code=code):
                self.put()
                # The recorder also stops working then.
                self.recorder.answers = [(409, code), (503, "UNAVAILABLE")]
                asked = len(self.recorder.asked)
                task = asyncio.create_task(self.outbox.deliver())
                while len(self.recorder.asked) < asked + 2:
                    await asyncio.sleep(0.001)
                task.cancel()
                self.assertIn(code, self.outbox.problem())
                await asyncio.gather(task, return_exceptions=True)
                await self.deliver(asked + 3)
                self.assertIsNone(self.outbox.problem())

    async def test_other_declarations_can_be_put_right_in_time(self):
        await self.begin()
        self.put()
        self.recorder.answers = [(409, "DECLARATION_MISMATCH")] * 1000
        await self.deliver(3)
        self.assertIsNone(self.outbox.problem())
        self.now += 60_001
        self.assertIn("DECLARATION_MISMATCH", self.outbox.problem())


if __name__ == "__main__":
    unittest.main()
