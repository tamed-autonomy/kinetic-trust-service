"""The Flight Recorder's chain: what was stored shows every later change."""

import hashlib
import json
import logging
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import rfc8785

from kinetic_trust_service.server.common.records import new_record, write_time
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.recorder import chain as chains
from kinetic_trust_service.server.recorder.chain import (
    CHAIN_TABLES,
    Chain,
    RecordRefused,
    Search,
)

from .test_records import NOW, decision

OWNER = "recorder:zone:test:recorder-1"
PEP = "pep:zone:test:pep-1"
PEP_2 = "pep:zone:test:pep-2"
ORACLE = "oracle:zone:test:oracle-1"
AUDITOR = "auditor:zone:test:somebody"


def event(at=NOW, **content):
    return new_record("system_event", at=at, content=content)


class ChainCase(unittest.TestCase):
    tables = (CHAIN_TABLES,)

    def setUp(self):
        log = logging.getLogger("kinetic_trust_service.server")
        log.setLevel(logging.CRITICAL)
        self.addCleanup(log.setLevel, logging.NOTSET)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "state.db"
        Store.create(self.path, owner=OWNER, upgrades=self.tables)
        self.now = NOW
        self.steady = 0
        self.store = None
        self.chain = self.open()
        self.last = {}

    def open(self):
        if self.store is not None:
            self.store.close()
        self.store = Store(self.path, owner=OWNER, upgrades=self.tables)
        self.addCleanup(self.store.close)
        return Chain(
            self.store, owner=OWNER, now=lambda: self.now, steady=lambda: self.steady
        )

    def send(self, record=None, sender=PEP, **more):
        """Append as a sender does that knows its last receipt."""
        more.setdefault("after", self.last.get(sender))
        receipt = self.chain.append(record or event(), sender=sender, **more)
        self.last[sender] = receipt.position, receipt.record_hash
        return receipt

    def change(self, *statements):
        """Change the file behind the program's back, and open it again."""
        self.store.close()
        db = sqlite3.connect(self.path)
        with db:
            for statement in statements:
                db.execute(statement)
        db.close()
        self.chain = self.open()

    def refused(self, code, *arguments, **more):
        with self.assertRaises(RecordRefused) as caught:
            self.send(*arguments, **more)
        self.assertEqual(caught.exception.code, code)


class Naming(ChainCase):
    def test_only_what_the_recorder_does_itself_is_told_to_its_witness(self):
        """Each other program has a witness of its own."""
        told = []
        self.chain.named = lambda db, number, record: told.append(
            (number, record["content"]["event"])
        )
        self.send(event())
        self.chain.note({"event": "hold_placed"})
        self.send(event())
        self.assertEqual(told, [(2, "hold_placed")])


class Appending(ChainCase):
    def test_every_record_follows_the_one_before(self):
        first = self.send(decision())
        second = self.send(event(), sender=ORACLE)
        self.assertEqual((first.position, second.position), (1, 2))
        self.assertNotEqual(first.record_hash, second.record_hash)
        self.assertIsNone(self.chain.problem())
        self.assertEqual(self.chain.verify().checked, 2)

    def test_anyone_can_compute_the_hashes(self):
        """The guide describes this. An auditor needs nothing from this package."""
        records = [decision(), event(a=1)]
        for record in records:
            self.send(record)
        previous = None
        for number, (record, found) in enumerate(
            zip(records, self.chain.search(Search(), by=AUDITOR).records, strict=True),
            1,
        ):
            content = hashlib.sha256(
                bytes.fromhex(found["salt"]) + rfc8785.dumps(record)
            )
            self.assertEqual(found["content_hash"], "sha256:" + content.hexdigest())
            entry = {
                "format": "ktp-flight-recorder-chain-v1",
                "sequence_number": number,
                "previous_hash": previous,
                "record_id": record["record_id"],
                "record_type": record["record_type"],
                "sender": PEP,
                "received_at": write_time(NOW),
                "content_hash": found["content_hash"],
            }
            previous = "sha256:" + hashlib.sha256(rfc8785.dumps(entry)).hexdigest()
            self.assertEqual(found["record_hash"], previous)

    def test_equal_contents_have_different_hashes(self):
        """Otherwise whoever knows a deleted content could prove that it was here."""
        for _ in range(2):
            self.send(event())
        with self.store.read() as db:
            salts = db.execute("SELECT DISTINCT salt FROM contents").fetchall()
        self.assertEqual({len(salt) for (salt,) in salts}, {32})
        self.assertEqual(len(salts), 2)

    def test_the_same_record_again_gives_the_same_receipt(self):
        """A sender repeats what it has no receipt for."""
        self.send()
        before = self.last[PEP]
        record = decision()
        receipt = self.send(record)
        self.now += 5000
        self.assertEqual(self.send(record, after=before), receipt)
        self.assertEqual(self.chain.verify().checked, 2)

    def test_what_cannot_be_written_as_canonical_json_is_refused(self):
        for value in (2**53, 1e16, float("nan"), "\ud800"):
            with self.subTest(value=value):
                self.refused("BAD_REQUEST", event(value=value))
        self.refused("BAD_REQUEST", decision(content=None))

    def test_a_name_belongs_to_one_record(self):
        record = decision()
        self.send(record)
        self.refused("RECORD_CONFLICT", {**record, "reason": "OTHER"})
        self.refused("RECORD_CONFLICT", record, sender=ORACLE)
        self.refused("RECORD_CONFLICT", {**record, "reason": "OTHER"}, sender=PEP_2)

    def test_a_restored_program_sends_what_the_former_one_could_not(self):
        """It does not know whether the former one has sent it."""
        records = [event() for _ in range(5)]
        there = [self.send(record) for record in records[:2]]
        # Its own can come first, and has a higher number than the others.
        self.send(sender=PEP_2)
        for record, receipt in zip(records, there, strict=False):
            self.assertEqual(self.send(record, sender=PEP_2), receipt)
        for record in records[2:]:
            self.send(record, sender=PEP_2)
        with self.store.read() as db:
            rows = db.execute("SELECT sender, record_id FROM chain ORDER BY position")
            senders = {name: sender for sender, name in rows}
        self.assertEqual(
            [senders[record["record_id"]] for record in records],
            [PEP, PEP, PEP_2, PEP_2, PEP_2],
        )
        # From now on, it has to know its own newest one.
        last = self.last[PEP_2]
        self.send(sender=PEP_2)
        self.refused("SENDER_IS_BEHIND", sender=PEP_2, after=last)

    def test_records_that_come_together_form_one_chain(self):
        def many(sender):
            last = None
            for _ in range(20):
                receipt = self.chain.append(event(), sender=sender, after=last)
                last = receipt.position, receipt.record_hash

        with ThreadPoolExecutor(8) as pool:
            for done in [pool.submit(many, f"pep:zone:test:{i}") for i in range(8)]:
                done.result()
        self.assertEqual(self.chain.verify().checked, 160)
        self.assertIsNone(self.chain.verify().problem)


class Receipts(ChainCase):
    """Each side remembers what the other one must still know."""

    def test_a_recorder_that_lost_records_is_noticed(self):
        self.send()
        old = self.path.with_name("old.db")
        self.store.close()
        old.write_bytes(self.path.read_bytes())
        self.chain = self.open()
        self.send()
        self.store.close()
        self.path.write_bytes(old.read_bytes())
        self.chain = self.open()
        self.assertIsNone(self.chain.problem())
        self.refused("RECORDER_IS_BEHIND")
        self.assertIn(PEP, self.chain.problem())
        # Others have added records since. The number exists, but not the record.
        self.chain = self.open()
        self.send(sender=ORACLE)
        self.refused("RECORDER_IS_BEHIND")

    def test_a_sender_that_lost_its_receipts_is_noticed(self):
        self.send()
        first = self.last[PEP]
        self.send()
        self.refused("SENDER_IS_BEHIND", after=first)
        self.refused("SENDER_IS_BEHIND", after=None)
        self.assertIsNone(self.chain.problem())
        self.send()

    def test_a_receipt_names_the_number_and_the_hash(self):
        self.send()
        self.send()
        self.refused("RECORDER_IS_BEHIND", after=(1, "sha256:" + "0" * 64))

    def test_a_receipt_belongs_to_its_sender(self):
        self.send(sender=ORACLE)
        self.refused("RECORDER_IS_BEHIND", after=self.last[ORACLE])

    def test_a_receipt_for_a_record_of_a_former_program(self):
        """Before the first record of its own, a restored program can have no other. Both
        its number and its hash have to be right."""
        record = event()
        self.send(record)
        position, record_hash = self.last[PEP]
        for wrong in ((position, "sha256:" + "0" * 64), (17, record_hash)):
            self.refused("RECORDER_IS_BEHIND", sender=PEP_2, after=wrong)

    def test_a_receipt_that_nobody_knows_is_recorded(self):
        """After a restart, only this shows what happened."""
        self.send()
        stranger = "sha256:" + "0" * 64
        for _ in range(3):
            self.refused("RECORDER_IS_BEHIND", after=(9, stranger))
        self.chain = self.open()
        self.assertIsNone(self.chain.problem())
        found = self.chain.search(Search(record_type="system_event"), by=AUDITOR)
        self.assertEqual(
            [
                each["record"]["content"]
                for each in found.records
                if each["sender"] == OWNER
            ],
            [
                {
                    "event": "receipt_unknown",
                    "sender": PEP,
                    "chain_position": 9,
                    "record_hash": stranger,
                }
            ],
        )

    def test_the_recorders_own_records_need_no_receipt(self):
        for _ in range(2):
            self.chain.append(event(), sender=OWNER)
        self.assertEqual(self.chain.verify().checked, 2)


class AfterAGap(ChainCase):
    """A restored recorder goes on with the chain of the former one, under a new name."""

    new = "recorder:zone:test:recorder-2"

    def restore(self):
        """Return the number of the last record before the gap."""
        with self.store.read() as db:
            (newest,) = db.execute("SELECT max(position) FROM chain").fetchone()
        self.last = {}
        self.chain = self.open_new(newest or 0)
        return newest or 0

    def open_new(self, gap):
        return Chain(
            self.store,
            owner=self.new,
            now=lambda: self.now,
            steady=lambda: self.steady,
            formers=("recorder:zone:test:recorder-0", OWNER),
            gap=gap,
            describe_gap=lambda: {"event": "chain_gap", "cause": "a loss"},
        )

    def events(self, after=0):
        page = self.chain.search(Search(limit=100), by=AUDITOR).records
        return [
            (entry["sender"], entry["record"]["content"].get("event"))
            for entry in page
            if entry["sequence_number"] > after
        ]

    def test_what_the_former_one_deleted_is_no_mistake(self):
        for _ in range(3):
            self.send()
        self.chain.delete("SELECT position FROM chain WHERE position < 3", (), rule="a")
        self.now += 1000
        self.chain.shorten(self.now, rule="a")
        gap = self.restore()
        self.assertIsNone(self.chain.problem())
        self.chain.note({"event": "program_started"})
        report = self.chain.verify()
        self.assertEqual((report.problem, report.checked), (None, 5))
        # Somebody else cannot say that it has deleted something.
        self.chain = Chain(self.store, owner=self.new, now=lambda: self.now, gap=gap)
        self.assertRegex(self.chain.problem(), "does not name the end of record 2")

    def test_the_gap_comes_before_everything_else(self):
        """Whatever the program does first, and whoever sends the first record."""
        for name, do in (
            ("itself", lambda: self.chain.note({"event": "copy_made"})),
            ("a sender", lambda: self.send(event(event="key_revoked"))),
        ):
            with self.subTest(name):
                self.setUp()
                self.send()
                gap = self.restore()
                for _ in range(2):
                    do()
                # Also after its next start.
                self.chain = self.open_new(gap)
                do()
                found = self.events(gap)
                self.assertEqual(found[0], (self.new, "chain_gap"))
                self.assertEqual(len(found), 4)
                self.assertNotIn("chain_gap", [name for _, name in found[1:]])

    def test_a_refused_record_leaves_no_gap(self):
        self.send()
        gap = self.restore()
        with self.assertRaises(RecordRefused):
            self.chain.append({"not": "a record"}, sender=PEP)
        self.assertEqual(self.events(gap), [])

    def test_nothing_was_there_before_the_gap(self):
        self.assertEqual(self.restore(), 0)
        self.send(event(event="key_revoked"))
        self.assertEqual(self.events(), [(self.new, "chain_gap"), (PEP, "key_revoked")])

    def test_a_record_whose_receipt_never_came(self):
        """The recorder stopped between its commit and its answer. Its copy has the
        record, and the sender sends it again."""
        self.send(sender=ORACLE)
        waiting = decision()
        there = self.send(waiting, sender=ORACLE)
        self.restore()
        self.assertEqual(self.send(waiting, sender=ORACLE), there)
        for _ in range(2):
            self.send(sender=ORACLE)
        # From now on, a sender that forgets something is noticed again.
        self.last[ORACLE] = there.position, there.record_hash
        self.refused("SENDER_IS_BEHIND", sender=ORACLE)

    def test_a_receipt_from_before_the_gap_that_nobody_knows(self):
        there = self.send(sender=ORACLE)
        self.restore()
        for wrong in ((there.position, "sha256:" + "0" * 64), (17, there.record_hash)):
            with self.subTest(wrong):
                self.refused("RECORDER_IS_BEHIND", sender=ORACLE, after=wrong)
        # That of another program is no receipt.
        self.refused(
            "RECORDER_IS_BEHIND",
            sender=PEP,
            after=(there.position, there.record_hash),
        )


class Checking(ChainCase):
    def setUp(self):
        super().setUp()
        self.ids = [
            self.send(decision(resource=f"/reports/{n}")).record_id for n in range(4)
        ]

    def test_every_change_is_found_at_the_next_start(self):
        for statement, problem in (
            ("UPDATE chain SET sender = 'x' WHERE position = 2", "record 2 was change"),
            ("UPDATE chain SET received_at = 1 WHERE position = 2", "record 2 was"),
            ("UPDATE chain SET record_type = 'x' WHERE position = 2", "record 2 was"),
            ("UPDATE chain SET record_id = 'x' WHERE position = 2", "record 2 was"),
            ("UPDATE chain SET content_hash = 'x' WHERE position = 2", "record 2 was"),
            ("UPDATE chain SET record_hash = 'x' WHERE position = 2", "record 2 was"),
            ("UPDATE chain SET previous_hash = 'x' WHERE position = 2", "2 does not"),
            ("UPDATE chain SET previous_hash = 'x' WHERE position = 1", "1 does not"),
            ("DELETE FROM chain WHERE position = 2", "record 2 is missing"),
            ("DELETE FROM chain WHERE position = 1", "record 1 is missing"),
            ("UPDATE chain SET position = 9 WHERE position = 4", "4 is missing"),
            ("DELETE FROM contents WHERE position = 2", "content of record 2 is miss"),
            ("UPDATE contents SET salt = x'00' WHERE position = 2", "content of rec"),
            ("UPDATE contents SET raw = x'7b7d' WHERE position = 2", "content of re"),
            ("UPDATE contents SET raw = '{}' WHERE position = 2", "2 cannot be read"),
            ("UPDATE chain SET received_at = 1e99 WHERE position = 2", "2 cannot be"),
            ("UPDATE contents SET at = 1 WHERE position = 2", "index of record 2"),
            ("UPDATE contents SET agent_id = 'x' WHERE position = 2", "index of rec"),
            ("UPDATE contents SET supervision = NULL WHERE position = 2", "index of"),
            ("UPDATE contents SET reason = 'x' WHERE position = 2", "index of recor"),
        ):
            with self.subTest(statement=statement):
                self.store.close()
                whole = self.path.read_bytes()
                self.change(statement)
                self.assertIn(problem, self.chain.problem())
                self.assertIn(problem, self.chain.verify().problem)
                self.store.close()
                self.path.write_bytes(whole)
                self.chain = self.open()
                self.assertIsNone(self.chain.problem())

    def test_two_contents_cannot_be_exchanged(self):
        self.change(
            "UPDATE contents SET position = 9 WHERE position = 1",
            "UPDATE contents SET position = 1 WHERE position = 2",
            "UPDATE contents SET position = 2 WHERE position = 9",
        )
        self.assertIn("content of record 1", self.chain.problem())

    def test_a_change_is_found_within_the_hour(self):
        db = sqlite3.connect(self.path)
        with db:
            db.execute("UPDATE contents SET raw = x'7b7d' WHERE position = 3")
        db.close()
        self.chain.look()
        self.assertIsNone(self.chain.problem())
        self.steady += 3600
        self.chain.look()
        self.assertIn("content of record 3", self.chain.problem())
        # It must not go on as if nothing had happened, and nothing repairs it.
        self.steady += 3600
        self.chain.look()
        self.assertIn("content of record 3", self.chain.problem())

    def test_a_start_checks_the_newest_records_and_the_others_soon_after(self):
        """Otherwise every restart of a large recorder would stop the zone."""
        count = self.chain.verify().checked
        for number in range(1, count + 1):
            with self.subTest(number=number), patch.object(chains, "_PART", 2):
                self.change(
                    "CREATE TABLE copy AS SELECT * FROM contents",
                    f"UPDATE contents SET raw = x'7b7d' WHERE position = {number}",
                )
                late = self.chain.problem() is None
                self.assertEqual(late, number <= count - 2)
                for _ in range(count):
                    self.chain.look()
                self.assertIn(f"content of record {number} ", self.chain.problem())
                self.change(
                    "DELETE FROM contents",
                    "INSERT INTO contents SELECT * FROM copy",
                    "DROP TABLE copy",
                )
                self.assertIsNone(self.chain.problem())

    def test_the_whole_chain_is_checked_every_hour_in_parts(self):
        with patch.object(chains, "_PART", 2):
            self.chain = self.open()
            for _ in range(9):
                self.chain.look()
            db = sqlite3.connect(self.path)
            with db:
                db.execute("UPDATE contents SET raw = x'7b7d' WHERE position = 3")
            db.close()
            for _ in range(9):
                self.chain.look()
            self.assertIsNone(self.chain.problem())
            self.steady += 3600
            self.chain.look()
            self.assertIsNone(self.chain.problem())
            self.chain.look()
            self.assertIn("content of record 3", self.chain.problem())

    def test_what_cannot_even_be_read_is_found_too(self):
        self.change("UPDATE chain SET sender = CAST(x'ff' AS TEXT) WHERE position = 3")
        self.assertIn("record 3 cannot be read", self.chain.problem())
        self.assertEqual(self.chain.verify().checked, 2)

    def test_a_chain_that_was_broken_stays_so(self):
        """Somebody changed a record and changed it back. Who knows what else."""
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        for sender in ("x", PEP):
            with db:
                db.execute("UPDATE chain SET sender = ? WHERE position = 3", (sender,))
            self.steady += 3600
            self.chain.look()
            self.assertIn("record 3 was changed", self.chain.problem())
        self.assertIsNone(self.chain.verify().problem)

    def test_a_part_of_the_chain_can_be_verified(self):
        found = self.chain.verify(self.ids[1], self.ids[2])
        self.assertEqual((found.checked, found.problem), (2, None))
        self.change("UPDATE contents SET raw = x'7b7d' WHERE position = 4")
        self.assertIsNone(self.chain.verify(self.ids[1], self.ids[2]).problem)
        found = self.chain.verify(self.ids[1], self.ids[3])
        self.assertEqual(found.checked, 2)
        self.assertIn("content of record 4", found.problem)
        self.change("UPDATE chain SET record_hash = 'x' WHERE position = 2")
        found = self.chain.verify(self.ids[2], self.ids[2])
        self.assertIn("record 3 does not follow", found.problem)

    def test_only_a_known_part_can_be_verified(self):
        for first, last, code in (
            (self.ids[2], self.ids[1], "BAD_REQUEST"),
            ("fr-unknown", self.ids[1], "NOT_FOUND"),
            (self.ids[1], "fr-unknown", "NOT_FOUND"),
        ):
            with self.subTest(code=code), self.assertRaises(RecordRefused) as caught:
                self.chain.verify(first, last)
            self.assertEqual(caught.exception.code, code)

    def test_a_long_part_cannot_be_asked_for(self):
        """Checking takes time, and the program has other callers."""
        with self.assertRaises(RecordRefused) as caught:
            self.chain.verify(self.ids[0], self.ids[3], most=3)
        self.assertEqual(caught.exception.code, "BAD_REQUEST")
        self.assertEqual(self.chain.verify(*self.ids[1::2], most=3).checked, 3)


class Searching(ChainCase):
    def setUp(self):
        super().setUp()
        self.records = [
            decision(),
            decision(agent_id="agent:other", supervision="stable", reason=None),
            event(at=NOW + 10),
            decision(timestamp=write_time(NOW + 20)),
        ]
        for record in self.records:
            self.send(record)

    def found(self, **query):
        page = self.chain.search(Search(**query), by=AUDITOR)
        self.assertEqual(page.total, len(page.records))
        return [
            self.records.index(r["record"]) for r in page.records if r["sender"] == PEP
        ]

    def test_by_time_agent_type_and_result(self):
        for query, expected in (
            ({}, [0, 1, 2, 3]),
            ({"start": NOW + 1}, [2, 3]),
            ({"start": NOW + 10, "end": NOW + 20}, [2]),
            ({"end": NOW}, []),
            ({"agent_id": "agent:other"}, [1]),
            ({"agent_id": "agent:none"}, []),
            ({"record_type": "system_event", "end": NOW + 11}, [2]),
            ({"result": "denied"}, [0, 3]),
            ({"result": "allowed"}, [1]),
            ({"reason": "TRUST_INSUFFICIENT", "start": NOW + 1}, [3]),
        ):
            with self.subTest(query=query):
                self.assertEqual(self.found(**query), expected)

    def test_by_name_and_by_place(self):
        """The place in the chain says exactly what came later, whatever a clock said."""
        for query, expected in (
            ({"record_id": self.records[2]["record_id"]}, [2]),
            ({"record_id": "fr-unknown"}, []),
            ({"after": 0}, [0, 1, 2, 3]),
            ({"after": 2}, [2, 3]),
            ({"after": 1, "record_type": "authorization_decision"}, [1, 3]),
        ):
            with self.subTest(query=query):
                self.assertEqual(self.found(**query), expected)

    def test_what_was_deleted_can_have_been_found(self):
        """Whoever looks for everything since a moment has to know that it is not all."""
        self.send(event(), sender=ORACLE)
        self.now += 1000
        late = self.send(event())
        self.chain.delete(
            "SELECT position FROM chain WHERE sender != ?", (OWNER,), rule="a"
        )
        for query, expected in (
            ({}, {PEP: 5, ORACLE: 1}),
            ({"record_type": "system_event"}, {PEP: 2, ORACLE: 1}),
            ({"record_type": "soul_veto"}, {}),
            ({"after": 3}, {PEP: 2, ORACLE: 1}),
            ({"after": late.position}, {}),
            # Of these, only the time of their arrival is left.
            ({"start": NOW + 1000}, {PEP: 1}),
            ({"start": NOW + 1001}, {}),
        ):
            with self.subTest(query=query):
                page = self.chain.search(Search(**query), by=AUDITOR)
                self.assertEqual(page.deleted, expected)

    def test_every_search_is_recorded(self):
        self.chain.search(Search(agent_id="agent:other", limit=1), by=AUDITOR)
        (found,) = self.chain.search(Search(start=NOW + 21), by=AUDITOR).records or [0]
        self.assertEqual(found, 0)
        self.now += 100
        self.chain.search(Search(agent_id="agent:other"), by=AUDITOR)
        (found,) = self.chain.search(Search(start=NOW + 21), by=AUDITOR).records
        self.assertEqual(found["sender"], OWNER)
        self.assertEqual(found["record"]["record_type"], "system_event")
        self.assertEqual(
            found["record"]["content"],
            {
                "event": "records_searched",
                "by": AUDITOR,
                "query": {"agent_id": "agent:other"},
                "returned": [2],
            },
        )

    def test_pages_stay_the_same_while_records_arrive(self):
        search, seen = Search(limit=3), []
        for _ in range(3):
            page = self.chain.search(search, by=AUDITOR)
            self.assertEqual(page.total, 4)
            seen.append([r["sequence_number"] for r in page.records])
            self.send()
            if page.cursor is None:
                break
            search = Search(limit=3, cursor=page.cursor)
        self.assertEqual(seen, [[1, 2, 3], [4]])

    def test_the_last_full_page_has_no_other_after_it(self):
        page = self.chain.search(Search(limit=4), by=AUDITOR)
        self.assertEqual((len(page.records), page.cursor), (4, None))

    def test_a_page_is_never_too_large(self):
        for _ in range(3):
            self.send(event(text="x" * 300_000))
        search, sizes = Search(start=NOW, record_type="system_event"), []
        while True:
            page = self.chain.search(search, by=AUDITOR)
            sizes.append(len(json.dumps(page.records)))
            if page.cursor is None:
                break
            search = Search(start=NOW, record_type="system_event", cursor=page.cursor)
        self.assertEqual(len(sizes), 3)
        self.assertLess(max(sizes), 700_000)

    def test_a_record_that_fills_more_than_a_page_is_shown(self):
        self.send(event(text="x" * 600_000))
        page = self.chain.search(Search(start=NOW, cursor="5-4"), by=AUDITOR)
        self.assertEqual([r["sequence_number"] for r in page.records], [5])

    def test_a_cursor_that_was_made_up_is_refused(self):
        for cursor in ("", "1", "1-", "a-b", "-1-2", "1-2-3", "9" * 30 + "-1", "٣-٣"):
            with self.subTest(cursor=cursor), self.assertRaises(RecordRefused):
                self.chain.search(Search(cursor=cursor), by=AUDITOR)

    def test_a_deleted_index_entry_cannot_hide_a_record(self):
        self.change("DELETE FROM contents WHERE position = 1")
        self.assertIsNotNone(self.chain.problem())


if __name__ == "__main__":
    unittest.main()
