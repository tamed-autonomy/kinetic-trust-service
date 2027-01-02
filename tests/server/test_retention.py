"""How long the Flight Recorder keeps a record, and what can stop its deletion."""

import hashlib
import random
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from unittest.mock import patch

from kinetic_trust_service.server.common.declaration import RECORDS
from kinetic_trust_service.server.common.records import new_record, write_time
from kinetic_trust_service.server.recorder import chain as chains
from kinetic_trust_service.server.recorder.chain import CHAIN_TABLES, Search
from kinetic_trust_service.server.recorder.retention import (
    HOLD_TABLES,
    HoldRefused,
    Retention,
)
from kinetic_trust_service.server.recorder.signatures import SIGNATURE_TABLES

from .test_chain import AUDITOR, ORACLE, OWNER, PEP, ChainCase
from .test_records import NOW, decision

DAY = 24 * 60 * 60 * 1000
OPERATOR = "operator:zone:test:robin"
DAYS = {name: rule["days"] for name, rule in RECORDS["kept"].items()}


def veto(at=NOW, **more):
    return new_record("soul_veto", at=at, content={}, supervision="silent_veto", **more)


class RetentionCase(ChainCase):
    tables = (CHAIN_TABLES, HOLD_TABLES, SIGNATURE_TABLES)
    sure = True

    def open(self):
        chain = super().open()
        self.days = dict(DAYS)
        self.retention = Retention(
            self.store,
            chain,
            days=self.days,
            declaration="1 sha256:0",
            sure=lambda: self.sure,
            now=lambda: self.now,
            steady=lambda: self.steady,
        )
        return chain

    def later(self, days):
        self.now += int(days * DAY)
        self.steady += 3600
        self.retention.look()

    def kept(self):
        """Return the positions whose contents are still there."""
        with self.store.read() as db:
            rows = db.execute("SELECT position FROM contents ORDER BY position")
            return [position for (position,) in rows]

    def positions(self):
        """Return the positions that the chain still has."""
        with self.store.read() as db:
            rows = db.execute("SELECT position FROM chain ORDER BY position")
            return [position for (position,) in rows]

    def events(self, name):
        """Return what the recorder itself recorded under this name."""
        found = self.chain.search(Search(record_type="system_event"), by=AUDITOR)
        contents = [each["record"]["content"] for each in found.records]
        return [each for each in contents if each.get("event") == name]

    def hold(self, **more):
        given = {
            "agent_id": None,
            "record_type": None,
            "start": None,
            "end": None,
            "authority": "Court order 12 of the district court",
            "reason": "A dispute about one payment",
            "reviewer": "The head of audit",
            "review_at": write_time(self.now + 30 * DAY),
            "ends_at": write_time(self.now + 90 * DAY),
            **more,
        }
        return self.retention.place(given, by=OPERATOR)

    def hold_refused(self, text, **more):
        with self.assertRaisesRegex(HoldRefused, text):
            self.hold(**more)


class Deleting(RetentionCase):
    def test_each_kind_of_record_has_its_own_time(self):
        self.send(decision())
        self.send(veto())
        self.later(DAYS["authorization_decision"] - 0.001)
        self.assertEqual(self.kept(), [1, 2])
        self.later(0.002)
        self.assertEqual(self.kept(), [2, 3])
        self.later(DAYS["soul_veto"] - DAYS["authorization_decision"])
        self.assertNotIn(2, self.kept())

    def test_the_chain_holds_and_says_what_is_gone(self):
        for record in (decision(), veto(), decision(), decision()):
            self.send(record)
        self.later(DAYS["authorization_decision"] + 1)
        (found,) = self.events("contents_deleted")
        self.assertEqual(
            found,
            {
                "event": "contents_deleted",
                "reason": "The declared time is over",
                "declaration": "1 sha256:0",
                "count": 3,
                "positions": [[1, 1], [3, 4]],
            },
        )
        report = self.chain.verify()
        self.assertEqual((report.problem, report.checked, report.deleted), (None, 6, 3))
        self.assertIsNone(self.open().problem())

    def test_the_time_begins_with_the_event(self):
        """A record that waited with its sender is not kept longer for it."""
        self.send(decision(timestamp=write_time(NOW - 10 * DAY)))
        self.send(decision(timestamp=write_time(NOW + 10 * DAY)))
        self.later(DAYS["authorization_decision"] - 9)
        self.assertEqual(self.kept()[0], 2)
        self.later(10)
        self.assertNotIn(2, self.kept())

    def test_what_is_deleted_is_gone_from_the_files(self):
        self.send(decision(agent_id="agent:somebody", reason="something personal"))
        files = [self.path, self.path.with_name("state.db-wal")]
        self.assertTrue(any(b"personal" in f.read_bytes() for f in files))
        self.later(DAYS["authorization_decision"] + 1)
        for text in (b"personal", b"somebody"):
            self.assertFalse(any(text in f.read_bytes() for f in files))

    def test_nothing_stays_between_the_records_that_are_kept(self):
        """SQLite moves rows to other pages, and leaves copies in the old ones."""
        rng = random.Random(1)
        with self.store.write() as db:
            for number in range(4000):
                word, record = rng.choice((("gone", decision()), ("kept", veto())))
                record.update(
                    agent_id=f"agent:{rng.getrandbits(128):032x}:{word}",
                    reason=f"{word}-reason-{number}",
                    content={"text": f"{word}-text-" + "x" * rng.randrange(300)},
                )
                self.chain._append(db, record, OWNER, None)
        self.later(DAYS["authorization_decision"] + 1)
        raw = self.path.read_bytes()
        for word in (b":%s", b"%s-reason", b"%s-text"):
            self.assertIn(word % b"kept", raw)
            self.assertNotIn(word % b"gone", raw)

    def test_the_file_is_written_anew_once_a_day_if_something_was_deleted(self):
        with patch.object(self.store, "rewrite", wraps=self.store.rewrite) as rewrite:
            # The last program may have ended before it did this.
            self.retention.look()
            self.assertEqual(rewrite.call_count, 1)
            self.later(2)
            self.steady += 24 * 3600
            self.later(1)
            self.assertEqual(rewrite.call_count, 1)
            for count, wait in ((2, 0), (2, 3600), (3, 22 * 3600)):
                self.steady += wait
                self.send(decision(timestamp=write_time(self.now - 400 * DAY)))
                self.later(0)
                self.assertEqual(rewrite.call_count, count)

    def test_a_full_disk_does_not_end_the_program(self):
        full = sqlite3.OperationalError("database or disk is full")
        with patch.object(self.store, "rewrite", side_effect=full):
            self.retention.look()
        self.assertIn("disk is full", self.retention.warnings()[0])
        self.later(0)
        self.assertEqual(self.retention.warnings(), [])

    def test_all_that_is_due_goes_in_small_parts(self):
        """Nobody can send a record while a part is being deleted."""
        for _ in range(7):
            self.send(decision())
        with patch.object(chains, "_LONGEST_DELETION", 3):
            self.later(DAYS["authorization_decision"] + 1)
        self.assertEqual(self.kept(), [8, 9, 10])
        counts = [found["count"] for found in self.events("contents_deleted")]
        self.assertEqual(counts, [3, 3, 1])

    def test_nothing_is_recorded_when_nothing_is_due(self):
        self.send(decision())
        for _ in range(3):
            self.later(1)
        self.assertEqual(self.kept(), [1])

    def test_it_looks_every_hour(self):
        self.send(decision())
        self.retention.look()
        self.now += (DAYS["authorization_decision"] + 1) * DAY
        self.steady += 3599
        self.retention.look()
        self.assertEqual(self.kept(), [1])
        self.steady += 1
        self.retention.look()
        self.assertEqual(self.kept(), [2])

    def test_a_deletion_that_fails_changes_nothing(self):
        self.send(decision())
        with self.store.write() as db:
            db.execute(
                """CREATE TRIGGER crash BEFORE DELETE ON contents
                   BEGIN SELECT RAISE(ABORT, 'crash'); END"""
            )
        with self.assertRaises(sqlite3.Error):
            self.later(DAYS["authorization_decision"] + 1)
        self.assertEqual(self.kept(), [1])
        self.assertEqual(self.chain.verify().checked, 1)

    def test_a_sender_that_repeats_a_deleted_record_can_go_on(self):
        record = decision()
        first = self.send(record)
        self.later(DAYS["authorization_decision"] + 1)
        self.assertEqual(self.send(record).position, first.position)
        self.refused("RECORD_CONFLICT", record, sender=ORACLE)

    def test_the_record_of_a_deletion_stays_as_long_as_it_is_needed(self):
        """Without it, nobody could tell the deletion from a loss."""
        self.send(decision())
        self.later(DAYS["authorization_decision"] + 1)
        self.later(DAYS["system_event"] + 1)
        self.assertEqual(self.kept(), [2])
        self.later(DAYS["chain"])
        self.assertNotIn(1, self.positions())
        self.later(1)
        self.assertNotIn(2, self.kept())
        self.assertIsNone(self.chain.verify().problem)
        self.assertIsNone(self.open().problem())

    def test_pages_go_on_while_records_are_deleted(self):
        """A reader gets what is still there, and nothing twice."""
        for number in range(6):
            self.send(veto() if number % 2 else decision())
        first = self.chain.search(Search(limit=2), by=AUDITOR)
        self.assertEqual([r["sequence_number"] for r in first.records], [1, 2])
        self.later(DAYS["authorization_decision"] + 1)
        found, cursor = [], first.cursor
        while cursor:
            page = self.chain.search(Search(limit=2, cursor=cursor), by=AUDITOR)
            found += [r["sequence_number"] for r in page.records]
            self.assertEqual(page.total, 3)
            cursor = page.cursor
        self.assertEqual(found, [4, 6])


class Tampering(RetentionCase):
    """A deletion that the recorder did not record is a loss."""

    def setUp(self):
        super().setUp()
        self.send(decision())
        self.send(veto())
        self.send(veto())
        self.later(DAYS["authorization_decision"] + 1)
        self.assertEqual(self.kept(), [2, 3, 4])

    def test_every_other_loss_is_found(self):
        self.store.close()
        whole = self.path.read_bytes()
        gone = "DELETE FROM contents WHERE position = 2"
        for statements, text in (
            ((gone,), "the content of record 2 is missing"),
            (
                (gone, "UPDATE chain SET deleted_by = 4 WHERE position = 2"),
                "record 4 does not name",
            ),
            (
                (gone, "UPDATE chain SET deleted_by = 3 WHERE position = 2"),
                "record 3 does not name",
            ),
            (
                (gone, "UPDATE chain SET deleted_by = 9 WHERE position = 2"),
                "record 9 does not name",
            ),
            (
                (gone, "UPDATE chain SET deleted_by = 1 WHERE position = 2"),
                "record 1 does not name",
            ),
            (("UPDATE chain SET deleted_by = NULL WHERE position = 1",), "is missing"),
            (("UPDATE chain SET deleted_by = 4 WHERE position = 2",), "still here"),
        ):
            with self.subTest(statements=statements):
                self.change(*statements)
                self.assertRegex(self.chain.problem() or "", text)
                report = self.chain.verify()
                self.assertLessEqual(report.deleted, report.checked)
                self.store.close()
                self.path.write_bytes(whole)

    def test_only_the_recorder_can_record_a_deletion(self):
        """Otherwise a program could cover up the loss of its own records."""
        said = {"event": "contents_deleted", "positions": [[2, 2]]}
        by = self.send(new_record("system_event", at=self.now, content=said)).position
        self.change(
            "DELETE FROM contents WHERE position = 2",
            f"UPDATE chain SET deleted_by = {by} WHERE position = 2",
        )
        self.assertIn(f"record {by} does not name", self.chain.problem())

    def test_a_changed_record_of_a_deletion_explains_nothing(self):
        """Also if only a part is checked, in which that record is not."""
        with self.store.read() as db:
            (name,) = db.execute(
                "SELECT record_id FROM chain WHERE position = 2"
            ).fetchone()
        self.change(
            "UPDATE contents SET raw = "
            "CAST(replace(CAST(raw AS TEXT), '[[1,1]]', '[[1,2]]') AS BLOB) "
            "WHERE position = 4",
            "DELETE FROM contents WHERE position = 2",
            "UPDATE chain SET deleted_by = 4 WHERE position = 2",
        )
        report = self.chain.verify(name, name)
        self.assertIn("record 4 does not name", report.problem)

    def test_a_deletion_whose_record_cannot_be_read_is_not_explained(self):
        self.change(
            "UPDATE chain SET content_hash = CAST(x'ff' AS TEXT) WHERE position = "
            "(SELECT max(deleted_by) FROM chain)"
        )
        self.assertRegex(
            self.chain.problem(), r"record \d+ does not name the deleted record 1$"
        )

    def test_a_part_can_be_checked_without_the_record_of_the_deletion(self):
        with self.store.read() as db:
            (first,) = db.execute(
                "SELECT record_id FROM chain WHERE position = 1"
            ).fetchone()
        report = self.chain.verify(first, first)
        self.assertEqual((report.problem, report.checked, report.deleted), (None, 1, 1))


class Shortening(RetentionCase):
    """The fingerprints have a declared time as well."""

    def setUp(self):
        super().setUp()
        self.short = {**dict.fromkeys(self.days, 10), "chain": 20}
        self.days.update(self.short)

    def test_the_oldest_part_of_the_chain_goes(self):
        for _ in range(3):
            self.send(decision())
        self.later(11)
        self.assertEqual(self.chain.verify().checked, 4)
        self.send(decision())
        self.later(9.5)
        found = self.events("chain_shortened")
        self.assertEqual(
            [(each["up_to"], each["record_hash"][:7]) for each in found],
            [(3, "sha256:")],
        )
        self.assertIsNone(self.chain.problem())
        self.assertIsNone(self.open().problem())
        with self.store.read() as db:
            rows = db.execute("SELECT min(position) FROM chain").fetchone()
        self.assertEqual(rows, (4,))
        # And once more, on top of a chain that was shortened before.
        self.later(12)
        self.later(21)
        self.assertIsNone(self.open().problem())

    def test_a_long_part_goes_in_several_steps(self):
        """Nobody can send a record during one of them."""
        for _ in range(7):
            self.send(decision())
        self.later(11)
        with patch.object(chains, "_LONGEST_CUT", 3):
            self.later(9.5)
        found = [each["up_to"] for each in self.events("chain_shortened")]
        self.assertEqual(found, [3, 6, 7])
        self.assertIsNone(self.open().problem())

    def test_a_check_goes_on_after_a_shortening(self):
        for _ in range(7):
            self.send(decision())
        with patch.object(chains, "_PART", 2):
            self.chain = self.open()
            self.days.update(self.short)
            self.chain.look()
            self.later(11)
            self.later(9.5)
            self.assertGreater(self.positions()[0], 7)
            for _ in range(9):
                self.chain.look()
            self.assertIsNone(self.chain.problem())
            # It must not take an empty part for the end of the chain.
            first = self.positions()[0]
            db = sqlite3.connect(self.path)
            with db:
                db.execute("UPDATE chain SET sender = 'x' WHERE position = ?", (first,))
            db.close()
            self.steady += 3600
            self.chain.look()
        self.assertIn(f"record {first} was changed", self.chain.problem())

    def test_a_record_that_is_kept_keeps_all_that_follow(self):
        self.send(decision(agent_id="agent:a"))
        self.send(decision())
        self.hold(agent_id="agent:a")
        self.later(21)
        self.later(21)
        self.assertEqual(self.kept()[0], 1)
        self.assertGreater(self.chain.verify().checked, 3)

    def test_the_newest_record_always_stays(self):
        self.send(decision())
        for _ in range(10):
            self.later(21)
        self.assertGreaterEqual(self.chain.verify().checked, 1)
        self.assertGreater(self.send(decision()).position, 1)

    def test_a_sender_that_was_away_for_long_can_go_on(self):
        self.send(decision())
        for _ in range(4):
            self.later(21)
        self.send(decision())

    def test_the_record_of_a_shortening_stays_as_long_as_it_is_needed(self):
        self.send(decision())
        self.later(21)
        self.assertEqual((self.positions(), self.kept()), ([2, 3], [2, 3]))
        self.later(11)
        self.assertEqual((self.positions(), self.kept()), ([2, 3, 4], [3, 4]))
        self.assertIsNone(self.open().problem())

    def test_a_shortening_names_the_last_record(self):
        """Somebody else could cut off more, and point to the same record."""
        for _ in range(3):
            self.send(decision())
        self.later(21)
        with self.store.read() as db:
            rows = db.execute("SELECT position, record_hash FROM chain").fetchall()
            cut = db.execute("SELECT * FROM shortened").fetchone()
        (position, record_hash), *_ = rows
        self.assertGreater(cut[2], position)
        self.change(
            f"DELETE FROM contents WHERE position = {position}",
            f"DELETE FROM chain WHERE position = {position}",
            f"UPDATE shortened SET position = {position}, "
            f"record_hash = '{record_hash}'",
        )
        self.assertIn("does not name the end", self.chain.problem())

    def test_a_shortening_that_was_not_recorded_is_found(self):
        for _ in range(3):
            self.send(decision())
        self.later(1)
        with self.store.read() as db:
            (known,) = db.execute(
                "SELECT record_hash FROM chain WHERE position = 2"
            ).fetchone()
        for by in (3, 9):
            with self.subTest(by=by):
                self.change(
                    "DELETE FROM contents WHERE position < 3",
                    "DELETE FROM chain WHERE position < 3",
                    "DELETE FROM shortened",
                    f"INSERT INTO shortened VALUES (2, '{known}', {by})",
                )
                self.assertIn("does not name", self.chain.problem())

    def test_a_sender_that_forgot_what_came_since_is_noticed(self):
        """Its receipt is older than the chain, but the chain has newer ones."""
        self.send(decision())
        old = self.last[PEP]
        for _ in range(3):
            self.later(21)
        self.send(decision())
        self.assertNotIn(1, self.positions())
        self.refused("SENDER_IS_BEHIND", after=old)

    def test_a_shortening_that_cannot_be_read_is_found(self):
        for _ in range(3):
            self.send(decision())
        self.later(21)
        self.later(21)
        self.assertIsNone(self.chain.problem())
        with self.store.read() as db:
            (by,) = db.execute("SELECT by FROM shortened").fetchone()
        for raw in (b"no json", b"[]", b"{}", b'{"content": []}', b"\xff"):
            digest = "sha256:" + hashlib.sha256(raw).hexdigest()
            with self.subTest(raw=raw):
                self.change(
                    f"UPDATE contents SET salt = x'', raw = x'{raw.hex()}' "
                    f"WHERE position = {by}",
                    f"UPDATE chain SET content_hash = '{digest}' WHERE position = {by}",
                )
                self.assertIn("does not name", self.chain.problem())

    def test_a_record_before_the_chain_begins_is_missing(self):
        self.send(decision())
        self.change(
            "DELETE FROM contents WHERE position = 1",
            "DELETE FROM chain WHERE position = 1",
        )
        self.assertIsNone(self.chain.problem())
        self.refused("RECORDER_IS_BEHIND")


class Holding(RetentionCase):
    def test_a_hold_keeps_what_a_search_with_its_scope_finds(self):
        records = (
            decision(agent_id="agent:a"),
            decision(agent_id="agent:b"),
            decision(agent_id="agent:a", timestamp=write_time(NOW + DAY)),
            veto(agent_id="agent:a"),
            new_record("attestation", at=NOW, content={}),
        )
        for name, scope, expected in (
            ("agent", {"agent_id": "agent:a"}, [1, 3, 4]),
            ("type", {"record_type": "soul_veto"}, [4]),
            ("start", {"start": write_time(NOW + DAY)}, [3]),
            ("end", {"end": write_time(NOW + DAY)}, [1, 2, 4, 5]),
            (
                "all",
                {"agent_id": "agent:a", "record_type": "authorization_decision"},
                [1, 3],
            ),
        ):
            with self.subTest(name=name):
                self.setUp()
                for kind in ("soul_veto", "authorization_decision", "attestation"):
                    self.days[kind] = 30
                for record in records:
                    self.send(record)
                found = self.hold(**scope)
                self.assertEqual(found["records"], len(expected))
                self.later(40)
                self.assertEqual([n for n in self.kept() if n < 6], expected)

    def test_a_hold_ends_by_itself(self):
        self.days["authorization_decision"] = 30
        self.send(decision(agent_id="agent:a"))
        hold = self.hold(agent_id="agent:a")
        self.later(89)
        self.assertIn(1, self.kept())
        self.later(1.1)
        self.assertNotIn(1, self.kept())
        self.assertEqual(self.retention.holds(), [])
        (ended,) = self.events("hold_ended")
        self.assertEqual(
            (ended["hold_id"], ended["by"], ended["reason"]),
            (hold["hold_id"], OWNER, "Its last day has passed"),
        )

    def test_an_operator_can_be_faster_than_the_last_day(self):
        names = [self.hold(agent_id="agent:a")["hold_id"] for _ in range(20)]
        self.now += 91 * DAY
        self.steady += 3600

        def end():
            for name in reversed(names):
                with suppress(HoldRefused):
                    self.retention.end(name, "The case is closed", by=OPERATOR)

        with ThreadPoolExecutor(1) as other:
            ending = other.submit(end)
            self.retention.look()
            ending.result()
        self.assertEqual(self.retention.holds(), [])
        self.assertEqual(len(self.events("hold_ended")), 20)

    def test_an_operator_ends_a_hold(self):
        self.days["authorization_decision"] = 30
        self.send(decision(agent_id="agent:a"))
        hold = self.hold(agent_id="agent:a")
        self.later(40)
        self.retention.end(hold["hold_id"], "The case is closed", by=OPERATOR)
        self.assertIn(1, self.kept())
        self.later(0)
        self.assertNotIn(1, self.kept())
        (ended,) = self.events("hold_ended")
        self.assertEqual(
            (ended["by"], ended["reason"]), (OPERATOR, "The case is closed")
        )
        with self.assertRaisesRegex(HoldRefused, "reason"):
            self.retention.end(
                self.hold(agent_id="agent:a")["hold_id"], "", by=OPERATOR
            )
        for name in (hold["hold_id"], "hold-1"):
            with self.assertRaisesRegex(HoldRefused, "no such hold"):
                self.retention.end(name, "again", by=OPERATOR)

    def test_every_hold_is_recorded_whole(self):
        hold = self.hold(agent_id="agent:a")
        receipt = hold.pop("receipt")
        (placed,) = self.events("hold_placed")
        self.assertEqual(placed, {"event": "hold_placed", **hold})
        # An old copy of the database would not know this record.
        found = self.chain.verify(receipt["record_id"], receipt["record_id"])
        self.assertEqual((found.checked, found.problem), (1, None))
        with self.store.read() as db:
            row = db.execute(
                "SELECT position, record_hash FROM chain WHERE record_id = ?",
                (receipt["record_id"],),
            ).fetchone()
        self.assertEqual(row, (receipt["chain_position"], receipt["record_hash"]))
        self.assertEqual((hold["by"], hold.pop("records")), (OPERATOR, 0))
        self.assertEqual(self.retention.holds(), [hold])
        self.open()
        self.assertEqual(self.retention.holds(), [hold])

    def test_a_hold_that_cannot_be_recorded_does_not_count(self):
        with (
            patch.object(self.retention._chain, "add", side_effect=sqlite3.Error),
            self.assertRaises(sqlite3.Error),
        ):
            self.hold(agent_id="agent:a")
        self.assertEqual(self.retention.holds(), [])

    def test_a_hold_says_what_the_rfc_asks_for(self):
        """KTP-AUDIT: scope, authority, end date and review date."""
        a = {"agent_id": "agent:a"}
        self.hold_refused("scope")
        self.hold_refused("authority", **a, authority=" ")
        self.hold_refused("reason", **a, reason="")
        self.hold_refused("reviewer", **a, reviewer=5)
        self.hold_refused("agent_id", agent_id="")
        self.hold_refused("record_type", record_type="veto")
        self.hold_refused("start", start="yesterday")
        self.hold_refused("start", start=5)
        self.hold_refused("before", start=write_time(NOW), end=write_time(NOW))
        self.hold_refused("review_at", **a, review_at=write_time(NOW))
        self.hold_refused("review_at", **a, review_at=write_time(NOW + 91 * DAY))
        self.hold_refused("review_at", **a, review_at=None)
        self.hold_refused("366 days", **a, ends_at=write_time(NOW + 367 * DAY))
        self.hold_refused("exactly", **a, more=1)
        self.assertEqual(self.retention.holds(), [])

    def test_a_review_that_is_due_shows(self):
        hold = self.hold(agent_id="agent:a")
        self.later(29)
        self.assertEqual(self.retention.warnings(), [])
        self.later(1)
        (found,) = self.retention.warnings()
        self.assertIn(hold["hold_id"], found)
        self.assertIn("The head of audit", found)


class Doubt(RetentionCase):
    """A clock that is wrong at the start could delete everything at once."""

    def setUp(self):
        super().setUp()
        self.sure = False
        self.send(decision())
        self.later(0)

    def test_after_a_long_time_somebody_has_to_confirm_the_date(self):
        self.later(30)
        self.assertEqual(self.retention.warnings(), [])
        self.later(400)
        self.assertEqual(self.kept(), [1])
        (found,) = self.retention.warnings()
        self.assertIn("nothing is deleted", found)
        self.assertIn(write_time(NOW + 30 * DAY)[:10], found)
        # A restart, and more time, change nothing.
        self.chain = self.open()
        self.later(1)
        self.assertEqual(self.kept(), [1])
        self.assertEqual(len(self.retention.warnings()), 1)

        self.retention.confirm(write_time(self.now)[:10], by=OPERATOR)
        self.assertEqual(self.retention.warnings(), [])
        self.later(0)
        self.assertNotIn(1, self.kept())
        (confirmed,) = self.events("date_confirmed")
        self.assertEqual(
            confirmed,
            {
                "event": "date_confirmed",
                "date": write_time(self.now)[:10],
                "before": write_time((NOW + 30 * DAY) // 1000 * 1000),
                "by": OPERATOR,
            },
        )

    def test_time_servers_are_enough(self):
        self.sure = True
        self.later(400)
        self.assertNotIn(1, self.kept())
        self.assertEqual(self.retention.warnings(), [])

    def test_a_hold_does_not_end_either(self):
        self.hold(agent_id="agent:a")
        self.later(400)
        self.assertEqual(len(self.retention.holds()), 1)

    def test_another_date_confirms_nothing(self):
        self.later(400)
        for date in ("2020-01-01", "today", None, write_time(self.now)):
            with self.subTest(date=date), self.assertRaises(HoldRefused):
                self.retention.confirm(date, by=OPERATOR)
        self.assertEqual(len(self.retention.warnings()), 1)

    def test_the_day_can_be_another_one_elsewhere(self):
        """The recorder counts in UTC. The operator reads a calendar."""
        self.later(400)
        for days in (-1, 0, 1):
            self.retention.confirm(write_time(self.now + days * DAY)[:10], by=OPERATOR)
        with self.assertRaises(HoldRefused):
            self.retention.confirm(write_time(self.now + 2 * DAY)[:10], by=OPERATOR)


class LongLists(RetentionCase):
    def test_a_deletion_with_many_gaps_can_be_checked(self):
        for number in range(40):
            self.send(veto() if number % 2 else decision())
        self.later(DAYS["authorization_decision"] + 1)
        (found,) = self.events("contents_deleted")
        self.assertEqual(found["positions"], [[n, n] for n in range(1, 41, 2)])
        self.assertEqual(self.chain.verify().deleted, 20)
