"""The recorder's chain head is kept outside the database it protects."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from itertools import count
from shutil import copy
from unittest import main
from unittest.mock import patch

import rfc8785

from kinetic_trust_service.v3 import local
from kinetic_trust_service.v3.flight_recorder import FlightRecorder
from kinetic_trust_service.v3.storage import ReportTarget
from tests.test_local_v3 import LocalCase


class FlightRecorderTests(LocalCase):
    def setUp(self):
        super().setUp()
        self.numbers = count()
        self.earlier = self.root / "earlier.sqlite"
        self.action("one").dispatch(self.target)
        copy(self.target, self.earlier)
        second = self.action("two")
        self.clock.healthy = False
        second.dispatch(self.target)
        self.clock.healthy = True

    def edit(self, *statements, target=None):
        with closing(sqlite3.connect(target or self.target)) as db, db:
            for statement in statements:
                db.execute(*statement)

    def refused(self, target=None):
        """Neither recovery nor a further write may accept the altered history."""
        target = target or self.target
        with self.assertRaisesRegex(RuntimeError, "Flight Recorder"):
            self.recover(target)
        before = self.written(target)
        with self.assertRaisesRegex(RuntimeError, "Flight Recorder"):
            self.action(f"next-{next(self.numbers)}").dispatch(target)
        self.assertEqual(self.written(target), before)

    def test_intact_history_recovers_and_continues(self):
        self.assertEqual(
            [r["outcome"] for r in self.recover()], ["appended", "denied"]
        )
        self.action("three").dispatch(self.target)
        self.assertEqual(self.recover()[-1]["outcome"], "appended")

    def test_newest_record_cannot_be_deleted(self):
        self.edit(("DELETE FROM flight_record WHERE sequence=2",))
        self.refused()

    def test_whole_history_cannot_be_deleted(self):
        self.edit(("DELETE FROM flight_record",), ("DELETE FROM report",))
        self.refused()

    def test_earlier_copy_cannot_be_restored(self):
        copy(self.earlier, self.target)
        self.refused()

    def test_denial_cannot_be_rewritten_with_valid_digests(self):
        with closing(sqlite3.connect(self.target)) as db:
            ((raw,),) = db.execute(
                "SELECT record_bytes FROM flight_record WHERE sequence=2"
            )
        record = json.loads(raw)
        record["reason"] = "NATIVE_EVALUATION_RESTRICTED"
        raw = rfc8785.dumps(record)
        digest = "sha256:" + sha256(raw).hexdigest()
        self.edit(
            (
                "UPDATE flight_record SET record_bytes=?, record_digest=? WHERE sequence=2",
                (raw, digest),
            )
        )
        self.refused()

    def test_history_of_another_target_cannot_be_substituted(self):
        other = self.root / "other.sqlite"
        self.action("other").dispatch(other)
        copy(other, self.target)
        self.refused()

    def test_target_cannot_choose_which_anchor_is_checked(self):
        """A table in the target can shadow SQLite's list of open databases."""
        other = self.root / "other.sqlite"
        self.action("other").dispatch(other)
        for named in (self.root / "never-anchored.sqlite", other):
            with self.subTest(named=named.name):
                copy(other, self.target)
                self.edit(
                    ("CREATE TABLE pragma_database_list(seq, name, file)",),
                    (
                        "INSERT INTO pragma_database_list VALUES (0, 'main', ?)",
                        (str(named.resolve()),),
                    ),
                )
                if named != other:
                    self.edit(
                        ("DELETE FROM flight_record",), ("DELETE FROM report",)
                    )
                self.refused()
        self.assertEqual(len(self.recover(other)), 1)

    def test_duplicate_effects_cannot_hide_behind_one_record(self):
        """Hiding the unique index lets a writer repeat an effect."""
        with closing(sqlite3.connect(self.target)) as db:
            schema = list(db.execute("SELECT * FROM sqlite_master WHERE tbl_name='report'"))
        remove = ("DELETE FROM sqlite_master WHERE tbl_name='report'",)
        add = "INSERT INTO sqlite_master VALUES (?, ?, ?, ?, ?)"
        ((page,),) = [row[3:4] for row in schema if row[0] == "table"]
        plain = "CREATE TABLE report (replay_domain, request_id)"
        self.edit(
            ("PRAGMA writable_schema=ON",),
            remove,
            (add, ("table", "report", "report", page, plain)),
        )
        self.edit(("INSERT INTO report SELECT * FROM report",))
        self.edit(
            ("PRAGMA writable_schema=ON",), remove, *((add, row) for row in schema)
        )
        self.assertEqual(self.written(), ["one", "one"])
        self.refused()

    def test_target_holds_only_the_expected_tables(self):
        """A view or trigger could answer the recorder and the reader differently."""
        intact = copy(self.target, self.root / "intact.sqlite")
        view = """CREATE VIEW report AS SELECT replay_domain, request_id FROM effects"""
        for name, statements in {
            "view": ("ALTER TABLE report RENAME TO effects", view),
            "definition": (
                "ALTER TABLE report RENAME TO effects",
                """CREATE TABLE report (replay_domain TEXT NOT NULL,
                   request_id TEXT NOT NULL COLLATE NOCASE,
                   PRIMARY KEY (replay_domain, request_id))""",
                "INSERT INTO report SELECT * FROM effects",
                "DROP TABLE effects",
            ),
            "trigger": (
                """CREATE TRIGGER extra AFTER INSERT ON flight_record
                   BEGIN SELECT 1; END""",
            ),
        }.items():
            with self.subTest(changed=name):
                copy(intact, self.target)
                self.edit(*((statement,) for statement in statements))
                self.refused()
        copy(intact, self.target)
        self.assertEqual(len(self.recover()), 2)

    def test_target_cannot_be_replaced_by_a_link(self):
        used, fresh = self.root / "used.sqlite", self.root / "fresh.sqlite"
        self.action("other").dispatch(used)
        ReportTarget(fresh, b"{}", FlightRecorder(self.ledger))
        for other in (used, fresh):
            with self.subTest(other=other.name):
                self.target.unlink()
                self.target.symlink_to(other)
                self.refused()

    def test_altered_older_history_stops_the_next_dispatch(self):
        intact = copy(self.target, self.root / "intact.sqlite")
        for name, statements in {
            "oldest record and its effect": (
                "DELETE FROM flight_record WHERE sequence=1",
                "DELETE FROM report",
            ),
            "effect": ("DELETE FROM report",),
            "older bytes": (
                "UPDATE flight_record SET record_bytes=x'7b7d' WHERE sequence=1",
            ),
            "newest bytes": (
                "UPDATE flight_record SET record_bytes=x'7b7d' WHERE sequence=2",
            ),
            "unreadable bytes": (
                "UPDATE flight_record SET record_bytes=x'ff' WHERE sequence=2",
            ),
            "missing value": (
                "UPDATE flight_record SET record_bytes=7 WHERE sequence=2",
            ),
        }.items():
            with self.subTest(changed=name):
                copy(intact, self.target)
                self.edit(*((statement,) for statement in statements))
                self.refused()
        copy(intact, self.target)
        self.assertEqual(len(self.recover()), 2)

    def test_wal_mode_is_refused_because_it_splits_the_commit(self):
        for database in (self.target, self.ledger):
            with self.subTest(database=database.name):
                self.edit(("PRAGMA journal_mode=wal",), target=database)
                with self.assertRaisesRegex(RuntimeError, "WAL"):
                    self.recover()
                with self.assertRaisesRegex(RuntimeError, "WAL"):
                    self.action(f"next-{database.stem}").dispatch(self.target)
                self.edit(("PRAGMA journal_mode=delete",), target=database)
        self.assertEqual(len(self.recover()), 2)

    def test_concurrent_dispatches_keep_one_chain(self):
        actions = [self.action(f"parallel-{index}") for index in range(24)]
        with ThreadPoolExecutor(8) as pool:
            outcomes = list(
                pool.map(lambda a: a.dispatch(self.target), actions)
            )
        self.assertTrue(all(outcome.dispatched for outcome in outcomes))
        self.assertEqual(len(self.recover()), 2 + len(actions))

    def test_recovery_reads_target_and_anchor_in_one_state(self):
        """A write between the two reads would look like tampering."""
        check = FlightRecorder._check_anchor

        def during(recorder, connection, head):
            with closing(sqlite3.connect(self.target, timeout=0)) as writer:
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    with writer:
                        writer.execute("DELETE FROM report")
            return check(recorder, connection, head)

        with patch.object(FlightRecorder, "_check_anchor", during):
            self.assertEqual(len(self.recover()), 2)

    def test_unanchored_history_is_not_reported_as_intact(self):
        other = FlightRecorder(self.root / "other-ledger.sqlite")
        ReportTarget(self.root / "other.sqlite", b"{}", other)
        with self.assertRaisesRegex(RuntimeError, "does not match its anchor"):
            local.recover_reports(self.target, ledger=other.anchor)
        with self.assertRaises(sqlite3.OperationalError):
            local.recover_reports(self.target, ledger=self.root / "missing.sqlite")
        self.assertFalse((self.root / "missing.sqlite").exists())

    def test_anchor_must_be_outside_the_target(self):
        with self.assertRaisesRegex(ValueError, "outside its target"):
            FlightRecorder(self.target).connect(self.target)

    def test_effect_record_and_anchor_commit_together(self):
        self.edit(
            (
                """CREATE TRIGGER stop BEFORE UPDATE ON flight_head
                   BEGIN SELECT RAISE(ABORT, 'anchor unavailable'); END""",
            ),
            target=self.ledger,
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "anchor unavailable"):
            self.action("three").dispatch(self.target)
        self.assertEqual(self.written(), ["one"])
        self.assertEqual(len(self.recover()), 2)


if __name__ == "__main__":
    main()
