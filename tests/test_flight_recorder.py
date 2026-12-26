"""The recorder's chain head is kept outside the database it protects."""

import json
import sqlite3
from contextlib import closing
from hashlib import sha256
from shutil import copy
from unittest import main

import rfc8785

from kinetic_trust_service.v3 import local
from kinetic_trust_service.v3.flight_recorder import FlightRecorder
from kinetic_trust_service.v3.storage import ReportTarget
from tests.test_local_v3 import LocalCase


class FlightRecorderTests(LocalCase):
    def setUp(self):
        super().setUp()
        self.earlier = self.root / "earlier.sqlite"
        self.action("one").dispatch(self.target, now=1000)
        copy(self.target, self.earlier)
        self.action("two").dispatch(self.target, now=1000, clock_healthy=False)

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
            self.action("next").dispatch(target, now=1000)
        self.assertEqual(self.written(target), before)

    def test_intact_history_recovers_and_continues(self):
        self.assertEqual(
            [r["outcome"] for r in self.recover()], ["appended", "denied"]
        )
        self.action("three").dispatch(self.target, now=1000)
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
        self.action("other").dispatch(other, now=1000)
        copy(other, self.target)
        self.refused()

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
            self.action("three").dispatch(self.target, now=1000)
        self.assertEqual(self.written(), ["one"])
        self.assertEqual(len(self.recover()), 2)


if __name__ == "__main__":
    main()
