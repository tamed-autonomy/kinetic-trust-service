"""A Flight Recorder that goes on with the chain of a former one, without the others."""

import json
import sqlite3
import time
import unittest
from contextlib import closing

from kinetic_trust_service.server.common.files import write_public
from kinetic_trust_service.server.common.records import new_record
from kinetic_trust_service.server.recorder.app import UPGRADES, Recorder

from .test_backup import BackupCase

DAY = 24 * 60 * 60 * 1000
ORACLE = "oracle:zone:test:oracle-1"


class RecorderCase(BackupCase):
    def setUp(self):
        super().setUp()
        self.body = self.zone.declare(version=2)
        self.program = self.zone.program("recorder", upgrades=UPGRADES)
        self.make_key()

    def open(self):
        recorder = Recorder(self.program, self.zone.directory, ask=self.fail)
        self.addCleanup(recorder.program.close)
        return recorder

    def bring_back(self, number):
        """Copy the program, and go on with a new one from this copy."""
        for path in self.copies():
            path.unlink()
        self.make()
        name, self.new = f"recorder-{number}", self.new.with_name(f"new-{number}")
        self.restore(name=name)
        raw = self.zone.authority.issue(
            (self.new / "tls.csr").read_bytes(),
            kind="recorder",
            name=name,
            hosts=("localhost",),
        )
        write_public(self.new / "tls.pem", raw)
        self.body["programs"]["recorder"]["name"] = name
        self.body["version"] += 1
        self.zone.declare(**{k: v for k, v in self.body.items() if k != "zone"})
        self.program = self.new

    @staticmethod
    def turn(recorder):
        """Give each job of the program its turn."""
        for job in recorder.program.jobs:
            job()

    def events(self):
        with closing(sqlite3.connect(self.program / "state.db")) as db:
            rows = db.execute("SELECT raw FROM contents ORDER BY position")
            return [json.loads(raw)["content"]["event"] for (raw,) in rows]


class GoingOn(RecorderCase):
    def test_after_the_former_one_has_deleted_something(self):
        """It does that every day. This is no mistake in the chain of the new one, also
        not for the next one after it."""
        former = self.open()
        old = new_record(
            "trust_score_change",
            at=former.program.clock.milliseconds() - 4000 * DAY,
            content={},
        )
        former.chain.append(old, sender=ORACLE)
        self.turn(former)
        report = former.chain.verify()
        self.assertEqual((report.problem, report.deleted), (None, 1))
        former.program.close()
        for number in (2, 3):
            self.bring_back(number)
            recorder = self.open()
            self.turn(recorder)
            self.assertIsNone(recorder.chain.problem())
            self.assertIsNone(recorder.chain.verify().problem)
            recorder.program.close()
        self.assertEqual(self.events().count("chain_gap"), 2)

    def test_nothing_comes_before_the_gap(self):
        """Not even the news of a copy that was made before the first start."""
        former = self.open()
        self.turn(former)
        former.program.close()
        before = self.events()
        self.bring_back(2)
        time.sleep(0.01)
        self.make()
        recorder = self.open()
        self.turn(recorder)
        self.turn(recorder)
        self.assertEqual(
            self.events()[len(before) :], ["chain_gap", "program_started", "copy_made"]
        )

    def test_the_second_gap_begins_where_the_first_one_did(self):
        """It was copied before its first start, and lost."""
        former = self.open()
        self.turn(former)
        former.program.close()
        self.bring_back(2)
        first = self.copies()[0].name
        time.sleep(0.01)
        self.bring_back(3)
        recorder = self.open()
        self.turn(recorder)
        self.assertEqual(self.events().count("chain_gap"), 1)
        with recorder.program.store.read() as db:
            rows = db.execute("SELECT raw FROM contents ORDER BY position").fetchall()
        (gap,) = [
            content
            for (raw,) in rows
            if (content := json.loads(raw)["content"])["event"] == "chain_gap"
        ]
        self.assertEqual(gap["from"], "recorder:zone:test:recorder-1")
        stamp = gap["gap_start"].replace("-", "").replace(":", "")
        self.assertIn(stamp, first)

    def test_a_broken_chain_stays_as_it_is(self):
        """It is evidence. Copies are still made, but nothing is added to it."""
        recorder = self.open()
        self.turn(recorder)
        recorder.program.close()
        with closing(sqlite3.connect(self.program / "state.db")) as db, db:
            db.execute("UPDATE chain SET received_at = received_at + 1")
        self.make()
        with self.assertLogs("kinetic_trust_service.server", "ERROR"):
            recorder = self.open()
        before = self.events()
        self.turn(recorder)
        self.assertRegex(recorder.chain.problem(), "is broken")
        self.assertEqual(self.events(), before)


if __name__ == "__main__":
    unittest.main()
