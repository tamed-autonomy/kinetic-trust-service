"""Durable admission through independent SQLite connections."""

import json
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest import TestCase, main
from unittest.mock import patch

from kinetic_trust_service.v3.storage import ReplayLedger
from tests.test_local_v3 import LocalCase

VECTORS = Path(__file__).with_name("replay_vectors.json")

# The table that earlier releases created, which allowed one request per proof ID.
EARLIER_TABLE = """CREATE TABLE IF NOT EXISTS reservations (
                domain TEXT NOT NULL, request_id TEXT NOT NULL,
                request_digest TEXT NOT NULL, proof_digest TEXT NOT NULL,
                issuer TEXT NOT NULL, jti TEXT NOT NULL,
                PRIMARY KEY(domain, request_id), UNIQUE(domain, issuer, jti))"""


class LedgerCase(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "ledger.sqlite"
        self.scope = dict(
            replay_domain="shared",
            request_id="one",
            request_digest="a",
            proof_digest="p",
            issuer="oracle",
            proof_jti="first",
        )

    def reserve(self, **changes):
        return ReplayLedger(self.path).reserve(**{**self.scope, **changes})

    def query(self, statement):
        with closing(sqlite3.connect(self.path)) as db:
            return list(db.execute(statement))


class ReplayTests(LedgerCase):
    def test_lost_file_is_not_created_again(self):
        ledger = ReplayLedger(self.path, holds_issuances=True)
        with self.assertLogs("kinetic_trust_service.v3", "ERROR"):
            self.assertEqual(ledger.reserve(**self.scope), "RB_REPLAY_STATE")
        self.assertFalse(self.path.exists())

    def test_distinguishes_replay_and_collisions(self):
        self.assertEqual(self.reserve(), "RB_BOUND")
        self.assertEqual(self.reserve(), "RB_REPLAY")
        self.assertEqual(self.reserve(request_digest="b"), "RB_COLLISION")
        self.assertEqual(self.reserve(proof_digest="q"), "RB_COLLISION")
        # request-binding.md section 4: distinct requests may share a valid proof.
        self.assertEqual(self.reserve(request_id="two"), "RB_BOUND")
        self.assertEqual(
            self.reserve(request_id="three", proof_digest="q"), "RB_JTI_COLLISION"
        )
        self.assertEqual(
            self.reserve(request_id="three", proof_digest="q", proof_jti="second"),
            "RB_BOUND",
        )

    def test_proof_id_names_one_proof_in_every_domain(self):
        self.assertEqual(self.reserve(), "RB_BOUND")
        elsewhere = dict(replay_domain="other")
        self.assertEqual(
            self.reserve(**elsewhere, proof_digest="q"), "RB_JTI_COLLISION"
        )
        self.assertEqual(self.reserve(**elsewhere), "RB_BOUND")
        self.assertEqual(
            self.reserve(**elsewhere, request_id="two", proof_digest="q", issuer="b"),
            "RB_BOUND",
        )

    def test_official_replay_cases(self):
        cases = json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]
        self.assertEqual(len(cases), 7)
        for name, steps in cases.items():
            with self.subTest(case=name), TemporaryDirectory() as directory:
                ledger = Path(directory) / "ledger.sqlite"
                expected = [step.pop("expected") for step in steps]
                self.assertEqual(
                    [ReplayLedger(ledger).reserve(**step) for step in steps], expected
                )

    def test_simultaneous_attempts_have_one_winner(self):
        ReplayLedger(self.path)
        with ThreadPoolExecutor(2) as pool:
            attempts = [pool.submit(self.reserve) for _ in range(2)]
        self.assertCountEqual([a.result() for a in attempts], ["RB_BOUND", "RB_REPLAY"])

    def test_a_database_that_is_not_a_file_reserves_nothing(self):
        """SQLite would start such a ledger empty each time, and admit any replay."""
        for database in (":memory:", ""):
            for _ in range(2):
                with (
                    self.subTest(database=database),
                    self.assertLogs("kinetic_trust_service.v3", "ERROR"),
                ):
                    self.assertEqual(
                        ReplayLedger(database).reserve(**self.scope), "RB_REPLAY_STATE"
                    )

    def test_a_much_used_proof_is_as_quick_to_check_as_a_new_one(self):
        """The check must not read every reservation that shares the proof."""
        steps = [0]

        def count():
            steps[0] += 1

        class Counted(sqlite3.Connection):
            def __init__(self, *args, **options):
                super().__init__(*args, **options)
                self.set_progress_handler(count, 10)

        def cost(**changes):
            steps[0] = 0
            with patch("sqlite3.connect", partial(sqlite3.connect, factory=Counted)):
                self.assertEqual(self.reserve(**changes), "RB_BOUND")
            return steps[0]

        self.reserve()
        few = cost(request_id="few")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<5000)
                INSERT INTO reservations SELECT 'shared', 'used-'||i, 'a', 'p', 'oracle', 'first' FROM n
            """)
        self.assertLess(cost(request_id="many"), 3 * few)

    def test_unusable_ledger_reserves_nothing(self):
        self.path.write_bytes(b"not a database" * 100)
        with self.assertLogs("kinetic_trust_service.v3", "ERROR"):
            self.assertEqual(self.reserve(), "RB_REPLAY_STATE")


class UpgradeTests(LedgerCase):
    """A ledger file from an earlier release keeps every reservation."""

    def earlier(self, *rows):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(EARLIER_TABLE)
            db.executemany("INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?)", rows)
        return sorted(rows)

    def rows(self):
        return self.query("SELECT * FROM reservations ORDER BY domain, request_id")

    def test_earlier_file_keeps_its_reservations_and_follows_the_rfc(self):
        rows = self.earlier(
            ("shared", "one", "a", "p", "oracle", "first"),
            ("other", "one", "a", "p", "oracle", "first"),
        )
        self.assertEqual(self.reserve(), "RB_REPLAY")
        self.assertEqual(self.rows(), rows)
        self.assertEqual(self.reserve(request_digest="b"), "RB_COLLISION")
        self.assertEqual(self.reserve(request_id="two"), "RB_BOUND")
        self.assertEqual(
            self.reserve(request_id="three", proof_digest="q"), "RB_JTI_COLLISION"
        )

    def test_file_with_two_proofs_for_one_id_fails_closed_and_is_not_changed(self):
        """Nothing in the file shows which proof was the valid one."""
        self.earlier(
            ("shared", "one", "a", "p", "oracle", "first"),
            ("other", "one", "a", "q", "oracle", "first"),
        )
        before = self.path.read_bytes()
        for changes in ({}, dict(request_id="new", proof_jti="new", proof_digest="n")):
            with self.subTest(**changes):
                with self.assertLogs("kinetic_trust_service.v3", "ERROR"):
                    self.assertEqual(self.reserve(**changes), "RB_REPLAY_STATE")
        self.assertEqual(self.path.read_bytes(), before)

    def test_an_earlier_release_cannot_add_a_second_proof_after_the_upgrade(self):
        """Its own check looks in one domain only."""
        self.earlier(("shared", "one", "a", "p", "oracle", "first"))
        self.assertEqual(self.reserve(), "RB_REPLAY")
        for digest in ("o", "q"):
            with (
                closing(sqlite3.connect(self.path)) as db,
                self.assertRaises(sqlite3.IntegrityError),
            ):
                db.execute(
                    "INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?)",
                    ("other", "two", "a", digest, "oracle", "first"),
                )
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?)",
                ("other", "two", "a", "p", "oracle", "first"),
            )
        self.assertEqual(len(self.rows()), 2)

    def test_a_file_that_lost_its_guard_is_checked_again(self):
        self.assertEqual(self.reserve(), "RB_BOUND")
        with closing(sqlite3.connect(self.path)) as db, db:
            for (name,) in db.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger'"
            ).fetchall():
                db.execute(f"DROP TRIGGER {name}")
            db.execute(
                "INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?)",
                ("other", "two", "a", "q", "oracle", "first"),
            )
        with self.assertLogs("kinetic_trust_service.v3", "ERROR"):
            self.assertEqual(self.reserve(request_id="three"), "RB_REPLAY_STATE")

    def test_processes_that_open_an_earlier_file_together_lose_nothing(self):
        rows = self.earlier(
            *(
                ("shared", f"old-{n:05}", "a", f"p{n}", "oracle", f"j{n}")
                for n in range(5000)
            )
        )
        script = """
import sys
from kinetic_trust_service.v3.storage import ReplayLedger
print("ready", flush=True)
print(ReplayLedger(sys.argv[1]).reserve(replay_domain="shared", request_id=sys.argv[2],
    request_digest="a", proof_digest="shared", issuer="oracle", proof_jti="shared"))
"""
        names = [f"process-{n}" for n in range(4)]
        with closing(sqlite3.connect(self.path, isolation_level=None)) as lock:
            lock.execute("BEGIN IMMEDIATE")
            processes = [
                subprocess.Popen(
                    [sys.executable, "-c", script, str(self.path), name],
                    stdout=subprocess.PIPE,
                    text=True,
                )
                for name in names
            ]
            for process in processes:
                self.assertEqual(process.stdout.readline(), "ready\n")
            sleep(0.2)
            lock.execute("ROLLBACK")
        replies = [process.communicate(timeout=30)[0] for process in processes]
        self.assertEqual(replies, ["RB_BOUND\n"] * len(names))
        added = [("shared", name, "a", "shared", "oracle", "shared") for name in names]
        self.assertEqual(self.rows(), sorted(rows + added))

    def test_interrupted_upgrade_leaves_the_earlier_file_usable(self):
        rows = self.earlier(("shared", "one", "a", "p", "oracle", "first"))
        script = """
import os, sqlite3, sys
from kinetic_trust_service.v3 import storage

class Interrupted(sqlite3.Connection):
    def execute(self, statement, *values):
        if statement.startswith(sys.argv[2]):
            os._exit(9)
        return super().execute(statement, *values)

connect = sqlite3.connect
sqlite3.connect = lambda *a, **k: connect(*a, **{**k, "factory": Interrupted})
storage.ReplayLedger(sys.argv[1]).reserve(replay_domain="shared", request_id="two",
    request_digest="a", proof_digest="p", issuer="oracle", proof_jti="first")
"""
        for step in ("ALTER TABLE", "INSERT INTO reservations SELECT", "DROP TABLE"):
            with self.subTest(interrupted_before=step):
                stopped = subprocess.run(
                    [sys.executable, "-c", script, str(self.path), step], timeout=30
                )
                self.assertEqual(stopped.returncode, 9)
                self.assertEqual(self.rows(), rows)
        self.assertEqual(self.reserve(request_id="two"), "RB_BOUND")
        self.assertEqual(self.reserve(), "RB_REPLAY")


class SharedProofTests(LocalCase):
    def test_dispatch_with_two_proofs_for_one_id_is_refused_and_recorded(self):
        """The refusal adds its anchor to the ledger, and changes no reservation."""
        rows = [
            ("shared", "one", "a", "p", "oracle", "first"),
            ("other", "one", "a", "q", "oracle", "first"),
        ]
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute(EARLIER_TABLE)
            db.executemany("INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?)", rows)
        with self.assertLogs("kinetic_trust_service.v3", "ERROR"):
            outcome = self.action().dispatch(self.target)
        self.assertEqual(
            (outcome.dispatched, outcome.reason), (False, "RB_REPLAY_STATE")
        )
        self.assertEqual([r["reason"] for r in self.recover()], ["RB_REPLAY_STATE"])
        with closing(sqlite3.connect(self.ledger)) as db:
            self.assertCountEqual(db.execute("SELECT * FROM reservations"), rows)

    def test_upgrade_keeps_the_flight_recorder_anchor(self):
        self.action("one").dispatch(self.target)
        with closing(sqlite3.connect(self.ledger)) as db, db:
            anchor = list(db.execute("SELECT * FROM flight_head"))
            rows = list(db.execute("SELECT * FROM reservations"))
            db.execute("DROP TABLE reservations")
            db.execute(EARLIER_TABLE)
            db.executemany("INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?)", rows)
        action = self.action("two")
        self.assertEqual(
            ReplayLedger(self.ledger).reserve(
                replay_domain="other",
                request_id="x",
                request_digest="x",
                proof_digest="x",
                issuer="x",
                proof_jti="x",
            ),
            "RB_BOUND",
        )
        with closing(sqlite3.connect(self.ledger)) as db:
            self.assertEqual(list(db.execute("SELECT * FROM flight_head")), anchor)
        self.assertEqual(len(self.recover()), 1)
        self.assertTrue(action.dispatch(self.target).dispatched)


class LostLedgerTests(LocalCase):
    """A ledger that was lost has forgotten which requests were used."""

    def setUp(self):
        super().setUp()
        self.used = self.action("used")
        self.assertTrue(self.used.dispatch(self.target).dispatched)
        self.ledger.unlink()
        self.other = self.root / "other.sqlite"

    def refused(self):
        with self.assertLogs("kinetic_trust_service.v3", "ERROR"):
            outcome = self.used.dispatch(self.other)
        self.assertEqual(
            (outcome.dispatched, outcome.reason), (False, "RB_REPLAY_STATE")
        )
        self.assertEqual(self.recover(self.other)[-1]["reason"], "RB_REPLAY_STATE")
        self.assertEqual(self.written(self.other), [])

    def test_missing_ledger_is_not_replaced_by_an_empty_one(self):
        self.refused()

    def test_new_ledger_does_not_vouch_for_an_earlier_proof(self):
        new = self.action("new")
        self.refused()
        self.assertTrue(new.dispatch(self.other).dispatched)

    def test_ledger_with_an_altered_journal_reserves_nothing(self):
        new = self.action("new")
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("UPDATE issuance_record SET record_bytes='{}'")
        with self.assertLogs("kinetic_trust_service.v3", "ERROR"):
            self.assertEqual(new.dispatch(self.other).reason, "RB_REPLAY_STATE")

    def test_new_ledger_that_reissued_the_proof_id_does_not_vouch_for_the_old_proof(
        self,
    ):
        """The new journal holds the same ID, but it names another proof."""
        new = self.action("used")
        self.assertNotEqual(
            new.invocation.compact_proof, self.used.invocation.compact_proof
        )
        self.refused()
        self.assertTrue(new.dispatch(self.other).dispatched)


if __name__ == "__main__":
    main()
