"""What the enforcement point finds in the protected data after its decisions."""

import asyncio
import sqlite3
import unittest
from contextlib import closing
from functools import partial
from unittest.mock import patch

import rfc8785

from kinetic_trust_service.server.common.client import Reply
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.enforcement import bypasses, target
from kinetic_trust_service.server.enforcement.app import UPGRADES
from kinetic_trust_service.server.enforcement.bypasses import BYPASS_TABLES
from kinetic_trust_service.server.enforcement.observing import OBSERVING_TABLES
from kinetic_trust_service.server.enforcement.target import digests_for

from .enforcing import FACTS, EnforcingCase
from .oracle import OPERATOR, OTHER, digest
from .zone import AGENT, REPORT

HASH = "sha256:" + "c" * 64


class ObservingCase(EnforcingCase):
    def confirm(self, record, record_hash=HASH):
        """Let the Flight Recorder confirm a record, and return what that led to."""
        before = len(self.sent())
        with self.pep_store.write() as db:
            self.observing.confirmed(db, record["record_id"], record_hash)
        return self.sent()[before:]

    def change_data(self, statement, *values):
        """Change the protected data without the enforcement point."""
        with closing(sqlite3.connect(self.pep_path)) as db, db:
            return db.execute(statement, values).rowcount

    def act(self, name="request-1", **more):
        """Let the agent write a report, and return the record of the decision."""
        self.assertEqual(self.send(request_id=name, **more).status, 200)
        return self.decisions()[-1]

    def refuse(self, name="request-2"):
        """Refuse the agent something, and return the record of that."""
        self.assertEqual(
            self.send(self.without("x-trust-proof", request_id=name)).status, 401
        )
        return self.decisions()[-1]


class Observing(ObservingCase):
    def test_a_written_report_is_an_effect_that_somebody_saw(self):
        decision = self.act()
        self.assertEqual(self.confirm({"record_id": "another record"}), [])
        self.now += 2000
        (record,) = self.confirm(decision)
        self.assertEqual(record["record_type"], "system_event")
        self.assertEqual(record["timestamp"], write_time(self.now))
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(
            record["content"],
            {
                "event": "execution_observed",
                "decision_id": decision["record_id"],
                "decision_hash": HASH,
                "request_digest": self.digest_of_request(),
                "boundary_id": self.pep,
                "evidence_state": "effect_confirmed",
                "reason": "EXECUTION_DISPATCH_OBSERVED",
                "report_digest": self.digest_there(),
            },
        )
        # Its own receipt leads to nothing more.
        self.assertEqual(self.confirm(record), [])

    def digest_there(self):
        ((found,),) = self.select("SELECT report_digest FROM decisions")
        self.assertRegex(found, "^sha256:[0-9a-f]{64}$")
        return found

    def test_the_program_ends_before_the_receipt(self):
        decision = self.act()
        self.start()
        (record,) = self.confirm(decision)
        self.assertEqual(record["content"]["evidence_state"], "effect_confirmed")

    def test_a_clock_that_goes_back_does_not_matter(self):
        """KTP takes no observation from before the decision."""
        decision = self.act()
        self.now -= 1000
        (record,) = self.confirm(decision)
        self.assertEqual(record["content"]["evidence_state"], "effect_confirmed")
        self.assertEqual(record["content"]["reason"], "EXECUTION_DISPATCH_OBSERVED")

    def test_a_refusal_is_not_an_action_that_was_not_done(self):
        """KTP-CORE 7.6: nobody has observed it, so nobody may say so."""
        self.assertEqual(self.confirm(self.refuse()), [])
        ((permitted, digest_, found),) = self.select(
            "SELECT permitted, report_digest, record_hash FROM decisions"
        )
        self.assertEqual((permitted, digest_, found), (0, None, HASH))

    def test_a_report_that_is_different_already(self):
        for statement in (
            "UPDATE reports SET parameters = '{}'",
            "UPDATE reports SET agent_id = 'somebody'",
            "UPDATE reports SET written_at = written_at + 1",
            "UPDATE reports SET request_id = 'request-7'",
            "UPDATE reports SET replay_domain = 'urn:x'",
            "UPDATE reports SET operation = 'urn:x'",
            "UPDATE reports SET resource = 'urn:x'",
            "UPDATE reports SET number = number + 1",
            "UPDATE reports SET parameters = CAST(parameters AS BLOB)",
            "DELETE FROM reports",
            """INSERT INTO reports SELECT number + 1, replay_domain, 'request-7',
               agent_id, operation, resource, parameters, written_at, decision_id
               FROM reports""",
        ):
            with self.subTest(statement):
                self.doCleanups()
                self.setUp()
                decision = self.act()
                self.assertEqual(self.change_data(statement), 1)
                (record,) = self.confirm(decision)
                # It was written. What is there now is something else.
                self.assertEqual(record["content"]["evidence_state"], "dispatched")

    def test_the_reports_of_a_decision_are_found_with_an_index(self):
        with self.pep_store.read() as db:
            rows = db.execute(
                "EXPLAIN QUERY PLAN SELECT 1 FROM reports WHERE decision_id = 'x'"
            ).fetchall()
        self.assertIn("reports_of", str(rows))


class Digests(unittest.TestCase):
    def test_they_are_the_same_in_every_version(self):
        """A database keeps them. With another one, every report looks changed."""
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute(f"CREATE TABLE reports (number, {', '.join(target._COLUMNS)})")
            for row in (
                (1, "domain", "r-1", "agent:x", "urn:x", "y", '{"a":"é"}', 1000, "d"),
                (2, None, "", b"", b"\xff", 1.5, "x" * 10, -7, "d"),
            ):
                db.execute(f"INSERT INTO reports VALUES ({', '.join('?' * 9)})", row)
            found = digests_for(db, "d")
        self.assertEqual(
            found,
            [
                "sha256:"
                "60b2721867ea9ee3dd4134cbd2a965e476b67dd88d17f1b3ba27e87f8d74d887",
                "sha256:"
                "a69234c87a32ca71c4f877a61547839f955f1c0d55fe4376e7f83625c598c20a",
            ],
        )


class Updating(ObservingCase):
    """The reports of an older version count as they are when this one starts."""

    def older(self, *reports, change="SELECT 1"):
        """Start this version with a file from the version before."""
        path = self.pep_path.with_name("older.db")
        before = UPGRADES[: UPGRADES.index((*OBSERVING_TABLES, *BYPASS_TABLES))]
        Store.create(path, owner=self.pep, upgrades=before)
        with closing(Store(path, owner=self.pep, upgrades=before)) as store:
            with store.write() as db:
                db.executemany(
                    """INSERT INTO reports VALUES
                       (?, 'domain', ?, ?, ?, 'urn:x', '{}', 1000, ?)""",
                    [
                        (number, f"request-{number}", AGENT, REPORT, decision)
                        for number, decision in enumerate(reports)
                    ],
                )
                db.execute(change)
        self.pep_path = path
        self.start()

    def look(self):
        before = len(self.sent())
        self.bypasses.look()
        return [each["content"]["kind"] for each in self.sent()[before:]]

    def test_they_are_as_they_should_be(self):
        self.older("d-0", "d-1")
        found = self.select(
            "SELECT decision_id, agent_id, decided_at, permitted FROM decisions"
        )
        self.assertEqual(
            found, [("d-0", AGENT, 1_000_000, 1), ("d-1", AGENT, 1_000_000, 1)]
        )
        self.assertEqual(self.look(), [])
        self.change_data("UPDATE reports SET parameters = '[]' WHERE number = 1")
        self.assertEqual(self.look(), ["changed"])

    def test_the_receipt_for_one_comes_after_the_update(self):
        """Nobody has noted what KTP-CORE wants in an observation."""
        self.older("d-0")
        self.assertEqual(self.confirm({"record_id": "d-0"}), [])

    def test_what_this_program_has_never_written(self):
        """Somebody else did, so no decision stands behind it."""
        for name, value in (
            ("agent_id", "CAST(x'ff' AS TEXT)"),
            ("agent_id", "x'61'"),
            ("decision_id", "CAST(x'ff' AS TEXT)"),
            ("decision_id", "x'61'"),
            ("written_at", "'now'"),
            ("written_at", "9e18"),
            ("written_at", "9000000000000000"),
            ("written_at", "-1"),
        ):
            with self.subTest(name=name, value=value):
                self.doCleanups()
                self.setUp()
                self.older("d-0", change=f"UPDATE reports SET {name} = {value}")
                self.assertEqual(self.select("SELECT * FROM decisions"), [])
                self.assertEqual(self.look(), ["undecided"])
                self.change_data("DELETE FROM reports")
                self.assertEqual(self.look(), [])

    def test_two_for_one_decision(self):
        self.older("d-0", "d-0")
        self.assertEqual(self.look(), ["changed"])


class Finding(ObservingCase):
    """Somebody changes the protected data without the enforcement point."""

    def setUp(self):
        super().setUp()
        self.decision = self.act()
        self.confirm(self.decision)

    def look(self):
        """Look once, and return the records of what was found."""
        before = len(self.sent())
        self.bypasses.look()
        return self.sent()[before:]

    def add(self, decision_id, *, request_id="request-9", parameters="{}"):
        self.change_data(
            """INSERT INTO reports (replay_domain, request_id, agent_id, operation,
                   resource, parameters, written_at, decision_id)
               SELECT replay_domain, ?, agent_id, operation, resource, ?, written_at, ?
               FROM reports LIMIT 1""",
            *(request_id, parameters, decision_id),
        )

    def found(self, kind, reason, *, bypass_of=None):
        """There is one of this kind, once, and nothing is permitted any more."""
        self.assertIsNone(self.bypasses.problem())
        (record,) = self.look()
        content = record["content"]
        self.assertEqual(record["record_type"], "system_event")
        self.assertEqual(content["event"], "bypass_found")
        self.assertEqual(content["kind"], kind)
        self.assertEqual(content["reason"], reason)
        self.assertEqual(
            [
                content[name]
                for name in (
                    *("evidence_state", "bypass", "conformance_failure"),
                    "breach_record_required",
                )
            ],
            ["dispatched", True, True, True],
        )
        self.assertEqual(content["number"], 1)
        self.assertRegex(self.bypasses.problem(), "protected data.*: 1")
        self.assertEqual(self.look(), [])
        return record

    def test_nothing_is_wrong(self):
        self.act("request-2")
        self.refuse("request-3")
        for _ in range(3):
            self.assertEqual(self.look(), [])
        self.assertIsNone(self.bypasses.problem())
        self.assertEqual(self.bypasses.listed(), [])

    def test_a_report_that_nobody_decided_about(self):
        self.add("a decision that never was", parameters='{"text":"Forged"}')
        record = self.found("undecided", "EXECUTION_UNENFORCED_BYPASS")
        # Nobody knows whether this agent has done it.
        self.assertIsNone(record["agent_id"])
        content = record["content"]
        self.assertIsNone(content["decision_hash"])
        self.assertEqual(content["decision_id"], "a decision that never was")
        self.assertEqual(content["report"]["agent_id"], AGENT)
        self.assertEqual(content["report"]["request_id"], "request-9")
        self.assertRegex(content["report"]["digest"], "^sha256:")
        # The text itself can be long, or private.
        self.assertNotIn("Forged", str(record))

    def test_a_report_after_a_refusal(self):
        refused = self.refuse()
        self.add(refused["record_id"])
        # First its record needs its place in the chain.
        self.assertEqual(self.look(), [])
        self.confirm(refused, digest("d"))
        with patch.object(bypasses, "classify", wraps=bypasses.classify) as classify:
            record = self.found("refused", "EXECUTION_DENIAL_BYPASS")
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(record["content"]["decision_hash"], digest("d"))
        # Library judges this agent. Without a proof, nobody has read its request.
        (scope, _), _ = classify.call_args
        there = record["content"]["report"]["digest"]
        self.assertEqual((scope.actor, scope.operation_digest), (AGENT, there))

    def test_a_report_after_a_refusal_that_names_the_request(self):
        refused = self.refuse()
        self.add(refused["record_id"])
        self.change_data("UPDATE decisions SET request_digest = ?", digest("e"))
        self.confirm(refused, digest("d"))
        with patch.object(bypasses, "classify", wraps=bypasses.classify) as classify:
            self.found("refused", "EXECUTION_DENIAL_BYPASS")
        (scope, _), _ = classify.call_args
        self.assertEqual(scope.operation_digest, digest("e"))

    def test_a_report_that_was_changed(self):
        self.change_data('UPDATE reports SET parameters = \'{"text":"No"}\'')
        record = self.found("changed", "EXECUTION_UNENFORCED_BYPASS")
        self.assertEqual(record["content"]["decision_hash"], HASH)
        self.assertIsNone(record["agent_id"])
        # Another change is something new.
        self.change_data("UPDATE reports SET parameters = '{}'")
        self.assertEqual(len(self.look()), 1)

    def test_a_report_that_was_deleted(self):
        self.change_data("DELETE FROM reports")
        with self.assertLogs("kinetic_trust_service.server", "ERROR") as logs:
            record = self.found("deleted", "EXECUTION_UNENFORCED_BYPASS")
        self.assertRegex(logs.output[0], "no decision permitted: deleted")
        self.assertIsNone(record["content"]["report"])

    def test_a_second_report_for_one_decision(self):
        self.add(self.decision["record_id"])
        record = self.found("changed", "EXECUTION_UNENFORCED_BYPASS")
        self.assertEqual(record["content"]["report"]["request_id"], "request-9")

    def test_whatever_somebody_has_written_can_be_recorded(self):
        """A column of SQLite takes any value."""
        self.change_data("DELETE FROM reports")
        self.change_data("DELETE FROM decisions")
        for number, value in enumerate(
            ("x" * 100_000, "\x00\ud7ff", b"\xff\xfe", 7, 1.5, "")
        ):
            with self.subTest(value=str(value)[:20]):
                self.change_data(
                    """INSERT INTO reports (replay_domain, request_id, agent_id,
                           operation, resource, parameters, written_at, decision_id)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    *(number, value, value, value, value, value, "never", value),
                )
                (record,) = self.look()
                self.assertEqual(record["content"]["kind"], "undecided")
                self.assertLess(len(str(record)), 3000)

    def test_an_exact_copy(self):
        """SQLite lets a name occur twice if only one of them is a text."""
        self.change_data(
            """INSERT INTO reports SELECT number + 1, replay_domain,
                   CAST(request_id AS BLOB), agent_id, operation, resource, parameters,
                   written_at, decision_id FROM reports"""
        )
        self.found("changed", "EXECUTION_UNENFORCED_BYPASS")

    def test_a_decision_that_is_named_in_another_way(self):
        self.change_data("UPDATE reports SET decision_id = CAST(decision_id AS BLOB)")
        self.found("changed", "EXECUTION_UNENFORCED_BYPASS")

    def altered(self, *statements):
        """Nothing is permitted, and this is recorded once."""
        with closing(sqlite3.connect(self.pep_path)) as db, db:
            for statement in statements:
                db.execute(statement)
        self.assertRegex(self.bypasses.altered(), "form of the tables")
        self.assertIsNone(self.bypasses.problem())
        with self.pep_store.read() as db:
            self.assertTrue(self.bypasses.is_open(db))
        with self.assertLogs("kinetic_trust_service.server", "ERROR") as logs:
            (record,) = self.look()
        self.assertRegex(logs.output[0], "form of the tables")
        self.assertEqual(
            record["content"],
            {
                "event": "protected_tables_altered",
                "boundary_id": self.pep,
                "conformance_failure": True,
            },
        )
        self.assertEqual(self.look(), [])
        self.nothing_ends()

    def nothing_ends(self):
        """Whatever has its turn meanwhile leaves the tables alone."""
        self.now += (self.bypasses.kept_days + 1) * 86_400_000
        self.bypasses.forget()
        asyncio.run(self.bypasses.tell_once(None))
        # What was seen after a decision needs only the first two tables.
        with self.pep_store.read() as db:
            count = 0 if self.pep_store.is_altered(db, "reports", "decisions") else 1
        self.assertEqual(len(self.confirm(self.decision)), count)
        for ask in (
            self.bypasses.listed,
            partial(self.bypasses.close, 1, "Why not", by=OPERATOR),
        ):
            with self.assertRaises(Refusal) as caught:
                ask()
            self.assertEqual(caught.exception.status, 503)
            self.assertRegex(caught.exception.message, "form of the tables")

    def test_a_refusal_that_was_confirmed_meanwhile(self):
        """Its place in the chain never comes any more, but the report is found."""
        name = self.refuse()["record_id"]
        self.add(name)
        self.assertEqual(self.look(), [])
        self.change_data("ALTER TABLE decisions RENAME TO others")
        self.confirm({"record_id": name})
        self.change_data("ALTER TABLE others RENAME TO decisions")
        self.assertEqual(self.look(), [])
        self.change_data("DELETE FROM outbox WHERE instr(raw, CAST(? AS BLOB))", name)
        (record,) = self.look()
        self.assertEqual(record["content"]["kind"], "undecided")

    def test_columns_with_other_names(self):
        for table, column in (
            ("reports", "decision_id"),
            ("decisions", "decided_at"),
            ("bypasses", "body"),
        ):
            with self.subTest(table):
                self.doCleanups()
                self.setUp()
                self.altered(f"ALTER TABLE {table} RENAME COLUMN {column} TO other")

    def test_a_trigger_of_another_table(self):
        """It can change the reports as well."""
        self.altered(
            "CREATE TRIGGER quietly AFTER INSERT ON outbox BEGIN "
            "DELETE FROM bypasses; END"
        )

    def test_the_tables_change_while_it_looks(self):
        """One transaction sees them in one form, and the next one looks again."""
        for number in (1, 2, 3):
            with self.subTest(number=number):
                self.doCleanups()
                self.setUp()
                read, waits = self.pep_store.read, iter(range(number - 1, -9, -1))

                def lend(read=read, waits=waits):
                    if next(waits) == 0:
                        self.change_data("DROP INDEX permissions")
                    return read()

                self.pep_store.read = lend
                with self.assertLogs("kinetic_trust_service.server", "ERROR"):
                    for _ in range(3):
                        self.bypasses.look()
                event = self.sent()[-1]["content"]["event"]
                self.assertEqual(event, "protected_tables_altered")

    def test_a_table_that_somebody_has_made_again(self):
        """Then nothing in it has to be as SQLite would keep it here."""
        self.assertIsNone(self.bypasses.altered())
        self.altered(
            "CREATE TABLE others AS SELECT * FROM reports",
            "INSERT INTO others SELECT * FROM reports",
            "INSERT INTO others (number) VALUES (CAST(x'ff' AS TEXT)), (NULL), (9e999)",
            "DROP TABLE reports",
            "ALTER TABLE others RENAME TO reports",
        )

    def test_a_table_that_is_gone(self):
        for table in ("reports", "decisions", "bypasses"):
            with self.subTest(table):
                self.doCleanups()
                self.setUp()
                self.altered(f"DROP TABLE {table}")

    def test_something_that_changes_the_reports_by_itself(self):
        name = "CREATE TRIGGER quietly AFTER INSERT ON reports BEGIN "
        self.altered(name + "UPDATE reports SET parameters = '{}'; END")
        # It is right again, and then not.
        self.change_data("DROP TRIGGER quietly")
        self.assertIsNone(self.bypasses.altered())
        self.assertEqual(self.look(), [])
        self.altered(name + "DELETE FROM reports; END")

    def test_a_very_long_value(self):
        """Nobody reads all of it, but its length counts."""
        self.change_data("UPDATE reports SET parameters = zeroblob(3000000)")
        with patch.object(target.json, "dumps", wraps=target.json.dumps) as dumps:
            self.found("changed", "EXECUTION_UNENFORCED_BYPASS")
        self.assertLess(len(str(dumps.call_args)), 5_000_000)
        self.change_data("UPDATE reports SET parameters = zeroblob(3000001)")
        self.assertEqual(len(self.look()), 1)

    def test_a_number_as_large_as_can_be(self):
        """Otherwise whoever adds a report could hide it, or all the others."""
        with patch.object(bypasses, "_AT_ONCE", 1):
            for number in (2**63 - 1, -(2**63)):
                self.change_data(f"UPDATE reports SET number = {number}")
                self.assertEqual(len(self.look()), 1)
                self.assertEqual(self.look(), [])

    def test_it_looks_at_a_few_each_time(self):
        for number in range(2, 6):
            self.act(f"request-{number}")
        self.change_data("UPDATE reports SET parameters = '{}' WHERE number = 5")
        self.change_data("DELETE FROM reports WHERE number = 4")
        with patch.object(bypasses, "_AT_ONCE", 2):
            found = [
                [record["content"]["kind"] for record in self.look()] for _ in range(6)
            ]
        self.assertEqual(sorted(sum(found, [])), ["changed", "deleted"])
        self.assertEqual(found[0], [])

    def test_no_turn_leaves_one_out(self):
        for number in range(2, 5):
            self.act(f"request-{number}")
        for change in ("UPDATE reports SET parameters = '{}'", "DELETE FROM reports"):
            with self.subTest(change), patch.object(bypasses, "_AT_ONCE", 1):
                self.change_data(change)
                found = [len(self.look()) for _ in range(5)]
                self.assertEqual(sum(found), 4)

    def test_no_turn_leaves_out_a_closed_one(self):
        """All of them are looked at again, although only some at once."""
        for number in range(2, 5):
            self.act(f"request-{number}")
        rows = self.select("SELECT * FROM reports")
        for change in ("UPDATE reports SET parameters = '{}'", "DELETE FROM reports"):
            with self.subTest(change):
                for _ in range(2):
                    self.change_data(change)
                    self.assertEqual(len(self.look()), 4)
                    for each in self.bypasses.listed():
                        self.bypasses.close(each["number"], "Known", by=OPERATOR)
                    self.change_data("DELETE FROM reports")
                    for row in rows:
                        self.change_data(
                            f"INSERT INTO reports VALUES ({', '.join('?' * 9)})", *row
                        )
                    with patch.object(bypasses, "_AT_ONCE", 1):
                        for _ in range(5):
                            self.assertEqual(self.look(), [])

    def test_each_closed_one_gets_its_turn(self):
        """Those that are still so do not hide the ones between them."""
        for number in range(2, 6):
            self.add(
                f"a decision that never was {number}", request_id=f"request-{number}"
            )
        self.assertEqual(len(self.look()), 4)
        for each in self.bypasses.listed():
            self.bypasses.close(each["number"], "Known", by=OPERATOR)
        with patch.object(bypasses, "_AT_ONCE", 1):
            # The first one of all gets its turn in any case.
            for row in reversed(self.select("SELECT * FROM reports")[1:]):
                with self.subTest(row):
                    self.change_data("DELETE FROM reports WHERE number = ?", row[0])
                    for _ in range(6):
                        self.assertEqual(self.look(), [])
                    self.change_data(
                        f"INSERT INTO reports VALUES ({', '.join('?' * 9)})", *row
                    )
                    # It is the same again, but it was gone meanwhile.
                    self.assertEqual(sum(len(self.look()) for _ in range(6)), 1)

    def test_long_closed_ones_take_more_turns(self):
        for number in range(2, 5):
            self.add(f"never-{number}", request_id=f"request-{number}")
        self.look()
        for each in self.bypasses.listed():
            self.bypasses.close(each["number"], "Known", by=OPERATOR)
        self.change_data("UPDATE reports SET parameters = '[]' WHERE number = 4")
        with patch.object(bypasses, "_BYTES_AT_ONCE", 10):
            over = []
            for _ in range(4):
                self.bypasses._look_at_closed()
                over += self.select("SELECT count(*) FROM bypasses WHERE over")
        self.assertEqual(over, [(0,), (0,), (1,), (1,)])
        # Short ones are all looked at in one turn.
        self.change_data("DELETE FROM reports WHERE number > 1")
        self.bypasses._look_at_closed()
        self.assertEqual(
            self.select("SELECT count(*) FROM bypasses WHERE over"), [(3,)]
        )

    def test_a_closed_one_whose_report_is_gone(self):
        self.add("a decision that never was")
        self.assertEqual(len(self.look()), 1)
        self.bypasses.close(1, "Known", by=OPERATOR)
        self.change_data("DELETE FROM reports WHERE request_id = 'request-9'")
        self.assertEqual(self.look(), [])
        self.add("a decision that never was")
        self.assertEqual(len(self.look()), 1)

    def test_refusals_do_not_make_a_round_longer(self):
        for number in range(2, 9):
            self.refuse(f"request-{number}")
        self.act("request-9")
        self.change_data("DELETE FROM reports WHERE request_id = 'request-9'")
        with patch.object(bypasses, "_AT_ONCE", 2):
            self.assertEqual(len(self.look()), 1)

    def test_long_reports_take_more_turns(self):
        for number in range(2, 5):
            self.act(f"request-{number}")
        self.change_data("UPDATE reports SET parameters = '{}' WHERE number = 4")
        with patch.object(bypasses, "_BYTES_AT_ONCE", 10):
            found = [len(self.look()) for _ in range(4)]
        self.assertEqual(found, [0, 0, 0, 1])

    def test_nobody_can_fill_the_disk_with_them(self):
        for number in range(5):
            self.add(f"never-{number}", request_id=f"forged-{number}")
        with patch.object(bypasses, "_MOST_OPEN", 3):
            self.assertEqual(len(self.look()), 3)
            self.assertEqual(self.look(), [])
            self.bypasses.close(1, "Somebody tried something", by=OPERATOR)
            self.look()
            self.assertEqual(len(self.bypasses.listed()), 3)

    def test_what_was_put_right_can_happen_again(self):
        right = self.select("SELECT parameters FROM reports")[0][0]
        for wrong, back in (
            ("UPDATE reports SET parameters = '{}'", None),
            ("DELETE FROM reports", None),
        ):
            with self.subTest(wrong):
                self.doCleanups()
                self.setUp()
                (row,) = self.select("SELECT * FROM reports")
                back = f"INSERT OR REPLACE INTO reports VALUES ({', '.join('?' * 9)})"
                for number, wait in ((1, True), (2, False), (3, True)):
                    self.change_data(wrong)
                    self.assertEqual(len(self.look()), 1)
                    if wait:
                        self.bypasses.close(number, "Known", by=OPERATOR)
                        self.assertEqual(self.look(), [])
                        self.change_data(back, *row)
                        self.assertEqual(self.look(), [])
                    else:
                        # It is right before somebody has closed the case.
                        self.change_data(back, *row)
                        self.assertEqual(self.look(), [])
                        self.assertIsNotNone(self.bypasses.problem())
                        self.bypasses.close(number, "Known", by=OPERATOR)
                self.assertEqual(
                    self.select("SELECT parameters FROM reports"), [(right,)]
                )

    def test_the_operator_closes_one(self):
        self.change_data("DELETE FROM reports")
        self.look()
        (shown,) = self.bypasses.listed()
        self.assertEqual(shown["number"], 1)
        self.assertEqual(shown["kind"], "deleted")
        self.assertEqual(shown["decision_id"], self.decision["record_id"])
        self.assertEqual(shown["agent_id"], AGENT)
        self.assertIsNone(shown["report"])
        self.assertEqual(shown["waits_for"], "operator")
        self.assertEqual(shown["record_id"], self.sent()[-1]["record_id"])
        before = len(self.sent())
        self.bypasses.close(1, "I have deleted it by mistake", by=OPERATOR)
        (record,) = self.sent()[before:]
        self.assertEqual(record["reason"], "I have deleted it by mistake")
        self.assertEqual(
            record["content"],
            {"event": "bypass_closed", "number": 1, "by": OPERATOR, "breach_id": None},
        )
        self.assertIsNone(self.bypasses.problem())
        self.assertEqual(self.bypasses.listed(), [])
        self.start()
        self.assertEqual(self.look(), [])

    def test_only_what_is_open_can_be_closed(self):
        self.change_data("DELETE FROM reports")
        self.look()
        for number, reason, status in (
            (2, "Why not", 404),
            (True, "Why not", 404),
            ("1", "Why not", 404),
            (2**63, "Why not", 404),
            (1, "", 400),
            (1, 5, 400),
        ):
            with self.subTest(number=number, reason=reason):
                with self.assertRaises(Refusal) as caught:
                    self.bypasses.close(number, reason, by=OPERATOR)
                self.assertEqual(caught.exception.status, status)
        self.bypasses.close(1, "It is known", by=OPERATOR)
        with self.assertRaises(Refusal):
            self.bypasses.close(1, "It is known", by=OPERATOR)


class Waiting(ObservingCase):
    """What becomes of a request while nobody has explained what the data shows."""

    def setUp(self):
        super().setUp()
        self.act()

    def go_around(self):
        self.change_data("UPDATE reports SET parameters = '{}'")
        self.bypasses.look()

    def test_every_attempt_is_refused_and_recorded(self):
        self.go_around()
        answer, _ = self.denied(
            *("BYPASS_OPEN", 403, "POLICY_VIOLATION"), request_id="request-2"
        )
        self.assertIn("unavailable", answer.found["message"])
        self.bypasses.close(1, "I did that", by=OPERATOR)
        self.assertEqual(self.send(request_id="request-3").status, 200)

    def test_a_request_that_has_begun_already(self):
        """It asks the Oracle while this program finds something."""
        self.oracle.after = lambda what: what == FACTS and self.go_around()
        self.denied("BYPASS_OPEN", 403, "POLICY_VIOLATION", request_id="request-2")

    def test_a_table_is_changed_while_a_request_waits(self):
        statement = "CREATE INDEX another ON reports (resource)"
        self.oracle.after = lambda what: what == FACTS and self.change_data(statement)
        self.denied("BYPASS_OPEN", 403, "POLICY_VIOLATION", request_id="request-2")

    def test_a_name_that_somebody_else_has_used(self):
        """The report stays after the case is closed. This program never knew it."""
        self.change_data("UPDATE reports SET request_id = 'request-2'")
        self.bypasses.look()
        self.bypasses.close(1, "I did that", by=OPERATOR)
        self.denied("REPORT_EXISTS", 403, "POLICY_VIOLATION", request_id="request-2")
        self.assertEqual(self.send(request_id="request-3").status, 200)


class Forgetting(ObservingCase):
    """A refusal is forgotten with its record, and a report never."""

    def test_after_the_days_of_its_record(self):
        self.confirm(self.act())
        self.confirm(self.refuse())
        days = self.bypasses.kept_days
        self.now += days * 86_400_000 - 1
        self.bypasses.forget()
        self.assertEqual(self.select("SELECT permitted FROM decisions"), [(1,), (0,)])
        self.now += 1
        self.clock.distrust()
        self.bypasses.forget()
        self.assertEqual(self.select("SELECT permitted FROM decisions"), [(1,), (0,)])
        self.clock.trust()
        self.bypasses.forget()
        self.assertEqual(self.select("SELECT permitted FROM decisions"), [(1,)])


class Telling(ObservingCase):
    """KTP-CORE 7.6: something that was done after a refusal is a breach."""

    def setUp(self):
        super().setUp()
        self.act()
        self.refused = self.refuse()
        self.confirm(self.refused)
        self.asked = []
        self.reply = 201, {"breach_id": "breach-1"}

    async def ask(self, method, path, body, **more):
        self.asked.append((method, path, body, more))
        status, found = self.reply
        return Reply(status, {}, rfc8785.dumps(found))

    def tell(self):
        asyncio.run(self.bypasses.tell_once(self.ask))

    def add(self, name="request-2"):
        self.change_data(
            """INSERT INTO reports (replay_domain, request_id, agent_id, operation,
                   resource, parameters, written_at, decision_id)
               SELECT replay_domain, ?, ?, operation, resource, '{}',
                      written_at, ? FROM reports LIMIT 1""",
            # The name in the report is not the one that the decision is about.
            *(name, OTHER, self.refused["record_id"]),
        )
        self.bypasses.look()
        return self.sent()[-1]

    def test_the_oracle_enters_the_breach(self):
        self.tell()
        self.assertEqual(self.asked, [])
        found = self.add()
        self.assertEqual(self.bypasses.listed()[0]["waits_for"], "oracle")
        before = len(self.sent())
        self.tell()
        body = {
            "bypass_id": found["record_id"],
            "decision_id": self.refused["record_id"],
            "agent_id": AGENT,
            "decided_at": self.refused["timestamp"],
        }
        (asked,) = self.asked
        self.assertEqual(asked, ("POST", "/v1/bypasses", body, {"again": True}))
        (record,) = self.sent()[before:]
        self.assertEqual(
            record["content"],
            {
                "event": "bypass_closed",
                "number": 1,
                "by": self.pep,
                "breach_id": "breach-1",
            },
        )
        self.assertIsNone(self.bypasses.problem())
        self.tell()
        self.assertEqual(len(self.asked), 1)

    def test_it_is_done_again(self):
        """The Oracle has to know that this is not the first one, asked twice."""
        first = self.add()
        self.tell()
        second = self.add("request-3")
        self.assertIsNotNone(self.bypasses.problem())
        self.tell()
        names = [body["bypass_id"] for _, _, body, _ in self.asked]
        self.assertEqual(names, [first["record_id"], second["record_id"]])
        self.assertNotEqual(*names)

    def test_what_the_oracle_does_not_take(self):
        """Either it knows no such agent, or it cannot read what it hears."""
        for answer in (
            (404, {"error": {"code": "TRUST_AGENT_UNKNOWN"}}),
            (400, {"error": {"code": "BAD_REQUEST"}}),
        ):
            with self.subTest(answer=answer):
                self.doCleanups()
                self.setUp()
                self.add()
                self.reply = answer
                self.tell()
                self.tell()
                self.assertEqual(len(self.asked), 1)
                # It is for the operator.
                self.assertIsNotNone(self.bypasses.problem())
                (shown,) = self.bypasses.listed()
                self.assertEqual(shown["waits_for"], "operator")
                self.bypasses.close(1, "I know who it was", by=OPERATOR)
                self.assertIsNone(self.bypasses.problem())

    def test_only_the_breach_closes_it(self):
        """Otherwise an operator could keep it from being entered."""
        self.add()
        for _ in range(2):
            with self.assertRaises(Refusal) as caught:
                self.bypasses.close(1, "It was nothing", by=OPERATOR)
            self.assertEqual(caught.exception.status, 409)
            self.reply = 503, {}
            self.tell()
        self.reply = 201, {"breach_id": "breach-1"}
        self.tell()
        self.assertEqual(self.bypasses.listed(), [])

    def test_an_oracle_that_cannot_now(self):
        self.add()
        name = {"breach_id": "breach-1"}
        for answer in (
            *((503, {}), (201, {}), (201, []), (201, {"breach_id": 5}), (200, name)),
            *((404, {}), (404, {"error": {"code": "NOT_FOUND"}}), (409, name)),
        ):
            with self.subTest(answer=answer):
                self.reply = answer
                with self.assertLogs("kinetic_trust_service.server", "WARNING"):
                    self.tell()
                (shown,) = self.bypasses.listed()
                self.assertEqual(shown["waits_for"], "oracle")
        self.reply = 201, name
        self.tell()
        self.assertEqual(self.bypasses.listed(), [])

    def test_what_nobody_was_refused_is_for_the_operator(self):
        self.change_data("DELETE FROM reports")
        self.bypasses.look()
        self.tell()
        self.assertEqual(self.asked, [])


if __name__ == "__main__":
    unittest.main()
