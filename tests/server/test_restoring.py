"""A new program from a copy of a former one, and what it must not bring back."""

import json
import sqlite3
import time
import unittest
from contextlib import closing
from unittest.mock import patch

from kinetic_trust_service.server.common import copies, restoring
from kinetic_trust_service.server.common import witness as witnesses
from kinetic_trust_service.server.common.calendar import Calendar
from kinetic_trust_service.server.common.certificates import (
    CertificateRefused,
    Revocations,
)
from kinetic_trust_service.server.common.copies import CopyRefused
from kinetic_trust_service.server.common.files import FileRefused
from kinetic_trust_service.server.common.program import create_directory
from kinetic_trust_service.server.common.geometry import GEOMETRY
from kinetic_trust_service.server.common.mirror import (
    MIRROR_TABLES,
    UP_TO_DATE,
    leave,
    position,
)
from kinetic_trust_service.server.common.records import (
    new_record,
    pack_record,
    write_time,
)
from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.restored import RestoreRefused, Restored
from kinetic_trust_service.server.common.restoring import restore
from kinetic_trust_service.server.common.store import Store, StoreRefused
from kinetic_trust_service.server.common.witness import (
    NEWEST_RECORD,
    Witness,
    WitnessRefused,
    note_change,
)

from .oracle import Clock
from .test_copies import NOTES, OWNER, CopyCase
from .zone import AGENT, Zone

NEW = "oracle:zone:test:oracle-2"
JWK = {"kty": "EC", "crv": "P-256", "alg": "ES256", "x": "a", "y": "b"}


class RestoringCase(CopyCase):
    def setUp(self):
        super().setUp()
        self.new = self.zone.home / "new"
        self.second = self.zone.home / "witness"
        self.second.mkdir(mode=0o700)

    def restore(self, copy=None, **more):
        usual = {
            "prepare": create_directory,
            "zone_directory": self.zone.directory,
            "zone": self.zone.zone,
            "name": "oracle-2",
            "replay_domain": 3,
            "upgrades": NOTES,
            "outbox": True,
            "losses": ("DELETE FROM signing_keys", "DELETE FROM receipts"),
        }
        copy = copy or self.read(self.make().path)
        return restore(copy, self.private, self.new, **{**usual, **more})

    def open_new(self, owner=NEW):
        store = Store(self.new / "state.db", owner=owner, upgrades=NOTES)
        self.addCleanup(store.close)
        return store

    def restored(self, store=None, record=None):
        return Restored(
            store or self.open_new(), now=lambda: self.now, record=record or self.fail
        )

    def run_former(self, *events, witness=True):
        """Let the former program run with its witness, and record something."""
        store = Store(self.program / "state.db", owner=OWNER, upgrades=NOTES)
        with closing(store):
            if witness:
                witness = self.witness_of(store, self.second)
                witness.take()
            for event in events:
                content = {"event": event}
                record = new_record("system_event", at=self.now, content=content)
                with store.write() as db:
                    query = "INSERT INTO outbox (at, raw) VALUES (0, '{}')"
                    note_change(db, db.execute(query).lastrowid, record)
                    db.execute("DELETE FROM outbox")
            store.raise_floor("rules", len(events), "digest")
            store.raise_floor("replay_domain", 1 + len(events))
            if witness:
                witness.write()

    def certify(self, home, name):
        """Give a restored program its certificate, so that it can be copied, too."""
        raw = self.zone.authority.issue(
            (home / "tls.csr").read_bytes(),
            kind="oracle",
            name=name,
            hosts=("localhost",),
        )
        (home / "tls.pem").write_bytes(raw)

    def witness_of(self, store, place):
        clock = Clock(self)
        return Witness(
            *(store, place),
            newest=NEWEST_RECORD,
            clock=clock,
            calendar=Calendar(store, now=clock.milliseconds, sure=lambda: True),
            days={"system_event": 30},
            home=place.parent,
        )


class Restoring(RestoringCase):
    def test_a_new_program(self):
        self.note("Something")
        former = (self.program / "secret").read_bytes()
        self.assertEqual(self.restore(), NEW)
        self.assertEqual(
            sorted(path.name for path in self.new.iterdir()),
            ["former.pem", "secret", "state.db", "tls.csr", "tls.key"],
        )
        # The disk with the former certificate can be lost, and it has to be revoked.
        self.zone.authority.revoke((self.new / "former.pem").read_bytes())
        number = self.zone.identity_of(self.program).caller().serial
        self.assertTrue(
            Revocations(
                self.zone.directory / "revoked.pem", self.zone.authority.certificate
            ).contains(number, int(time.time()))
        )
        self.assertEqual((self.new / "state.db").stat().st_mode & 0o777, 0o600)
        self.assertNotEqual((self.new / "secret").read_bytes(), former)
        self.open_new()
        self.assertEqual(self.notes(self.new / "state.db"), ["Something"])

    def test_the_former_one_stays_as_it_is(self):
        self.note("Something")
        self.restore()
        self.assertEqual(self.notes(self.program / "state.db"), ["Something"])
        Store(self.program / "state.db", owner=OWNER, upgrades=NOTES).close()

    def test_what_must_not_come_back(self):
        self.note("Something")
        self.restore(losses=("DELETE FROM notes",))
        self.assertEqual(self.notes(self.new / "state.db"), [])
        # Neither in the table nor in what the file still holds beside it.
        self.assertNotIn(b"Something", (self.new / "state.db").read_bytes())

    def test_it_is_another_program(self):
        copy = self.read(self.make().path)
        with self.assertRaisesRegex(RestoreRefused, "use another name than oracle-1"):
            self.restore(copy, name="oracle-1")
        with self.assertRaises(CertificateRefused):
            self.restore(copy, name="Not a name")
        self.assertFalse(self.new.exists())

    def test_a_directory_that_exists_stays(self):
        self.new.mkdir()
        (self.new / "mine").write_text("mine")
        with self.assertRaises(FileRefused):
            self.restore()
        self.assertEqual([path.name for path in self.new.iterdir()], ["mine"])

    def test_an_interruption_leaves_nothing_that_starts(self):
        class Killed(BaseException):
            pass

        copy = self.read(self.make().path)
        for name in ("open_copy", "check_whole", "_become", "sync"):
            with self.subTest(at=name):
                with patch.object(restoring, name, side_effect=Killed):
                    with self.assertRaises(Killed):
                        self.restore(copy)
                self.assertFalse(self.new.exists())
        with (
            patch.object(restoring.shutil, "rmtree"),
            patch.object(restoring, "_become", side_effect=Killed),
            self.assertRaises(Killed),
        ):
            # The computer stops, so nobody cleans up.
            self.restore(copy)
        self.assertFalse((self.new / "state.db").exists())

    def test_an_older_program_is_brought_to_the_new_form(self):
        more = (*NOTES, ("CREATE TABLE later (text TEXT)",))
        self.restore(upgrades=more)
        Store(self.new / "state.db", owner=NEW, upgrades=more).close()

    def test_a_newer_program_is_refused(self):
        with self.assertRaises(StoreRefused):
            self.restore(upgrades=NOTES[:-1])
        self.assertFalse(self.new.exists())

    def make_unseen(self):
        """Make a copy that already has what is wrong. Today, no copy is made then."""
        with patch.object(copies, "check_whole"):
            return self.read(self.make().path)

    def test_a_damaged_database(self):
        """Its pages are read one by one, because a copy also copies damage."""
        self.note(*("z" * 1000 for _ in range(100)))
        self.damage("notes")
        copy = self.make_unseen()
        with self.assertRaisesRegex(
            StoreRefused, "the database in the copy is damaged"
        ):
            self.restore(copy)
        self.assertFalse(self.new.exists())

    def test_tables_that_do_not_fit_together(self):
        """Each page is right here. A program that starts looks no closer."""
        links = "CREATE TABLE links (number INTEGER REFERENCES parts (number))"
        more = (
            *NOTES,
            ("CREATE TABLE parts (number INTEGER PRIMARY KEY, name TEXT)", links),
            ("CREATE INDEX by_name ON parts (name)",),
        )
        Store(self.program / "state.db", owner=OWNER, upgrades=more).close()
        with closing(sqlite3.connect(self.program / "state.db")) as db:
            db.execute("PRAGMA foreign_keys = OFF")
            db.execute("INSERT INTO links VALUES (7)")
            db.commit()
        with self.assertRaisesRegex(CopyRefused, "rows of the database are missing"):
            self.make()
        copy = self.make_unseen()
        with self.assertRaisesRegex(StoreRefused, "rows of the database are missing"):
            self.restore(copy, upgrades=more)
        with closing(sqlite3.connect(self.program / "state.db")) as db:
            db.execute("DELETE FROM links")
            db.execute("INSERT INTO parts VALUES (1, 'one')")
            db.commit()
            db.execute("PRAGMA writable_schema = ON")
            where = "WHERE name = 'by_name'"
            row = db.execute(f"SELECT * FROM sqlite_master {where}").fetchone()
            db.execute(f"DELETE FROM sqlite_master {where}")
            db.commit()
        with closing(sqlite3.connect(self.program / "state.db")) as db:
            db.execute("UPDATE parts SET name = 'two'")
            db.execute("PRAGMA writable_schema = ON")
            db.execute("INSERT INTO sqlite_master VALUES (?, ?, ?, ?, ?)", row)
            db.commit()
        self.now += 1000
        copy = self.make_unseen()
        with self.assertRaisesRegex(StoreRefused, "in the copy is damaged"):
            self.restore(copy, upgrades=more)
        self.assertFalse(self.new.exists())

    def test_another_operator(self):
        other = Zone(self)
        other.declare()
        with self.assertRaisesRegex(RestoreRefused, "another operator"):
            self.restore(zone_directory=other.directory)

    def wait(self, *records):
        """The former program ends before the Flight Recorder has these."""
        for record in records:
            raw = pack_record(record)[1]
            self.change("INSERT INTO outbox (at, raw) VALUES (0, ?)", raw)

    def waiting(self, store):
        with store.read() as db:
            rows = db.execute("SELECT raw FROM outbox ORDER BY number").fetchall()
        return [json.loads(raw) for (raw,) in rows]

    def add_key(self, kid, purpose, *, sealed=None):
        self.change(
            """INSERT INTO signing_keys (kid, purpose, jwk, not_before, not_after, sealed)
               VALUES (?, ?, ?, 100, 200, ?)""",
            *(kid, purpose, json.dumps(JWK), sealed),
        )

    def test_records_that_wait(self):
        """Nobody knows whether the Flight Recorder has them. So the new program sends
        them again as they are."""
        records = [
            new_record("system_event", at=self.now, content={"event": event})
            for event in ("breach_opened", "program_started")
        ]
        self.wait(*records)
        self.add_key("former", GEOMETRY)
        with patch.object(copies, "_LONGEST_WAIT", 0):
            self.restore(self.make())
        store = self.open_new()
        # Without a decision among them, nobody needs a key.
        self.assertEqual(self.waiting(store), records)
        restored = self.restored(store)
        # So nobody names them as missing, wherever they were before.
        self.assertEqual(
            restored.shown()["handed_over"],
            sorted(record["record_id"] for record in records),
        )
        self.assertEqual([each["handed_over"] for each in restored.event()], [2])

    def test_the_records_of_the_oracle_that_was_in_charge(self):
        """A copy of its standby has them as well. The new one is alone at first, and
        whatever it knew about the other one is over."""
        self.tables = (*NOTES, MIRROR_TABLES)
        own, other = (
            new_record("system_event", at=self.now, content={"event": event})
            for event in ("program_started", "breach_opened")
        )
        with Store.alone(self.program / "state.db") as db:
            for statement in MIRROR_TABLES:
                db.execute(statement)
            db.execute(f"PRAGMA user_version = {len(self.tables)}")
            db.execute("UPDATE mirror SET place = 'second', history = 'a', number = 7")
            db.execute("INSERT INTO filling VALUES (0, '[]')")
            query = "INSERT INTO waiting VALUES (3, 5, ?)"
            db.execute(query, (json.dumps(other).encode(),))
        self.wait(own)
        with patch.object(copies, "_LONGEST_WAIT", 0):
            self.restore(self.make(), upgrades=self.tables, alone=leave)
        store = Store(self.new / "state.db", owner=NEW, upgrades=self.tables)
        self.addCleanup(store.close)
        self.assertEqual(self.waiting(store), [own, other])
        self.assertEqual(
            self.restored(store).shown()["handed_over"],
            sorted(record["record_id"] for record in (own, other)),
        )
        with store.read() as db:
            found = position(db)
            for table in ("waiting", "filling"):
                left = db.execute(f"SELECT * FROM {table}").fetchall()
                self.assertEqual(left, [])
        self.assertEqual(found["place"], "none")
        self.assertEqual(
            (found["history"], found["sure"], found["digest"]), ("", 0, "")
        )

    def test_a_copy_of_a_standby(self):
        """Its receipts and its witness are only about what it did itself. The same counts
        for one that was perhaps not in charge any more."""
        tables = (*NOTES, MIRROR_TABLES)
        path = self.program / "state.db"
        with Store.alone(path) as db:
            for statement in MIRROR_TABLES:
                db.execute(statement)
            db.execute(f"PRAGMA user_version = {len(tables)}")
        more = {"upgrades": tables, "alone": leave}
        self.now = (self.now // 1000 + 100) * 1000
        # After half a minute, somebody else can have taken over.
        ends = self.now // 1000 - 30
        cases = (("first", 0, 1), ("first", ends + 1, 1), ("first", ends, 0))
        cases += (("first", ends - 5, 0), ("second", ends, 0), ("second", ends + 90, 0))
        # The time in the copy is exactly the one of the last word.
        cases += (("first", ends + 31, 1),)
        for number, (place, at, known) in enumerate(cases, 5):
            self.change("DELETE FROM receipts")
            self.change("INSERT INTO receipts VALUES (?, 'hash', 'recorder')", number)
            self.change("UPDATE mirror SET place = ?", place)
            self.change("DELETE FROM up_to_date")
            self.change("INSERT INTO up_to_date VALUES (?)", at)
            self.new = self.zone.home / f"new {number}"
            self.place = self.zone.home / f"copies {number}"
            self.place.mkdir(mode=0o700)
            copy = self.read(self.make(up_to_date=UP_TO_DATE).path)
            if not known:
                text = "Leave --witness out"
                with self.assertRaisesRegex(RestoreRefused, text):
                    self.restore(copy, witness=self.second, **more)
            with patch.object(copies, "_LONGEST_WAIT", 0):
                self.restore(copy, **more)
            store = Store(self.new / "state.db", owner=NEW, upgrades=tables)
            self.addCleanup(store.close)
            (shown,) = self.restored(store).shown()["copies"]
            with self.subTest(place=place, at=at):
                self.assertEqual(len(shown["receipts"]), known)

    def test_decisions_that_wait_need_their_key(self):
        """The Flight Recorder checks a signature with a key that the same program has
        shown before. After that, the key of the former one is good for nothing."""
        self.add_key("former", GEOMETRY)
        self.add_key("last", GEOMETRY, sealed=b"sealed")
        self.add_key("another", "trust-proof", sealed=b"sealed")
        decision = new_record(
            "authorization_decision",
            at=self.now,
            content={},
            carrier="a.b.c",
            agent_id=AGENT,
            action="urn:example:write",
            resource="example",
            supervision="stable",
        )
        self.wait(decision)
        with patch.object(copies, "_LONGEST_WAIT", 0):
            self.restore(self.make())
        store = self.open_new()
        *before, found, first, second = self.waiting(store)
        self.assertEqual(found, decision)
        self.assertEqual(
            [each["content"] for each in before],
            [
                {
                    "event": "key_handed_over",
                    "from": OWNER,
                    "key_id": kid,
                    "purpose": GEOMETRY,
                    "public_key": JWK,
                    "not_before": "1970-01-01T00:01:40Z",
                    "not_after": "1970-01-01T00:03:20Z",
                }
                for kid in ("former", "last")
            ],
        )
        self.assertEqual(
            [each["content"] for each in (first, second)],
            [
                {"event": "key_retired", "key_id": kid, "by": NEW}
                for kid in ("former", "last")
            ],
        )
        self.assertEqual(
            self.restored(store).shown()["handed_over"], [decision["record_id"]]
        )

    def test_records_that_wait_for_the_second_time(self):
        record = new_record("system_event", at=self.now, content={"event": "one"})
        self.wait(record)
        with patch.object(copies, "_LONGEST_WAIT", 0):
            self.restore(self.make())
            first, self.new = self.new, self.zone.home / "newer"
            self.certify(first, "oracle-2")
            self.now += 5000
            self.restore(self.read(self.make(first).path), name="oracle-3")
        store = self.open_new("oracle:zone:test:oracle-3")
        self.assertEqual(self.waiting(store), [record])
        self.assertEqual(
            self.restored(store).shown()["handed_over"], [record["record_id"]]
        )

    def test_it_knows_the_newest_receipts_of_the_former_one(self):
        """They say exactly from where on the Flight Recorder knows more."""
        for number, recorder in ((17, "recorder:a"), (5, "recorder:b")):
            self.change(
                "INSERT INTO receipts VALUES (?, ?, ?)",
                *(recorder, number, f"sha256:{number}"),
            )
        self.restore()
        store = self.open_new()
        (found,) = self.restored(store).shown()["copies"]
        self.assertEqual(
            found["receipts"],
            [
                {"chain_position": 17, "record_hash": "sha256:17"},
                {"chain_position": 5, "record_hash": "sha256:5"},
            ],
        )
        with store.read() as db:
            count = db.execute("SELECT count(*) FROM receipts").fetchone()
        self.assertEqual(count, (0,))

    def test_the_wrong_key(self):
        copy = self.read(self.make().path)
        with patch.object(self, "private", self.another_key()):
            with self.assertRaises(CopyRefused):
                self.restore(copy)
        self.assertFalse(self.new.exists())

    def test_a_name_that_was_used_before(self):
        """The Flight Recorder would take what the new one does for its own past."""
        self.restore()
        first, self.new = self.new, self.zone.home / "newer"
        self.certify(first, "oracle-2")
        self.now += 5000
        copy = self.read(self.make(first).path)
        for name in ("oracle-1", "oracle-2"):
            with self.assertRaisesRegex(RestoreRefused, f"another name than {name}"):
                self.restore(copy, name=name)
        self.assertFalse(self.new.exists())
        # The copy cannot know that one. Whoever restores can.
        with self.assertRaisesRegex(RestoreRefused, "another name than oracle-4"):
            self.restore(copy, name="oracle-4", taken=("oracle-4",))
        self.restore(copy, name="oracle-3", taken=("oracle-4",))


class SeveralTimes(RestoringCase):
    """The second loss comes before everything from the first one is entered again."""

    def setUp(self):
        super().setUp()
        self.records = []

    def record(self, db, content):
        self.records.append(content)

    def again(self, name, *, confirm=False):
        """Copy the restored program, and restore that under another name."""
        if confirm:
            store = Store(self.new / "state.db", owner=NEW, upgrades=NOTES)
            with closing(store):
                Restored(store, now=lambda: self.now, record=self.record).confirm(
                    "All is there", by="operator:robin"
                )
        first, self.new = self.new, self.zone.home / name
        self.certify(first, "oracle-2")
        self.now += 5000
        self.restore(self.read(self.make(first).path), name=name)
        store = self.open_new(f"oracle:zone:test:{name}")
        return self.restored(store, self.record)

    def test_what_was_missing_is_still_missing(self):
        self.run_former()
        copy = self.read(self.make().path)
        self.run_former("breach_opened", "agent_ended")
        self.restore(copy, witness=self.second)
        before = self.now
        restored = self.again("oracle-3")
        third = "oracle:zone:test:oracle-3"
        self.assertEqual(restored.formers, (OWNER, NEW))
        found = restored.shown()
        self.assertEqual(
            [
                (each["from"], each["copied_at"], each["records_lost"])
                for each in found["copies"]
            ],
            [(OWNER, write_time(before), 2), (NEW, write_time(self.now), None)],
        )
        self.assertEqual(found["names"], [OWNER, NEW, third])
        self.assertEqual(
            [line["event"] for line in found["missing"]],
            ["breach_opened", "agent_ended"],
        )
        self.assertRegex(restored.problem(), f"a copy of {write_time(before)}")
        self.assertEqual(
            [(each["from"], each["changes_missing"]) for each in restored.event()],
            [(OWNER, 2), (NEW, None)],
        )
        # One word of the operator is for all of it.
        restored.confirm("All is there", by="operator:robin")
        (record,) = self.records
        self.assertEqual([each["from"] for each in record["copies"]], [OWNER, NEW])
        self.assertIsNone(restored.problem())
        self.assertEqual(restored.shown()["confirmed_at"], write_time(self.now))
        self.assertEqual(len(restored.shown()["copies"]), 2)
        store = restored._store
        self.assertIsNone(self.restored(store).problem())

    def test_what_was_entered_again_is_there(self):
        self.restore()
        restored = self.again("oracle-3", confirm=True)
        (found,) = restored.shown()["copies"]
        self.assertEqual(found["from"], NEW)
        self.assertEqual(restored.formers, (OWNER, NEW))
        restored.confirm("All is there", by="operator:robin")
        self.assertEqual(len(restored.shown()["copies"]), 1)

    def test_the_gap_in_a_chain(self):
        """The second copy can be from before the first record of the first one."""
        self.restore()
        before = self.now
        restored = self.again("oracle-3")
        self.assertEqual(
            restored.gap(),
            {"from": OWNER, "copied_at": write_time(before), "records_lost": None},
        )
        with restored._store.write() as db:
            db.execute("UPDATE restored SET lost = 10 + number")
        self.assertEqual(self.restored(restored._store).gap()["records_lost"], 23)
        with restored._store.write() as db:
            db.execute("UPDATE restored SET newest = number")
        found = self.restored(restored._store).gap()
        self.assertEqual((found["from"], found["records_lost"]), (NEW, 12))


class SecondPlace(RestoringCase):
    """The witness of the former program knows what the copy does not."""

    def test_it_names_what_is_missing(self):
        self.run_former("agent_registered")
        copy = self.read(self.make().path)
        self.run_former("breach_opened", "tier_changed", "agent_ended")
        self.restore(copy, witness=self.second)
        found = self.restored().shown()
        (one,) = found["copies"]
        self.assertEqual((one["records_lost"], one["or_fewer"]), (3, False))
        self.assertEqual(
            [change["event"] for change in found["missing"]],
            ["breach_opened", "agent_ended"],
        )
        self.assertEqual((found["more"], one["forgotten"]), (False, False))

    def test_a_database_that_went_on_without_its_witness(self):
        """It was set back, and the witness was not declared any more. It then recorded
        more than was missing, but it still does not have that."""
        self.run_former("agent_registered")
        old = (self.program / "state.db").read_bytes()
        self.run_former("breach_opened", "agent_ended")
        (self.program / "state.db").write_bytes(old)
        self.run_former("one", "two", "three", witness=False)
        copy = self.read(self.make().path)
        self.restore(copy, witness=self.second)
        found = self.restored().shown()
        self.assertEqual(
            [change["event"] for change in found["missing"]],
            ["breach_opened", "agent_ended"],
        )
        (one,) = found["copies"]
        self.assertEqual((one["records_lost"], one["or_fewer"]), (2, True))

    def test_a_copy_that_was_ahead_of_its_witness(self):
        """The witness is written a second later. What it names then can be there."""
        self.run_former("one")
        self.run_former("two", witness=False)
        copy = self.read(self.make().path)
        self.run_former("three")
        self.restore(copy, witness=self.second)
        found = self.restored().shown()
        self.assertEqual([change["event"] for change in found["missing"]], ["three"])

    def test_the_copy_has_more_than_its_witness_knew(self):
        """None is no number that could be lower."""
        self.run_former("one")
        self.run_former("two", witness=False)
        copy = self.read(self.make().path)
        self.restore(copy, witness=self.second)
        (one,) = self.restored().shown()["copies"]
        self.assertEqual((one["records_lost"], one["or_fewer"]), (0, False))

    def test_there_is_more_than_one_answer_can_hold(self):
        self.run_former()
        copy = self.read(self.make().path)
        with patch.object(witnesses, "_LARGEST", 60_000):
            self.run_former(*[f"event-{number}" for number in range(301)])
        self.restore(copy, witness=self.second)
        restored, after, found = self.restored(), 0, []
        while True:
            page = restored.shown(after)
            self.assertLessEqual(len(page["missing"]), 100)
            found += page["missing"]
            if not page["more"]:
                break
            after = len(found)
        (one,) = page["copies"]
        self.assertEqual(one["records_lost"], 301)
        # The witness has forgotten the first ones, and says so.
        self.assertIs(one["forgotten"], True)
        count = len(found)
        self.assertTrue(200 < count < 301, count)
        self.assertEqual(
            [line["event"] for line in found],
            [f"event-{number}" for number in range(301 - count, 301)],
        )
        self.assertEqual(restored.event()[0]["changes_missing"], count)

    def test_nothing_is_older_than_before(self):
        self.run_former()
        copy = self.read(self.make().path)
        self.run_former("one", "two", "three", "four")
        self.restore(copy, witness=self.second)
        store = self.open_new()
        self.assertEqual(store.floor("rules"), (4, "digest"))
        self.assertEqual(store.floor("replay_domain")[0], 5)

    def test_the_new_program_begins_its_own(self):
        self.run_former("one")
        copy = self.read(self.make().path)
        self.restore(copy, witness=self.second)
        place = self.zone.home / "other"
        place.mkdir(mode=0o700)
        store = self.open_new()
        # That of the former program is no place for it.
        with self.assertRaisesRegex(WitnessRefused, "cannot be read as a witness"):
            self.witness_of(store, self.second)
        self.assertEqual(self.witness_of(store, place).start, "first")

    def test_a_witness_that_began_after_the_copy(self):
        """It was declared later, or somebody has renewed it. It cannot know of anything
        from before its beginning, and says so."""
        for name in ("declared", "renewed"):
            with self.subTest(name):
                self.doCleanups()
                self.setUp()
                if name == "renewed":
                    self.run_former("before")
                copy = self.read(self.make().path)
                if name == "renewed":
                    self.renew()
                self.run_former("one", "two")
                self.restore(copy, witness=self.second)
                store = self.open_new()
                found = self.restored(store).shown()
                self.assertEqual(
                    [change["event"] for change in found["missing"]], ["one", "two"]
                )
                (one,) = found["copies"]
                self.assertEqual(
                    [one[name] for name in ("records_lost", "or_fewer", "forgotten")],
                    [2, False, True],
                )
                self.assertEqual(store.floor("rules")[0], 2)

    def renew(self):
        """Begin a new witness, as the command does. Return the place of the old one."""
        old = self.second.rename(self.second.with_name(f"old-{self.now}"))
        self.second.mkdir(mode=0o700)
        self.change("UPDATE witness SET state = 'lost'")
        return old

    def test_a_witness_from_before_the_copy(self):
        self.run_former("one")
        old = self.renew()
        self.run_former("two")
        copy = self.read(self.make().path)
        self.run_former("three")
        with self.assertRaisesRegex(WitnessRefused, "knows of nothing after the copy"):
            self.restore(copy, witness=old)
        self.assertFalse(self.new.exists())

    def test_what_is_no_witness(self):
        copy = self.read(self.make().path)
        empty = self.zone.home / "empty"
        empty.mkdir(mode=0o700)
        with self.assertRaisesRegex(WitnessRefused, "there is no witness"):
            self.restore(copy, witness=empty)
        # Anybody could have written this one.
        self.second.chmod(0o777)
        with self.assertRaisesRegex(FileRefused, "other users have access"):
            self.restore(copy, witness=self.second)
        self.assertFalse(self.new.exists())

    def test_nobody_has_one(self):
        self.restore()
        found = self.restored().shown()
        self.assertIsNone(found["copies"][0]["records_lost"])
        self.assertEqual(found["missing"], [])


class Confirming(RestoringCase):
    def setUp(self):
        super().setUp()
        self.copy = self.read(self.make().path)
        self.records = []

    def record(self, db, content):
        self.records.append(content)

    def test_nothing_works_before(self):
        self.restore(self.copy)
        store = self.open_new()
        restored = self.restored(store, self.record)
        self.assertEqual(restored.newest, 0)
        self.assertRegex(restored.problem(), "restored from a copy of 20.*confirm it")
        self.assertEqual(
            restored.event(),
            [
                {
                    "from": OWNER,
                    "copied_at": write_time(self.copy.at),
                    "newest_record": 0,
                    "copy": self.copy.digest,
                    "records_lost": None,
                    "changes_missing": None,
                    "handed_over": 0,
                }
            ],
        )
        self.now += 7000
        restored.confirm("Entered two breaches again", by="operator:robin")
        (found,) = self.records
        self.assertEqual(found["event"], "restore_confirmed")
        self.assertEqual(found["reason"], "Entered two breaches again")
        self.assertEqual(found["by"], "operator:robin")
        self.assertEqual([each["from"] for each in found["copies"]], [OWNER])
        for again in (restored, self.restored(store)):
            self.assertIsNone(again.problem())
            self.assertIsNone(again.event())
            self.assertEqual(again.shown()["confirmed_at"], write_time(self.now))
        with self.assertRaises(Refusal) as refused:
            restored.confirm("Again", by="operator:robin")
        self.assertEqual(refused.exception.status, 409)
        self.assertEqual(len(self.records), 1)

    def test_two_operators_at_the_same_time(self):
        """Only one of them has confirmed it."""
        self.restore(self.copy)
        store = self.open_new()
        first, second = (self.restored(store, self.record) for _ in range(2))
        first.confirm("Done", by="operator:robin")
        with self.assertRaises(Refusal) as refused:
            second.confirm("Done, too", by="operator:somebody")
        self.assertEqual(refused.exception.status, 409)
        self.assertEqual(len(self.records), 1)

    def test_without_its_record_it_does_not_count(self):
        self.restore(self.copy)
        store = self.open_new()

        def fail(db, content):
            raise OSError("no room")

        with self.assertRaises(OSError):
            self.restored(store, fail).confirm("Done", by="operator:robin")
        self.assertIsNotNone(self.restored(store).problem())

    def test_a_program_that_was_never_restored(self):
        store = Store(self.program / "state.db", owner=OWNER, upgrades=NOTES)
        self.addCleanup(store.close)
        restored = self.restored(store)
        self.assertEqual(
            (restored.problem(), restored.event(), restored.shown(), restored.newest),
            (None, None, None, None),
        )
        self.assertEqual((restored.formers, restored.gap()), ((), None))
        restored.check_replay_domain(1)
        with self.assertRaises(Refusal):
            restored.confirm("Done", by="operator:robin")

    def test_requests_need_a_new_domain(self):
        """Also later, when everything else is entered again."""
        self.restore(self.copy, replay_domain=7)
        restored = self.restored(record=self.record)
        for _ in range(2):
            for number in (1, 7):
                with self.assertRaisesRegex(RestoreRefused, "higher than 7"):
                    restored.check_replay_domain(number)
            restored.check_replay_domain(8)
            if restored.is_open:
                restored.confirm("Done", by="operator:robin")

    def test_a_higher_domain_in_the_copy(self):
        self.change("INSERT INTO floors VALUES ('replay_domain', 9, '')")
        self.now += 1000
        self.restore(self.read(self.make().path), replay_domain=7)
        with self.assertRaisesRegex(RestoreRefused, "higher than 9"):
            self.restored().check_replay_domain(9)


if __name__ == "__main__":
    unittest.main()
