"""Programs that are lost and come back from their copies, while the others stay."""

import asyncio
import json
import shutil
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_service.server.common import asking, copies, restoring
from kinetic_trust_service.server.common.files import write_private, write_public
from kinetic_trust_service.server.common.geometry import GEOMETRY
from kinetic_trust_service.server.common.records import new_record, write_time
from kinetic_trust_service.server.common.restored import (
    RestoreRefused,
    Restored,
    add_copy,
)
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.common.witness import name_change
from kinetic_trust_service.server.enforcement import app as enforcement
from kinetic_trust_service.server.enforcement.app import Enforcer
from kinetic_trust_service.server.oracle import app as oracle
from kinetic_trust_service.server.recorder.app import UPGRADES, Recorder

from .test_admin import Commands
from .test_enforcement_program import ActingCase
from .test_oracle import RESTRICTIONS, SOUL, OracleCase
from .test_program import ProgramCase
from .zone import AGENT, PASSPHRASE, SECRET

RECORDER = "/v1/flight-recorder"


class Terminal(Commands, unittest.TestCase):
    """Where an operator gives commands."""


class RestoredCase(ActingCase):
    """Every program of the zone runs, and an operator uses the commands."""

    def setUp(self):
        super().setUp()
        self.terminal = Terminal()
        self.others["recorder"] = self.zone.program("recorder", upgrades=UPGRADES)
        self.desk = self.zone.home / "desk"
        self.copies = self.desk / "copies"
        for place in (self.desk, self.copies):
            place.mkdir(mode=0o700)
        self.recovery = self.desk / "recovery.key", self.desk / "recovery.pub"
        self.terminal.do("backup", "key", *self.recovery)
        self.robin = self.zone.issue("operator", "robin").certificate.parent
        write_private(self.robin / "secret", SECRET)

    async def start_recorder(self):
        home = self.others["recorder"]
        self.recorder = Recorder(home, self.zone.directory, ask=self.fail)
        program = self.recorder.program
        self.addCleanup(program.close)
        self.recording = await ProgramCase.start(self, program, self.recorder.routes)

    async def start_again(self):
        await self.start_recorder()
        self.pep = await self.start_pep()
        await OracleCase.begin(self)

    async def stop_all(self):
        for program, (stop, task) in (
            (self.oracle.program, self.stopping),
            (self.enforcer.program, self.pep[1:]),
            (self.recorder.program, self.recording),
        ):
            if not task.done():
                stop.set()
                await task
                program.close()
        for client in self.clients.values():
            await client.aclose()
        self.clients = {}

    async def command(self, subject, command, *others, check=None, text=()):
        words = subject, command, self.zone.directory, "--as", self.robin, *others
        return await asyncio.to_thread(check or self.terminal.do, *text, *words)

    @staticmethod
    def has_delivered(program):
        with program.store.read() as db:
            return db.execute("SELECT count(*) FROM outbox").fetchone() == (0,)

    def home_of(self, kind):
        return self.home if kind == "oracle" else self.others[kind]

    async def copy(self, kind):
        """Copy a program while it runs."""
        words = "--zone", self.zone.directory, "--key", self.recovery[1]
        words = "make", self.home_of(kind), *words, "--to", self.copies
        return await asyncio.to_thread(self.terminal.do, "backup", *words)

    async def lose(self, *kinds):
        """Stop everything, and lose the disk of some programs."""
        await self.stop_all()
        for kind in kinds:
            shutil.rmtree(self.home_of(kind))

    def bring_back(self, kind, *more):
        """Make a new program from the copy of a lost one."""
        (copy,) = self.copies.glob(f"{kind}.*")
        name, home = f"{kind}-2", self.desk / f"{kind}-2"
        self.terminal.do(
            *("backup", "restore", copy, "--zone", self.zone.directory),
            *("--key", self.recovery[0], "--to", home, "--name", name, *more),
            answers=(PASSPHRASE,),
        )
        raw = self.zone.authority.issue(
            (home / "tls.csr").read_bytes(), kind=kind, name=name, hosts=("localhost",)
        )
        write_public(home / "tls.pem", raw)
        self.zone.authority.revoke((home / "former.pem").read_bytes())
        if kind == "oracle":
            self.home = home
        else:
            self.others[kind] = home
        self.body["programs"][kind]["name"] = name
        self.declare_again()

    def declare_again(self, **changes):
        self.body |= {"version": self.body["version"] + 1, **changes}
        self.zone.declare(**{k: v for k, v in self.body.items() if k != "zone"})

    async def replace(self, kind, *more):
        await self.lose(kind)
        self.bring_back(kind, *more)

    async def confirm(self, kind):
        """Say that everything is entered, and wait until all programs work."""
        await self.command("restored", "confirm", kind, "--reason", "Looked at all")
        await self.until(
            lambda: (
                not any(
                    each.program.problems()
                    for each in (self.recorder, self.oracle, self.enforcer)
                )
            )
        )

    async def ask_recorder(self, method, path, *, status=200, **more):
        port = self.body["programs"]["recorder"]["port"]
        url = f"https://localhost:{port}{RECORDER}{path}"
        reply = await self.client("auditor").request(method, url, **more)
        self.assertEqual(reply.status_code, status, reply.text)
        return reply.json()

    async def stop_recorder(self):
        self.recording[0].set()
        await self.recording[1]
        self.recorder.program.close()

    async def check_chain(self, *, signed=None):
        """Return the events in the chain, after all of it was checked."""
        lines = (await self.ask_recorder("GET", "/chain"))["lines"]
        ends = {
            "start_record_id": lines[0]["record_id"],
            "end_record_id": lines[-1]["record_id"],
        }
        found = await self.ask_recorder("POST", "/verify", json=ends)
        self.assertEqual(
            [found[name] for name in ("verified", "signatures_valid", "problem")],
            [True, True, None],
        )
        if signed is not None:
            self.assertEqual(found["signatures_checked"], signed)
        query = {"record_type": "system_event", "limit": 100}
        page = await self.ask_recorder("GET", "/records", params=query)
        return [entry["record"]["content"] for entry in page["records"]]


class EnforcementPoint(RestoredCase):
    async def test_the_others_go_on_with_a_new_one(self):
        await self.begin()
        proof = await self.issue()
        self.assertEqual((await self.act(proof)).status_code, 200)
        await self.recorded(1)
        await self.copy("pep")
        self.assertEqual((await self.act(proof, "request-2")).status_code, 200)
        await self.recorded(2)
        key = self.enforcer.program.keys.current(GEOMETRY)
        words = "pep", key.kid, "--reason", "key_compromise"
        await self.command("key", "revoke", *words)
        await self.until(lambda: self.has_delivered(self.enforcer.program))

        await self.replace("pep")
        # Nobody knows any more that there was a second request.
        with self.assertRaisesRegex(RestoreRefused, "has to be higher than 1"):
            Enforcer(self.others["pep"], self.zone.directory, ask=self.fail)
        self.declare_again(replay_domain=2)
        await self.start_again()
        await self.until(lambda: not self.oracle.program.problems())
        proof = await self.issue()
        reply = await self.act(proof, "request-2")
        self.assertEqual(reply.status_code, 503, reply.text)
        printed = await self.command("restored", "show", "pep")
        self.assertRegex(
            printed,
            r"This was pep:zone:test:pep-1 until 20\S+\.\n"
            r"No witness was there(.|\n)*  20\S+  key_revoked  .*key_compromise.*\n"
            r"The program does nothing until",
        )

        await self.confirm("pep")
        printed = await self.command("restored", "show", "pep")
        self.assertRegex(printed, "Everything is entered again since 20")
        reply = await self.act(proof, "request-2")
        self.assertEqual(reply.status_code, 200, reply.text)
        # One is from the copy, and one is new. The Flight Recorder has all three.
        self.assertEqual(self.written(), 2)
        await self.recorded(3)
        await self.check_chain()

    async def test_the_flight_recorder_was_lost_as_well(self):
        """Then nobody can say everything, and the operator has to know that."""
        await self.begin()
        for kind in ("pep", "recorder"):
            await self.copy(kind)
        await self.lose("pep", "recorder")
        for kind in ("pep", "recorder"):
            self.bring_back(kind)
        self.declare_again(replay_domain=2)
        await self.start_again()
        await self.until(lambda: self.recorder._announced)
        printed = await self.command("restored", "show", "pep")
        self.assertIn("The Flight Recorder was restored, too", printed)
        # Later it hears everything again.
        await self.command("restored", "confirm", "recorder", "--reason", "No hold")
        await self.confirm("pep")
        self.assertIn(
            "The Flight Recorder was restored, too",
            await self.command("restored", "show", "pep"),
        )

    async def test_the_flight_recorder_was_lost_before_the_copy(self):
        """That gap was over, so it hides nothing here."""
        await self.begin()
        await self.copy("recorder")
        await self.replace("recorder")
        await self.start_again()
        await self.until(lambda: self.recorder._announced)
        await self.confirm("recorder")
        await self.until(lambda: self.has_delivered(self.enforcer.program))
        await self.copy("pep")
        await self.replace("pep")
        self.declare_again(replay_domain=2)
        await self.start_again()
        await self.until(lambda: self.recorder._announced)
        printed = await self.command("restored", "show", "pep")
        self.assertIn("names all that it got after the copy", printed)
        self.assertNotIn("was restored, too", printed)

    async def test_what_the_flight_recorder_did_not_have_yet(self):
        """An auditor finds it like any other record, and can check who signed it."""
        await self.begin()
        proof = await self.issue()
        await self.stop_recorder()
        reply = await self.act(proof)
        self.assertEqual(reply.status_code, 200, reply.text)
        name = reply.json()["decision_id"]
        with patch.object(copies, "_LONGEST_WAIT", 0):
            await self.copy("pep")
        await self.stop_all()
        shutil.rmtree(self.others["pep"])
        self.bring_back("pep")
        self.declare_again(replay_domain=2)
        await self.start_again()
        await self.until(lambda: self.has_delivered(self.enforcer.program))
        for query in ({"record_id": name}, {"result": "allowed"}, {"agent_id": AGENT}):
            query["record_type"] = "authorization_decision"
            page = await self.ask_recorder("GET", "/records", params=query)
            with self.subTest(query):
                (found,) = page["records"]
                self.assertEqual(
                    (found["record"]["record_id"], found["sender"]),
                    (name, "pep:zone:test:pep-2"),
                )
        await self.check_chain(signed=1)
        printed = await self.command("restored", "show", "pep")
        self.assertIn("Nobody knows of anything that was taken away", printed)

    async def test_one_that_was_never_restored(self):
        await self.begin()
        for kind in ("oracle", "pep", "recorder"):
            with self.subTest(kind=kind):
                printed = await self.command("restored", "show", kind)
                self.assertEqual(printed, "This program was never restored.\n")
                await self.command(
                    *("restored", "confirm", kind, "--reason", "Nothing"),
                    check=self.terminal.refused,
                    text=("There is nothing to confirm",),
                )


class Showing(RestoredCase):
    """What ``restored show`` prints of what a restored program knows."""

    former = "pep:zone:test:pep-0"

    async def begin(self):
        await super().begin()
        self.now, self.receipts = self.recorder.program.clock.milliseconds(), {}

    def change(self, event, *, late=0, **more):
        content = {"event": event, **more}
        return new_record("system_event", at=self.now + late, content=content)

    def deliver(self, *records, sender=None):
        """Let the Flight Recorder have these. Return the receipt of the last one."""
        sender = sender or self.former
        for record in records:
            found = self.recorder.chain.append(
                record, sender=sender, after=self.receipts.get(sender)
            )
            self.receipts[sender] = found.position, found.record_hash
        return self.receipts[sender]

    def know(self, missing=None, *, program=None, **more):
        """Let the enforcement point, or another program, know this of its past."""
        lines = [name_change(n, record) for n, record in enumerate(missing or [], 1)]
        usual = {
            "was": self.former,
            "copied_at": self.now,
            "newest": 0,
            "digest": "sha256:a",
            "replay_domain": 1,
            "receipts": [],
            "waiting": [],
            "lost": None if missing is None else len(missing),
            "at_most": False,
            "missing": lines,
            "forgotten": False,
        }
        program = program or self.enforcer.program
        with program.store.write() as db:
            add_copy(db, **{**usual, **more})
        program.restored = Restored(
            program.store, now=program.clock.milliseconds, record=program._note
        )

    async def show(self, missing=None, **more):
        """Return the lines that are printed."""
        if missing is not None or more:
            self.know(missing, **more)
        printed = await self.command("restored", "show", "pep")
        return printed.splitlines()

    @staticmethod
    def names(lines):
        """Return the events in these lines."""
        return [
            line.split()[1]
            for line in lines
            if line.startswith("  20") and line.split()[1:]
        ]

    async def test_the_witness_knows_everything(self):
        await self.begin()
        receipt = self.deliver(self.change("in_the_copy"))
        missing = [self.change(f"event_{n}", late=-n) for n in range(205)]
        self.deliver(*missing[:3])
        first, misses, *lines, last = await self.show(
            missing, lost=250, receipts=[receipt]
        )
        self.assertEqual(first, f"This was {self.former} until {write_time(self.now)}.")
        self.assertEqual(
            misses, "The copy misses 250 records, by the witness of the former program."
        )
        # Both name the first ones. The oldest comes first.
        names = [f"event_{n}" for n in reversed(range(205))]
        self.assertEqual(self.names(lines), names)
        self.assertIn("does nothing until you say", last)

    async def test_nothing_is_missing(self):
        await self.begin()
        receipt = self.deliver(self.change("in_the_copy"))
        later = write_time(self.now + 5000)
        lines = await self.show(
            [], lost=1, at_most=True, receipts=[receipt], confirmed_at=self.now + 5000
        )
        self.assertEqual(
            lines[1:],
            [
                "The copy misses up to 1 record, by the witness of the former program.",
                f"Everything is entered again since {later}.",
                "The Flight Recorder names all that it got after the copy.",
                "  Nobody knows of anything that was taken away.",
            ],
        )

    async def test_the_witness_was_behind(self):
        """Its disk can have been away for a while."""
        await self.begin()
        receipt = self.deliver(self.change("in_the_copy"))
        self.deliver(self.change("later"))
        found = await self.show([], receipts=[receipt])
        self.assertEqual(
            found[1],
            "The witness of the former program knows of nothing after the copy.",
        )
        self.assertEqual(self.names(found), ["later"])

    async def test_the_flight_recorder_knows_exactly_what_came_later(self):
        """Its chain has an order, whatever the clocks said. So this also counts if the
        witness has forgotten something, or was not declared for a while."""
        await self.begin()
        self.deliver(self.change("in_the_copy", late=9000))
        receipt = self.deliver(self.change("program_started"))
        named = [self.change(f"event_{n}", late=n) for n in range(130)]
        named[4]["timestamp"] = write_time(self.now - 10**9)
        self.deliver(*named)
        program = self.enforcer.program
        with program.store.write() as db:
            program.outbox.put(db, self.change("of_the_present_one"))
        await self.until(lambda: self.has_delivered(program))
        self.deliver(self.change("of_the_oracle"), sender="oracle:zone:test:oracle-0")
        only = self.change("not_delivered", late=1000)
        # Another one came back from the same copy before, and was lost, too.
        between = self.change("of_one_between", late=2000)
        self.deliver(between, sender="pep:zone:test:pep-00")
        found = await self.show(
            [named[7], only],
            lost=140,
            forgotten=True,
            # The first one is of a recorder that was there before.
            receipts=[(10**6, "sha256:" + "0" * 64), receipt],
        )
        self.assertIn("does not name the oldest changes", found[2])
        self.assertIn("names all that it got after the copy", found[3])
        every = [f"event_{n}" for n in range(130) if n != 4]
        self.assertEqual(
            self.names(found), ["event_4", *every, "not_delivered", "of_one_between"]
        )

    async def test_no_receipt_of_the_copy_is_in_the_chain(self):
        """The Flight Recorder is a new one, or came back from an older copy."""
        await self.begin()
        for name, late in (("long_ago", -121_000), ("before", -90_000), ("after", 9)):
            self.deliver(self.change(name, late=late))
        wrong = [(self.receipts[self.former][0], "sha256:" + "0" * 64)]
        found = await self.show(receipts=wrong)
        self.assertEqual(found[1], "No witness was there.")
        self.assertRegex(found[2], "does not have the newest record in the copy.* more")
        self.assertNotIn("names all that it got", " ".join(found))
        self.assertEqual(self.names(found), ["before", "after"])

    async def test_the_flight_recorder_came_back_as_well(self):
        await self.begin()
        self.know(
            program=self.recorder.program,
            was="recorder:zone:test:recorder-0",
            confirmed_at=self.now,
        )
        found = await self.show(receipts=[])
        said = " ".join(found)
        self.assertIn("The Flight Recorder was restored, too", said)
        self.assertIn("does not have the newest record in the copy", said)
        # That gap was over before the newest record in the copy of this one.
        receipt = self.deliver(self.change("in_the_copy"))
        for newest, is_open in ((receipt[0] - 1, False), (receipt[0], True)):
            self.know(
                program=self.recorder.program,
                was="recorder:zone:test:recorder-00",
                newest=newest,
                confirmed_at=self.now,
            )
            with self.enforcer.program.store.write() as db:
                db.execute("DELETE FROM restored")
            found = " ".join(await self.show(receipts=[receipt]))
            with self.subTest(newest=newest):
                self.assertEqual(
                    "The Flight Recorder was restored, too" in found, is_open
                )
        # It can say nothing about itself.
        printed = await self.command("restored", "show", "recorder")
        self.assertNotIn("The Flight Recorder", printed)

    async def test_what_came_later_was_deleted(self):
        """The time to keep it was over. Nobody can say any more what it was."""
        await self.begin()
        receipt = self.deliver(self.change("in_the_copy"))
        self.deliver(self.change("long_ago"), self.change("later"))
        self.deliver(self.change("of_the_oracle"), sender="oracle:zone:test:oracle-0")
        delete = self.recorder.chain.delete
        named = "SELECT position FROM chain WHERE position = ?"
        # The first was in the copy, and the last is of another program.
        for more, says in ((0, False), (3, False), (1, True)):
            position = receipt[0] + more
            delete(named, (position,), rule="a")
            printed = " ".join(await self.show(receipts=[receipt]))
            with self.subTest(position=position):
                self.assertEqual("names all that it got after" in printed, not says)
                self.assertEqual("has deleted 1 record from after" in printed, says)
        self.assertEqual(self.names(await self.show()), ["later"])

    async def test_a_copy_from_the_future(self):
        """Then its time says nothing, and everything can be missing."""
        await self.begin()
        self.deliver(self.change("long_ago", late=-(10**9)))
        found = await self.show(copied_at=self.now + 10**9)
        self.assertEqual(self.names(found), ["long_ago"])

    async def test_what_was_handed_over_is_not_missing(self):
        """The copy had these records. Nobody knew whether the recorder has them."""
        await self.begin()
        receipt = self.deliver(self.change("in_the_copy"))
        waiting, inner = self.change("waiting"), self.change("breach_opened")
        self.deliver(waiting, self.change("later"))
        # An earlier way back, of which the present copy knows nothing.
        self.deliver(inner, sender="pep:zone:test:pep-00")
        found = await self.show(receipts=[receipt], waiting=[waiting["record_id"]])
        self.assertEqual(sorted(self.names(found)), ["breach_opened", "later"])

    async def test_it_was_lost_twice(self):
        """Nobody has entered yet what was missing the first time."""
        await self.begin()
        second = "pep:zone:test:pep-01"
        receipt = self.deliver(self.change("in_both"))
        self.deliver(self.change("lost_first"))
        between = self.deliver(self.change("in_the_second"), sender=second)
        self.deliver(self.change("lost_second"), sender=second)
        self.know([self.change("only_the_witness")], receipts=[receipt])
        found = await self.show(was=second, receipts=[between])
        self.assertEqual(
            sorted(self.names(found)), ["lost_first", "lost_second", "only_the_witness"]
        )
        self.assertEqual([line[:17] for line in found].count("This was pep:zone"), 2)
        # Nobody has to read the same doubt once for each copy.
        self.know(receipts=[], was="pep:zone:test:pep-02")
        self.know(receipts=[], was="pep:zone:test:pep-03")
        found = await self.show()
        doubts = [line for line in found if "newest record in the copy" in line]
        self.assertEqual(len(doubts), 1)

    async def test_the_flight_recorder_is_away(self):
        await self.begin()
        self.know([self.change("one")])
        self.recording[0].set()
        await self.recording[1]
        found = await self.show()
        self.assertRegex(
            found[2], "Flight Recorder does not say what it knows: .* more"
        )
        self.assertEqual(self.names(found), ["one"])

    async def test_something_else_is_wrong_too(self):
        """Whoever has confirmed must not believe that the program works."""
        await self.begin()
        self.know([])
        program = self.enforcer.program
        confirm = "restored", "confirm", "pep", "--reason", "Looked at all"
        program.checks.append(lambda: "the disk is full")
        printed = await self.command(*confirm)
        self.assertEqual(
            printed, "Confirmed. The program does not work yet:\n  the disk is full\n"
        )
        program.checks.pop()
        self.know([], was="pep:zone:test:pep-00")
        self.assertEqual(
            await self.command(*confirm), "Confirmed. The program works again.\n"
        )
        await self.command(
            *confirm, check=self.terminal.refused, text=("There is nothing to confirm",)
        )

    async def test_the_operator_types_the_passphrase_once(self):
        """Each command asks several programs, and more than once."""
        await self.begin()
        self.know([self.change(f"event_{n}") for n in range(250)])
        with patch.object(asking, "join_zone", wraps=asking.join_zone) as joined:
            await self.show()
        joined.assert_called_once()

    async def test_the_whole_record(self):
        """The list shortens what is long."""
        await self.begin()
        record = self.change("rules_amended", text="A long text. " * 1000 + "The end.")
        self.deliver(record)
        name = record["record_id"]
        printed = await self.command("record", "show", name)
        found = json.loads(printed)
        self.assertEqual((found["sender"], found["record"]), (self.former, record))
        await self.command(
            *("record", "show", name[:-1] + "x"),
            check=self.terminal.refused,
            text=("no such record",),
        )


class Forgetting(unittest.TestCase):
    """What must not count in a restored program, one table after the other."""

    def forget(self, app):
        """Return what is left in the tables of a program that had one row in each."""
        with tempfile.TemporaryDirectory() as directory:
            path, owner = Path(directory) / "state.db", "a program"
            Store.create(path, owner=owner, upgrades=app.UPGRADES)
            with closing(sqlite3.connect(path)) as db, db:
                query = "SELECT name FROM sqlite_master WHERE type = 'table'"
                for (table,) in db.execute(query).fetchall():
                    if table.startswith("sqlite_") or table == "owner":
                        continue
                    columns = db.execute(f"PRAGMA table_info({table})").fetchall()
                    marks = ", ".join("7" for _ in columns)
                    db.execute(f"DELETE FROM {table}")
                    db.execute(f"INSERT INTO {table} VALUES ({marks})")
            with Store.alone(path) as db:
                restoring.forget(db, app.FORGET, zone="zone:test")
                return {
                    table: db.execute(f"SELECT * FROM {table}").fetchall()
                    for table in self.tables
                }

    def test_the_number_of_a_restriction_is_not_used_again(self):
        """Somebody can have it in an old note, for something else."""
        enter = """INSERT INTO restrictions (limits, reason, set_at)
                   VALUES ('{}', 'x', 0) RETURNING number"""
        for before in (0, 3):
            with (
                self.subTest(before=before),
                tempfile.TemporaryDirectory() as directory,
            ):
                path = Path(directory) / "state.db"
                Store.create(path, owner="a program", upgrades=oracle.UPGRADES)
                with Store.alone(path) as db:
                    for _ in range(before):
                        db.execute(enter)
                    restoring.forget(db, oracle.FORGET, zone="zone:test")
                    (left,) = db.execute("SELECT count(*) FROM restrictions").fetchone()
                    (number,) = db.execute(enter).fetchone()
                    last = """SELECT seq FROM sqlite_sequence
                              WHERE name = 'restrictions'"""
                    # SQLite does not say which one counts if there are two.
                    self.assertEqual(db.execute(last).fetchall(), [(number,)])
                self.assertEqual((left, number), (before, 1_000_001 + before))

    def test_an_oracle(self):
        self.tables = (
            *("signing_keys", "receipts", "agent_reading", "agent_score"),
            *("soul_answers", "proofs"),
        )
        self.assertEqual(self.forget(oracle), dict.fromkeys(self.tables, []))
        self.tables = ("assessments", "agent_dormancy", "acts")
        found = self.forget(oracle)
        # The numbers of the tests go on far beyond those that the former one had used.
        self.assertIn(1_000_007, found["assessments"][0])
        self.assertEqual(found["agent_dormancy"][0][2:4], (1, None))
        self.assertEqual(len(found["acts"]), 1)

    def test_an_enforcement_point(self):
        self.tables = ("signing_keys", "receipts", "questions", "answers")
        self.assertEqual(self.forget(enforcement), dict.fromkeys(self.tables, []))
        self.tables = ("reports", "decisions")
        self.assertEqual(
            [len(rows) for rows in self.forget(enforcement).values()], [1, 1]
        )


class Oracle(RestoredCase):
    async def test_every_agent_begins_again(self):
        await self.begin()
        old = await self.issue()
        smaller = self.restriction(effectBytes=900)
        await self.do("POST", RESTRICTIONS, smaller, status=201)
        await self.copy("oracle")
        await self.do("POST", SOUL, self.soul("veto"), status=201)
        await self.do("POST", RESTRICTIONS, self.restriction("silent_veto"), status=201)
        await self.until(lambda: self.has_delivered(self.oracle.program))

        await self.replace("oracle")
        await self.start_again()
        await self.until(lambda: self.recorder._announced)
        await self.report()
        for _ in range(2):
            await self.refused(
                *(503, "UNAVAILABLE", "POST", "/v1/trust-proofs", self.wish()),
                kind="agent",
            )
            # What is missing can be entered while nothing else works.
            printed = await self.command("restored", "show", "oracle")
            self.assertRegex(printed, r"  20\S+  soul_answered  .*\n")
            self.assertRegex(printed, r"  20\S+  restricted  .*\n")
            await self.do("POST", SOUL, self.soul("veto"), status=201)
        # What was in the copy still counts, and the other one has to be entered again.
        (found,) = (await self.do("GET", RESTRICTIONS))["restrictions"]
        self.assertEqual((found["number"], found["limits"]), (1, smaller["limits"]))
        stop = await self.do(
            "POST", RESTRICTIONS, self.restriction("silent_veto"), status=201
        )
        self.assertGreater(stop["number"], 1_000_000)
        await self.confirm("oracle")

        async def why():
            """Return why the agent gets no proof now."""
            await self.report()
            reply = await self.ask(
                "POST", "/v1/trust-proofs", self.wish(), kind="agent"
            )
            self.assertEqual(reply.status_code, 403, reply.text)
            return reply.text

        self.assertIn("AUTHZ_SOUL_VETO", await why())
        await self.answer()
        # Nobody knows whether it had to sleep since the copy. So it does, until its
        # readings were good for a while.
        begins = time.monotonic()
        short = patch("kinetic_trust_library.v3.hibernation.EXIT_SECONDS", 2)
        short.start()
        self.addCleanup(short.stop)
        while "AGENT_HIBERNATING" in (text := await why()):
            await asyncio.sleep(0.5)
        self.assertGreater(time.monotonic() - begins, 1)
        self.assertIn("needs a readiness test", text)
        await self.assess()
        reply = await self.act(old)
        self.assertEqual(reply.status_code, 401, reply.text)
        reply = await self.act(await self.issue(), "request-2")
        self.assertEqual(reply.status_code, 403, reply.text)
        self.assertIn("operator has stopped", reply.text)
        lifted = {"number": stop["number"], "reason": "It has been moved"}
        await self.do("POST", f"{RESTRICTIONS}/lift", lifted)
        reply = await self.act(await self.issue(), "request-3")
        self.assertEqual(reply.status_code, 200, reply.text)
        await self.recorded(3)
        await self.check_chain()


class FlightRecorder(RestoredCase):
    def check_loss(self, estimated, newest):
        """Check how many records the copy lacks, if anybody can know that."""
        self.assertIsNone(estimated)

    def witness(self):
        return ()

    async def lose_after(self):
        """Let it have two more decisions than its copy, and bring it back."""
        await self.begin()
        proof = await self.issue()
        self.assertEqual((await self.act(proof)).status_code, 200)
        await self.recorded(1)
        await self.command(
            *("hold", "place", "--record-type", "authorization_decision"),
            *("--authority", "The court", "--reason", "A case"),
            *("--reviewer", "Audit", "--review", self.at(-(10**9))),
            *("--until", self.at(-(10**10))[:10]),
        )
        await self.copy("recorder")
        for name in ("request-2", "request-3"):
            self.assertEqual((await self.act(proof, name)).status_code, 200)
        await self.recorded(3)
        await self.stop_all()
        path = self.others["recorder"] / "state.db"
        with closing(sqlite3.connect(path)) as db:
            (newest,) = db.execute("SELECT max(position) FROM chain").fetchone()
        await self.replace("recorder", *self.witness())
        return newest

    async def test_the_others_deliver_to_the_new_one(self):
        newest = await self.lose_after()
        await self.start_again()
        await self.until(lambda: self.recorder._announced)
        proof = await self.issue_when_it_works(False)
        printed = await self.command("restored", "show", "recorder")
        self.assertRegex(printed, self.shown)
        # An operator can do that now, but nothing is stored for the others.
        self.assertIn("A case", await self.command("hold", "list"))
        self.assertEqual(len(await self.recorded(1)), 1)
        problems = self.recorder.program.problems()
        self.assertRegex(" ".join(problems), "^this was restored from a copy")

        await self.confirm("recorder")
        proof = await self.issue_when_it_works(True)
        reply = await self.act(proof, "request-4")
        self.assertEqual(reply.status_code, 200, reply.text)
        await self.recorded(2)
        events = await self.check_chain()
        names = [content["event"] for content in events]
        self.assertEqual(names.count("chain_gap"), 1)
        after = names.index("chain_gap") + 1
        self.assertEqual(names[after], "program_started")
        self.assertIn("restore_confirmed", names[after:])
        gap = events[after - 1]
        self.assertEqual(gap["cause"], "flight_recorder_failure")
        self.assertEqual(gap["recovery_action"], "restored_from_backup")
        self.assertEqual(gap["from"], "recorder:zone:test:recorder-1")
        self.assertLess(gap["gap_start"], gap["gap_end"])
        self.check_loss(gap["estimated_records_lost"], newest)

    shown = r"Nobody knows what is missing\. Place again each hold"

    async def issue_when_it_works(self, works):
        await self.report()
        wish = self.wish()
        reply = await self.ask("POST", "/v1/trust-proofs", wish, kind="agent")
        self.assertEqual(reply.status_code, 201 if works else 503, reply.text)
        return reply.json() if works else None


class SecondPlaceOfTheRecorder(FlightRecorder):
    """Its witness has survived."""

    shown = r"The copy misses (up to )?\d+ records, by the witness"

    def setUp(self):
        super().setUp()
        self.places = [self.desk / name for name in ("first", "second")]
        for place in self.places:
            place.mkdir(mode=0o700)
        self.body["programs"]["recorder"]["witness"] = str(self.places[0])
        self.declare_again()

    def witness(self):
        self.body["programs"]["recorder"]["witness"] = str(self.places[1])
        return "--witness", self.places[0]

    def check_loss(self, estimated, newest):
        # The former one had not told its witness of every record in the copy.
        with self.recorder.program.store.read() as db:
            (copied,) = db.execute("SELECT newest FROM restored").fetchone()
        self.assertGreaterEqual(estimated, newest - copied)
        self.assertLessEqual(estimated, newest)


if __name__ == "__main__":
    unittest.main()
