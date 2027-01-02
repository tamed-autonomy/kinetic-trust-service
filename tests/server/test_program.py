"""What every program does when it starts, while it runs and when it stops."""

import asyncio
import json
import logging
import shutil
import sqlite3
import threading
import time
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from kinetic_trust_service.server.common.certificates import CertificateRefused
from kinetic_trust_service.server.common.declaration import (
    DeclarationRefused,
    create_operator_key,
)
from kinetic_trust_service.server.common.files import FileRefused, write_private
from kinetic_trust_service.server.common.program import (
    SIGNING_TABLES,
    Program,
    ProgramRefused,
    create_program,
)
from kinetic_trust_service.server.common.records import new_record, write_time
from kinetic_trust_service.server.common.restored import RESTORED_TABLES, add_copy
from kinetic_trust_service.server.common.store import NotShared, StoreRefused
from kinetic_trust_service.server.common.web import Route, json_response
from kinetic_trust_service.server.common import witness as witnesses
from kinetic_trust_service.server.common.witness import (
    WITNESS_TABLES,
    Witness,
    WitnessRefused,
)

from .test_records import NOW
from .test_web import client_for
from .zone import PASSPHRASE, Zone, another_port, no_more_threads, zone_rules

MODULE = "kinetic_trust_service.server.common.program"
NOTES = (("CREATE TABLE note (text TEXT)",), WITNESS_TABLES, RESTORED_TABLES)
LOG = "kinetic_trust_service.server"
OWN = "this program's certificate is revoked or has ended"


class ProgramCase(unittest.IsolatedAsyncioTestCase):
    declared = {}  # what this zone declares otherwise than others

    def setUp(self):
        log = logging.getLogger("kinetic_trust_service.server")
        log.setLevel(logging.CRITICAL)
        self.addCleanup(log.setLevel, logging.NOTSET)
        # No test should depend on how much room this computer has left.
        room = SimpleNamespace(free=2**40)
        self.enterContext(patch(f"{MODULE}.disk_usage", lambda path: room))
        self.zone = Zone(self)
        # The last thing before the files of the zone are deleted.
        self.addAsyncCleanup(no_more_threads)
        self.body = self.zone.declare(**self.declared)
        self.home = self.zone.program("recorder", upgrades=NOTES)

    def open(self, home=None, kind="recorder", ask=None):
        program = Program(
            home or self.home,
            self.zone.directory,
            kind=kind,
            upgrades=NOTES,
            ask=ask or self.fail,
        )
        self.addCleanup(program.close)
        return program

    async def start(self, program, routes=()):
        """Run the program until the test ends, or until the returned event."""
        stop = asyncio.Event()
        task = asyncio.create_task(program.run(routes, stop))

        async def end():
            stop.set()
            await asyncio.gather(task, return_exceptions=True)

        self.addAsyncCleanup(end)
        self.url = f"https://localhost:{self.body['programs']['recorder']['port']}"
        await self.until(lambda: program.port is not None or task.done())
        return stop, task

    async def until(self, condition):
        """Wait for something that a slow computer needs more time for."""
        for _ in range(1000):
            if condition():
                return
            await asyncio.sleep(0.01)
        self.fail("this has not happened within ten seconds")

    async def get(self, path, kind="operator", **headers):
        client = client_for(self.zone.issue(kind, "somebody"))
        self.addAsyncCleanup(client.aclose)
        return await client.get(self.url + path, headers=headers)


class Starting(ProgramCase):
    def test_a_program_needs_all_of_its_files(self):
        for name in ("secret", "tls.key", "tls.pem", "state.db"):
            moved = self.home / "moved"
            (self.home / name).rename(moved)
            with self.subTest(name=name), self.assertRaises(FileRefused):
                self.open()
            moved.rename(self.home / name)
        self.open()

    def test_a_program_needs_the_files_of_the_zone(self):
        for name in ("declaration.json", "operator.pem", "authority.pem"):
            moved = self.zone.directory / "moved"
            (self.zone.directory / name).rename(moved)
            with self.subTest(name=name), self.assertRaises(FileRefused):
                self.open()
            moved.rename(self.zone.directory / name)
        self.open()

    def test_a_failed_start_leaves_nothing_locked(self):
        self.zone.declare(version=2)
        self.open().close()
        self.zone.declare(version=1)
        with self.assertRaises(DeclarationRefused):
            self.open()
        self.zone.declare(version=3)
        self.open()

    def test_an_older_declaration_is_refused(self):
        raw = (self.zone.directory / "declaration.json").read_bytes()
        self.open().close()
        self.zone.declare(version=2)
        self.open().close()
        (self.zone.directory / "declaration.json").write_bytes(raw)
        with self.assertRaisesRegex(DeclarationRefused, "older"):
            self.open()
        self.zone.declare(version=2, limits={"connections": 1, "requests": 1})
        with self.assertRaisesRegex(DeclarationRefused, "another content"):
            self.open()

    def test_changed_rules_need_a_new_version(self):
        """Otherwise a readiness test could count for rules that nobody tested."""
        rules = zone_rules()
        self.open().close()
        rules["mass_ceiling"] = 90
        self.zone.declare(version=2, rules=rules)
        with self.assertRaisesRegex(DeclarationRefused, "^rules: .*another content"):
            self.open()
        self.zone.declare(version=2, rules={**rules, "version": 2})
        self.open()

    def test_a_program_runs_only_as_the_software_that_is_declared(self):
        rules = zone_rules()
        rules["software"]["library"] = "9.9.9"
        self.zone.declare(version=2, rules=rules)
        with self.assertRaisesRegex(DeclarationRefused, "software"):
            self.open()

    def test_only_the_program_that_the_declaration_names_can_start(self):
        for kind, name in (("recorder", "recorder-2"), ("pep", "pep-1")):
            home = self.zone.program(kind, name=name, upgrades=NOTES)
            with self.subTest(name=name), self.assertRaises(ProgramRefused):
                self.open(home)

    def test_a_declaration_of_another_authority_is_refused(self):
        self.zone.declare(authority="sha256:" + "0" * 64)
        with self.assertRaises(ProgramRefused):
            self.open()

    def test_a_new_operator_is_not_trusted_silently(self):
        """Whoever can write the zone's files could otherwise declare anything."""
        self.open().close()
        for path in ("operator.pem", "private/operator.key"):
            (self.zone.directory / path).unlink()
        create_operator_key(self.zone.directory, PASSPHRASE)
        self.zone.declare(version=2)
        with self.assertRaisesRegex(ProgramRefused, "operator"):
            self.open()

    def test_a_program_that_was_not_made_completely_does_not_start(self):
        """Its computer stopped after the database was made."""
        home = self.zone.home / "half"

        def crash(*arguments):
            raise KeyboardInterrupt

        with patch(f"{MODULE}.Store.raise_floor", crash):
            with self.assertRaises(KeyboardInterrupt):
                create_program(
                    home,
                    self.zone.directory,
                    kind="recorder",
                    name="recorder-1",
                    upgrades=NOTES,
                )
        raw = self.zone.authority.issue(
            (home / "tls.csr").read_bytes(),
            kind="recorder",
            name="recorder-1",
            hosts=("localhost",),
        )
        (home / "tls.pem").write_bytes(raw)
        with self.assertRaisesRegex(ProgramRefused, "not complete"):
            self.open(home)

    def test_a_program_with_a_revoked_certificate_does_not_start(self):
        self.zone.authority.revoke((self.home / "tls.pem").read_bytes())
        with self.assertRaisesRegex(ProgramRefused, "revoked"):
            self.open()

    def test_a_program_never_runs_twice(self):
        self.open()
        with self.assertRaises(StoreRefused):
            self.open()

    def test_a_secret_with_a_passphrase_is_asked_for(self):
        home = self.zone.home / "asking"
        create_program(
            home,
            self.zone.directory,
            kind="recorder",
            name="recorder-1",
            upgrades=NOTES,
            passphrase=PASSPHRASE,
        )
        raw = self.zone.authority.issue(
            (home / "tls.csr").read_bytes(),
            kind="recorder",
            name="recorder-1",
            hosts=("localhost",),
        )
        (home / "tls.pem").write_bytes(raw)
        asked = []

        def ask():
            asked.append(True)
            return PASSPHRASE

        self.open(home, ask=ask)
        self.assertEqual(asked, [True])

    def test_a_new_program_never_replaces_another(self):
        with self.assertRaises(FileRefused):
            create_program(
                self.home,
                self.zone.directory,
                kind="recorder",
                name="recorder-1",
                upgrades=NOTES,
            )

    def test_a_program_has_a_known_kind_and_name(self):
        for kind, name in (("agent", "a"), ("recorder", "A b")):
            home = self.zone.home / "new"
            with self.subTest(kind=kind), self.assertRaises(CertificateRefused):
                create_program(
                    home, self.zone.directory, kind=kind, name=name, upgrades=NOTES
                )
            self.assertFalse(home.exists())


class Running(ProgramCase):
    async def test_everyone_in_the_zone_can_ask_for_its_health(self):
        await self.start(self.open())
        reply = await self.get("/v1/health", "agent")
        self.assertEqual(reply.status_code, 200)
        found = reply.json()
        self.assertRegex(found.pop("timestamp"), r"\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z")
        self.assertEqual(
            found,
            {
                "status": "healthy",
                "component_id": "recorder:zone:test:recorder-1",
                "zone_id": "zone:test",
            },
        )

    async def test_an_untrusted_clock_shows(self):
        program = self.open()
        await self.start(program)
        program.clock.latest = int(time.time()) + 1000
        reply = await self.get("/v1/health", "agent")
        self.assertEqual(
            (reply.status_code, reply.json()["status"]), (503, "unhealthy")
        )
        found = (await self.get("/v1/status")).json()
        self.assertEqual(found["problems"], ["the clock is not trusted"])

    async def test_a_program_notices_when_its_own_certificate_loses_its_standing(self):
        program = self.open()
        await self.start(program)
        self.assertEqual(program.problems(), [])
        own = program._certificate
        program._certificate = replace(own, expires_at=int(time.time()))
        self.assertEqual(program.problems(), [OWN])
        program._certificate = own
        self.zone.authority.revoke((self.home / "tls.pem").read_bytes())
        self.assertEqual((await self.get("/v1/health", "agent")).status_code, 503)
        self.assertEqual((await self.get("/v1/status")).json()["problems"], [OWN])
        (self.zone.directory / "revoked.pem").unlink()
        (problem,) = program.problems()
        self.assertRegex(problem, "list of revoked certificates.*No such file")

    async def test_a_part_of_the_program_can_report_a_problem(self):
        program = self.open()
        program.checks.append(lambda: "the disk is full")
        program.checks.append(lambda: None)
        await self.start(program)
        self.assertEqual((await self.get("/v1/health", "agent")).status_code, 503)
        found = (await self.get("/v1/status")).json()
        self.assertEqual(found["problems"], ["the disk is full"])

    async def test_another_file_takes_the_place_of_its_database(self):
        """Nothing that the program writes from then on would ever be found."""
        program, path = self.open(), self.home / "state.db"
        # Also without a job that needs it just then.
        program.jobs.clear()
        with patch(f"{MODULE}._LOOK_EVERY", 0.01):
            _, task = await self.start(program)
            self.assertFalse(task.done())
            copy = path.with_name("copy")
            copy.write_bytes(path.read_bytes())
            copy.replace(path)
            await self.until(task.done)
        with self.assertRaisesRegex(StoreRefused, "state.db: .* its place"):
            task.result()

    async def test_a_slow_disk_holds_nobody_up(self):
        program, seen = self.open(), set()
        check = program.store.check

        def watched():
            seen.add(threading.current_thread() is threading.main_thread())
            check()

        program.jobs.clear()
        with (
            patch(f"{MODULE}._LOOK_EVERY", 0.01),
            patch.object(program.store, "check", watched),
        ):
            await self.start(program)
            await self.until(lambda: seen)
        self.assertEqual(seen, {False})

    async def test_the_status_holds_nobody_up(self):
        program = self.open()
        begun, go = threading.Event(), threading.Event()
        self.addCleanup(go.set)

        def advise():
            begun.set()
            go.wait(20)
            return ["look at this"]

        program.advice.append(advise)
        await self.start(program)
        status = asyncio.create_task(self.get("/v1/status"))
        await self.until(begun.is_set)
        self.assertEqual((await self.get("/v1/health")).status_code, 200)
        # The answer about health came first, although the status was asked first.
        self.assertFalse(status.done())
        go.set()
        self.assertIn("look at this", (await status).json()["warnings"])

    async def test_the_status_is_for_operators_and_auditors(self):
        program = self.open()
        await self.start(program)
        same = {"X-KTP-Declaration": program.declaration.tag}
        for kind in ("agent", "sensor", "pep"):
            with self.subTest(kind=kind):
                self.assertEqual(
                    (await self.get("/v1/status", kind, **same)).status_code, 403
                )
        self.assertEqual((await self.get("/v1/status", "auditor")).status_code, 200)
        found = (await self.get("/v1/status")).json()
        self.assertGreaterEqual(found.pop("uptime_seconds"), 0)
        self.assertIn(found.pop("version"), ("3.0.0.dev0", "unknown"))
        self.assertEqual(
            found,
            {
                "component_id": "recorder:zone:test:recorder-1",
                "zone_id": "zone:test",
                "declaration": {
                    "version": 1,
                    "digest": program.declaration.digest,
                },
                "time_servers": {"declared": 0, "checked": False},
                "revoked_certificates_list": 1,
                "witness": None,
                "last_copy": None,
                "charge": None,
                "problems": [],
                "warnings": [],
            },
        )

    async def test_a_disk_without_room_shows(self):
        """Otherwise every request would fail while the program looks healthy."""
        program = self.open()
        await self.start(program)
        for free, status, warnings in (
            (2**30, 200, 0),
            (2**30 - 1, 200, 1),
            (2**26, 200, 1),
            (2**26 - 1, 503, 1),
        ):
            with (
                self.subTest(free=free),
                patch(f"{MODULE}.disk_usage", lambda path: SimpleNamespace(free=free)),
            ):
                self.assertEqual((await self.get("/v1/health")).status_code, status)
                found = (await self.get("/v1/status")).json()
                self.assertEqual(len(found["warnings"]), warnings)
                self.assertEqual(
                    any("disk" in p for p in found["problems"]), status == 503
                )

    async def test_every_reply_names_the_declaration(self):
        program = self.open()
        await self.start(program)
        for path in ("/v1/health", "/v1/unknown"):
            reply = await self.get(path)
            self.assertEqual(
                reply.headers["x-ktp-declaration"], program.declaration.tag
            )
            self.assertNotIn("x-ktp-oracle-id", reply.headers)

    async def test_the_declared_limits_count(self):
        self.body = self.zone.declare(
            version=2, limits={"connections": 1, "requests": 3}
        )
        await self.start(self.open())
        somebody = self.zone.issue("agent", "somebody")
        client, second = client_for(somebody), client_for(somebody)
        self.addAsyncCleanup(client.aclose)
        self.addAsyncCleanup(second.aclose)
        statuses = [
            (await client.get(self.url + "/v1/health")).status_code for _ in range(5)
        ]
        self.assertIn(429, statuses)
        with self.assertRaises(httpx.TransportError):
            await second.get(self.url + "/v1/health")

    async def test_own_routes_are_served_too(self):
        async def notes(request):
            return json_response({"caller": request.caller.kind})

        await self.start(self.open(), [Route("GET", "/v1/notes", notes)])
        self.assertEqual((await self.get("/v1/notes")).json(), {"caller": "operator"})

    async def test_an_oracle_names_itself(self):
        home = self.zone.program("oracle", upgrades=NOTES)
        program = self.open(home, "oracle")
        await self.start(program)
        self.url = f"https://localhost:{self.body['programs']['oracle']['port']}"
        reply = await self.get("/v1/health")
        self.assertEqual(reply.headers["x-ktp-oracle-id"], "oracle:zone:test:oracle-1")
        self.assertEqual(reply.json()["oracle_id"], "oracle:zone:test:oracle-1")


class SigningCase(ProgramCase):
    tables = (*SIGNING_TABLES, WITNESS_TABLES, RESTORED_TABLES)

    def setUp(self):
        super().setUp()
        self.home = self.zone.program("oracle", upgrades=self.tables)

    def open(self):
        program = Program(
            self.home,
            self.zone.directory,
            kind="oracle",
            upgrades=self.tables,
            purposes=("trust-proof", "readiness-decision"),
            ask=self.fail,
        )
        self.addCleanup(program.close)
        return program

    async def start(self, program, routes=()):
        found = await super().start(program, routes)
        for _ in range(2000):
            if program.keys.problem() is None:
                break
            await asyncio.sleep(0.01)
        self.url = f"https://localhost:{self.body['programs']['oracle']['port']}"
        self.operator = client_for(self.zone.issue("operator", "robin"))
        self.addAsyncCleanup(self.operator.aclose)
        return found

    @staticmethod
    def distrust(clock):
        return patch.object(clock, "latest", int(time.time()) + 1000)

    async def post(self, path, body):
        return await self.operator.post(self.url + path, json=body)


class SigningKeys(SigningCase):
    async def test_nothing_is_recorded_with_a_clock_that_nobody_trusts(self):
        """The record of the start would have a wrong time for good."""
        program = self.open()
        program.clock.latest = int(time.time()) + 1000
        with patch(f"{MODULE}._LOOK_EVERY", 0.01):
            await ProgramCase.start(self, program)

            def waiting():
                with program.store.read() as db:
                    return db.execute("SELECT count(*) FROM outbox").fetchone()[0]

            await asyncio.sleep(0.3)
            self.assertEqual(waiting(), 0)
            program.clock.latest = int(time.time())
            await self.until(lambda: waiting() == 3)

    async def test_the_first_start_makes_the_keys(self):
        await self.start(self.open())
        found = (await self.get("/v1/keys", "agent")).json()
        self.assertEqual(
            [key["purpose"] for key in found["keys"]],
            ["trust-proof", "readiness-decision"],
        )
        info = (await self.get("/v1/status")).json()["key_info"]
        self.assertEqual(
            info,
            {
                "current_key_id": found["keys"][0]["key_id"],
                "key_expires_at": found["keys"][0]["valid_until"],
                "threshold": "1-of-1",
            },
        )

    async def test_a_job_that_cannot_store_anything_now(self):
        """That can be over soon. Any other trouble of a job ends the program."""
        program, seen = self.open(), []

        def fail():
            seen.append(1)
            if len(seen) < 3:
                raise NotShared

        program.jobs.insert(0, fail)
        with patch(f"{MODULE}._LOOK_EVERY", 0.01):
            _, task = await self.start(program)
            await self.until(lambda: len(seen) >= 3 or task.done())
        self.assertFalse(task.done())
        self.assertIsNone(program.keys.problem())

    async def test_a_program_without_a_key_is_not_healthy(self):
        program = self.open()
        program.jobs.remove(program.keys.make_missing)
        await self.start(program)
        self.assertEqual((await self.get("/v1/health")).status_code, 503)
        found = (await self.get("/v1/status")).json()
        self.assertRegex(found["problems"][0], "no key for trust-proof")
        self.assertNotIn("key_info", found)
        reply = await self.get("/v1/revocations")
        self.assertEqual(reply.status_code, 503)

    async def test_the_operator_replaces_a_key(self):
        await self.start(self.open())
        (old, _) = (await self.get("/v1/keys")).json()["keys"]
        reply = await self.post("/v1/keys/rotate", {"purpose": "trust-proof"})
        self.assertEqual(reply.status_code, 200, reply.text)
        found = (await self.get("/v1/keys")).json()["keys"]
        self.assertEqual([key["key_id"] for key in found[:1]], [old["key_id"]])
        self.assertEqual(reply.json(), {"key_id": found[1]["key_id"]})

    async def test_the_operator_revokes_a_key(self):
        program = self.open()
        await self.start(program)
        (old, _) = (await self.get("/v1/keys")).json()["keys"]
        body = {"key_id": old["key_id"], "reason": "key_compromise"}
        reply = await self.post("/v1/keys/revoke", body)
        self.assertEqual((reply.status_code, reply.json()), (200, {}), reply.text)
        (entry,) = (await self.get("/v1/revocations", "agent")).json()["revoked_keys"]
        self.assertEqual(entry["key_id"], old["key_id"])
        with program.store.read() as db:
            waiting = [
                json.loads(raw)["content"]
                for (raw,) in db.execute("SELECT raw FROM outbox ORDER BY number")
            ]
        (revoked,) = [each for each in waiting if each["event"] == "key_revoked"]
        self.assertEqual(revoked["by"], "operator:zone:test:robin")
        reply = await self.post("/v1/keys/revoke", body)
        self.assertEqual(reply.status_code, 409)
        self.assertRegex(reply.json()["error"]["message"], "revoked already")

    async def test_only_the_operator_changes_keys(self):
        await self.start(self.open())
        body = {"purpose": "trust-proof"}
        for kind in ("agent", "auditor", "sensor"):
            client = client_for(self.zone.issue(kind, "somebody"))
            self.addAsyncCleanup(client.aclose)
            for path in ("/v1/keys/rotate", "/v1/keys/revoke"):
                with self.subTest(kind=kind, path=path):
                    reply = await client.post(self.url + path, json=body)
                    self.assertEqual(reply.status_code, 403)

    async def test_a_body_with_other_members_is_refused(self):
        await self.start(self.open())
        for body in (
            {},
            {"purpose": 1},
            {"purpose": "trust-proof", "more": "x"},
        ):
            with self.subTest(body=body):
                reply = await self.post("/v1/keys/rotate", body)
                self.assertEqual(reply.status_code, 400)
        self.assertEqual(len((await self.get("/v1/keys")).json()["keys"]), 2)

    async def test_the_status_warns_before_a_key_ends(self):
        program = self.open()
        await self.start(program)
        self.assertEqual((await self.get("/v1/status")).json()["warnings"], [])
        with patch.object(program, "advice", [lambda: ["replace it"]]):
            found = (await self.get("/v1/status")).json()
        self.assertEqual(found["warnings"], ["replace it"])

    async def test_a_program_that_signs_nothing_has_no_keys(self):
        self.home = self.zone.program("recorder", upgrades=NOTES)
        await ProgramCase.start(self, ProgramCase.open(self))
        self.assertEqual((await self.get("/v1/keys")).status_code, 404)


WITNESS = "kinetic_trust_service.server.common.witness"


class Copied(SigningCase):
    """The command that copies a program leaves a note, and the program takes it."""

    def leave(self, at, text=None):
        note = {"at": write_time(at), "number": 7, "digest": "sha256:" + "0" * 64}
        path = self.home / "copied.json"
        write_private(path, text or json.dumps(note).encode(), replace=True)

    def copies(self, program):
        with program.store.read() as db:
            rows = db.execute("SELECT raw FROM outbox ORDER BY number").fetchall()
        contents = [json.loads(raw)["content"] for (raw,) in rows]
        return [c for c in contents if c["event"] == "copy_made"]

    async def test_each_copy_has_one_record(self):
        program = self.open()
        now, digest = program.clock.milliseconds(), "sha256:" + "0" * 64
        with patch(f"{MODULE}._LOOK_EVERY", 0.01):
            await self.start(program)
            self.assertIsNone((await self.get("/v1/status")).json()["last_copy"])
            self.leave(now - 5000)
            await self.until(lambda: self.copies(program))
            self.leave(now)
            await self.until(lambda: len(self.copies(program)) == 2)
            # An older note, or the same one, is no news.
            self.leave(now - 5000)
            await asyncio.sleep(0.1)
        self.assertEqual(
            self.copies(program)[1:],
            [
                {
                    "event": "copy_made",
                    "at": write_time(now),
                    "newest_record": 7,
                    "copy": digest,
                }
            ],
        )
        found = (await self.get("/v1/status")).json()
        self.assertEqual(found["last_copy"], {"at": write_time(now), "copy": digest})

    async def test_a_note_that_nobody_can_read(self):
        """It is no reason to stop working."""
        program = self.open()
        await self.start(program)
        now = write_time(program.clock.milliseconds())
        good = {"at": now, "number": 7, "digest": "sha256:" + "0" * 64}
        for text in (
            *(b" ", b"[]", b"{}"),
            *(
                json.dumps({**good, name: wrong}).encode()
                for name, wrong in (
                    ("at", 1),
                    ("number", None),
                    ("number", True),
                    ("number", -1),
                    ("digest", None),
                    ("digest", "x" * 2000),
                )
            ),
        ):
            self.leave(0, text)
            with self.subTest(text), self.assertLogs(LOG, "WARNING"):
                program._look_for_copies()
        self.assertEqual(self.copies(program), [])

    async def test_without_any_copy(self):
        """It looks every few seconds, and that is nothing to complain about."""
        program = self.open()
        await self.start(program)
        with self.assertNoLogs(LOG, "WARNING"):
            program._look_for_copies()

    async def test_with_a_clock_that_nobody_trusts(self):
        """The record would have a wrong time, and it can wait."""
        program = self.open()
        await self.start(program)
        self.leave(program.clock.milliseconds())
        with self.distrust(program.clock):
            program._look_for_copies()
            self.assertEqual(self.copies(program), [])
        program._look_for_copies()
        self.assertEqual(len(self.copies(program)), 1)

    async def test_a_copy_from_the_future(self):
        """The clock was wrong then. Its note must not hide those that come after it."""
        program = self.open()
        await self.start(program)
        now = program.clock.milliseconds()
        self.leave(now + 10**9)
        program._look_for_copies()
        self.assertEqual(self.copies(program), [])
        self.leave(now)
        program._look_for_copies()
        self.assertEqual(len(self.copies(program)), 1)

    async def test_a_program_that_cannot_record_anything_now(self):
        program = self.open()
        await self.start(program)
        self.leave(program.clock.milliseconds())
        program.can_record = lambda: False
        program._look_for_copies()
        self.assertEqual(self.copies(program), [])

    async def test_the_last_copy_is_old(self):
        """Nobody has to make copies. Whoever does hears that one is missing."""
        program = self.open()
        self.assertEqual(program._warn_without_copies(), [])
        now, hour = program.clock.milliseconds(), 60 * 60 * 1000
        for hours, count in ((26, 1), (24, 0)):
            program.store.raise_floor("copy", now - hours * hour, "digest")
            with self.subTest(hours=hours):
                self.assertEqual(len(program._warn_without_copies()), count)


class Restored(SigningCase):
    """What an operator can ask and say. How a copy comes back is tested elsewhere."""

    def setUp(self):
        super().setUp()
        lines = [{"number": number} for number in range(1, 251)]
        with closing(sqlite3.connect(self.home / "state.db")) as db, db:
            # The witnesses of two former programs. Each has numbers of its own.
            for name, part in (("a", lines[:120]), ("b", lines[120:])):
                add_copy(
                    db,
                    was=f"oracle:{name}",
                    copied_at=0,
                    newest=0,
                    digest="",
                    replay_domain=1,
                    receipts=[],
                    waiting=[],
                    lost=len(part),
                    at_most=False,
                    missing=part,
                    forgotten=False,
                )

    async def test_its_copies_know_the_newest_domain(self):
        """Whoever restores one later must not use the requests of this one again."""
        self.zone.declare(version=2, replay_domain=7)
        self.assertEqual(self.open().store.floor("replay_domain")[0], 7)

    async def missing(self, query):
        reply = await self.get(f"/v1/restored{query}")
        self.assertEqual(reply.status_code, 200, reply.text)
        found = reply.json()["restored"]
        return [line["number"] for line in found["missing"]], found["more"]

    async def test_a_long_list_comes_in_parts(self):
        await self.start(self.open())
        for query, first, last, more in (
            ("", 1, 100, True),
            ("?after=0", 1, 100, True),
            ("?after=100", 101, 200, True),
            ("?after=149", 150, 249, True),
            ("?after=150", 151, 250, False),
            ("?after=200", 201, 250, False),
            ("?after=250", 1, 0, False),
        ):
            with self.subTest(query):
                numbers = list(range(first, last + 1))
                self.assertEqual(await self.missing(query), (numbers, more))
        for query in ("?after=", "?after=-1", "?after=x", "?after=1&more=1", "?more=1"):
            with self.subTest(query):
                reply = await self.get(f"/v1/restored{query}")
                self.assertEqual(reply.status_code, 400, reply.text)
        reply = await self.get("/v1/restored", kind="agent")
        self.assertEqual(reply.status_code, 403)

    async def test_who_confirms_and_how(self):
        program = self.open()
        await self.start(program)
        path = "/v1/restored/confirm"
        for body in ({}, {"reason": 1}, {"reason": "Done", "more": 1}):
            with self.subTest(body):
                self.assertEqual((await self.post(path, body)).status_code, 400)
        reply = await self.post(path, {"reason": "a\nb"})
        self.assertEqual(reply.status_code, 400)
        with self.distrust(program.clock):
            reply = await self.post(path, {"reason": "Done"})
            self.assertEqual(reply.status_code, 503)
        auditor = client_for(self.zone.issue("auditor", "somebody"))
        self.addAsyncCleanup(auditor.aclose)
        reply = await auditor.post(self.url + path, json={"reason": "Done"})
        self.assertEqual(reply.status_code, 403)
        self.assertTrue(program.restored.is_open)
        reply = await self.post(path, {"reason": "Done"})
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertFalse(program.restored.is_open)


class SecondPlaceCase(SigningCase):
    """The program has a witness."""

    def setUp(self):
        super().setUp()
        self.place = self.zone.home / "witness"
        self.place.mkdir(mode=0o700)
        self.body["programs"]["oracle"]["witness"] = str(self.place)
        self.declare_again()

    def declare_again(self):
        self.body["version"] += 1
        self.zone.declare(**{k: v for k, v in self.body.items() if k != "zone"})

    @staticmethod
    def take_and_close(program):
        """Do what a program does that serves and then ends."""
        program.witness.take()
        program.close()


class SecondPlace(SecondPlaceCase):
    """A directory on another disk knows how far the database had come."""

    def newest(self):
        return json.loads((self.place / "newest.json").read_bytes())["number"]

    def put(self, program, event="soul_answered", at=NOW):
        record = new_record("system_event", at=at, content={"event": event})
        with program.store.write() as db:
            program.outbox.put(db, record)

    def started(self, program):
        """Return what the Flight Recorder hears about the start."""
        with program.store.read() as db:
            rows = db.execute("SELECT raw FROM outbox ORDER BY number").fetchall()
        contents = [json.loads(raw)["content"] for (raw,) in rows]
        return [c for c in contents if c["event"] == "program_started"]

    async def test_it_is_written_while_the_program_runs(self):
        program = self.open()
        await self.start(program)
        # The start itself, and the two first keys.
        await self.until(lambda: self.newest() == 3)
        found = (await self.get("/v1/status")).json()
        self.assertEqual(found["witness"], {"start": "first", "number": 3})

    async def test_nothing_is_lost_if_the_program_ends_at_once(self):
        with patch("kinetic_trust_service.server.common.witness._PAUSE", 60):
            program = self.open()
            stop, task = await self.start(program)
            await self.until(lambda: self.started(program))
            stop.set()
            await task
        self.assertEqual(self.newest(), 3)

    async def test_nobody_has_declared_one(self):
        del self.body["programs"]["oracle"]["witness"]
        self.declare_again()
        program = self.open()
        await self.start(program)
        self.assertIsNone((await self.get("/v1/status")).json()["witness"])
        self.assertEqual(self.started(program)[0]["witness"], None)
        self.assertEqual(list(self.place.iterdir()), [])

    def test_an_old_copy_does_not_start(self):
        """It also stays as it is, so somebody can look at it."""
        self.take_and_close(self.open())
        copy = (self.home / "state.db").read_bytes()
        self.declare_again()
        program = self.open()
        self.put(program)
        self.take_and_close(program)
        (self.home / "state.db").write_bytes(copy)
        for _ in range(2):
            with self.assertRaisesRegex(WitnessRefused, "is missing") as caught:
                self.open()
            self.assertIn("soul_answered", "".join(caught.exception.more))
        with closing(sqlite3.connect(self.home / "state.db")) as db:
            query = "SELECT value FROM floors WHERE name = 'declaration'"
            (version,) = db.execute(query).fetchone()
        self.assertEqual(version, self.body["version"] - 1)

    async def test_a_copy_that_cannot_serve(self):
        """The program that serves goes on."""
        program = self.open()
        await self.start(program)
        await self.until(lambda: self.newest() == 3)
        other = self.zone.home / "copy"
        shutil.copytree(self.home, other)
        self.home, home = other, self.home
        with patch.object(Witness, "_check"):
            second = self.open()
        self.home = home
        with self.assertRaises(OSError):
            await second.run([], asyncio.Event())
        self.put(program)
        await self.until(lambda: self.newest() == 4)
        self.assertIsNone(program.witness.problem())

    async def test_another_one_was_faster(self):
        """Then this one ends, and leaves its port."""
        program = self.open()
        with patch.object(Witness, "take", side_effect=WitnessRefused("too late")):
            with self.assertRaisesRegex(WitnessRefused, "too late"):
                await program.run([], asyncio.Event())
        await self.start(program)

    async def test_what_happens_while_none_is_declared(self):
        self.take_and_close(self.open())
        place = self.body["programs"]["oracle"].pop("witness")
        self.declare_again()
        program = self.open()
        self.put(program)
        program.close()
        self.body["programs"]["oracle"]["witness"] = place
        self.declare_again()
        self.take_and_close(self.open())
        changes = json.loads((self.place / "changes.json").read_bytes())["changes"]
        self.assertEqual([line["event"] for line in changes], ["soul_answered"])

    async def test_names_are_forgotten_while_none_is_declared(self):
        self.take_and_close(self.open())
        del self.body["programs"]["oracle"]["witness"]
        self.declare_again()
        program = self.open()
        # Nobody may keep the content of a record from 1970 any longer.
        self.put(program, at=0)
        await self.start(program)

        def names():
            with program.store.read() as db:
                return db.execute("SELECT line FROM unnamed").fetchall()

        await self.until(lambda: not names())

    async def test_names_are_kept_as_long_as_the_records(self):
        self.body["records"]["kept"]["system_event"]["days"] = 400
        self.declare_again()
        program = self.open()
        kept = self.body["records"]["kept"]
        self.assertEqual(
            program.witness._days, {name: rule["days"] for name, rule in kept.items()}
        )
        # A date that nobody confirms after a long pause deletes nothing.
        program.store.raise_floor("retention", 1)
        self.assertFalse(program.witness._tidying.is_due(0))
        program.close()
        with patch(f"{MODULE}.TrustedClock.confirmed", return_value=True):
            self.assertTrue(self.open().witness._tidying.is_due(0))

    async def test_the_place_is_gone(self):
        """The status page says so at once. After an hour nothing more happens here."""
        program = self.open()
        await self.start(program)
        self.place.rename(self.zone.home / "elsewhere")
        await self.until(program.witness.warnings)
        found = (await self.get("/v1/status")).json()
        self.assertIn("the witness was not written", found["warnings"][0])
        self.assertNotIn("witness", " ".join(found["problems"]))
        hour = 3600
        clock = "kinetic_trust_service.server.common.witness._steady"
        with patch(clock, lambda: time.monotonic() + hour):
            found = (await self.get("/v1/status")).json()
        self.assertIn("the witness was not written for an hour", found["problems"])

    async def test_a_witness_on_the_same_disk(self):
        """Whoever loses one of them, or sets it back, does that with both."""
        program = self.open()
        stop, task = await self.start(program)
        (warning,) = (await self.get("/v1/status")).json()["warnings"]
        self.assertIn("the same disk", warning)
        stop.set()
        await task
        program.close()
        with patch(f"{WITNESS}.disk_of", lambda path: str(path)):
            program = self.open()
            await self.start(program)
            self.assertEqual((await self.get("/v1/status")).json()["warnings"], [])

    async def test_a_place_that_does_not_answer(self):
        """Nobody has to wait for it, also not whoever stops the program."""
        program = self.open()
        stop, task = await self.start(program)
        await self.until(lambda: self.newest() == 3)
        go_on = threading.Event()

        def let_go():
            """One of them still writes then, so wait until it has."""
            go_on.set()
            for each in threading.enumerate():
                if each.name == "witness":
                    each.join(10)

        self.addCleanup(let_go)

        def hang(path):
            go_on.wait()
            raise OSError(5, "Input/output error")

        def disk(path, disk_of=witnesses.disk_of):
            return hang(path) if Path(path) == self.place else disk_of(path)

        with (
            patch(f"{WITNESS}.check_place", hang),
            patch(f"{WITNESS}.disk_of", disk),
            patch(f"{WITNESS}._LONGEST_END", 0.3),
            patch(f"{WITNESS}._LONG_SILENCE", 0.2),
        ):
            self.put(program)
            await self.until(program.witness.warnings)
            for _ in range(3):
                found = (await self.get("/v1/status")).json()
                self.assertIn("not written for a minute", found["warnings"][0])
            stop.set()
            with self.assertLogs("kinetic_trust_service.server", "ERROR") as logged:
                await asyncio.wait_for(task, 5)
        self.assertIn("did not answer", logged.output[-1])
        names = {each.name for each in threading.enumerate() if not each.daemon}
        self.assertNotIn("witness", names)

    async def test_it_does_not_answer_when_the_program_starts(self):
        """Then the program can still be stopped."""
        program, go_on = self.open(), threading.Event()
        self.addCleanup(go_on.set)
        stop = asyncio.Event()
        with patch.object(Witness, "take", lambda witness: go_on.wait()):
            task = asyncio.create_task(program.run([], stop))
            await asyncio.sleep(0.2)
            self.assertFalse(task.done())
            stop.set()
            await asyncio.wait_for(task, 5)

    async def test_the_flight_recorder_hears_how_it_was_found(self):
        for expected in ("first", "same", "renewed", "same"):
            with self.subTest(expected=expected):
                if expected == "renewed":
                    for path in self.place.iterdir():
                        path.unlink()
                    Witness.renew(self.home / "state.db")
                program = self.open()
                with patch.object(program.clock, "read") as read:
                    read.return_value = SimpleNamespace(healthy=False)
                    program._announce()
                self.assertEqual(self.started(program), [])
                program._announce()
                self.assertEqual(self.started(program)[0]["witness"], expected)
                with program.store.write() as db:
                    db.execute("DELETE FROM outbox")
                self.take_and_close(program)

    def test_the_power_fails_before_the_flight_recorder_hears_it(self):
        program = self.open()
        program._announce()
        program.close()
        for path in self.place.iterdir():
            path.unlink()
        Witness.renew(self.home / "state.db")
        self.take_and_close(self.open())
        program = self.open()
        program._announce()
        self.assertEqual(self.started(program)[-1]["witness"], "renewed")


class Remembering(ProgramCase):
    async def test_the_time_and_the_list_survive_a_restart(self):
        program = self.open()
        stop, task = await self.start(program)
        self.zone.revoke(self.zone.issue("agent", "a"))
        self.assertEqual((await self.get("/v1/health")).status_code, 200)
        stop.set()
        await task
        program.close()
        again = self.open()
        self.assertEqual(again.store.floor("revocations"), again.revocations.floor)
        self.assertEqual(again.revocations.floor[0], 2)
        self.assertEqual(again.problems(), [])
        self.assertLess(abs(again.clock.latest - time.time()), 5)
        with patch(
            "kinetic_trust_service.server.common.clock.time.time",
            lambda: again.clock.latest - 1,
        ):
            self.assertFalse(again.clock.read().healthy)

    async def test_an_older_list_of_revoked_certificates_is_refused(self):
        path = self.zone.directory / "revoked.pem"
        old = path.read_bytes()
        self.zone.revoke(self.zone.issue("agent", "a"))
        program = self.open()
        stop, task = await self.start(program)
        self.assertEqual((await self.get("/v1/health")).status_code, 200)
        stop.set()
        await task
        program.close()
        path.write_bytes(old)
        await self.start(self.open())
        reply = await self.get("/v1/health")
        self.assertEqual(reply.status_code, 503)
        self.assertEqual(reply.json()["error"]["code"], "UNAVAILABLE")

    async def test_they_are_stored_while_the_program_runs(self):
        program = self.open()
        with patch("kinetic_trust_service.server.common.program._LOOK_EVERY", 0.05):
            await self.start(program)
            self.zone.revoke(self.zone.issue("agent", "a"))
            await self.get("/v1/health")
            await self.until(lambda: program.store.floor("revocations")[0] == 2)
        self.assertLess(abs(program.store.floor("clock")[0] - time.time()), 5)

    async def test_the_time_servers_are_asked(self):
        self.body = self.zone.declare(
            version=2, time_servers=[{"host": "localhost", "port": 9}]
        )
        asked = []

        async def ask(server):
            asked.append(server)
            return 0.0

        with patch("kinetic_trust_service.server.common.program.ask_time_server", ask):
            program = self.open()
        self.assertFalse(program.clock.read().healthy)
        await self.start(program)
        await self.until(lambda: program.clock.checked)
        self.assertEqual(asked, [{"host": "localhost", "port": 9}])
        self.assertTrue(program.clock.read().healthy)

    async def test_deleted_content_goes_as_soon_as_nobody_reads_it(self):
        program = self.open()
        with patch("kinetic_trust_service.server.common.program._LOOK_EVERY", 0.05):
            await self.start(program)
            await asyncio.sleep(0.2)
            log = self.home / "state.db-wal"
            with program.store.read() as reader:
                reader.execute("SELECT * FROM floors").fetchall()
                program.store.raise_floor("test", 1, "a deleted text")
                program.store.raise_floor("test", 2)
                program.store.shred()
                self.assertIn(b"a deleted text", log.read_bytes())
            # The program goes on writing, so the log is empty only for a moment.
            await self.until(lambda: b"a deleted text" not in log.read_bytes())

    async def test_a_program_that_cannot_remember_stops(self):
        program = self.open()
        failures = [OSError("disk full"), None, None]
        with patch.object(program.store, "raise_floor", side_effect=failures):
            _, task = await self.start(program)
            with self.assertRaisesRegex(OSError, "disk full"):
                await asyncio.wait_for(task, 5)
        with self.assertRaises(httpx.TransportError):
            await self.get("/v1/health")

    async def test_an_expired_certificate_stays_expired(self):
        """Also if the computer's clock is set back."""
        program = self.open()
        await self.start(program)
        client = client_for(self.zone.issue("agent", "a"))
        self.addAsyncCleanup(client.aclose)
        url = self.url + "/v1/health"
        self.assertEqual((await client.get(url)).status_code, 200)
        program.clock.latest = int(time.time()) + 31 * 86_400
        self.assertEqual((await client.get(url)).status_code, 401)


class TwoOracles(SigningCase):
    """Each is a program of its own, and the declaration names both."""

    def setUp(self):
        super().setUp()
        there = {**self.body["programs"]["oracle"], "name": "oracle-2"}
        there["port"] = another_port(self.body["programs"])
        self.body["programs"]["oracle"]["standby"] = there
        more = {name: value for name, value in self.body.items() if name != "zone"}
        self.zone.declare(**{**more, "version": 2})
        self.first = self.home

    def make(self, name):
        return self.zone.program("oracle", name=name, upgrades=self.tables)

    async def test_each_has_its_own_address(self):
        addresses = {
            self.first: self.body["programs"]["oracle"],
            self.make("oracle-2"): self.body["programs"]["oracle"]["standby"],
        }
        for home, address in addresses.items():
            self.home = home
            program = self.open()
            await self.start(program)
            self.url = f"https://localhost:{address['port']}"
            self.assertEqual(program.url, self.url)
            found = (await self.get("/v1/health")).json()
            self.assertEqual(found["oracle_id"], f"oracle:zone:test:{address['name']}")

    def test_one_that_is_not_declared(self):
        self.home = self.make("oracle-3")
        with self.assertRaisesRegex(
            ProgramRefused,
            "this is oracle:zone:test:oracle-3, but declared is "
            "oracle:zone:test:oracle-1 or oracle:zone:test:oracle-2$",
        ):
            self.open()

    async def test_the_operator_sees_who_is_in_charge(self):
        program = self.open()
        self.url = f"https://localhost:{self.body['programs']['oracle']['port']}"
        self.assertNotIn("in_charge", program.start_event())
        url = self.url
        await self.start(program)
        self.url = url
        self.assertIsNone((await self.get("/v1/status")).json()["charge"])
        shown = {"in_charge": True, "standby": "oracle:zone:test:oracle-2"}
        program.charge = lambda: shown
        self.assertEqual((await self.get("/v1/status")).json()["charge"], shown)
        self.assertIs(program.start_event()["in_charge"], True)


if __name__ == "__main__":
    unittest.main()
