"""What every program does when it starts, while it runs and when it stops."""

import asyncio
import json
import logging
import threading
import time
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from kinetic_trust_service.server.common.certificates import CertificateRefused
from kinetic_trust_service.server.common.declaration import (
    DeclarationRefused,
    create_operator_key,
)
from kinetic_trust_service.server.common.files import FileRefused
from kinetic_trust_service.server.common.program import (
    SIGNING_TABLES,
    Program,
    ProgramRefused,
    create_program,
)
from kinetic_trust_service.server.common.store import StoreRefused
from kinetic_trust_service.server.common.web import Route, json_response

from .test_web import client_for
from .zone import PASSPHRASE, Zone, no_more_threads, zone_rules

MODULE = "kinetic_trust_service.server.common.program"
NOTES = (("CREATE TABLE note (text TEXT)",),)
OWN = "this program's certificate is revoked or has ended"


class ProgramCase(unittest.IsolatedAsyncioTestCase):
    declared = {}  # what this zone declares otherwise than others

    def setUp(self):
        log = logging.getLogger("kinetic_trust_service.server")
        log.setLevel(logging.CRITICAL)
        self.addCleanup(log.setLevel, logging.NOTSET)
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
    def setUp(self):
        super().setUp()
        self.home = self.zone.program("oracle", upgrades=SIGNING_TABLES)

    def open(self):
        program = Program(
            self.home,
            self.zone.directory,
            kind="oracle",
            upgrades=SIGNING_TABLES,
            purposes=("trust-proof", "readiness-decision"),
            ask=self.fail,
        )
        self.addCleanup(program.close)
        return program

    async def start(self, program, routes=()):
        found = await super().start(program, routes)
        for _ in range(100):
            if program.keys.problem() is None:
                break
            await asyncio.sleep(0.01)
        self.url = f"https://localhost:{self.body['programs']['oracle']['port']}"
        self.operator = client_for(self.zone.issue("operator", "robin"))
        self.addAsyncCleanup(self.operator.aclose)
        return found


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

    async def post(self, path, body):
        return await self.operator.post(self.url + path, json=body)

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


if __name__ == "__main__":
    unittest.main()
