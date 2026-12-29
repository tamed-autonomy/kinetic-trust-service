"""What every program does when it starts, while it runs and when it stops."""

import asyncio
import logging
import time
import unittest
from unittest.mock import patch

import httpx

from kinetic_trust_service.server.common.certificates import CertificateRefused
from kinetic_trust_service.server.common.declaration import (
    DeclarationRefused,
    create_operator_key,
)
from kinetic_trust_service.server.common.files import FileRefused
from kinetic_trust_service.server.common.program import (
    Program,
    ProgramRefused,
    create_program,
)
from kinetic_trust_service.server.common.store import StoreRefused
from kinetic_trust_service.server.common.web import Route, json_response

from .test_web import client_for
from .zone import PASSPHRASE, Zone

NOTES = (("CREATE TABLE note (text TEXT)",),)


class ProgramCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        log = logging.getLogger("kinetic_trust_service.server")
        log.setLevel(logging.CRITICAL)
        self.addCleanup(log.setLevel, logging.NOTSET)
        self.zone = Zone(self)
        self.body = self.zone.declare()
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
        for _ in range(100):
            if program.port is not None or task.done():
                break
            await asyncio.sleep(0.01)
        return stop, task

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

    async def test_a_part_of_the_program_can_report_a_problem(self):
        program = self.open()
        program.checks.append(lambda: "the disk is full")
        program.checks.append(lambda: None)
        await self.start(program)
        self.assertEqual((await self.get("/v1/health", "agent")).status_code, 503)
        found = (await self.get("/v1/status")).json()
        self.assertEqual(found["problems"], ["the disk is full"])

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
            },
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
        client = client_for(self.zone.issue("agent", "somebody"))
        self.addAsyncCleanup(client.aclose)
        statuses = [
            (await client.get(self.url + "/v1/health")).status_code for _ in range(5)
        ]
        self.assertIn(429, statuses)
        with self.assertRaises(httpx.TransportError):
            await self.get("/v1/health", "agent")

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
        self.assertEqual(again.store.floor("revocations")[0], 2)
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
            await asyncio.sleep(0.2)
        self.assertEqual(program.store.floor("revocations")[0], 2)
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
        await asyncio.sleep(0.1)
        self.assertEqual(asked, [{"host": "localhost", "port": 9}])
        self.assertTrue(program.clock.read().healthy)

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
