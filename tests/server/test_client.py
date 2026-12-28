"""Calls from one program to another: whom it reaches, and what can go wrong."""

import asyncio
import time
from datetime import timedelta
from unittest.mock import patch

from kinetic_trust_service.server.common.client import CallFailed, Client
from kinetic_trust_service.server.common.web import Limits, Refusal, Route

from .test_program import ProgramCase
from .test_web import WebCase, json_response, revocations

ORACLE = "oracle:zone:test:oracle-1"


class ClientCase(WebCase):
    def setUp(self):
        super().setUp()
        self.seen = []

        async def note(request):
            self.seen.append(request)
            return json_response({"number": len(self.seen)})

        async def refuse(request):
            raise Refusal(409, "CONFLICT", "No")

        async def slow(request):
            self.seen.append(request)
            await asyncio.sleep(0.3)
            return json_response({})

        async def large(request):
            return json_response({"text": "x" * 5000})

        self.routes = [
            Route("GET", "/note", note),
            Route("POST", "/note", note),
            Route("GET", "/refuse", refuse),
            Route("GET", "/slow", slow),
            Route("GET", "/large", large),
        ]
        self.pep = self.zone.issue("pep", "pep-1")

    def client(self, server, *, expected=ORACLE, **more):
        client = Client(
            self.pep,
            ("localhost", server.port),
            expected,
            revocations=revocations(self.pep),
            **more,
        )
        self.addAsyncCleanup(client.close)
        return client

    async def assertFails(self, call, text=""):
        with self.assertRaisesRegex(CallFailed, text):
            await call


class Calling(ClientCase):
    async def test_the_answer_and_the_request(self):
        client = self.client(await self.serve(self.routes), headers={"X-Test": "a"})
        reply = await client.ask("POST", "/note", {"b": 1})
        self.assertEqual((reply.status, reply.json()), (200, {"number": 1}))
        self.assertEqual(reply.headers["x-ktp-zone-id"], "zone:test")
        (request,) = self.seen
        self.assertEqual(request.caller.ktp_id, "pep:zone:test:pep-1")
        self.assertEqual(request.json(), {"b": 1})
        self.assertEqual(request.headers["x-test"], "a")

    async def test_the_request_id_can_be_chosen(self):
        client = self.client(await self.serve(self.routes))
        await client.ask("GET", "/note", headers={"X-KTP-Request-ID": "one"})
        self.assertEqual(self.seen[0].request_id, "one")

    async def test_a_refusal_is_an_answer(self):
        client = self.client(await self.serve(self.routes))
        reply = await client.ask("GET", "/refuse")
        self.assertEqual(reply.status, 409)
        self.assertEqual(reply.json()["error"]["code"], "CONFLICT")

    async def test_all_calls_share_one_connection(self):
        server = await self.serve(self.routes, limits=Limits(connections=1, streams=4))
        client = self.client(server)
        replies = await asyncio.gather(*(client.ask("GET", "/note") for _ in range(40)))
        self.assertEqual({r.status for r in replies}, {200})
        self.assertEqual(len(server._connections), 1)


class WrongServer(ClientCase):
    async def test_another_program_of_the_zone_gets_no_request(self):
        """On one computer, all programs have the same host name."""
        server = await self.serve(
            self.routes, identity=self.zone.issue("recorder", "recorder-1")
        )
        await self.assertFails(self.client(server).ask("GET", "/note"), "another")
        self.assertEqual(self.seen, [])
        await asyncio.sleep(0.1)
        self.assertEqual(server._connections, set())

    async def test_a_server_of_another_zone_gets_no_request(self):
        other = type(self.zone)(self)
        server = await self.serve(
            self.routes, identity=other.issue("oracle", "oracle-1")
        )
        await self.assertFails(self.client(server).ask("GET", "/note"))
        self.assertEqual(self.seen, [])

    async def test_a_server_with_another_host_name_gets_no_request(self):
        server = await self.serve(self.routes)
        client = Client(
            self.pep,
            ("127.0.0.1", server.port),
            ORACLE,
            revocations=revocations(self.pep),
        )
        self.addAsyncCleanup(client.close)
        await self.assertFails(client.ask("GET", "/note"))
        self.assertEqual(self.seen, [])

    async def test_a_revoked_server_gets_no_request(self):
        server = await self.serve(self.routes)
        client = self.client(server)
        await client.ask("GET", "/note")
        self.zone.revoke(self.oracle)
        for _ in range(2):  # on the open connection, and on a new one
            await self.assertFails(client.ask("GET", "/note"), "not valid")
        self.assertEqual(len(self.seen), 1)
        await server.stop()
        renewed = self.zone.issue("oracle", "oracle-1")
        await self.serve(self.routes, identity=renewed, port=server.port)
        self.assertEqual((await client.ask("GET", "/note")).status, 200)

    async def test_a_server_whose_certificate_ended_gets_no_request(self):
        """An open connection outlives the certificate."""
        oracle = self.zone.issue("oracle", "oracle-1", lifetime=timedelta(hours=1))
        server = await self.serve(self.routes, identity=oracle)
        now = time.time()
        client = self.client(server, now=lambda: int(now))
        await client.ask("GET", "/note")
        now += 3601
        await self.assertFails(client.ask("GET", "/note"), "not valid")
        self.assertEqual(len(self.seen), 1)

    async def test_nobody_can_tell_who_is_revoked(self):
        client = self.client(await self.serve(self.routes))
        self.pep.revoked.unlink()
        await self.assertFails(client.ask("GET", "/note"), "revoked")
        self.assertEqual(self.seen, [])


class NoAnswer(ClientCase):
    async def test_nobody_listens(self):
        server = await self.serve(self.routes)
        client = self.client(server)
        await client.ask("GET", "/note")
        await server.stop()
        started = time.monotonic()
        for _ in range(2):
            await self.assertFails(client.ask("GET", "/note"), "ConnectError")
        self.assertLess(time.monotonic() - started, 1)

    async def test_something_else_listens(self):
        async def talk(reader, writer):
            writer.write(b"hello\r\n" * 100)
            writer.close()

        server = await asyncio.start_server(talk, "localhost", 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        server.port = server.sockets[0].getsockname()[1]
        await self.assertFails(self.client(server).ask("GET", "/note"))

    async def test_an_answer_that_comes_too_late(self):
        client = self.client(await self.serve(self.routes), seconds=0.1)
        started = time.monotonic()
        await self.assertFails(client.ask("GET", "/slow"), "in time")
        self.assertLess(time.monotonic() - started, 0.25)
        self.assertEqual((await client.ask("GET", "/note")).status, 200)
        self.assertEqual((await client.ask("GET", "/slow", seconds=2)).status, 200)

    async def test_an_answer_that_is_too_large(self):
        client = self.client(await self.serve(self.routes), limit=4000)
        await self.assertFails(client.ask("GET", "/large"), "large")
        self.assertEqual((await client.ask("GET", "/note")).status, 200)

    async def test_an_answer_that_is_no_json_object(self):
        client = self.client(await self.serve(self.routes))
        reply = await client.ask("GET", "/note")
        with self.assertRaises(CallFailed):
            type(reply)(200, {}, b"[1]").json()

    async def test_a_server_that_restarted(self):
        """A dead connection shows only when somebody uses it."""
        first = await self.serve(self.routes)
        client = self.client(first)
        await client.ask("GET", "/note")
        for method, again, works in (
            ("GET", None, True),
            ("POST", None, False),
            ("POST", True, True),
        ):
            with self.subTest(method=method, again=again):
                await first.stop()
                second = await self.serve(self.routes, port=first.port)
                self.seen.clear()
                body = {} if method == "POST" else None
                call = client.ask(method, "/note", body, again=again)
                if works:
                    self.assertEqual((await call).status, 200)
                else:
                    await self.assertFails(call)
                    # The next one opens a new connection.
                    await client.ask("GET", "/note")
                self.assertEqual(len(self.seen), 1)
                first = second


class BetweenPrograms(ProgramCase):
    async def test_programs_with_the_same_declaration(self):
        async def who(request):
            return json_response({"caller": request.caller.ktp_id})

        recorder = self.open()
        await self.start(recorder, [Route("GET", "/who", who)])
        pep = self.open(self.zone.program("pep", upgrades=()), "pep")
        client = pep.client("recorder")
        self.addAsyncCleanup(client.close)
        reply = await client.ask("GET", "/who")
        self.assertEqual(reply.json(), {"caller": "pep:zone:test:pep-1"})
        # The latest time that the program ever trusted decides, as for its callers.
        pep.clock.latest += 366 * 24 * 60 * 60
        with self.assertRaises(CallFailed):
            await client.ask("GET", "/who")

    async def test_programs_with_different_declarations(self):
        """Each side notices, so it does not matter which one was updated."""
        recorder = self.open()
        await self.start(recorder)
        programs = self.body["programs"]
        self.zone.declare(version=2, programs=programs)
        pep = self.open(self.zone.program("pep"), "pep")
        client = pep.client("recorder")
        self.addAsyncCleanup(client.close)
        with self.assertRaisesRegex(CallFailed, "declaration"):
            await client.ask("GET", "/v1/health")
        with patch.object(client, "_declaration", None):
            reply = await client.ask("GET", "/v1/health")
        self.assertEqual(reply.status, 409)
        self.assertEqual(reply.json()["error"]["code"], "DECLARATION_MISMATCH")
        # An operator must be able to stop something at any time.
        self.assertEqual(
            (await self.get("/v1/health", kind="operator")).status_code, 200
        )
