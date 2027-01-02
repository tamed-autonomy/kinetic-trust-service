"""Calls from one program to another: whom it reaches, and what can go wrong."""

import asyncio
import gc
import time
import unittest
from datetime import timedelta
from unittest.mock import AsyncMock, Mock, patch

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived

from kinetic_trust_service.server.common.client import (
    CallFailed,
    Client,
    Link,
    NotReached,
    Reply,
)
from kinetic_trust_service.server.common.web import Limits, Refusal, Route

from .test_program import ProgramCase
from .test_web import WebCase, json_response, revocations

ORACLE = "oracle:zone:test:oracle-1"
# The two bytes {} as the whole body of the first request.
DATA = b"\0\0\x02\0\x01\0\0\0\x01{}"


class ClientCase(WebCase):
    def setUp(self):
        super().setUp()
        self.seen = []
        self.pause = 0.3

        async def note(request):
            self.seen.append(request)
            return json_response({"number": len(self.seen)})

        async def refuse(request):
            raise Refusal(409, "CONFLICT", "No")

        async def slow(request):
            self.seen.append(request)
            await asyncio.sleep(self.pause)
            return json_response({})

        async def large(request):
            return json_response({"text": "x" * 5000})

        async def huge(request):
            return json_response({"text": "x" * 3_000_000})

        self.routes = [
            Route("GET", "/note", note),
            Route("POST", "/note", note),
            Route("GET", "/refuse", refuse),
            Route("GET", "/slow", slow),
            Route("GET", "/large", large),
            Route("GET", "/huge", huge),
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
        await self.assertEnded(server)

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

    async def test_many_calls_after_a_new_certificate_share_one_connection(self):
        first = await self.serve(self.routes)
        client = self.client(first)
        await client.ask("GET", "/note")
        self.zone.revoke(self.oracle)
        await first.stop()
        second = await self.serve(
            self.routes,
            identity=self.zone.issue("oracle", "oracle-1"),
            port=first.port,
        )
        for _ in range(3):
            replies = await asyncio.gather(
                *(client.ask("GET", "/slow") for _ in range(5))
            )
            self.assertEqual({reply.status for reply in replies}, {200})
            self.assertEqual(len(second._connections), 1)
        await client.close()
        await self.assertEnded(second)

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

    async def test_a_handshake_without_an_answer_leaves_nothing_open(self):
        ended = asyncio.Event()

        async def listen(reader, writer):
            await reader.read()
            writer.close()
            ended.set()

        server = await asyncio.start_server(listen, "127.0.0.1", 0)
        self.addCleanup(server.close)
        server.port = server.sockets[0].getsockname()[1]
        client = self.client(server, seconds=0.1)
        gc.disable()  # It would close the connection some time later.
        self.addCleanup(gc.enable)
        await self.assertFails(client.ask("GET", "/note"), "in time")
        await asyncio.wait_for(ended.wait(), 20)

    async def test_a_closed_client_ends_its_calls(self):
        server = await self.serve(self.routes)
        client = self.client(server)
        slow = asyncio.create_task(client.ask("GET", "/slow"))
        await asyncio.sleep(0.1)
        await client.close()
        await self.assertFails(slow)
        await self.assertFails(client.ask("GET", "/note"), "closed")
        await self.assertEnded(server)

    async def test_a_client_that_is_closed_while_it_connects(self):
        """There is no connection yet that could be ended."""
        server = await self.serve(self.routes)
        for steps in range(0, 40, 3):
            client = self.client(server)
            slow = asyncio.create_task(client.ask("GET", "/slow"))
            for _ in range(steps):
                await asyncio.sleep(0)
            await client.close()
            with self.subTest(steps):
                await self.assertFails(slow)
        await self.assertEnded(server)

    async def test_an_answer_that_comes_too_late(self):
        client = self.client(await self.serve(self.routes), seconds=0.1)
        self.pause = 3
        started = time.monotonic()
        await self.assertFails(client.ask("GET", "/slow"), "in time")
        self.assertLess(time.monotonic() - started, 2.5)
        self.pause = 0.3
        for path in ("/note", "/slow"):
            self.assertEqual((await client.ask("GET", path, seconds=20)).status, 200)

    async def test_an_answer_that_is_too_large(self):
        client = self.client(await self.serve(self.routes), limit=4000)
        await self.assertFails(client.ask("GET", "/large"), "large")
        self.assertEqual((await client.ask("GET", "/note")).status, 200)

    async def test_abandoned_answers_do_not_block_the_next_ones(self):
        """HTTP/2 counts what was not read, for all calls of a connection."""
        server = await self.serve(self.routes)
        client = self.client(server, limit=1_000_000, seconds=1)
        slow = asyncio.create_task(client.ask("GET", "/slow", seconds=3))
        for _ in range(8):
            await self.assertFails(client.ask("GET", "/huge"), "large")
            self.assertEqual((await client.ask("GET", "/note")).status, 200)
        # The others go on where they began, and then the connection ends.
        self.assertEqual((await slow).status, 200)
        await asyncio.sleep(0.1)
        self.assertEqual(len(server._connections), 1)
        await client.close()
        await self.assertEnded(server)

    async def test_calls_that_fail_later_leave_the_new_connection_alone(self):
        server = await self.serve(self.routes)
        client = self.client(server)
        await client.ask("GET", "/note")
        first = asyncio.create_task(client.ask("GET", "/slow", seconds=0.05))
        second = asyncio.create_task(client.ask("GET", "/slow", seconds=0.15))
        await self.assertFails(first)
        await client.ask("GET", "/note")
        new = client._line
        await self.assertFails(second)
        await client.ask("GET", "/note")
        self.assertIs(client._line, new)

    async def test_nothing_is_sent_more_than_twice(self):
        client = self.client(await self.serve(self.routes))
        await client.ask("GET", "/note")
        sent = []

        async def fail(*arguments):
            sent.append(arguments)
            raise CallFailed("too often") if len(sent) > 5 else OSError

        with patch.object(client, "_send", fail):
            await self.assertFails(client.ask("GET", "/note"), "OSError")
        self.assertEqual(len(sent), 2)

    async def test_an_answer_that_breaks_the_rules_of_http(self):
        """Three packages take part in a call, and each has errors of its own."""

        def answer(status, length):
            async def talk(reader, writer):
                h2 = H2Connection(
                    H2Configuration(
                        client_side=False,
                        validate_outbound_headers=False,
                        normalize_outbound_headers=False,
                    )
                )
                h2.initiate_connection()
                while data := await reader.read(2**16):
                    for event in h2.receive_data(data):
                        if isinstance(event, RequestReceived):
                            headers = [(":status", status), ("content-length", length)]
                            h2.send_headers(1, headers)
                            writer.write(h2.data_to_send())
                            await asyncio.sleep(0.05)
                            writer.write(DATA)
                    writer.write(h2.data_to_send())
                writer.close()

            return talk

        for status, length, works in (
            ("200", "2", True),
            ("200", "10", False),
            ("abc", "2", False),
        ):
            server = await asyncio.start_server(
                answer(status, length),
                "127.0.0.1",
                0,
                ssl=self.oracle.context(server=True),
            )
            self.addCleanup(server.close)
            server.port = server.sockets[0].getsockname()[1]
            call = self.client(server).ask("GET", "/note")
            with self.subTest(status=status, length=length):
                if works:
                    self.assertEqual((await call).body, b"{}")
                else:
                    await self.assertFails(call, "Error")

    async def test_an_answer_that_is_no_json_object(self):
        client = self.client(await self.serve(self.routes))
        reply = await client.ask("GET", "/note")
        with self.assertRaises(CallFailed):
            type(reply)(200, {}, b"[1]").json()

    async def test_a_refusal_without_a_code(self):
        self.assertEqual(Reply(409, {}, b'{"error":{"code":"NO"}}').code(), "NO")
        for body in (b"{}", b'{"error":"NO"}', b'{"error":{"code":5}}', b"no"):
            with self.subTest(body=body), self.assertRaises(CallFailed):
                Reply(409, {}, body).code()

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


class Reaching(ClientCase):
    """Whether a request can have arrived. If not, another program can get it."""

    async def fail(self, client, method="POST", path="/note", **more):
        with self.assertRaises(CallFailed) as caught:
            await client.ask(method, path, **more)
        return type(caught.exception)

    async def test_nothing_arrives_without_a_connection(self):
        server = await self.serve(self.routes)
        client = self.client(server)
        await server.stop()
        self.assertIs(await self.fail(client), NotReached)
        await client.close()
        self.assertIs(await self.fail(client), NotReached)

    async def test_nothing_arrives_at_the_wrong_program(self):
        server = await self.serve(
            self.routes, identity=self.zone.issue("recorder", "recorder-1")
        )
        self.assertIs(await self.fail(self.client(server)), NotReached)

    async def test_nothing_arrives_where_nobody_answers(self):
        async def listen(reader, writer):
            await reader.read()
            writer.close()

        server = await asyncio.start_server(listen, "127.0.0.1", 0)
        self.addCleanup(server.close)
        server.port = server.sockets[0].getsockname()[1]
        client = self.client(server, seconds=0.1)
        self.assertIs(await self.fail(client), NotReached)

    async def test_what_got_no_answer_can_have_arrived(self):
        server = await self.serve(self.routes)
        client = self.client(server, seconds=0.2)
        self.assertIs(await self.fail(client, "GET", "/slow"), CallFailed)
        self.assertEqual(len(self.seen), 1)
        # The same is true if the connection was there before.
        await client.ask("GET", "/note")
        self.assertIs(await self.fail(client, "GET", "/slow"), CallFailed)

    async def test_a_lost_connection(self):
        server = await self.serve(self.routes)
        client, other = self.client(server), self.client(server)
        for each in (client, other):
            await each.ask("GET", "/note")
        await server.stop()
        # The end can have come after the request, and nobody sees which it was.
        self.assertIs(await self.fail(client), CallFailed)
        # What may be sent twice was tried again, and did not arrive then.
        self.assertIs(await self.fail(other, "GET"), NotReached)

    async def test_an_answer_that_is_no_use(self):
        client = self.client(await self.serve(self.routes), limit=100)
        self.assertIs(await self.fail(client, "GET", "/large"), CallFailed)


class OneClient(unittest.IsolatedAsyncioTestCase):
    async def test_it_is_made_when_it_is_needed_and_ends_with_the_link(self):
        client = Mock(ask=AsyncMock(return_value=5), close=AsyncMock())
        connect = Mock(return_value=client)
        link = Link(connect)
        await link.close()
        connect.assert_not_called()
        for _ in range(2):
            self.assertEqual(await link.ask("GET", "/", again=True), 5)
        client.ask.assert_awaited_with("GET", "/", again=True)
        connect.assert_called_once_with()
        await link.close()
        client.close.assert_awaited_once_with()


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
