"""What one caller can do to the server, and to the others, with its connections."""

import asyncio
import gc
import json
import logging
import time
import unittest
from unittest.mock import patch

from h2.errors import ErrorCodes
from h2.events import ConnectionTerminated
from h2.settings import SettingCodes

from kinetic_trust_service.server.common.http2 import Connection
from kinetic_trust_service.server.common.web import (
    Limits,
    Refusal,
    Response,
    Route,
    json_response,
)

from .frames import connect
from .test_web import JSON, WebCase

LOG = "kinetic_trust_service.server"
# Two frames that are allowed and say nothing.
EMPTY_DATA = b"\0\0\0\0\0\0\0\0\1"
PING = b"\0\0\x08\x06\0\0\0\0\0" + bytes(8)


class FrameCase(WebCase):
    limits = Limits(
        connections=2,
        receive_seconds=0.5,
        idle_seconds=1,
        handshake_seconds=1,
        stop_seconds=0.5,
    )

    async def silent(self):
        """Connect without a word, as anyone on the network can."""
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        self.addCleanup(writer.close)
        return reader

    async def assertRoom(self, server):
        """The caller's connections have ended, and new ones work."""
        for _ in range(100):
            if not server._connections:
                break
            await asyncio.sleep(0.1)
        self.assertEqual(len(server._connections), 0)
        client = await self.client()
        self.assertEqual((await client.get(self.url + "/who")).status_code, 200)


class Requests(FrameCase):
    async def test_only_http2_is_spoken(self):
        await self.serve()
        reader, writer = await connect(self.port, self.agent, protocol="http/1.1")
        self.addCleanup(writer.close)
        writer.write(b"GET /who HTTP/1.1\r\nhost: localhost\r\n\r\n")
        self.assertEqual(await self.end_of(reader), b"")

    async def test_a_request_without_a_path_is_answered(self):
        await self.serve()
        frames = await self.frames()
        frames.h2.send_headers(
            1, [(":method", "CONNECT"), (":authority", "x")], end_stream=True
        )
        await frames.ask(3, "GET", "/who")
        await frames.receive(0.3)
        self.assertEqual((frames.status(1), frames.status(3)), ("404", "200"))

    async def test_the_declared_length_must_be_true(self):
        calls = []

        async def note(request):
            calls.append(request.body)
            return json_response({})

        await self.serve([Route("PUT", "/note", note)])
        frames = await self.frames()
        await frames.ask(1, "PUT", "/note", JSON, ("content-length", "100"))
        await frames.ask(
            3, "PUT", "/note", JSON, ("content-length", "100"), body=b"{}", end=False
        )
        frames.h2.send_headers(3, [("x-trailer", "1")], end_stream=True)
        await frames.ask(5, "PUT", "/note", JSON, ("content-length", "2"), body=b"{}")
        await frames.receive(0.5)
        self.assertEqual([frames.status(n) for n in (1, 3, 5)], ["400", "400", "200"])
        self.assertEqual(calls, [b"{}"])

    async def test_a_large_answer_waits_for_the_reader(self):
        async def large(request):
            return json_response({"x": request.parts["letter"] * 200_000})

        await self.serve([Route("GET", "/large/{letter}", large)])
        frames = await self.frames(window=1000)
        for number, letter in ((1, "a"), (3, "b")):
            await frames.ask(number, "GET", f"/large/{letter}")
        # Let the server run into both limits, the stream's and the connection's.
        await frames.receive(0.2)
        self.assertFalse(frames.ended(1))
        for _ in range(500):
            for number in (1, 3):
                if not frames.ended(number):
                    frames.h2.increment_flow_control_window(20_000, number)
            frames.h2.increment_flow_control_window(40_000)
            await frames.receive(0.005)
            if frames.ended(1) and frames.ended(3):
                break
        for number, letter in ((1, "a"), (3, "b")):
            self.assertEqual(json.loads(frames.body(number)), {"x": letter * 200_000})


class Hostile(FrameCase):
    async def test_the_limits_are_announced(self):
        await self.serve(limits=Limits(streams=7))
        found = (await self.frames()).h2.remote_settings
        self.assertEqual(found.max_concurrent_streams, 7)
        self.assertEqual(found.max_header_list_size, 2**14)

    async def test_a_caller_cannot_enlarge_the_table_of_the_answers(self):
        """The server searches that table for each answer to anyone."""
        server = await self.serve(limits=Limits())
        frames = await self.frames()
        (connection,) = server._connections.values()
        for number, wanted, used in ((1, 2**24, 4096), (3, 100, 100), (5, 2**20, 4096)):
            frames.h2.update_settings({SettingCodes.HEADER_TABLE_SIZE: wanted})
            await frames.receive(0.1)
            await frames.ask(number, "GET", "/who")
            await frames.receive(0.1)
            with self.subTest(wanted=wanted):
                self.assertEqual(connection._h2.encoder.header_table_size, used)
                self.assertEqual(frames.status(number), "200")

    async def test_headers_count_by_what_they_unfold_to(self):
        """One byte on the wire can stand for a whole header."""
        await self.serve(limits=Limits())
        for more, flooded in ((30, False), (1600, True)):
            frames = await self.frames()
            for number in range(1, 60, 2):
                headers = frames.headers("GET", "/who", *[("accept", "")] * more)
                frames.h2.send_headers(number, headers, end_stream=True)
            self.assertLess(len(frames.h2._data_to_send), 30 * (more + 200))
            with self.subTest(more=more), self.assertLogs(LOG, "DEBUG") as logs:
                logging.getLogger(LOG).debug("start")
                self.assertEqual(await frames.until_closed(0.5) < 0.5, flooded)
                self.assertEqual("too many frames" in "".join(logs.output), flooded)
                self.assertEqual(frames.status(59) is None, flooded)

    async def test_whoever_may_ask_more_may_also_send_more_frames(self):
        for requests in (100, 5000):
            server = await self.serve(limits=Limits(requests=requests))
            frames = server._use(self.agent.caller()).frames
            with self.subTest(requests=requests):
                self.assertTrue(frames.take(20 * requests))
                self.assertFalse(frames.take(requests))

    async def test_a_caller_that_hangs_up_leaves_no_noise(self):
        """asyncio warns about each write to a connection that has ended."""
        server = await self.serve(limits=Limits())
        # It also warns about a slow computer, which is not the point here.
        asyncio.get_running_loop().slow_callback_duration = 60
        with self.assertNoLogs("asyncio", "WARNING"):
            for _ in range(20):
                frames = await self.frames()
                for number in range(1, 64, 2):
                    frames.h2.send_headers(
                        number, frames.headers("GET", "/none"), end_stream=True
                    )
                await frames.flush()
                frames.drop()
            await self.assertRoom(server)

    async def test_unfinished_bodies_count_as_they_arrive(self):
        server = await self.serve(limits=Limits(data=100_000, body=60_000))
        frames = await self.frames()
        for number in (1, 3):
            await frames.ask(number, "PUT", "/files/a", JSON, end=False)
            for _ in range(6):
                frames.h2.send_data(number, b"x" * 10_000)
                await frames.receive(0.01)
        await frames.receive(0.1)
        self.assertEqual((frames.status(1), frames.status(3)), (None, "429"))
        self.assertEqual(frames.reset(3), ErrorCodes.NO_ERROR)
        (connection,) = server._connections.values()
        kept = sum(len(upload._kept) for upload in connection._uploads.values())
        self.assertEqual(kept, 60_000)

    async def test_a_caller_that_says_goodbye_is_gone(self):
        server = await self.serve(limits=Limits())
        frames = await self.frames()
        frames.h2.close_connection()
        self.assertLess(await frames.until_closed(3), 1)
        await self.assertRoom(server)

    async def test_a_window_can_grow_through_the_settings(self):
        await self.serve()
        frames = await self.frames(window=0)
        await frames.ask(1, "GET", "/who")
        await frames.receive(0.2)
        self.assertEqual((frames.status(1), frames.ended(1)), ("200", False))
        frames.h2.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: 2**16})
        await frames.receive(0.2)
        self.assertTrue(frames.ended(1))

    async def test_a_failure_in_the_connection_is_logged(self):
        """Nothing else would show a mistake in this package."""
        server = await self.serve()
        frames = await self.frames()
        with (
            patch.object(Connection, "_send", side_effect=RuntimeError("a mistake")),
            self.assertLogs(LOG, "ERROR") as logs,
        ):
            await frames.ask(1, "GET", "/who")
            self.assertLess(await frames.until_closed(3), 1)
        self.assertIn("a mistake", "".join(logs.output))
        await self.assertRoom(server)

    async def test_an_abandoned_connection_leaves_nothing_behind(self):
        async def slow(request):
            await asyncio.sleep(0.3)
            return json_response({})

        server = await self.serve([Route("GET", "/slow", slow)])
        for unfinished in (True, False):
            for _ in range(2):
                frames = await self.frames()
                if unfinished:
                    await frames.ask(1, "PUT", "/files/a", JSON, end=False)
                else:
                    await frames.ask(1, "GET", "/slow")
                frames.h2.send_headers(3, [(":method", "CONNECT"), (":authority", "x")])
                await frames.receive(0.05)
                frames.drop()
            with self.subTest(unfinished=unfinished):
                await self.assertRoom(server)

    async def test_a_closed_connection_is_not_kept_in_memory(self):
        await self.serve(limits=Limits())
        for _ in range(3):
            (await self.frames()).drop()
        await asyncio.sleep(0.2)
        gc.collect()
        left = [found for found in gc.get_objects() if type(found) is Connection]
        self.assertEqual(left, [])

    async def test_a_body_in_crumbs_blocks_nothing(self):
        server = await self.serve(
            limits=Limits(connections=2, receive_seconds=0.3, frames=10**4)
        )
        for _ in range(2):
            frames = await self.frames()
            await frames.ask(1, "PUT", "/files/a", JSON, end=False)
            end = time.monotonic() + 0.8
            try:
                while time.monotonic() < end:
                    frames.writer.write(EMPTY_DATA * 3000)
                    await asyncio.sleep(0.05)
            except ConnectionError:
                pass
            frames.drop()
        await self.assertRoom(server)

    async def test_too_many_frames_end_the_connection(self):
        await self.serve(limits=Limits(frames=5))
        for name, frame in (("ping", PING), ("data", EMPTY_DATA)):
            frames = await self.frames()
            await frames.ask(1, "PUT", "/files/a", JSON, end=False)
            frames.writer.write(frame * 20_000)
            with self.subTest(name=name), self.assertLogs(LOG, "DEBUG") as logs:
                logging.getLogger(LOG).debug("start")
                self.assertLess(await frames.until_closed(3), 2)
                await asyncio.sleep(1.1)
            (goodbye,) = [e for e in frames.events if type(e) is ConnectionTerminated]
            self.assertEqual(goodbye.error_code, ErrorCodes.ENHANCE_YOUR_CALM)
            if name == "ping":  # The same message comes only once in ten seconds.
                self.assertIn("agent:", "".join(logs.output))
        # One frame can arrive in many parts.
        frames = await self.frames()
        frames.h2.send_headers(
            1, frames.headers("GET", "/files/a/lines/5"), end_stream=True
        )
        for byte in frames.h2.data_to_send():
            frames.writer.write(bytes([byte]))
            await asyncio.sleep(0.001)
        await frames.receive(0.3)
        self.assertEqual(frames.status(1), "200")

    async def test_a_connection_without_requests_ends(self):
        await self.serve()
        frames = await self.frames()
        await frames.ask(1, "GET", "/who")
        start = time.monotonic()
        while not frames.closed and time.monotonic() < start + 3:
            # The server says goodbye first and hangs up then. No ping fits in between.
            if not any(
                isinstance(event, ConnectionTerminated) for event in frames.events
            ):
                frames.h2.ping(bytes(8))
            await frames.receive(0.1)
        self.assertEqual(frames.status(1), "200")
        self.assertTrue(0.8 < time.monotonic() - start < 2)

    async def test_a_long_request_keeps_its_connection(self):
        async def slow(request):
            await asyncio.sleep(1.5)
            return json_response({})

        await self.serve([Route("GET", "/slow", slow)])
        frames = await self.frames()
        await frames.ask(1, "GET", "/slow")
        await frames.receive(1.7)
        self.assertEqual(frames.status(1), "200")
        await frames.ask(3, "GET", "/who")
        await frames.receive(0.2)
        self.assertEqual(frames.status(3), "200")

    async def test_an_answer_that_nobody_takes_ends_the_connection(self):
        async def large(request):
            return json_response({"x": "x" * 2**24})

        server = await self.serve([Route("GET", "/large", large)])
        shut = await self.frames(window=0)
        await shut.ask(1, "GET", "/who")
        self.assertLess(await shut.until_closed(4), 3)
        # This one opens the window, but does not read.
        deaf = await self.frames(window=2**30)
        deaf.h2.increment_flow_control_window(2**30)
        deaf.writer.transport.pause_reading()
        await deaf.ask(1, "GET", "/large")
        await asyncio.sleep(3)
        self.assertEqual(len(server._connections), 0)

    async def test_withdrawn_requests_still_count(self):
        """A handler runs to its end, so withdrawing a request frees nothing."""
        running, most = 0, 0

        async def work(request):
            nonlocal running, most
            running += 1
            most = max(most, running)
            await asyncio.sleep(1)
            running -= 1
            return json_response({})

        await self.serve(
            [Route("GET", "/work", work)], limits=Limits(streams=3, running=5)
        )
        all_frames = [await self.frames(), await self.frames()]
        for number in range(1, 20, 2):
            for frames in all_frames:
                await frames.ask(number, "GET", "/work")
                await frames.receive(0.01)
                if not frames.ended(number):
                    frames.h2.reset_stream(number)
        await frames.ask(21, "GET", "/work")
        await frames.receive(0.1)
        self.assertEqual((most, frames.status(21)), (5, "429"))
        await frames.receive(1.2)
        await frames.ask(23, "GET", "/work")
        await frames.receive(1.2)
        self.assertEqual(frames.status(23), "200")

    async def test_a_withdrawn_request_never_starts(self):
        calls = []

        async def note(request):
            calls.append(request.body)
            return json_response({})

        await self.serve([Route("PUT", "/note", note)])
        frames = await self.frames()
        await frames.ask(1, "PUT", "/note", JSON, body=b"{", end=False)
        frames.h2.reset_stream(1)
        await frames.ask(3, "PUT", "/note", JSON, body=b"{}")
        await frames.receive(0.8)
        self.assertEqual(calls, [b"{}"])

    async def test_a_late_body_ends_only_its_own_request(self):
        started, ended = asyncio.Event(), asyncio.Event()

        async def work(request):
            started.set()
            await asyncio.sleep(1)
            ended.set()
            return json_response({})

        await self.serve([Route("GET", "/work", work)])
        frames = await self.frames()
        await frames.ask(1, "GET", "/work")
        await frames.ask(3, "PUT", "/files/a", JSON, body=b"a", end=False)
        await frames.receive(0.8)
        self.assertEqual(frames.status(3), "408")
        self.assertEqual(json.loads(frames.body(3))["error"]["code"], "REQUEST_TIMEOUT")
        self.assertEqual(frames.reset(3), ErrorCodes.NO_ERROR)
        await frames.receive(0.5)
        self.assertEqual(frames.status(1), "200")

    async def test_the_callers_data_is_limited(self):
        await self.serve(limits=Limits(data=100_000, body=60_000))
        client = await self.client()
        other = await self.client(self.zone.issue("sensor", "sensor-1"))
        codes = []
        for each in (client, client, other):
            reply = await each.put(
                self.url + "/files/a", content=b"x" * 60_000, headers=dict([JSON])
            )
            codes.append(reply.status_code)
        self.assertEqual(codes, [200, 429, 200])
        with self.assertRaises(ValueError):
            await self.serve(limits=Limits(data=100, body=101))
        with self.assertRaises(ValueError):
            await self.serve(
                [Route("PUT", "/large", None, body=101)],
                limits=Limits(data=100, body=100),
            )

    async def test_each_route_has_its_own_limit_for_a_body(self):
        async def size(request):
            return json_response({"size": len(request.body)})

        await self.serve([Route("PUT", "/large", size, body=2**20)])
        client = await self.client()
        for path, length, expected in (
            ("/files/a", 2**16, 200),
            ("/files/a", 2**16 + 1, 413),
            ("/large", 2**19, 200),
        ):
            reply = await client.put(
                self.url + path, content=b"x" * length, headers=dict([JSON])
            )
            with self.subTest(path=path, length=length):
                self.assertEqual(reply.status_code, expected)

    async def test_a_refused_body_is_not_kept(self):
        """Refuse first. So nobody without a right can fill the memory."""
        server = await self.serve(
            [Route("PUT", "/large", None, body=2**20, callers=frozenset({"pep"}))]
        )
        caller = self.agent.caller()
        use = server._use(caller)
        path = [(b":method", b"PUT"), (b":path", b"/large"), (b"content-type", b"")]
        self.assertEqual(server._begin(caller, use, path)[0], 0)

    async def test_the_body_of_a_wrong_request_is_not_kept(self):
        """This also holds for a route that hears of such requests."""
        server = await self.serve(
            [Route("PUT", "/large", None, body=2**20, malformed=True)]
        )
        caller = self.agent.caller()
        use = server._use(caller)
        path = [(b":method", b"PUT"), (b":path", b"/large")]
        for kind, kept in ((JSON[1], 2**20), ("text/html", 0)):
            with self.subTest(kind=kind):
                pairs = [*path, (b"content-type", kind.encode())]
                self.assertEqual(server._begin(caller, use, pairs)[0], kept)


class Strangers(FrameCase):
    async def test_silent_connections_keep_nobody_out(self):
        await self.serve(limits=Limits(handshakes=3, handshake_seconds=5))
        silent = [await self.silent() for _ in range(8)]
        client = await self.client()
        self.assertEqual((await client.get(self.url + "/who")).status_code, 200)
        # The oldest had to go.
        self.assertEqual(await self.end_of(silent[0], 1), b"")
        with self.assertRaises(TimeoutError):
            await self.end_of(silent[-1], 0.1)

    async def test_repeated_messages_do_not_fill_the_log(self):
        await self.serve(limits=Limits(handshakes=1, connections=1))
        with self.assertLogs(LOG, "WARNING") as logs:
            for _ in range(20):
                await self.silent()
            for _ in range(5):
                await self.frames()
            await asyncio.sleep(0.1)
        self.assertLessEqual(len(logs.output), 3)
        self.assertTrue(any("agent:" in line for line in logs.output))

    async def test_a_repeated_message_is_counted(self):
        server = await self.serve()
        with patch("kinetic_trust_service.server.common.web.time") as clock:
            with self.assertLogs(LOG, "WARNING") as logs:
                for at in (0, 1, 2, 11, 12):
                    clock.monotonic.return_value = at
                    server._warn("refused %s", at)
                server._warn("another")
        self.assertEqual(
            [line.split(":", 2)[2] for line in logs.output],
            ["refused 0", "refused 11 (and 2 more)", "another"],
        )


class Revoked(FrameCase):
    async def test_a_revoked_certificate_does_not_use_its_successors_share(self):
        old, new = (self.zone.issue("pep", "pep-1") for _ in range(2))
        await self.serve(limits=Limits(connections=2, requests=10, idle_seconds=5))
        self.zone.revoke(old)
        thief = [await self.frames(old) for _ in range(2)]
        client = await self.client(new)
        self.assertEqual((await client.get(self.url + "/who")).status_code, 200)
        for number in range(1, 40, 2):
            for frames in thief:
                if not frames.closed:
                    await frames.ask(number, "GET", "/who")
                    await frames.receive(0.01)
        for _ in range(5):
            self.assertEqual((await client.get(self.url + "/who")).status_code, 200)

    async def test_a_revoked_caller_is_answered_once(self):
        await self.serve()
        frames = await self.frames()
        await frames.ask(1, "GET", "/who")
        await frames.receive(0.2)
        self.zone.revoke(self.agent)
        await frames.ask(3, "GET", "/who")
        self.assertLess(await frames.until_closed(0.9), 0.5)
        self.assertEqual((frames.status(1), frames.status(3)), ("200", "401"))


class Mistakes(FrameCase):
    """An error in a handler still gives the caller a whole answer."""

    async def test_an_unusable_answer_is_an_error(self):
        async def details(request):
            raise Refusal(409, "X", "m", {"t": float("nan")})

        async def header(request):
            return Response(200, b"{}", headers={"X-Name": request.query["value"]})

        await self.serve(
            [Route("GET", "/details", details), Route("GET", "/header", header)]
        )
        client = await self.client()
        for path in ("/details", "/header?value=caf%C3%A9", "/header?value=a%0Ab"):
            with self.subTest(path=path), self.assertLogs(LOG, "ERROR") as logs:
                reply = await client.get(self.url + path)
                self.assertError(reply, 500, "INTERNAL_ERROR")
                self.assertEqual(len(logs.output), 1)
        reply = await client.get(self.url + "/header?value=fine")
        self.assertEqual(reply.headers["x-name"], "fine")


class Ending(FrameCase):
    async def test_a_stop_ends_what_a_hostile_caller_left(self):
        async def slow(request):
            await asyncio.sleep(0.2)
            return json_response({})

        server = await self.serve(
            [Route("GET", "/slow", slow)],
            limits=Limits(handshake_seconds=30, stop_seconds=0.5),
        )
        for _ in range(2):
            frames = await self.frames()
            await frames.ask(1, "GET", "/slow")
            frames.h2.send_headers(3, [(":method", "CONNECT"), (":authority", "x")])
            await frames.receive(0.05)
            frames.drop()
        # This one has not even begun with TLS.
        _, silent = await asyncio.open_connection("localhost", self.port)
        self.addCleanup(silent.close)
        await asyncio.sleep(0.05)
        await asyncio.wait_for(server.stop(), 1)

    async def test_a_new_request_during_a_stop_is_given_back(self):
        """The caller may send it elsewhere, because nobody has begun with it."""

        async def slow(request):
            await asyncio.sleep(0.4)
            return json_response({})

        server = await self.serve([Route("GET", "/slow", slow)])
        frames = await self.frames()
        await frames.ask(1, "GET", "/slow")
        await frames.receive(0.1)
        stopping = asyncio.create_task(server.stop())
        await asyncio.sleep(0.05)
        await frames.ask(3, "GET", "/who")
        await frames.receive(1)
        self.assertEqual(frames.status(1), "200")
        self.assertEqual(frames.reset(3), ErrorCodes.REFUSED_STREAM)
        self.assertTrue(frames.closed)
        await stopping


if __name__ == "__main__":
    unittest.main()
