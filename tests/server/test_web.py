"""The web server: who calls, what gets through, and what a refusal says."""

import asyncio
import logging
import socket
import ssl
import time
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import httpx

from kinetic_trust_service.server.common.certificates import (
    CertificateRefused,
    Revocations,
)
from kinetic_trust_service.server.common.web import (
    Limits,
    Refusal,
    Response,
    Route,
    Server,
    _Allowance,
    json_response,
)

from .zone import AGENT, ZONE, Zone


def client_for(identity, *, http2=True, timeout=10):
    return httpx.AsyncClient(
        verify=identity.context(server=False),
        http2=http2,
        http1=not http2,
        timeout=timeout,
        trust_env=False,
        # Without this, httpx opens one connection for each parallel request.
        limits=httpx.Limits(max_connections=1),
    )


def revocations(identity):
    return Revocations(identity.revoked, identity.authority)


async def who(request):
    return json_response(
        {
            "kind": request.caller.kind,
            "name": request.caller.name,
            "ktp_id": request.caller.ktp_id,
        }
    )


async def echo(request):
    return json_response(
        {
            "method": request.method,
            "path": request.path,
            "parts": dict(request.parts),
            "query": dict(request.query),
            "size": len(request.body),
            "test": request.headers.get("x-test"),
        }
    )


class WebCase(unittest.IsolatedAsyncioTestCase):
    limits = Limits()

    def setUp(self):
        logging.getLogger("kinetic_trust_service.server").setLevel(logging.CRITICAL)
        self.addCleanup(
            logging.getLogger("kinetic_trust_service.server").setLevel, logging.NOTSET
        )
        self.zone = Zone(self)
        self.oracle = self.zone.issue("oracle", "oracle-1")
        self.agent = self.zone.issue("agent", "writer")

    async def serve(self, routes=(), *, limits=None, identity=None, port=0, **more):
        server = Server(
            [
                Route("GET", "/who", who),
                Route("PUT", "/files/{name}", echo),
                Route("GET", "/files/{name}/lines/{line}", echo),
                *routes,
            ],
            identity=identity or self.oracle,
            revocations=revocations(identity or self.oracle),
            limits=limits or self.limits,
            **more,
        )
        await server.start("127.0.0.1", port)
        self.addAsyncCleanup(server.stop)
        self.url = f"https://localhost:{server.port}"
        return server

    async def client(self, identity=None, **more):
        client = client_for(identity or self.agent, **more)
        self.addAsyncCleanup(client.aclose)
        return client

    def assertError(self, reply, status, code):
        self.assertEqual(reply.status_code, status, reply.text)
        self.assertEqual(reply.headers["content-type"], "application/json")
        self.assertEqual(set(reply.json()), {"error"})
        error = reply.json()["error"]
        self.assertEqual(
            set(error), {"code", "message", "details", "request_id", "timestamp"}
        )
        self.assertEqual(error["code"], code)
        self.assertEqual(error["request_id"], reply.headers["x-ktp-request-id"])
        written = datetime.strptime(error["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
        self.assertLess(
            abs(written.replace(tzinfo=UTC) - datetime.now(UTC)), timedelta(minutes=1)
        )

    async def connect(self, identity=None, *, protocol="http/1.1"):
        """Open a connection by hand, to send what no good client would."""
        context = (identity or self.agent).context(server=False)
        context.set_alpn_protocols([protocol])
        port = int(self.url.rsplit(":", 1)[1])
        reader, writer = await asyncio.open_connection(
            "localhost", port, ssl=context, server_hostname="localhost"
        )
        self.addCleanup(writer.transport.abort)
        self.addCleanup(writer.close)
        return reader, writer

    async def end_of(self, reader, seconds=5):
        """Return what still arrives before the server closes the connection."""
        try:
            return await asyncio.wait_for(reader.read(), seconds)
        except (ConnectionError, ssl.SSLError):
            return b""


class Identification(WebCase):
    async def test_each_of_many_mixed_requests_has_its_own_caller(self):
        identities = {
            ("agent", "writer"): self.agent,
            ("agent", "reader"): self.zone.issue(
                "agent", "reader", identifier="agent:sponsored:lab:reader:0f"
            ),
            ("sensor", "sensor-1"): self.zone.issue("sensor", "sensor-1"),
            ("pep", "pep-1"): self.zone.issue("pep", "pep-1"),
        }
        await self.serve(limits=Limits(requests=1000))
        for http2 in (True, False):
            clients = [
                (name, await self.client(identity, http2=http2))
                for name, identity in identities.items()
            ]
            jobs = [
                (name, client.get(self.url + "/who"))
                for _ in range(25)
                for name, client in clients
            ]
            replies = await asyncio.gather(*(job for _, job in jobs))
            for (name, _), reply in zip(jobs, replies, strict=True):
                self.assertEqual(reply.status_code, 200)
                self.assertEqual((reply.json()["kind"], reply.json()["name"]), name)
            self.assertEqual(
                {reply.http_version for reply in replies},
                {"HTTP/2" if http2 else "HTTP/1.1"},
            )

    async def test_the_agent_identifier_comes_from_the_certificate(self):
        await self.serve()
        client = await self.client()
        reply = await client.get(
            self.url + "/who", headers={"x-forwarded-user": "agent:other"}
        )
        self.assertEqual(reply.json()["ktp_id"], AGENT)

    async def test_a_caller_without_a_valid_certificate_never_gets_in(self):
        calls = []

        async def count(request):
            calls.append(request)
            return json_response({})

        await self.serve([Route("GET", "/count", count)])
        other = Zone(self)
        long_ago = datetime.now(UTC) - timedelta(days=30)
        old = Zone(self, now=long_ago)
        expired = old.issue("agent", "old", now=long_ago, lifetime=timedelta(days=1))
        nobody = ssl.create_default_context(
            cafile=self.zone.directory / "authority.pem"
        )
        legacy = self.agent.context(server=False)
        legacy.minimum_version = ssl.TLSVersion.TLSv1_2
        legacy.maximum_version = ssl.TLSVersion.TLSv1_2
        foreign = other.issue("agent", "writer").context(server=False)
        foreign.load_verify_locations(self.zone.directory / "authority.pem")
        for name, context in {
            "no certificate": nobody,
            "another authority": foreign,
            "TLS 1.2": legacy,
        }.items():
            for http2 in (True, False):
                async with httpx.AsyncClient(
                    verify=context, http2=http2, trust_env=False
                ) as client:
                    with (
                        self.subTest(name=name, http2=http2),
                        self.assertRaises(httpx.TransportError),
                    ):
                        await client.get(self.url + "/count")
        with self.assertRaises(httpx.TransportError):
            async with httpx.AsyncClient(trust_env=False) as client:
                await client.get(self.url.replace("https", "http") + "/count")
        self.assertEqual(calls, [])
        # An expired certificate, at a server that knows its authority.
        await self.serve(
            [Route("GET", "/count", count)],
            identity=old.issue("oracle", "oracle-1"),
        )
        client = await self.client(expired)
        with self.assertRaises(httpx.TransportError):
            await client.get(self.url + "/count")
        self.assertEqual(calls, [])
        reply = await (await self.client(old.issue("agent", "new"))).get(
            self.url + "/count"
        )
        self.assertEqual((reply.status_code, len(calls)), (200, 1))

    async def test_a_revoked_certificate_is_refused_on_an_open_connection(self):
        await self.serve()
        client = await self.client()
        other = await self.client(self.zone.issue("agent", "other"))
        for each in (client, other):
            self.assertEqual((await each.get(self.url + "/who")).status_code, 200)
        self.zone.revoke(self.agent)
        self.assertError(await client.get(self.url + "/who"), 401, "AUTH_INVALID")
        self.assertEqual((await other.get(self.url + "/who")).status_code, 200)
        again = await self.client()
        self.assertError(await again.get(self.url + "/who"), 401, "AUTH_INVALID")

    async def test_a_certificate_that_expires_on_an_open_connection_is_refused(self):
        brief = self.zone.issue("agent", "brief", lifetime=timedelta(seconds=3))
        end = brief.caller().expires_at
        await self.serve()
        client = await self.client(brief)
        self.assertEqual((await client.get(self.url + "/who")).status_code, 200)
        await asyncio.sleep(max(0, end - time.time()) + 0.01)
        self.assertError(await client.get(self.url + "/who"), 401, "AUTH_INVALID")

    async def test_the_server_can_take_its_time_from_elsewhere(self):
        """A clock that was set back must not revive an old certificate."""
        now = int(time.time())
        await self.serve(now=lambda: now)
        client = await self.client()
        self.assertEqual((await client.get(self.url + "/who")).status_code, 200)
        now = self.agent.caller().expires_at
        self.assertError(await client.get(self.url + "/who"), 401, "AUTH_INVALID")

    async def test_nobody_gets_in_without_a_list_of_revoked_certificates(self):
        await self.serve()
        client = await self.client()
        path = self.zone.directory / "revoked.pem"
        raw = path.read_bytes()
        path.unlink()
        self.assertError(await client.get(self.url + "/who"), 503, "UNAVAILABLE")
        path.write_bytes(raw)
        self.assertEqual((await client.get(self.url + "/who")).status_code, 200)

    async def test_a_route_can_be_for_some_kinds_only(self):
        await self.serve(
            [Route("GET", "/facts", who, callers=frozenset({"pep", "operator"}))]
        )
        reply = await (await self.client()).get(self.url + "/facts")
        self.assertError(reply, 403, "CALLER_NOT_PERMITTED")
        reply = await (await self.client(self.zone.issue("pep", "pep-1"))).get(
            self.url + "/facts"
        )
        self.assertEqual(reply.json()["kind"], "pep")

    async def test_only_a_server_certificate_starts_a_server(self):
        with self.assertRaises(CertificateRefused):
            await self.serve(identity=self.agent)

    async def test_a_client_refuses_a_server_of_another_zone_or_host(self):
        await self.serve()
        client = await self.client(Zone(self).issue("agent", "writer"))
        with self.assertRaises(httpx.ConnectError):
            await client.get(self.url + "/who")
        client = await self.client()
        with self.assertRaises(httpx.ConnectError):
            await client.get(self.url.replace("localhost", "127.0.0.1") + "/who")


class Routing(WebCase):
    async def test_a_request_reaches_its_route_with_its_parts(self):
        await self.serve()
        client = await self.client()
        reply = await client.get(
            self.url + "/files/a:b.c~d-e_f/lines/5?from=1&to=a%20b"
        )
        self.assertEqual(
            reply.json(),
            {
                "method": "GET",
                "path": "/files/a:b.c~d-e_f/lines/5",
                "parts": {"name": "a:b.c~d-e_f", "line": "5"},
                "query": {"from": "1", "to": "a b"},
                "size": 0,
                "test": None,
            },
        )

    async def test_no_other_spelling_reaches_a_route(self):
        await self.serve()
        for target in (
            b"/WHO",
            b"/who/",
            b"//who",
            b"/./who",
            b"/x/../who",
            b"/%77ho",
            b"/who%00",
            b"/who;a=1",
            b"/files/a%2Fb/lines/5",
            b"/files//lines/5",
            b"/files/./lines/5",
            b"/files/../lines/5",
            b"/files/%2e%2e/lines/5",
            b"/",
            b"/unknown",
            b"/who\\",
            b"who",
            b"x/who",
            b"https://localhost/who",
            b"*",
        ):
            reader, writer = await self.connect()
            writer.write(
                b"GET %b HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
                % target
            )
            raw = await self.end_of(reader)
            with self.subTest(target=target):
                self.assertRegex(raw, rb"^HTTP/1.1 40[04] ")

    async def test_another_method_is_refused(self):
        await self.serve()
        client = await self.client()
        for method in ("POST", "HEAD", "OPTIONS", "DELETE"):
            reply = await client.request(method, self.url + "/who")
            with self.subTest(method=method):
                self.assertEqual(reply.status_code, 405)
                self.assertEqual(reply.headers["allow"], "GET")
        self.assertError(
            await client.post(self.url + "/who"), 405, "METHOD_NOT_ALLOWED"
        )
        self.assertError(await client.get(self.url + "/what"), 404, "NOT_FOUND")

    async def test_a_doubled_header_or_parameter_is_refused(self):
        await self.serve()
        client = await self.client()
        for headers, query in (
            ([("x-trust-proof", "a"), ("x-trust-proof", "b")], ""),
            ([("X-Test", "a"), ("x-test", "a")], ""),
            ([], "?a=1&a=1"),
            ([], "?a=%ff"),
            ([], "?a"),
            ([], "?a=1;b=2&"),
            ([("x-test", b"caf\xe9")], ""),
        ):
            with self.subTest(headers=headers, query=query):
                reply = await client.get(
                    self.url + "/files/a/lines/1" + query, headers=headers
                )
                self.assertError(reply, 400, "BAD_REQUEST")

    async def test_the_media_types_are_checked(self):
        async def proof(request):
            return Response(200, b"a.b.c", "application/ktp-trust-proof+jwt")

        await self.serve(
            [Route("GET", "/proof", proof, produces="application/ktp-trust-proof+jwt")]
        )
        client = await self.client()
        url = self.url + "/files/a"
        for given in (
            None,
            "text/plain",
            "application/json; charset=latin-1",
            "application/json, text/plain",
            "application/x-protobuf",
            "application/cbor",
            "json",
        ):
            headers = {} if given is None else {"content-type": given}
            with self.subTest(content_type=given):
                self.assertError(
                    await client.put(url, content=b"{}", headers=headers),
                    415,
                    "UNSUPPORTED_MEDIA_TYPE",
                )
        for given in (
            "application/json",
            "Application/JSON",
            'application/json; charset="UTF-8"',
            "application/json;charset=utf-8",
        ):
            with self.subTest(content_type=given):
                reply = await client.put(
                    url, content=b"{}", headers={"content-type": given}
                )
                self.assertEqual(reply.status_code, 200)
        reply = await client.put(
            url,
            content=b"{}",
            headers={"content-type": "application/json", "content-encoding": "gzip"},
        )
        self.assertError(reply, 415, "UNSUPPORTED_MEDIA_TYPE")
        for path, accept, status in (
            ("/who", "application/json", 200),
            ("/who", "text/html, application/json;q=0.5", 200),
            ("/who", "application/*", 200),
            ("/who", "*/*;q=0.1", 200),
            ("/who", "text/html", 406),
            ("/who", "application/ktp-trust-proof+jwt", 406),
            ("/who", "*/*, application/json;q=0", 406),
            ("/who", "application/json;q=0.0", 406),
            ("/who", "application/json;q=high", 406),
            ("/who", "application/json;q=-1", 406),
            ("/who", "", 406),
            ("/proof", "application/ktp-trust-proof+jwt", 200),
            ("/proof", "application/json", 406),
            ("/proof", "application/x-protobuf", 406),
        ):
            with self.subTest(path=path, accept=accept):
                reply = await client.get(self.url + path, headers={"accept": accept})
                self.assertEqual(reply.status_code, status)
                if status == 406:
                    self.assertError(reply, 406, "NOT_ACCEPTABLE")

        # Two Accept headers count as one list.
        reply = await client.get(
            self.url + "/who",
            headers=[("accept", "text/html"), ("accept", "application/json")],
        )
        self.assertEqual(reply.status_code, 200)

    async def test_a_body_where_none_belongs_is_refused(self):
        await self.serve()
        client = await self.client()
        reply = await client.request("GET", self.url + "/who", content=b"{}")
        self.assertError(reply, 400, "BAD_REQUEST")

    async def test_json_is_read_strictly(self):
        async def read(request):
            return json_response({"got": request.json()})

        await self.serve([Route("POST", "/read", read)])
        client = await self.client()

        async def send(raw):
            return await client.post(
                self.url + "/read",
                content=raw,
                headers={"content-type": "application/json"},
            )

        self.assertEqual((await send(b'{"a":[1,"\xc3\xa9"]}')).json()["got"]["a"][0], 1)
        for raw in (
            b"",
            b"{",
            b'{"a":1,"a":1}',
            b'{"a":{"b":1,"b":2}}',
            b'{"a":NaN}',
            b'{"a":Infinity}',
            b'{"a":1e999}',
            b"\xef\xbb\xbf{}",
            b'{"a":"\xff"}',
            b'{"a":"\\ud800"}',
            '{"a":1}'.encode("utf-16"),
            b"[" * 100000 + b"]" * 100000,
            b"[]",
            b"5",
        ):
            with self.subTest(raw=raw[:20]):
                self.assertError(await send(raw), 400, "BAD_REQUEST")

    async def test_two_routes_never_compete(self):
        for second in (
            Route("GET", "/who", echo),
            Route("GET", "/files/{other}/lines/{line}", echo),
            Route("GET", "/files/fixed/lines/{line}", echo),
        ):
            with self.subTest(path=second.path), self.assertRaises(ValueError):
                await self.serve([second])

    async def test_a_web_socket_is_refused(self):
        await self.serve()
        reader, writer = await self.connect()
        writer.write(
            b"GET /who HTTP/1.1\r\nhost: localhost\r\nupgrade: websocket\r\n"
            b"connection: upgrade\r\nsec-websocket-version: 13\r\n"
            b"sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        raw = await self.end_of(reader)
        self.assertRegex(raw, rb"^HTTP/1.1 40[03] ")


class Replies(WebCase):
    async def test_every_reply_names_the_zone_and_the_request(self):
        await self.serve(headers={"X-KTP-Oracle-ID": "oracle-1"})
        client = await self.client()
        ids = set()
        for path in ("/who", "/unknown"):
            for _ in range(2):
                reply = await client.get(self.url + path)
                self.assertEqual(reply.headers["x-ktp-zone-id"], ZONE)
                self.assertEqual(reply.headers["x-ktp-oracle-id"], "oracle-1")
                self.assertEqual(reply.headers["cache-control"], "no-store")
                self.assertNotIn("server", reply.headers)
                ids.add(reply.headers["x-ktp-request-id"])
        self.assertEqual(len(ids), 4)

    async def test_the_callers_request_id_is_kept_if_it_is_harmless(self):
        await self.serve()
        client = await self.client()
        for given, kept in (
            ("operation-1", True),
            ("a" * 255, True),
            ("a" * 256, False),
            ("a b", False),
            ("a<b>", False),
            ("", False),
        ):
            reply = await client.get(
                self.url + "/unknown", headers={"x-ktp-request-id": given}
            )
            with self.subTest(given=given[:20]):
                self.assertError(reply, 404, "NOT_FOUND")
                self.assertEqual(reply.headers["x-ktp-request-id"] == given, kept)

    async def test_a_handler_can_refuse(self):
        async def refuse(request):
            raise Refusal(
                409, "CONFLICT", "Used already", {"since": 5}, {"X-KTP-Veto": "true"}
            )

        await self.serve([Route("GET", "/refuse", refuse)])
        reply = await (await self.client()).get(self.url + "/refuse")
        self.assertError(reply, 409, "CONFLICT")
        self.assertEqual(reply.json()["error"]["message"], "Used already")
        self.assertEqual(reply.json()["error"]["details"], {"since": 5})
        self.assertEqual(reply.headers["x-ktp-veto"], "true")

    async def test_a_reply_never_shows_an_internal_message(self):
        async def fail(request):
            raise RuntimeError("the secret is 1234")

        async def wrong(request):
            return "no response"

        await self.serve([Route("GET", "/fail", fail), Route("GET", "/wrong", wrong)])
        client = await self.client()
        for path in ("/fail", "/wrong"):
            with self.assertLogs("kinetic_trust_service.server", "ERROR") as logs:
                reply = await client.get(self.url + path)
            self.assertError(reply, 500, "INTERNAL_ERROR")
            self.assertNotIn("1234", reply.text)
            self.assertNotIn("Error:", reply.text)
            self.assertEqual(len(logs.output), 1)
        self.assertEqual((await client.get(self.url + "/who")).status_code, 200)


class Limited(WebCase):
    limits = Limits(
        connections=2,
        requests=50,
        body=1000,
        discard=100_000,
        receive_seconds=1,
        idle_seconds=1,
        handshake_seconds=1,
        header_bytes=8000,
    )

    async def put(self, client, size, **more):
        return await client.put(
            self.url + "/files/a",
            content=b"x" * size,
            headers={"content-type": "application/json"},
            **more,
        )

    async def test_a_large_body_is_refused_and_the_connection_lives_on(self):
        await self.serve()
        for http2 in (True, False):
            client = await self.client(http2=http2)
            self.assertEqual((await self.put(client, 1000)).json()["size"], 1000)
            for size in (1001, 50_000, 100_000):
                with self.subTest(http2=http2, size=size):
                    self.assertError(
                        await self.put(client, size), 413, "PAYLOAD_TOO_LARGE"
                    )
            self.assertEqual((await self.put(client, 1000)).status_code, 200)

    async def test_a_revoked_caller_always_gets_the_same_answer(self):
        await self.serve()
        client = await self.client()
        self.zone.revoke(self.agent)
        self.assertError(await self.put(client, 1001), 401, "AUTH_INVALID")
        self.assertError(await client.get(self.url + "/none"), 401, "AUTH_INVALID")
        reader, writer = await self.connect()
        writer.write(b"PUT /files/a HTTP/1.1\r\nhost: localhost\r\n")
        writer.write(b"content-length: 5\r\n\r\nab")
        raw = await self.end_of(reader)
        self.assertTrue(raw.startswith(b"HTTP/1.1 401 "), raw[:40])

    async def test_an_endless_body_ends_only_its_own_connection(self):
        await self.serve()
        bad, good = await self.client(), await self.client()

        async def endless():
            while True:
                yield b"x" * 10_000

        await good.get(self.url + "/who")
        with self.assertRaises(httpx.TransportError):
            await bad.put(
                self.url + "/files/a",
                content=endless(),
                headers={"content-type": "application/json"},
            )
        self.assertEqual((await good.get(self.url + "/who")).status_code, 200)
        self.assertEqual((await bad.get(self.url + "/who")).status_code, 200)

    async def test_a_slow_sender_is_cut_off(self):
        await self.serve()
        start = time.monotonic()
        reader, writer = await self.connect()
        writer.write(
            b"PUT /files/a HTTP/1.1\r\nhost: localhost\r\ncontent-length: 5\r\n"
            b"content-type: application/json\r\n\r\nab"
        )
        raw = await self.end_of(reader)
        self.assertLess(time.monotonic() - start, 3)
        self.assertTrue(raw.startswith(b"HTTP/1.1 408 "), raw[:40])
        self.assertIn(b"REQUEST_TIMEOUT", raw)

    async def test_a_slow_sender_never_interrupts_another_request(self):
        started, ended = asyncio.Event(), asyncio.Event()

        async def work(request):
            started.set()
            await asyncio.sleep(2)
            ended.set()
            return json_response({})

        await self.serve([Route("GET", "/work", work)])
        client = await self.client()

        async def slow():
            yield b"a"
            await asyncio.sleep(1.5)
            for _ in range(3):
                yield b"b"
                await asyncio.sleep(0.05)

        job = asyncio.create_task(client.get(self.url + "/work"))
        await started.wait()
        try:
            reply = await client.put(
                self.url + "/files/a",
                content=slow(),
                headers={"content-type": "application/json"},
            )
            self.assertError(reply, 408, "REQUEST_TIMEOUT")
        except httpx.TransportError:
            pass
        await asyncio.wait_for(ended.wait(), 3)
        await asyncio.gather(job, return_exceptions=True)
        self.assertEqual((await client.get(self.url + "/who")).status_code, 200)

    async def test_half_a_body_never_reaches_a_handler(self):
        calls = []

        async def note(request):
            calls.append(request.body)
            return json_response({})

        await self.serve([Route("PUT", "/note", note)])
        for size in (2, 3):
            _, writer = await self.connect()
            writer.write(
                b"PUT /note HTTP/1.1\r\nhost: localhost\r\ncontent-length: %d\r\n"
                b"content-type: application/json\r\n\r\n{}" % size
            )
            await asyncio.sleep(0.1)
            writer.transport.abort()
            await asyncio.sleep(0.1)
        self.assertEqual(calls, [b"{}"])

    async def test_a_large_body_is_not_kept(self):
        server = await self.serve()
        messages = [
            {"type": "http.request", "body": b"x" * 600, "more_body": left > 0}
            for left in reversed(range(100))
        ]

        async def receive():
            return messages.pop(0)

        self.assertEqual(len(await server._receive(receive)), 1200)
        self.assertEqual(messages, [])

    async def test_the_number_of_parallel_requests_is_limited(self):
        running, most = 0, 0

        async def work(request):
            nonlocal running, most
            running += 1
            most = max(most, running)
            await asyncio.sleep(0.05)
            running -= 1
            return json_response({})

        await self.serve([Route("GET", "/work", work)], limits=Limits(streams=3))
        client = await self.client()
        replies = await asyncio.gather(
            *(client.get(self.url + "/work") for _ in range(12))
        )
        self.assertEqual({reply.status_code for reply in replies}, {200})
        self.assertEqual(most, 3)

    async def test_a_connection_can_be_used_for_long(self):
        await self.serve(limits=Limits(requests=100_000))
        client = await self.client()
        ports = set()
        for _ in range(1100):
            reply = await client.get(self.url + "/who")
            stream = reply.extensions["network_stream"]
            ports.add(stream.get_extra_info("client_addr"))
        self.assertEqual(len(ports), 1)

    async def test_a_quiet_caller_saves_nothing_up(self):
        with patch("kinetic_trust_service.server.common.web.time") as clock:
            clock.monotonic.return_value = 100
            allowance = _Allowance(2)
            self.assertEqual([allowance.take() for _ in range(3)], [True, True, False])
            clock.monotonic.return_value = 100.5
            self.assertEqual([allowance.take() for _ in range(2)], [True, False])
            clock.monotonic.return_value = 200
            self.assertEqual([allowance.take() for _ in range(3)], [True, True, False])

    async def test_a_silent_or_half_open_connection_is_closed(self):
        await self.serve()
        for sent in (b"", b"GET /who HTTP/1.1\r\nhost: loc"):
            start = time.monotonic()
            reader, writer = await self.connect()
            writer.write(sent)
            await self.end_of(reader)
            with self.subTest(sent=sent):
                self.assertLess(time.monotonic() - start, 3)
        # The first bytes of a TLS connection, and then nothing.
        plain, writer = await asyncio.open_connection(
            "127.0.0.1", int(self.url.rsplit(":", 1)[1])
        )
        self.addCleanup(writer.close)
        start = time.monotonic()
        self.assertEqual(await self.end_of(plain), b"")
        self.assertLess(time.monotonic() - start, 3)

    async def test_large_headers_are_refused(self):
        await self.serve()
        for http2 in (True, False):
            client = await self.client(http2=http2)
            with self.subTest(http2=http2):
                try:
                    reply = await client.get(
                        self.url + "/who", headers={"x-test": "a" * 20_000}
                    )
                    self.assertEqual(reply.status_code, 431)
                except httpx.TransportError:
                    pass
                reply = await client.get(
                    self.url + "/who", headers={"x-test": "a" * 6000}
                )
                self.assertEqual(reply.status_code, 200)

    async def test_the_number_of_connections_is_limited_for_each_caller(self):
        await self.serve()
        first, second, third = [await self.connect() for _ in range(3)]
        self.assertEqual(await self.end_of(third[0], 0.5), b"")
        self.assertFalse(second[0].at_eof())
        other = await self.client(self.zone.issue("sensor", "sensor-1"))
        self.assertEqual((await other.get(self.url + "/who")).status_code, 200)
        first[1].transport.abort()
        await asyncio.sleep(0.1)
        reader, writer = await self.connect()
        writer.write(
            b"GET /who HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
        )
        self.assertTrue((await self.end_of(reader)).startswith(b"HTTP/1.1 200 "))

    async def test_the_number_of_all_connections_is_limited(self):
        await self.serve(limits=Limits(all_connections=3, handshake_seconds=5))
        port = int(self.url.rsplit(":", 1)[1])
        waiting = [await asyncio.open_connection("127.0.0.1", port) for _ in range(3)]
        await asyncio.sleep(0.05)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        self.assertEqual(await self.end_of(reader, 1), b"")
        writer.close()
        for _, writer in waiting:
            writer.transport.abort()
        await asyncio.sleep(0.05)
        reply = await (await self.client()).get(self.url + "/who")
        self.assertEqual(reply.status_code, 200)

    async def test_the_number_of_requests_is_limited_for_each_caller(self):
        await self.serve()
        client = await self.client()
        other = await self.client(self.zone.issue("sensor", "sensor-1"))
        start = time.monotonic()
        replies = await asyncio.gather(
            *(client.get(self.url + "/who") for _ in range(120))
        )
        took = time.monotonic() - start
        passed = [r for r in replies if r.status_code == 200]
        refused = [r for r in replies if r.status_code != 200]
        self.assertGreaterEqual(len(passed), 50)
        self.assertLessEqual(len(passed), 50 + 50 * took + 1)
        for reply in refused:
            self.assertError(reply, 429, "RATE_LIMITED")
            self.assertEqual(reply.headers["retry-after"], "1")
        replies = await asyncio.gather(
            *(other.get(self.url + "/who") for _ in range(40))
        )
        self.assertEqual({reply.status_code for reply in replies}, {200})
        await asyncio.sleep(0.5)
        self.assertEqual((await client.get(self.url + "/who")).status_code, 200)


class Stopping(WebCase):
    async def test_a_stop_finishes_what_runs_and_refuses_the_rest(self):
        started, go = asyncio.Event(), asyncio.Event()

        async def work(request):
            started.set()
            await go.wait()
            return json_response({"done": True})

        server = await self.serve([Route("GET", "/work", work)])
        client = await self.client()
        jobs = [asyncio.create_task(client.get(self.url + "/work")) for _ in range(5)]
        await started.wait()
        await asyncio.sleep(0.05)
        stopping = asyncio.create_task(server.stop())
        await asyncio.sleep(0.05)
        with self.assertRaises(httpx.TransportError):
            await (await self.client()).get(self.url + "/who")
        self.assertFalse(stopping.done())
        go.set()
        replies = await asyncio.gather(*jobs)
        self.assertEqual([r.json() for r in replies], [{"done": True}] * 5)
        await asyncio.wait_for(stopping, 5)

    async def test_a_stop_does_not_wait_forever(self):
        started, ended = asyncio.Event(), []

        async def forever(request):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                ended.append(True)

        server = await self.serve(
            [Route("GET", "/forever", forever)], limits=Limits(stop_seconds=0.2)
        )
        client = await self.client()
        job = asyncio.create_task(client.get(self.url + "/forever"))
        await started.wait()
        await asyncio.wait_for(server.stop(), 3)
        self.assertEqual(ended, [True])
        self.assertError(await job, 503, "UNAVAILABLE")
        await server.stop()

    async def test_nothing_is_left_after_a_stop(self):
        async def large(request):
            return json_response({"x": "x" * 2**24})

        before = asyncio.all_tasks()
        server = await self.serve(
            [Route("GET", "/large", large)], limits=Limits(stop_seconds=0.2)
        )
        await self.connect()
        _, writer = await self.connect()
        writer.transport.pause_reading()
        writer.write(b"GET /large HTTP/1.1\r\nhost: localhost\r\n\r\n")
        await asyncio.sleep(0.3)
        await asyncio.wait_for(server.stop(), 4)
        self.assertEqual(asyncio.all_tasks(), before)

    async def test_a_lost_connection_is_forgotten_at_once(self):
        await self.serve(limits=Limits(connections=1, idle_seconds=60))
        for _ in range(3):
            reader, writer = await self.connect()
            writer.write(b"GET /who HTTP/1.1\r\nhost: localhost\r\n\r\n")
            self.assertTrue((await reader.readline()).startswith(b"HTTP/1.1 200 "))
            writer.transport.abort()
            await asyncio.sleep(0.1)

    async def test_a_lost_connection_never_interrupts_a_handler(self):
        """A handler that writes must finish, or never start."""
        started, go, ended = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def work(request):
            started.set()
            await go.wait()
            ended.set()
            return json_response({})

        await self.serve([Route("GET", "/work", work)])
        reader, writer = await self.connect()
        writer.write(b"GET /work HTTP/1.1\r\nhost: localhost\r\n\r\n")
        await started.wait()
        writer.transport.abort()
        await asyncio.sleep(0.1)
        go.set()
        await asyncio.wait_for(ended.wait(), 2)

    async def test_an_occupied_port_is_an_error(self):
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen()
            server = Server(
                [], identity=self.oracle, revocations=revocations(self.oracle)
            )
            with self.assertRaises(OSError):
                await server.start("127.0.0.1", taken.getsockname()[1])
            await server.stop()


if __name__ == "__main__":
    unittest.main()
