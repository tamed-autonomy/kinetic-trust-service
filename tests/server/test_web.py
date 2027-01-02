"""The web server: who calls, what gets through, and what a refusal says."""

import asyncio
import json
import logging
import socket
import ssl
import time
import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from kinetic_trust_service.server.common.certificates import (
    CertificateRefused,
    Revocations,
)
from kinetic_trust_service.server.common import turns
from kinetic_trust_service.server.common.http2 import Body, _Upload
from kinetic_trust_service.server.common.web import (
    Limits,
    Refusal,
    Response,
    Route,
    Server,
    json_response,
)

from .frames import Frames
from .zone import AGENT, ZONE, Zone

JSON = ("content-type", "application/json")


def client_for(identity, *, timeout=10):
    return httpx.AsyncClient(
        verify=identity.context(server=False),
        http2=True,
        http1=False,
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
        self.port = server.port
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

    async def frames(self, identity=None, **more):
        """Open a connection by hand, to send what no good client would."""
        found = await Frames.open(self.port, identity or self.agent, **more)
        self.addCleanup(found.drop)
        return found

    async def assertEnded(self, server):
        """Nobody is connected any more. An idle connection would stay for 30 seconds."""
        await asyncio.sleep(0.1)
        for _ in range(100):
            if not server._connections:
                break
            await asyncio.sleep(0.1)
        self.assertEqual(len(server._connections), 0)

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
        clients = [
            (name, await self.client(identity)) for name, identity in identities.items()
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
            async with httpx.AsyncClient(
                verify=context, http2=True, http1=False, trust_env=False
            ) as client:
                with (
                    self.subTest(name=name),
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

    async def test_a_certificate_is_revoked_while_the_body_arrives(self):
        await self.serve()
        frames = await self.frames()
        await frames.ask(1, "PUT", "/files/a", JSON, end=False)
        await frames.receive(0.1)
        self.zone.revoke(self.agent)
        frames.h2.send_data(1, b"{}", end_stream=True)
        await frames.receive(2)
        self.assertEqual((frames.status(1), frames.closed), ("401", True))

    async def test_a_handler_can_look_at_the_certificate_again(self):
        async def look(request):
            request.admit()
            self.zone.revoke(self.agent)
            request.admit()

        await self.serve([Route("GET", "/look", look)])
        client = await self.client()
        self.assertError(await client.get(self.url + "/look"), 401, "AUTH_INVALID")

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
        frames = await self.frames()
        targets = (
            "/WHO",
            "/who/",
            "//who",
            "/./who",
            "/x/../who",
            "/%77ho",
            "/who%00",
            "/who;a=1",
            "/files/a%2Fb/lines/5",
            "/files//lines/5",
            "/files/./lines/5",
            "/files/../lines/5",
            "/files/%2e%2e/lines/5",
            "/",
            "/unknown",
            "/who\\",
            "/who#a",
            "who",
            "x/who",
            "https://localhost/who",
            "*",
            "/who",
        )
        for number, target in enumerate(targets):
            await frames.ask(2 * number + 1, "GET", target)
            await frames.receive(0.02)
        found = [frames.status(2 * n + 1) for n in range(len(targets))]
        self.assertEqual(found, ["404"] * (len(targets) - 1) + ["200"])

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
        # No good client sends this one.
        frames = await self.frames()
        await frames.ask(1, "GET", "/files/a/lines/1?a=caf\u00e9")
        await frames.receive(0.2)
        self.assertEqual(frames.status(1), "400")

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

        for raw in (
            b'{"a":[1,"\xc3\xa9"]}',
            b'{"a":"\\ud83d\\ude00"}',
            b'{"a":[9007199254740991,-9007199254740991,1.5,1e300,true,null]}',
            b'{"a":' * 63 + b"[]" + b"}" * 63,
        ):
            with self.subTest(raw=raw):
                self.assertEqual((await send(raw)).json()["got"], json.loads(raw))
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
            b'{"a":"\\udc00\\ud800"}',
            b'{"\\ud800":1}',
            b'{"a":9007199254740992}',
            b'{"a":-9007199254740992}',
            b'{"a":' + b"1" * 5000 + b"}",
            b'{"a":' * 63 + b"[[]]" + b"}" * 63,
            b"[" * 30000 + b"]" * 30000,
            b'{"a":' + b"[" * 30000 + b"]" * 30000 + b"}",
            b"[]",
            b"5",
        ):
            with self.subTest(raw=raw[:20]):
                self.assertError(await send(raw), 400, "BAD_REQUEST")

    async def test_one_route_can_take_whatever_fits_no_other(self):
        """The enforcement point has to know of every attempt, to record it."""
        await self.serve([Route("*", "*", echo)])
        client, frames = await self.client(), await self.frames()
        reply = await client.get(self.url + "/who")
        self.assertEqual(reply.json()["kind"], "agent")
        for number, (method, path) in enumerate(
            (
                ("PUT", "/none"),
                ("PATCH", "/"),
                ("GET", "/files/%61"),
                ("DELETE", "/files//a"),
                ("PUT", "/files/../files/a"),
                ("POST", "/files/a/"),
                ("REPORT", "/none"),
                ("PUT", "/files/a b"),
            )
        ):
            with self.subTest(method=method, path=path):
                stream = 2 * number + 1
                more = () if method in ("GET", "DELETE") else (JSON,)
                await frames.ask(stream, method, path + "?x=1", *more)
                await frames.receive(0.2)
                self.assertEqual(frames.status(stream), "200")
                found = json.loads(frames.body(stream))
                self.assertEqual((found["method"], found["path"]), (method, path))
                self.assertEqual((found["parts"], found["query"]), ({}, {"x": "1"}))

    async def test_other_methods_of_an_own_page_do_not_reach_that_route(self):
        await self.serve([Route("*", "*", echo)])
        client = await self.client()
        self.assertError(
            await client.put(self.url + "/who", json={}), 405, "METHOD_NOT_ALLOWED"
        )

    async def test_that_route_takes_a_body_only_where_one_belongs(self):
        await self.serve([Route("*", "*", echo)])
        client = await self.client()
        reply = await client.request("DELETE", self.url + "/none", json={"a": 1})
        self.assertError(reply, 400, "BAD_REQUEST")
        reply = await client.post(self.url + "/none", content=b"{}")
        self.assertError(reply, 415, "UNSUPPORTED_MEDIA_TYPE")

    async def test_that_route_can_hear_of_what_the_server_refuses(self):
        """Such a request counts as an attempt, and nothing of its body is shown."""
        seen = []

        async def note(request):
            seen.append(request)
            if request.refusal is not None:
                raise request.refusal
            return json_response({"size": len(request.body)})

        await self.serve([Route("*", "*", note, malformed=True)], limits=Limits(body=9))
        client, url = await self.client(), self.url + "/none"
        for status, method, more in (
            (415, "POST", {"content": b"{}"}),
            (415, "PUT", {"headers": {"Content-Encoding": "gzip"}, "json": {}}),
            (406, "PUT", {"headers": {"Accept": "text/html"}, "json": {}}),
            (400, "GET", {"params": "a=1&a=2"}),
            (400, "GET", {"json": {"a": 1}}),
            (400, "GET", {"params": "a=1", "json": {"a": 1}}),
            (413, "PUT", {"json": {"a": "a" * 20}}),
            (200, "PUT", {"json": {"a": 1}}),
        ):
            with self.subTest(status=status, more=more):
                reply = await client.request(method, url, **more)
                self.assertEqual(reply.status_code, status, reply.text)
                request = seen.pop()
                self.assertEqual((request.method, request.path), (method, "/none"))
                if status != 200:
                    self.assertEqual(request.refusal.status, status)
                    self.assertEqual((request.body, dict(request.query)), (b"", {}))
        reply = await client.post(self.url + "/files/a", content=b"{}")
        self.assertEqual((reply.status_code, seen), (405, []))

    async def test_that_route_hears_of_a_body_that_never_ends(self):
        async def note(request):
            self.assertEqual((request.refusal.status, request.body), (408, b""))
            return Response(418)

        await self.serve(
            [Route("*", "*", note, malformed=True)],
            limits=Limits(receive_seconds=0.2),
        )
        frames = await self.frames()
        await frames.ask(1, "PUT", "/none", JSON, end=False)
        await frames.receive(0.6)
        self.assertEqual(frames.status(1), "418")

    async def test_two_routes_never_compete(self):
        for second in (
            Route("GET", "/who", echo),
            Route("GET", "/files/{other}/lines/{line}", echo),
            Route("GET", "/files/fixed/lines/{line}", echo),
        ):
            with self.subTest(path=second.path), self.assertRaises(ValueError):
                await self.serve([second])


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
            # These would be no part of a path, for example to ask for the result.
            (".", False),
            ("..", False),
            ("...", True),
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

    async def test_a_handler_can_say_401_without_the_end_of_the_connection(self):
        """Only its caller's certificate has no standing any more, or it has."""

        async def refuse(request):
            if request.query:
                raise Refusal(401, "NO_PROOF", "There is no proof")
            return Response(401)

        await self.serve([Route("GET", "/proof", refuse)])
        frames = await self.frames()
        for number, path in ((1, "/proof"), (3, "/proof?x=1"), (5, "/who")):
            await frames.ask(number, "GET", path)
            await frames.receive(0.2)
        statuses = [frames.status(number) for number in (1, 3, 5)]
        self.assertEqual(statuses, ["401", "401", "200"])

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
        client = await self.client()
        self.assertEqual((await self.put(client, 1000)).json()["size"], 1000)
        for size in (1001, 50_000, 100_000):
            with self.subTest(size=size):
                reply = await self.put(client, size)
                self.assertError(reply, 413, "PAYLOAD_TOO_LARGE")
                self.assertEqual(reply.json()["error"]["details"], {"limit": 1000})
        self.assertEqual((await self.put(client, 1000)).status_code, 200)

    async def test_a_revoked_caller_always_gets_the_same_answer(self):
        await self.serve()
        client = await self.client()
        self.zone.revoke(self.agent)
        self.assertError(await self.put(client, 1001), 401, "AUTH_INVALID")
        self.assertError(await client.get(self.url + "/none"), 401, "AUTH_INVALID")
        frames = await self.frames()
        await frames.ask(1, "PUT", "/files/a", body=b"ab", end=False)
        await frames.receive(1.5)
        self.assertEqual(frames.status(1), "401")
        # Whoever has no standing also has no use for the connection.
        self.assertTrue(frames.closed)

    async def test_a_revoked_caller_hears_nothing_about_limits(self):
        await self.serve(limits=Limits(requests=2))
        frames = await self.frames()
        for number in (1, 3, 5):
            await frames.ask(number, "GET", "/who")
        await frames.receive(0.1)
        self.assertEqual(frames.status(5), "429")
        self.zone.revoke(self.agent)
        await frames.ask(7, "GET", "/who")
        await frames.receive(0.1)
        self.assertEqual(frames.status(7), "401")

    async def test_one_kind_of_caller_can_have_limits_of_its_own(self):
        """A standby takes every change of the other one, and hardly anything else."""
        great = Limits(requests=200, data=2**22, body=2**21)
        own = Route("PUT", "/changes", echo, callers=frozenset({"oracle"}), body=2**21)
        await self.serve([own], limits_for={"oracle": great})
        for identity, size, status in (
            (self.agent, 1001, 413),
            (self.oracle, 1001, 200),
            (self.oracle, 2**21, 200),
        ):
            with self.subTest(kind=identity.caller().kind, size=size):
                reply = await self.put(await self.client(identity), size)
                self.assertEqual(reply.status_code, status)
        reply = await self.put(await self.client(self.oracle), 2**21 + 1)
        self.assertError(reply, 413, "PAYLOAD_TOO_LARGE")
        self.assertEqual(reply.json()["error"]["details"], {"limit": 2**21})
        # Nothing of a limit comes back, however slow the computer is.
        now = time.monotonic()
        stopped = SimpleNamespace(monotonic=lambda: now)
        for identity, refused in ((self.agent, True), (self.oracle, False)):
            with self.subTest(kind=identity.caller().kind):
                client = await self.client(identity)
                status, asked = 200, 0
                with patch.object(turns, "time", stopped):
                    while status == 200 and asked < 70:
                        status = (await client.get(self.url + "/who")).status_code
                        asked += 1
                self.assertEqual(status, 429 if refused else 200)

    async def test_one_route_can_have_a_limit_of_its_own(self):
        own = Route("PUT", "/changes", echo, callers=frozenset({"oracle"}), body=2000)
        await self.serve([own])
        client = await self.client(self.oracle)
        for size, status in ((2000, 200), (2001, 413)):
            with self.subTest(size=size):
                reply = await client.put(
                    self.url + "/changes",
                    content=b"x" * size,
                    headers={"content-type": "application/json"},
                )
                self.assertEqual(reply.status_code, status)
        self.assertEqual(reply.json()["error"]["details"], {"limit": 2000})

    async def test_a_route_that_nobody_could_use(self):
        """Its largest body has to arrive within the limit of a second."""
        great = {"oracle": Limits(data=2**22)}
        for callers, served in (
            (None, False),
            (frozenset({"oracle", "agent"}), False),
            (frozenset({"oracle"}), True),
        ):
            route = Route("PUT", "/changes", echo, callers=callers, body=2**21)
            with self.subTest(callers=callers):
                if served:
                    await self.serve([route], limits_for=great)
                else:
                    with self.assertRaisesRegex(ValueError, "in a second"):
                        await self.serve([route], limits_for=great)

    async def test_an_endless_body_is_answered_before_its_end(self):
        await self.serve()
        frames = await self.frames()
        await frames.ask(1, "PUT", "/files/a", JSON, end=False)
        for _ in range(20):
            if frames.status(1) is None:
                frames.h2.send_data(1, b"x" * 10_000)
                await frames.receive(0.02)
        self.assertEqual(frames.status(1), "413")
        self.assertIsNotNone(frames.reset(1))
        await frames.ask(3, "GET", "/who")
        await frames.receive(0.2)
        self.assertEqual(frames.status(3), "200")

    async def test_small_pieces_are_sent_at_once(self):
        """Otherwise Linux keeps the second one back until the caller confirms."""
        server = await self.serve()
        await self.frames()
        (connection,) = server._connections.values()
        found = connection._writer.get_extra_info("socket")
        self.assertTrue(found.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))

    async def test_half_a_body_never_reaches_a_handler(self):
        calls = []

        async def note(request):
            calls.append(request.body)
            return json_response({})

        await self.serve([Route("PUT", "/note", note)])
        for end in (True, False):
            frames = await self.frames()
            await frames.ask(1, "PUT", "/note", JSON, body=b"{}", end=end)
            await asyncio.sleep(0.1)
            frames.drop()
            await asyncio.sleep(0.1)
        self.assertEqual(calls, [b"{}"])

    async def test_a_large_body_is_not_kept(self):
        upload = _Upload(1000, 60_000, lambda size: True)
        for _ in range(100):
            upload.add(b"x" * 600)
            self.assertLessEqual(len(upload._kept), 1000)
        self.assertFalse(upload.over.is_set())
        upload.add(b"x")
        self.assertTrue(upload.over.is_set())
        self.assertEqual(upload.take(), Body(b"", 60_001))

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

    async def test_a_silent_or_half_open_connection_is_closed(self):
        await self.serve()
        self.assertLess(await (await self.frames()).until_closed(5), 3)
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
        client = await self.client()
        try:
            reply = await client.get(self.url + "/who", headers={"x-test": "a" * 9000})
            self.assertEqual(reply.status_code, 431)
        except httpx.TransportError:
            pass
        reply = await client.get(self.url + "/who", headers={"x-test": "a" * 6000})
        self.assertEqual(reply.status_code, 200)

    async def test_the_number_of_connections_is_limited_for_each_caller(self):
        await self.serve()
        first, second, third = [await self.frames() for _ in range(3)]
        self.assertEqual((second.closed, third.closed), (False, True))
        other = await self.client(self.zone.issue("sensor", "sensor-1"))
        self.assertEqual((await other.get(self.url + "/who")).status_code, 200)
        first.drop()
        await asyncio.sleep(0.1)
        self.assertFalse((await self.frames()).closed)

    async def test_the_number_of_all_connections_is_limited(self):
        await self.serve(limits=Limits(all_connections=2))
        others = [self.zone.issue("sensor", f"sensor-{n}") for n in range(3)]
        first, second, third = [await self.frames(other) for other in others]
        self.assertEqual((second.closed, third.closed), (False, True))
        first.drop()
        await asyncio.sleep(0.1)
        self.assertFalse((await self.frames(others[2])).closed)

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

    async def test_a_second_connection_brings_no_more_requests(self):
        await self.serve(limits=Limits(requests=20))
        identity = self.zone.issue("agent", "a")
        start = time.monotonic()
        statuses = []
        for _ in range(4):
            client = await self.client(identity)
            replies = await asyncio.gather(
                *(client.get(self.url + "/who") for _ in range(20))
            )
            statuses += [reply.status_code for reply in replies]
        took = time.monotonic() - start
        self.assertLessEqual(statuses.count(200), 20 + 20 * took + 1)
        self.assertIn(429, statuses)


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
        await self.frames()
        frames = await self.frames(window=2**30)
        frames.h2.increment_flow_control_window(2**30)
        frames.writer.transport.pause_reading()
        await frames.ask(1, "GET", "/large")
        await asyncio.sleep(0.3)
        await asyncio.wait_for(server.stop(), 4)
        self.assertEqual(asyncio.all_tasks(), before)

    async def test_a_lost_connection_is_forgotten_at_once(self):
        await self.serve(limits=Limits(connections=1, idle_seconds=60))
        for _ in range(3):
            frames = await self.frames()
            await frames.ask(1, "GET", "/who")
            await frames.receive(0.1)
            self.assertEqual(frames.status(1), "200")
            frames.drop()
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
        frames = await self.frames()
        await frames.ask(1, "GET", "/work")
        await started.wait()
        frames.drop()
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
