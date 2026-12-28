"""The HTTPS server under every program: who calls, how much, and on which route.

Hypercorn speaks HTTP/2 and HTTP/1.1. This module accepts the connections itself,
because no server passes the caller's certificate on. It uses parts of Hypercorn
that are not documented, so the package names one exact version.
"""

import asyncio
import ipaddress
import logging
import re
import socket
import time
import uuid
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from functools import partial
from urllib.parse import parse_qsl

import rfc8785

try:
    from hypercorn.app_wrappers import ASGIWrapper
    from hypercorn.asyncio.tcp_server import TCPServer
    from hypercorn.asyncio.worker_context import WorkerContext
    from hypercorn.config import Config
except ImportError as error:
    raise ImportError(
        "the server needs more packages: install kinetic-trust-service[server]"
    ) from error

from .certificates import (
    Caller,
    CertificateRefused,
    RevocationsUnavailable,
    read_caller,
)
from .documents import moment, read_object

__all__ = [
    "Limits",
    "Refusal",
    "Request",
    "Response",
    "Route",
    "Server",
    "json_response",
]

_LOG = logging.getLogger("kinetic_trust_service.server")
JSON = "application/json"
# One spelling for each path: no encoding, no empty part, and no dots alone.
_PART = re.compile(r"(?!\.{1,2}$)[A-Za-z0-9._~:-]+")
_REQUEST_ID = re.compile(r"[A-Za-z0-9._~:-]{1,255}")
_QUALITY = re.compile(r"0(\.[0-9]{0,3})?|1(\.0{0,3})?")


@dataclass(frozen=True)
class Limits:
    """What one caller may use, and what all of them may use together.

    KTP-TRANSPORT requires such limits and leaves the numbers open.
    """

    connections: int = 8
    all_connections: int = 200
    streams: int = 32
    requests: int = 100  # in a second
    body: int = 2**20
    discard: int = 2**22  # read, only to answer that the body is too large
    header_bytes: int = 2**14
    handshake_seconds: float = 5
    receive_seconds: float = 5
    idle_seconds: float = 30
    stop_seconds: float = 10


@dataclass(frozen=True)
class Request:
    caller: Caller
    method: str
    path: str
    parts: Mapping[str, str]
    query: Mapping[str, str]
    headers: Mapping[str, str]
    body: bytes
    request_id: str
    received_at: float  # the steady clock, when the headers were complete

    def json(self):
        """Return the body, which must be a JSON object."""
        try:
            return read_object(self.body)
        except ValueError:
            raise Refusal(
                400, "BAD_REQUEST", "The body is not a plain JSON object"
            ) from None

    def members(self, **types):
        """Return the body, which must have exactly these members of these types."""
        body = self.json()
        if {name: type(value) for name, value in body.items()} != types:
            raise Refusal(
                400, "BAD_REQUEST", f"The body has exactly: {', '.join(types)}"
            )
        return body


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes = b""
    media_type: str = JSON
    headers: Mapping[str, str] = field(default_factory=dict)


def json_response(value, status=200, headers=None):
    return Response(status, rfc8785.dumps(value), JSON, headers or {})


class Refusal(Exception):
    """Answer with an error. The caller sees every argument."""

    def __init__(self, status, code, message, details=None, headers=None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message
        self.details = details or {}
        self.headers = headers or {}


@dataclass(frozen=True)
class Route:
    """One method on one path. A part in braces fits any single part."""

    method: str
    path: str
    handler: Callable[[Request], Awaitable[Response]]
    callers: frozenset[str] | None = None  # kinds, or None for every kind
    accepts: str = JSON
    produces: str = JSON

    def fits(self, parts):
        """Return the named parts of a path that has this form, or None."""
        own = self.path.split("/")[1:]
        if len(own) != len(parts):
            return None
        found = {}
        for expected, given in zip(own, parts, strict=True):
            if expected.startswith("{"):
                found[expected[1:-1]] = given
            elif expected != given:
                return None
        return found


def _overlap(one, two):
    return one.method == two.method and (
        len(one.path.split("/")) == len(two.path.split("/"))
        and all(
            a == b or a.startswith("{") or b.startswith("{")
            for a, b in zip(one.path.split("/"), two.path.split("/"), strict=True)
        )
    )


def _headers(pairs, limit):
    """Return the headers. A name that occurs twice could be read in two ways."""
    # Hypercorn does not hold every request to its own limit.
    if sum(len(name) + len(value) for name, value in pairs) > limit:
        raise Refusal(431, "HEADERS_TOO_LARGE", "The headers are too large")
    found = {}
    for name, value in pairs:
        try:
            name, value = name.decode("ascii").lower(), value.decode("ascii")
        except UnicodeDecodeError:
            raise Refusal(400, "BAD_REQUEST", "A header is not plain text") from None
        if name == "accept" and name in found:
            value = f"{found.pop(name)}, {value}"
        if name in found:
            raise Refusal(400, "BAD_REQUEST", "A header occurs twice")
        found[name] = value
    return found


def _query(raw):
    if not raw:
        return {}
    try:
        pairs = parse_qsl(
            raw.decode("ascii"),
            keep_blank_values=True,
            strict_parsing=True,
            errors="strict",
        )
    except ValueError:
        raise Refusal(400, "BAD_REQUEST", "The query cannot be read") from None
    if len(dict(pairs)) != len(pairs):
        raise Refusal(400, "BAD_REQUEST", "A query parameter occurs twice")
    return dict(pairs)


def _accepts(accept, media_type):
    """Tell whether an Accept header allows this type. The closest entry decides."""
    if accept is None:
        return True
    closeness = {"*/*": 0, media_type.split("/")[0] + "/*": 1, media_type: 2}
    best = -1, False
    for entry in accept.lower().split(","):
        name, *parameters = (part.strip() for part in entry.split(";"))
        quality = "1"
        for parameter in parameters:
            if parameter.startswith("q="):
                quality = parameter[2:]
        if name in closeness and _QUALITY.fullmatch(quality):
            best = max(best, (closeness[name], float(quality) > 0))
    return best[1]


def _is_type(content_type, media_type):
    name, *parameters = (part.strip() for part in content_type.lower().split(";"))
    return name == media_type and all(
        parameter in ("charset=utf-8", 'charset="utf-8"') for parameter in parameters
    )


class _Allowance:
    """How many more requests one caller may send now."""

    def __init__(self, rate):
        self._rate = rate
        self._left = rate
        self._at = time.monotonic()

    def take(self):
        now = time.monotonic()
        self._left = min(self._rate, self._left + (now - self._at) * self._rate)
        self._at = now
        if self._left < 1:
            return False
        self._left -= 1
        return True


class _HangUp(Exception):
    """There is nobody to answer, or nobody who deserves an answer."""


class _Connection(TCPServer):
    async def _read_data(self):
        await super()._read_data()
        # Hypercorn would keep a lost connection until its idle time is over.
        await self.idle_task.stop()


class Server:
    """Serve ``routes`` to callers with a certificate of the zone.

    Every reply has ``headers`` besides its own. A handler always runs to its end,
    even if the caller hangs up. ``now`` tells when a certificate has expired.
    ``check`` takes the caller and the headers, and raises a Refusal.
    """

    def __init__(
        self,
        routes,
        *,
        identity,
        revocations,
        limits=Limits(),
        headers=None,
        now=lambda: int(time.time()),
        check=lambda caller, headers: None,
    ):
        self._routes = []
        for route in routes:
            if any(_overlap(route, other) for other in self._routes):
                raise ValueError(f"two routes fit {route.method} {route.path}")
            self._routes.append(route)
        self._limits = limits
        self._zone = identity.zone
        self._context = identity.context(server=True)
        self._revocations = revocations
        self._now = now
        self._check = check
        self._fixed = {**(headers or {}), "X-KTP-Zone-ID": identity.zone}
        self._open = Counter()
        self._allowances = {}
        self._connections = set()
        self._handlers = set()
        self._socket = None
        self._accepting = None
        self._worker = WorkerContext(None)
        self._config = Config()
        self._config.accesslog = None
        self._config.errorlog = None
        self._config.include_server_header = False
        self._config.keep_alive_timeout = limits.idle_seconds
        self._config.keep_alive_max_requests = 2**30
        self._config.h2_max_concurrent_streams = limits.streams
        self._config.h2_max_header_list_size = limits.header_bytes
        self._config.h11_max_incomplete_size = limits.header_bytes
        self.port = None

    async def start(self, host, port):
        """Listen. Port 0 takes any free port and sets ``port``."""
        six = ipaddress.ip_address(host).version == 6
        self._socket = socket.create_server(
            (host, port), family=socket.AF_INET6 if six else socket.AF_INET
        )
        self._socket.setblocking(False)
        self.port = self._socket.getsockname()[1]
        self._accepting = asyncio.create_task(self._accept())

    async def stop(self):
        """Take no new request, and let the running ones finish."""
        if self._accepting is not None:
            self._accepting.cancel()
            await asyncio.wait({self._accepting})
            self._accepting = None
            self._socket.close()
        await self._worker.terminated.set()
        await self._wait(self._limits.stop_seconds)
        if self._handlers:
            _LOG.warning("ended %d unfinished requests", len(self._handlers))
            for task in self._handlers:
                task.cancel()
            await self._wait(1)
        for task in self._connections:
            task.cancel()
        await self._wait(None)

    async def _wait(self, seconds):
        running = self._connections | self._handlers
        if running:
            await asyncio.wait(running, timeout=seconds)

    async def _accept(self):
        loop = asyncio.get_running_loop()
        while True:
            try:
                connection, _ = await loop.sock_accept(self._socket)
            except OSError as error:
                # For example, too many open files. Others may be closed soon.
                _LOG.error("cannot accept a connection: %s", error.strerror)
                await asyncio.sleep(0.1)
                continue
            if len(self._connections) >= self._limits.all_connections:
                _LOG.warning("refused a connection: too many are open")
                connection.close()
                continue
            self._run(self._connect(connection), self._connections)

    @staticmethod
    def _run(work, tasks):
        task = asyncio.create_task(work)
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return task

    async def _connect(self, connection):
        """Do the TLS handshake, and then serve this one caller."""
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(loop=loop)
        protocol = asyncio.StreamReaderProtocol(reader, loop=loop)
        try:
            transport, _ = await loop.connect_accepted_socket(
                lambda: protocol,
                connection,
                ssl=self._context,
                ssl_handshake_timeout=self._limits.handshake_seconds,
                ssl_shutdown_timeout=1,
            )
        except OSError as error:
            _LOG.info("no TLS connection: %s", type(error).__name__)
            connection.close()
            return
        except asyncio.CancelledError:
            connection.close()
            raise
        try:
            certificate = transport.get_extra_info("ssl_object").getpeercert(True)
            caller = read_caller(certificate, self._zone)
        except CertificateRefused as error:
            _LOG.warning("refused a certificate: %s", error)
            transport.abort()
            return
        if self._open[caller.ktp_id] >= self._limits.connections:
            _LOG.warning("refused %s: too many connections", caller.ktp_id)
            transport.abort()
            return
        self._open[caller.ktp_id] += 1
        writer = asyncio.StreamWriter(transport, protocol, reader, loop)
        application = ASGIWrapper(partial(self._answer, caller, transport))
        try:
            await _Connection(
                application, loop, self._config, self._worker, {}, reader, writer
            )
        except Exception as error:
            # Hypercorn fails this way if a caller sends after the answer.
            _LOG.info("connection of %s failed: %r", caller.ktp_id, error)
        finally:
            transport.abort()
            self._open[caller.ktp_id] -= 1
            if not self._open[caller.ktp_id]:
                del self._open[caller.ktp_id]

    async def _answer(self, caller, transport, scope, receive, send):
        """Answer one request. Hypercorn calls this for each."""
        if scope["type"] != "http":
            await send({"type": "websocket.close"})
            return
        received_at = time.monotonic()
        request_id = str(uuid.uuid4())
        for name, value in scope["headers"]:
            given = value.decode("latin-1")
            if name.lower() == b"x-ktp-request-id" and _REQUEST_ID.fullmatch(given):
                request_id = given
        try:
            # An answer before the end of the body would break the connection.
            body = await self._receive(receive)
        except TimeoutError:
            body = None
        except _HangUp:
            transport.abort()
            return
        try:
            self._admit(caller)
            self._check_body(body)
            response = await self._dispatch(
                caller, scope, body, request_id, received_at
            )
        except Refusal as refusal:
            response = self._error(refusal, request_id)
        headers = {
            **self._fixed,
            **response.headers,
            "Content-Type": response.media_type,
            "Content-Length": str(len(response.body)),
            "Cache-Control": "no-store",
            "X-KTP-Request-ID": request_id,
        }
        await send(
            {
                "type": "http.response.start",
                "status": response.status,
                "headers": [
                    (name.lower().encode("ascii"), value.encode("ascii"))
                    for name, value in headers.items()
                ],
            }
        )
        await send({"type": "http.response.body", "body": response.body})

    async def _receive(self, receive):
        """Return the body. Of one that is too large, return only enough to tell."""
        chunks, size = [], 0
        async with asyncio.timeout(self._limits.receive_seconds):
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    raise _HangUp
                chunk = message.get("body", b"")
                size += len(chunk)
                if size <= self._limits.body:
                    chunks.append(chunk)
                elif size > self._limits.body + self._limits.discard:
                    raise _HangUp
                elif size - len(chunk) <= self._limits.body:
                    chunks.append(chunk)
                if not message.get("more_body", False):
                    return b"".join(chunks)

    def _check_body(self, body):
        if body is None:
            raise Refusal(408, "REQUEST_TIMEOUT", "The body did not arrive in time")
        if len(body) > self._limits.body:
            raise Refusal(
                413,
                "PAYLOAD_TOO_LARGE",
                "The body is too large",
                {"limit": self._limits.body},
            )

    def _admit(self, caller):
        """Refuse a caller that asks too often or has no standing any more.

        A connection can outlive its certificate, so look at each request. This
        comes before everything else, because KTP-TRANSPORT asks for one answer to
        everyone without standing.
        """
        allowance = self._allowances.setdefault(
            caller.ktp_id, _Allowance(self._limits.requests)
        )
        if not allowance.take():
            raise Refusal(
                429,
                "RATE_LIMITED",
                "Too many requests",
                headers={"Retry-After": "1"},
            )
        now = self._now()
        try:
            revoked = self._revocations.contains(caller.serial, now)
        except RevocationsUnavailable:
            _LOG.error("the list of revoked certificates is unusable")
            raise Refusal(
                503,
                "UNAVAILABLE",
                "The service cannot check certificates",
                headers={"Retry-After": "5"},
            ) from None
        if revoked or now >= caller.expires_at:
            raise Refusal(401, "AUTH_INVALID", "The credentials are not valid")

    def _find(self, method, path):
        parts = path.split("/")[1:]
        if not path.startswith("/") or not all(map(_PART.fullmatch, parts)):
            raise Refusal(404, "NOT_FOUND", "There is no such resource")
        allowed = set()
        for route in self._routes:
            found = route.fits(parts)
            if found is not None:
                if route.method == method:
                    return route, found
                allowed.add(route.method)
        if allowed:
            raise Refusal(
                405,
                "METHOD_NOT_ALLOWED",
                "This resource has other methods",
                headers={"Allow": ", ".join(sorted(allowed))},
            )
        raise Refusal(404, "NOT_FOUND", "There is no such resource")

    async def _dispatch(self, caller, scope, body, request_id, received_at):
        headers = _headers(scope["headers"], self._limits.header_bytes)
        self._check(caller, headers)
        path = scope["raw_path"].decode("latin-1")
        route, parts = self._find(scope["method"], path)
        if route.callers is not None and caller.kind not in route.callers:
            raise Refusal(
                403, "CALLER_NOT_PERMITTED", "This resource is for other components"
            )
        if not _accepts(headers.get("accept"), route.produces):
            raise Refusal(
                406,
                "NOT_ACCEPTABLE",
                "The answer has another media type",
                {"media_type": route.produces},
            )
        if route.method in ("GET", "DELETE"):
            if body:
                raise Refusal(400, "BAD_REQUEST", "This request takes no body")
        elif headers.get("content-encoding", "identity") != "identity" or not _is_type(
            headers.get("content-type", ""), route.accepts
        ):
            raise Refusal(
                415,
                "UNSUPPORTED_MEDIA_TYPE",
                "The body has another media type",
                {"media_type": route.accepts},
            )
        request = Request(
            caller=caller,
            method=scope["method"],
            path=path,
            parts=parts,
            query=_query(scope["query_string"]),
            headers=headers,
            body=body,
            request_id=request_id,
            received_at=received_at,
        )
        # A lost connection cancels this method, but not what the handler does.
        handler = self._run(self._handle(route, request), self._handlers)
        try:
            return await asyncio.shield(handler)
        except asyncio.CancelledError:
            if not handler.cancelled():
                raise
            raise Refusal(503, "UNAVAILABLE", "The service stops") from None

    async def _handle(self, route, request):
        try:
            response = await route.handler(request)
            if type(response) is not Response:
                raise TypeError("the handler returned no Response")
            return response
        except Refusal as refusal:
            return self._error(refusal, request.request_id)
        except Exception:
            _LOG.exception("%s %s failed", route.method, route.path)
            return self._error(
                Refusal(500, "INTERNAL_ERROR", "The service failed"),
                request.request_id,
            )

    @staticmethod
    def _error(refusal, request_id):
        """Return the error form of KTP-TRANSPORT."""
        return json_response(
            {
                "error": {
                    "code": refusal.code,
                    "message": refusal.message,
                    "details": refusal.details,
                    "request_id": request_id,
                    "timestamp": moment(time.time()),
                }
            },
            refusal.status,
            refusal.headers,
        )
