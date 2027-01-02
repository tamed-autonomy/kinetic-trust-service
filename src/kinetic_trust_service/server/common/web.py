"""The HTTPS server under every program: who calls, how much, and on which route.

It speaks HTTP/2 over TLS 1.3 and nothing else, which is what KTP-TRANSPORT requires.
"""

import asyncio
import ipaddress
import logging
import re
import socket
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from functools import partial
from urllib.parse import parse_qsl

from kinetic_trust_library.v3.canonical_json import canonical_json

from .certificates import (
    Caller,
    CertificateRefused,
    RevocationsUnavailable,
    read_caller,
)
from .documents import moment, read_object
from .http2 import Answer, Connection
from .names import is_request_id
from .refusal import Refusal, too_much
from .turns import Allowance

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
_QUALITY = re.compile(r"0(\.[0-9]{0,3})?|1(\.0{0,3})?")
_HEADER = re.compile(r"[ -~]*")
_QUIET_SECONDS = 10
_LAST_WAIT = 5


@dataclass(frozen=True)
class Limits:
    """What one caller may use, and what all of them may use together.

    KTP-TRANSPORT requires such limits and leaves the numbers open.
    """

    connections: int = 8
    all_connections: int = 200
    handshakes: int = 100  # connections that have not shown a certificate yet
    streams: int = 32  # requests at once in one connection
    running: int = 64  # and in all connections of one caller
    requests: int = 100  # in a second
    data: int = 2**20  # bytes in a second
    frames: int = 20  # in a second, for each request that is allowed
    body: int = 2**16  # if the route has no limit of its own
    discard: int = 2**20  # read, only to answer that the body is too large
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
    # Why the server does not take the body and the query, for a route that wants to
    # know of such a request. Both are empty then.
    refusal: Refusal | None = None
    # Raises Refusal if the certificate of the caller does not count any more. The
    # server has looked before the handler begins. This is for one that waits.
    admit: Callable[[], None] = lambda: None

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
    return Response(status, canonical_json(value), JSON, headers or {})


@dataclass(frozen=True)
class Route:
    """One method on one path. A part in braces fits any single part.

    One route can have ``*`` as method and path. It takes every request whose path
    fits no other route, however that path is written.
    """

    method: str
    path: str
    handler: Callable[[Request], Awaitable[Response]]
    callers: frozenset[str] | None = None  # kinds, or None for every kind
    accepts: str = JSON
    produces: str = JSON
    body: int | None = None  # bytes, or None for the usual limit
    # Whether the handler also gets requests whose form is wrong, with ``refusal``.
    malformed: bool = False

    @property
    def empty(self):
        """Tell whether a request has no body."""
        return self.method in ("GET", "DELETE")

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
        raw.encode("ascii")
        pairs = parse_qsl(
            raw, keep_blank_values=True, strict_parsing=True, errors="strict"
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


def _check_types(route, headers):
    if not _accepts(headers.get("accept"), route.produces):
        raise Refusal(
            406,
            "NOT_ACCEPTABLE",
            "The answer has another media type",
            {"media_type": route.produces},
        )
    if not route.empty and (
        headers.get("content-encoding", "identity") != "identity"
        or not _is_type(headers.get("content-type", ""), route.accepts)
    ):
        raise Refusal(
            415,
            "UNSUPPORTED_MEDIA_TYPE",
            "The body has another media type",
            {"media_type": route.accepts},
        )


def _request_id(pairs):
    """Keep the caller's own identifier, if it is harmless."""
    for name, value in pairs:
        given = value.decode("latin-1")
        if name == b"x-ktp-request-id" and is_request_id(given):
            return given
    return str(uuid.uuid4())


class _Use:
    """What the holder of one certificate uses at the moment."""

    def __init__(self, limits):
        self.limits = limits
        self.connections = 0
        self.running = 0
        self.requests = Allowance(limits.requests)
        self.data = Allowance(limits.data)
        self.frames = Allowance(limits.frames * limits.requests)


class Server:
    """Serve ``routes`` to callers with a certificate of the zone.

    Every reply has ``headers`` besides its own. A handler always runs to its end,
    even if the caller hangs up. ``now`` tells when a certificate has expired.
    ``check`` takes the caller and the headers, and raises a Refusal. ``limits_for`` has
    the limits of those kinds of callers that do not have the usual ``limits``.
    """

    def __init__(
        self,
        routes,
        *,
        identity,
        revocations,
        limits=Limits(),
        limits_for=None,
        headers=None,
        now=lambda: int(time.time()),
        check=lambda caller, headers: None,
    ):
        self._routes = []
        for route in routes:
            if any(_overlap(route, other) for other in self._routes):
                raise ValueError(f"two routes fit {route.method} {route.path}")
            self._routes.append(route)
        self._otherwise = next((r for r in self._routes if r.path == "*"), None)
        self._limits = limits
        self._limits_for = limits_for or {}
        for route in self._routes:
            kinds = route.callers or {None}
            for its_own in (self._limits_for.get(kind, limits) for kind in kinds):
                if (route.body or its_own.body) > its_own.data:
                    raise ValueError(
                        "a route takes more than a caller may send in a second"
                    )
        self._zone = identity.zone
        self._context = identity.context(server=True)
        self._revocations = revocations
        self._now = now
        self._check = check
        self._fixed = {**(headers or {}), "X-KTP-Zone-ID": identity.zone}
        self._uses = {}
        self._said = {}
        self._handshakes = {}
        self._connections = {}
        self._handlers = set()
        self._socket = None
        self._accepting = None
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
        for task in self._handshakes:
            task.cancel()
        for connection in self._connections.values():
            connection.finish()
        await self._wait(self._limits.stop_seconds)
        if self._handlers:
            _LOG.warning("ended %d unfinished requests", len(self._handlers))
            for task in self._handlers:
                task.cancel()
            await self._wait(1)
        for task in self._connections:
            task.cancel()
        await self._wait(_LAST_WAIT)

    async def _wait(self, seconds):
        running = {*self._handshakes, *self._connections, *self._handlers}
        if running:
            await asyncio.wait(running, timeout=seconds)

    def _warn(self, text, *details):
        """Log this, but the same text only once in ten seconds.

        Otherwise anyone who can reach the port could fill the disk.
        """
        now = time.monotonic()
        since, more = self._said.get(text, (None, 0))
        if since is not None and now - since < _QUIET_SECONDS:
            self._said[text] = since, more + 1
            return
        self._said[text] = now, 0
        _LOG.warning(text + (f" (and {more} more)" if more else ""), *details)

    async def _accept(self):
        loop = asyncio.get_running_loop()
        while True:
            try:
                connection, _ = await loop.sock_accept(self._socket)
            except OSError as error:
                # For example, too many open files. Others may be closed soon.
                self._warn("cannot accept a connection: %s", error.strerror)
                await asyncio.sleep(0.1)
                continue
            if len(self._handshakes) >= self._limits.handshakes:
                # The oldest one had the most time to show who it is.
                self._warn("ended a connection without a certificate: too many")
                oldest = next(iter(self._handshakes))
                del self._handshakes[oldest]
                oldest.cancel()
            task = asyncio.create_task(self._connect(connection))
            self._handshakes[task] = None
            task.add_done_callback(self._forget)

    def _forget(self, task):
        self._handshakes.pop(task, None)
        self._connections.pop(task, None)

    async def _connect(self, connection):
        """Do the TLS handshake, and then serve this one caller."""
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(loop=loop)
        protocol = asyncio.StreamReaderProtocol(reader, loop=loop)
        try:
            # asyncio leaves this out for an accepted connection.
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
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
            await self._serve(transport, protocol, reader)
        except Exception:
            _LOG.exception("a connection failed")
        finally:
            transport.abort()

    async def _serve(self, transport, protocol, reader):
        """Serve a caller whose certificate TLS has checked."""
        task = asyncio.current_task()
        self._handshakes.pop(task, None)
        tls = transport.get_extra_info("ssl_object")
        try:
            caller = read_caller(tls.getpeercert(True), self._zone)
        except CertificateRefused as error:
            self._warn("refused a certificate: %s", error)
            return
        if tls.selected_alpn_protocol() != "h2":
            _LOG.info("%s does not speak HTTP/2", caller.ktp_id)
            return
        use = self._use(caller)
        if use.connections >= use.limits.connections:
            self._warn("refused %s: it has too many connections", caller.ktp_id)
            return
        if len(self._connections) >= self._limits.all_connections:
            self._warn("refused %s: too many connections are open", caller.ktp_id)
            return
        writer = asyncio.StreamWriter(
            transport, protocol, reader, asyncio.get_running_loop()
        )
        self._connections[task] = connection = Connection(
            reader,
            writer,
            partial(self._begin, caller, use),
            limits=use.limits,
            frames=use.frames,
            data=use.data,
        )
        use.connections += 1
        try:
            await connection.run()
        finally:
            use.connections -= 1
        if connection.flooded:
            self._warn("ended a connection of %s: too many frames", caller.ktp_id)

    def _use(self, caller):
        """Return what this certificate uses.

        Each certificate has its own limits. So whoever has a stolen one takes
        nothing from the one that replaced it.
        """
        if caller.serial not in self._uses:
            limits = self._limits_for.get(caller.kind, self._limits)
            self._uses[caller.serial] = _Use(limits)
        return self._uses[caller.serial]

    def _begin(self, caller, use, pairs):
        """Look at a request before its body arrives.

        Return how much of the body to keep, and what gives the answer. Nothing is
        kept for a caller that is refused.
        """
        received_at = time.monotonic()
        request_id = _request_id(pairs)
        try:
            self._admit(caller, use)
            route, request = self._read(caller, pairs, request_id, received_at)
        except Refusal as refusal:
            answer = self._turn_away(refusal, request_id)
            if (b":method", b"HEAD") in pairs:
                answer = replace(answer, body=b"")

            async def refuse(body):
                return answer

            return 0, refuse
        kept = 0 if request.refusal else route.body or use.limits.body
        return kept, partial(self._respond, route, request, use)

    def _turn_away(self, refusal, request_id):
        """Answer a request that reaches no handler."""
        answer = self._refuse(refusal, request_id)
        # Whoever has no standing also has no use for the connection.
        return replace(answer, last=True) if refusal.status == 401 else answer

    def _admit(self, caller, use):
        """Refuse a caller that has no standing any more, or asks too often.

        A connection can outlive its certificate, so look at each request. This
        comes before everything else, because KTP-TRANSPORT asks for one answer to
        everyone without standing.
        """
        self._look_at(caller)
        if not use.requests.take():
            raise too_much()

    def _look_at(self, caller):
        """Refuse a caller whose certificate does not count now."""
        now = self._now()
        try:
            revoked = self._revocations.contains(caller.serial, now)
        except RevocationsUnavailable as error:
            self._warn("nobody gets in: %s", error)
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
        plain = path.startswith("/") and all(map(_PART.fullmatch, parts))
        allowed = set()
        for route in self._routes if plain else ():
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
        if self._otherwise is not None:
            return replace(self._otherwise, method=method), {}
        raise Refusal(404, "NOT_FOUND", "There is no such resource")

    def _read(self, caller, pairs, request_id, received_at):
        """Return the route of a request, and the request without its body."""
        own = {name: value for name, value in pairs if name.startswith(b":")}
        headers = _headers(
            [pair for pair in pairs if pair[0] not in own], self._limits.header_bytes
        )
        self._check(caller, headers)
        method = own[b":method"].decode("latin-1")
        path, _, query = own.get(b":path", b"").decode("latin-1").partition("?")
        route, parts = self._find(method, path)
        if route.callers is not None and caller.kind not in route.callers:
            raise Refusal(
                403, "CALLER_NOT_PERMITTED", "This resource is for other components"
            )
        request = Request(
            caller=caller,
            method=method,
            path=path,
            parts=parts,
            query={},
            headers=headers,
            body=b"",
            request_id=request_id,
            received_at=received_at,
            admit=partial(self._look_at, caller),
        )
        try:
            _check_types(route, headers)
            return route, replace(request, query=_query(query))
        except Refusal as refusal:
            if not route.malformed:
                raise
            return route, replace(request, refusal=refusal)

    async def _respond(self, route, request, use, body):
        """Answer a request that was admitted, now that its body is over."""
        try:
            # The body can have taken seconds.
            self._look_at(request.caller)
            if body.refused or use.running >= use.limits.running:
                raise too_much()
            if request.refusal is None:
                request = self._with_body(route, request, body, use.limits)
        except Refusal as refusal:
            return self._turn_away(refusal, request.request_id)
        use.running += 1
        handler = asyncio.create_task(self._handle(route, request, use))
        self._handlers.add(handler)
        handler.add_done_callback(self._handlers.discard)
        # A lost connection cancels this method, but not what the handler does.
        return await asyncio.shield(handler)

    def _with_body(self, route, request, body, limits):
        try:
            self._check_body(route, request, body, limits)
        except Refusal as refusal:
            if not route.malformed:
                raise
            return replace(request, query={}, refusal=refusal)
        return replace(request, body=body.raw)

    def _check_body(self, route, request, body, limits):
        if body.late:
            raise Refusal(408, "REQUEST_TIMEOUT", "The body did not arrive in time")
        if len(body.raw) != body.size:
            raise Refusal(
                413,
                "PAYLOAD_TOO_LARGE",
                "The body is too large",
                {"limit": route.body or limits.body},
            )
        size = str(body.size)
        if request.headers.get("content-length", size) != size:
            raise Refusal(400, "BAD_REQUEST", "The body has another length")
        if route.empty and body.raw:
            raise Refusal(400, "BAD_REQUEST", "This request takes no body")

    async def _handle(self, route, request, use):
        """Return the answer of the handler, or a whole answer about its error."""
        try:
            try:
                response = await route.handler(request)
            except Refusal as refusal:
                response = self._error(refusal, request.request_id)
            return self._answer(response, request.request_id)
        except asyncio.CancelledError:
            refusal = Refusal(503, "UNAVAILABLE", "The service stops")
        except Exception:
            _LOG.exception("%s %s failed", route.method, route.path)
            refusal = Refusal(500, "INTERNAL_ERROR", "The service failed")
        finally:
            use.running -= 1
        return self._refuse(refusal, request.request_id)

    def _refuse(self, refusal, request_id):
        return self._answer(self._error(refusal, request_id), request_id)

    def _answer(self, response, request_id):
        headers = {
            **self._fixed,
            **response.headers,
            "Content-Type": response.media_type,
            "Content-Length": str(len(response.body)),
            "Cache-Control": "no-store",
            "X-KTP-Request-ID": request_id,
        }
        for name, value in headers.items():
            if not _HEADER.fullmatch(value):
                raise ValueError(f"the header {name} is not plain text")
        return Answer(
            response.status,
            tuple((name.lower(), value) for name, value in headers.items()),
            response.body,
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
