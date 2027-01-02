"""HTTPS calls to one program of the zone.

The server's certificate must name exactly the expected program. A host name is not
enough: programs on one computer share it. The check comes before the request.
"""

import asyncio
import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial


try:
    import httpcore
except ImportError as error:
    raise ImportError(
        "the client needs more packages: install kinetic-trust-service[server]"
    ) from error

from kinetic_trust_library.v3.canonical_json import canonical_json

from .certificates import CertificateRefused, RevocationsUnavailable, read_caller
from .documents import read_object
from .names import DECISION_HEADER, is_request_id

__all__ = ["CallFailed", "Client", "Link", "NotReached", "Refused", "Reply"]

_LOG = logging.getLogger(__name__)

# Shorter than the server's own idle time, so that the client closes first.
_IDLE_SECONDS = 15


class CallFailed(Exception):
    """No usable answer came. The other side may have done the work all the same."""


class NotReached(CallFailed):
    """The request did not arrive. Nothing was sent, or it may be sent again anyway."""


@dataclass(frozen=True)
class Reply:
    status: int
    headers: Mapping[str, str]
    body: bytes

    def json(self):
        """Return the body, which must be a JSON object."""
        try:
            return read_object(self.body)
        except ValueError as error:
            raise CallFailed(f"the answer cannot be read: {error}") from None

    def code(self):
        """Return the code of a refusal in the form of KTP-TRANSPORT."""
        match self.json():
            case {"error": {"code": str(code)}}:
                return code
        raise CallFailed(f"the answer {self.status} has no code")


class Refused(Exception):
    """A program of the zone says no.

    That is what was decided. Only an observation says what was done.

    ``remedy`` says what to do about it, and ``wait`` how many seconds to stay away.
    ``supervision`` says who has to agree first, with ``level``, ``asked``, ``ends_at``
    and the ``request_id`` with which to send the action again. ``decision_id`` is the
    name of the decision, if there was one. Each can be None.
    """

    def __init__(self, server, reply):
        body = reply.json()
        match body:
            # The form of KTP-TRANSPORT, and that of KTP-ENFORCE.
            case {"error": {"code": str(code), "message": str(text)}}:
                self.remedy = None
            case {
                "error": str(code),
                "message": str(text),
                "details": {"remediation": str(remedy)},
            }:
                self.remedy = remedy
            case _:
                raise CallFailed(f"{server}: the answer {reply.status} has no code")
        super().__init__(f"{server} refuses: {code}: {text}")
        match body.get("details"):
            case {
                "supervision": {
                    "request_id": str(name),
                    "level": str(),
                    "ends_at": str(),
                    "asked": [*_],
                } as asked
            } if is_request_id(name):
                self.supervision = asked
            case _:
                self.supervision = None
        self.status, self.code = reply.status, code
        wait = reply.headers.get("retry-after", "")
        self.wait = int(wait) if wait.isdecimal() else None
        name = reply.headers.get(DECISION_HEADER.lower())
        self.decision_id = name if name and is_request_id(name) else None


class _Stream(httpcore.AsyncNetworkStream):
    """A connection that shows the server's certificate before anything is sent."""

    def __init__(self, stream, meet):
        self._stream = stream
        self._meet = meet

    async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        stream = self._stream
        try:
            stream = await stream.start_tls(ssl_context, server_hostname, timeout)
            self._meet(stream.get_extra_info("ssl_object").getpeercert(True))
        except BaseException:
            await stream.aclose()
            raise
        return stream

    async def aclose(self):
        await self._stream.aclose()


class _Network(httpcore.AsyncNetworkBackend):
    def __init__(self, meet):
        self._network = httpcore.AnyIOBackend()
        self._meet = meet

    async def connect_tcp(self, *arguments, **more):
        return _Stream(await self._network.connect_tcp(*arguments, **more), self._meet)


class _Line:
    """One connection to the server, and how many calls use it now."""

    def __init__(self, tls, meet):
        self.server = None  # as its certificate names it
        self.calls = 0
        self.pool = httpcore.AsyncConnectionPool(
            tls,
            max_connections=1,
            keepalive_expiry=_IDLE_SECONDS,
            http1=False,
            http2=True,
            network_backend=_Network(partial(meet, self)),
        )


def _failure(used):
    """Return the kind of error for a request that used these connections. The server
    shows who it is before anything is sent."""
    return NotReached if not used or used[-1].server is None else CallFailed


class Client:
    """Call the program ``server`` at ``address``, over one connection.

    After an answer that was not read to its end, the next call opens another one.
    HTTP/2 counts what nobody read against all calls of a connection. The calls that
    still use the former one can finish there.

    ``declaration`` is the zone declaration that this side uses. An answer from a
    program with another one counts as no answer.
    """

    def __init__(
        self,
        identity,
        address,
        server,
        *,
        revocations,
        now=lambda: int(time.time()),
        declaration=None,
        headers=None,
        seconds=5,
        limit=2**22,
    ):
        host, port = address
        self._url = (
            f"https://[{host}]:{port}" if ":" in host else f"https://{host}:{port}"
        )
        self._zone = identity.zone
        self.server = server
        self._line = None  # for the next call
        self._lines = set()  # all that are open
        self._closed = False
        self._revocations = revocations
        self._now = now
        self._declaration = declaration
        self._headers = headers or {}
        self._seconds = seconds
        self._limit = limit
        self._tls = identity.context(server=False)

    def _meet(self, line, certificate):
        """Refuse a server that is not the expected one."""
        # ``close`` cannot end a connection that is not there yet.
        self._check_open()
        try:
            found = read_caller(certificate, self._zone)
        except CertificateRefused as error:
            raise CallFailed(f"{self.server}: {error}") from None
        if found.ktp_id != self.server:
            raise CallFailed(f"{self.server}: another program answers, {found.ktp_id}")
        self._check(found)
        line.server = found

    def _check_open(self):
        if self._closed:
            raise NotReached(f"{self.server}: this client is closed")

    def _check(self, server):
        now = self._now()
        try:
            revoked = self._revocations.contains(server.serial, now)
        except RevocationsUnavailable as error:
            raise CallFailed(str(error)) from None
        if revoked or now >= server.expires_at:
            raise CallFailed(f"{self.server}: its certificate is not valid any more")

    async def ask(
        self, method, path, value=None, *, headers=None, seconds=None, again=None
    ):
        """Send one request and return the reply, which can be a refusal.

        A lost connection shows only when it is used. With ``again``, the request
        is then sent a second time. This is the default for GET. Use it for others
        only if doing the work twice changes nothing.
        """
        if again is None:
            again = method == "GET"
        used = []
        try:
            async with asyncio.timeout(seconds or self._seconds):
                return await self._ask(method, path, value, headers or {}, again, used)
        except TimeoutError:
            raise _failure(used)(f"{self.server}: no answer in time") from None

    async def _ask(self, method, path, value, headers, again, used):
        """``used`` gets the connections, the last one at its end."""
        given = {"Accept": "application/json", **self._headers, **headers}
        if self._declaration is not None:
            given["X-KTP-Declaration"] = self._declaration
        content = b""
        if value is not None:
            content = canonical_json(value)
            given["Content-Type"] = "application/json"
        while True:
            line = self._choose()
            used.append(line)
            known = line.server is not None
            try:
                return await self._send(line, method, path, given, content)
            except CallFailed as error:
                raise _failure(used)(str(error)) from None
            except Exception as error:
                # Several packages take part here, and each has errors of its own.
                if not (known and again):
                    name = type(error).__name__
                    raise _failure(used)(f"{self.server}: {name}") from None
                again = False

    def _choose(self):
        """Return the connection for the next call."""
        self._check_open()
        if self._line is not None and self._line.server is not None:
            try:
                self._check(self._line.server)
            except CallFailed:
                # The server may have a new certificate by now.
                self._line = None
        if self._line is None:
            self._line = _Line(self._tls, self._meet)
            self._lines.add(self._line)
        return self._line

    async def _send(self, line, method, path, headers, content):
        line.calls += 1
        try:
            async with line.pool.stream(
                method, self._url + path, headers=headers, content=content
            ) as answer:
                return await self._read(answer)
        except BaseException:
            if self._line is line:
                self._line = None
            raise
        finally:
            line.calls -= 1
            await self._close_unused()

    async def _read(self, answer):
        found = {
            name.decode("latin-1").lower(): text.decode("latin-1")
            for name, text in answer.headers
        }
        if self._declaration not in (None, found.get("x-ktp-declaration")):
            raise CallFailed(f"{self.server}: it uses another declaration")
        body = bytearray()
        async for chunk in answer.aiter_stream():
            body += chunk
            if len(body) > self._limit:
                raise CallFailed(f"{self.server}: the answer is too large")
        return Reply(answer.status, found, bytes(body))

    async def _close_unused(self):
        for line in list(self._lines):
            if line is not self._line and not line.calls:
                self._lines.discard(line)
                await line.pool.aclose()

    async def close(self):
        """End every connection. Calls that still run fail."""
        self._closed = True
        self._line = None
        while self._lines:
            await self._lines.pop().pool.aclose()


class Link:
    """One client for everything that this program asks another one.

    ``connect`` makes it when it is needed first. One is enough, and a program takes
    only a few connections from each other program.
    """

    def __init__(self, connect):
        self._connect = connect
        self._client = None

    async def ask(self, *question, **more):
        """Do what ``Client.ask`` does. Whatever goes wrong is a CallFailed."""
        try:
            if self._client is None:
                self._client = self._connect()
            return await self._client.ask(*question, **more)
        except CallFailed:
            raise
        except Exception as error:
            _LOG.exception("another program could not be asked")
            raise CallFailed(type(error).__name__) from None

    async def hold(self):
        """Run as long as the program does, and end the connection then."""
        try:
            await asyncio.Event().wait()
        finally:
            await self.close()

    async def close(self):
        if self._client is not None:
            await self._client.close()
