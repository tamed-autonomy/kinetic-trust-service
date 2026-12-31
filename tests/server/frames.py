"""An HTTP/2 client that also sends what no good client would."""

import asyncio
import ssl

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded, StreamReset
from h2.settings import SettingCodes


async def connect(port, identity, *, protocol="h2"):
    """Open a TLS connection and return its two ends."""
    context = identity.context(server=False)
    context.set_alpn_protocols([protocol])
    return await asyncio.open_connection(
        "localhost", port, ssl=context, server_hostname="localhost"
    )


class Frames:
    """One connection. ``h2`` checks nothing that this side sends."""

    def __init__(self, reader, writer, *, window=None):
        self.reader, self.writer = reader, writer
        self.h2 = H2Connection(
            H2Configuration(
                client_side=True,
                header_encoding="utf-8",
                validate_outbound_headers=False,
                normalize_outbound_headers=False,
            )
        )
        if window is not None:
            self.h2.local_settings[SettingCodes.INITIAL_WINDOW_SIZE] = window
            self.h2.local_settings.acknowledge()
        self.h2.initiate_connection()
        self.events = []
        self.closed = False

    @classmethod
    async def open(cls, port, identity, **more):
        found = cls(*await connect(port, identity), **more)
        await found.receive(0.2)
        return found

    async def flush(self):
        self.writer.write(self.h2.data_to_send())
        await self.writer.drain()

    def headers(self, method, path, *more):
        return [
            (":method", method),
            (":path", path),
            (":scheme", "https"),
            (":authority", "localhost"),
            *more,
        ]

    async def ask(self, number, method, path, *more, body=None, end=True):
        """Send one request. Without ``end`` it stays unfinished."""
        self.h2.send_headers(
            number, self.headers(method, path, *more), end_stream=end and body is None
        )
        if body is not None:
            self.h2.send_data(number, body, end_stream=end)
        await self.flush()

    async def receive(self, seconds):
        """Read for so long, or until the server closes the connection."""
        end = asyncio.get_running_loop().time() + seconds
        await self.flush()
        while not self.closed:
            left = end - asyncio.get_running_loop().time()
            if left <= 0:
                break
            try:
                data = await asyncio.wait_for(self.reader.read(2**16), left)
            except TimeoutError:
                break
            except (ConnectionError, ssl.SSLError):
                data = b""
            if not data:
                self.closed = True
                break
            self.events += self.h2.receive_data(data)
            try:
                await self.flush()
            except ConnectionError:
                self.closed = True

    async def until_closed(self, seconds):
        """Return how long it took, or ``seconds`` if it is still open."""
        start = asyncio.get_running_loop().time()
        await self.receive(seconds)
        return asyncio.get_running_loop().time() - start if self.closed else seconds

    def status(self, number):
        for event in self.events:
            if isinstance(event, ResponseReceived) and event.stream_id == number:
                return dict(event.headers)[":status"]
        return None

    def body(self, number):
        return b"".join(
            event.data
            for event in self.events
            if isinstance(event, DataReceived) and event.stream_id == number
        )

    def ended(self, number):
        return any(
            isinstance(event, StreamEnded) and event.stream_id == number
            for event in self.events
        )

    def reset(self, number):
        """Return the error code with which the server ended this request."""
        for event in self.events:
            if isinstance(event, StreamReset) and event.stream_id == number:
                return event.error_code
        return None

    def drop(self):
        self.writer.transport.abort()
