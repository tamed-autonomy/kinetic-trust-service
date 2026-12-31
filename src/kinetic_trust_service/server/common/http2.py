"""One HTTP/2 connection: read requests, hand them over, and send the answers.

The package h2 knows the protocol. This module moves its bytes and keeps the time.
Each request is one task. It ends with its answer, or with the connection.
"""

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial

try:
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.errors import ErrorCodes
    from h2.events import (
        ConnectionTerminated,
        DataReceived,
        RemoteSettingsChanged,
        RequestReceived,
        StreamEnded,
        StreamReset,
        TrailersReceived,
        WindowUpdated,
    )
    from h2.exceptions import ProtocolError
    from h2.settings import SettingCodes, Settings
except ImportError as error:
    raise ImportError(
        "the server needs more packages: install kinetic-trust-service[server]"
    ) from error

__all__ = ["Answer", "Body", "Connection"]

_LOG = logging.getLogger("kinetic_trust_service.server")
# A larger piece could hold so many tiny frames that everyone else would wait.
_READ = 2**14
_PREFACE = 24
_FRAME_HEADER = 9
# For the headers that we send. RFC 9113 gives every caller this much at first.
_TABLE = 2**12
# Unfolding so many bytes of headers costs about as much as another frame.
_HEADER_UNIT = 2**9


@dataclass(frozen=True)
class Answer:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    last: bool = False  # end the connection after it


@dataclass(frozen=True)
class Body:
    """What came of the body of one request."""

    raw: bytes
    size: int
    late: bool = False  # it did not end in time
    refused: bool = False  # the caller has sent too much in this second


class _Upload:
    """The body of one request, while it arrives.

    ``allow`` tells whether the caller may send so many bytes more. Asking it now,
    and not at the end, also limits what many unfinished bodies take together.
    """

    def __init__(self, keep, most, allow):
        self._keep = keep
        self._most = most
        self._allow = allow
        self._kept = bytearray()
        self._refused = False
        self.size = 0
        self.ended = False
        self.over = asyncio.Event()

    def add(self, data):
        self.size += len(data)
        if self.size > self._keep:
            self._kept.clear()
        elif self._allow(len(data)):
            self._kept += data
        else:
            self._refused = True
        if self.size > self._most or self._refused:
            self.over.set()

    def end(self):
        self.ended = True
        self.over.set()

    def take(self, late=False):
        body = Body(bytes(self._kept), self.size, late, self._refused)
        self._kept.clear()
        return body


class _FrameCounter:
    """Count the frames in a stream of bytes, before anything is done with them."""

    def __init__(self):
        self._skip = _PREFACE
        self._header = b""

    def count(self, data):
        found = at = 0
        while at < len(data):
            if self._skip:
                step = min(self._skip, len(data) - at)
                self._skip -= step
                at += step
                continue
            part = data[at : at + _FRAME_HEADER - len(self._header)]
            self._header += part
            at += len(part)
            if len(self._header) == _FRAME_HEADER:
                self._skip = int.from_bytes(self._header[:3], "big")
                self._header = b""
                found += 1
        return found


def _unfolded(event):
    """Return how much work the headers of a frame were, counted in frames.

    HPACK can fold a header into one byte. So the size of a frame says nothing.
    """
    if not isinstance(event, RequestReceived | TrailersReceived):
        return 0
    return sum(32 + len(n) + len(v) for n, v in event.headers) // _HEADER_UNIT


class Connection:
    """Serve one caller over ``reader`` and ``writer``.

    ``begin`` gets the headers of each request at once. It returns how much of the
    body to keep, and a function. That function gets the Body when it is over, and
    returns the Answer. ``frames`` and ``data`` are the allowances of the caller for
    all kinds of frames, and for the bytes of bodies that are kept.
    """

    def __init__(self, reader, writer, begin: Callable, *, limits, frames, data):
        self._reader = reader
        self._writer = writer
        self._begin = begin
        self._limits = limits
        self._frames = frames
        self._data = data
        self._counter = _FrameCounter()
        self._h2 = H2Connection(
            H2Configuration(client_side=False, header_encoding=None)
        )
        self._h2.local_settings = Settings(
            client=False,
            initial_values={
                SettingCodes.MAX_CONCURRENT_STREAMS: limits.streams,
                SettingCodes.MAX_HEADER_LIST_SIZE: limits.header_bytes,
            },
        )
        self._uploads = {}
        self._tasks = {}
        self._room = asyncio.Event()
        self._idle = None
        self._flushing = False
        self._finishing = False
        self.flooded = False

    async def run(self):
        """Serve until one of the two sides ends the connection."""
        try:
            self._h2.initiate_connection()
            await self._flush()
            self._rest()
            while data := await self._reader.read(_READ):
                if not self._frames.take(self._counter.count(data)):
                    self.flooded = True
                    break
                for event in self._h2.receive_data(data):
                    if isinstance(event, ConnectionTerminated):
                        return
                    if not self._frames.take(_unfolded(event)):
                        self.flooded = True
                        return
                    self._take(event)
                await self._flush()
        except (OSError, ProtocolError) as error:
            _LOG.info("a connection failed: %s", type(error).__name__)
        finally:
            for task in self._tasks.values():
                task.cancel()
            self.finish()

    def finish(self):
        """Take no new request. Hang up after the last answer."""
        self._finishing = True
        if self._idle is not None:
            self._idle.cancel()
        if not self._tasks:
            self._h2.close_connection(
                ErrorCodes.ENHANCE_YOUR_CALM if self.flooded else ErrorCodes.NO_ERROR
            )
            self._write()
            self._writer.close()

    def _rest(self):
        """Start the time that a connection may stay open without a request."""
        if self._finishing:
            self.finish()
        elif not self._tasks:
            self._idle = asyncio.get_running_loop().call_later(
                self._limits.idle_seconds, self.finish
            )

    def _take(self, event):
        upload = self._uploads.get(getattr(event, "stream_id", None))
        match event:
            case RequestReceived():
                self._start(event.stream_id, event.headers)
            case DataReceived():
                self._h2.acknowledge_received_data(
                    event.flow_controlled_length, event.stream_id
                )
                if upload is not None:
                    upload.add(event.data)
            case StreamEnded() if upload is not None:
                upload.end()
            case StreamReset() if upload is not None:
                self._tasks[event.stream_id].cancel()
            case WindowUpdated():
                self._room.set()
            case RemoteSettingsChanged():
                # h2 takes any size. We would keep, and search, all that we have sent.
                # Setting the size again would hide the change from the caller.
                if self._h2.encoder.header_table_size > _TABLE:
                    self._h2.encoder.header_table_size = _TABLE
                self._room.set()

    def _start(self, number, headers):
        if self._finishing:
            self._h2.reset_stream(number, ErrorCodes.REFUSED_STREAM)
            return
        self._idle.cancel()
        keep, respond = self._begin(headers)
        self._uploads[number] = _Upload(
            keep, keep + self._limits.discard, self._data.take
        )
        task = asyncio.create_task(self._exchange(number, respond))
        self._tasks[number] = task
        task.add_done_callback(partial(self._done, number))

    def _done(self, number, task):
        del self._uploads[number], self._tasks[number]
        if not task.cancelled() and task.exception() is not None:
            error = task.exception()
            if not isinstance(error, OSError):  # which includes a timeout
                _LOG.error("a request failed", exc_info=error)
            self._writer.transport.abort()
        self._rest()

    async def _exchange(self, number, respond):
        """Wait for the body of one request, and send the answer."""
        upload = self._uploads[number]
        try:
            async with asyncio.timeout(self._limits.receive_seconds):
                await upload.over.wait()
            body = upload.take()
        except TimeoutError:
            body = upload.take(late=True)
        answer = await respond(body)
        async with asyncio.timeout(self._limits.idle_seconds):
            await self._send(number, answer)
            if not upload.ended:
                # The answer is complete, so the rest of the body is of no use.
                self._h2.reset_stream(number, ErrorCodes.NO_ERROR)
                await self._flush()
        if answer.last:
            self.finish()

    async def _send(self, number, answer):
        self._h2.send_headers(
            number,
            [(":status", str(answer.status)), *answer.headers],
            end_stream=not answer.body,
        )
        at = 0
        while at < len(answer.body):
            room = min(
                self._h2.local_flow_control_window(number),
                self._h2.max_outbound_frame_size,
            )
            if room <= 0:
                self._room.clear()
                await self._flush()
                await self._room.wait()
                continue
            part = answer.body[at : at + room]
            at += len(part)
            self._h2.send_data(number, part, end_stream=at == len(answer.body))
            await self._flush()
        await self._flush()

    async def _flush(self):
        """Send what is ready, together with what other requests have ready now.

        With one write for each request, asyncio would log a warning for each one
        that comes after the caller has hung up.
        """
        if not self._flushing:
            self._flushing = True
            asyncio.get_running_loop().call_soon(self._write)
        await asyncio.sleep(0)
        await self._writer.drain()

    def _write(self):
        self._flushing = False
        self._writer.write(self._h2.data_to_send())
