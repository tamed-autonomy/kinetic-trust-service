"""``ktp-sensor``: report what a sensor has measured, once or again and again.

An old number never becomes a new one. What a file says is as old as the file, and what a
command says is as old as its start, unless they name the time themselves.
"""

import argparse
import asyncio
import os
import re
import signal
import sys
import time
from asyncio.subprocess import DEVNULL, PIPE
from collections import deque
from contextlib import suppress
from functools import cache
from pathlib import Path

from kinetic_trust_library.v3.sensor_config import effective_stale_threshold

from .common.asking import ask_as, asking_options, join_zone
from .common.command import (
    MISTAKES,
    Mistake,
    ask_passphrase,
    passphrase_option,
    printable,
    reason,
    run_command,
)
from .common.client import CallFailed, Refused
from .common.documents import read_object
from .common.files import read_dated
from .common.forms import check_object
from .common.records import read_time, write_time
from .sense import Sensor

__all__ = ["main"]

# So many bytes a source can say. One reading needs a few.
_LONGEST = 2**16
_NUMBER = re.compile(r"-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?")
# So many seconds to wait after the Oracle was not reached or has refused something, and at
# most so many if it asks for more.
_PAUSE, _LONGEST_PAUSE = 1, 60
# So many seconds a command has to be over once it was killed.
_KILLED = 5
# So many troubles it remembers, to say each of them once.
_REMEMBERED = 20
_steady = time.monotonic


class _Old(ValueError):
    """What the source says is too old. ``about`` is the trouble without the time ``at``,
    which is another one each time."""

    def __init__(self, about, at):
        super().__init__(f"{about} {write_time(at)}")
        self.about = about


def _now():
    return time.time_ns() // 10**6


def _patience(feed):
    """Return after how many seconds without a reading the Oracle calls a feed silent."""
    interval = {"refresh_interval_ms": feed.interval_ms}
    return effective_stale_threshold(interval) / 1000


def _understand(text, about):
    """Return what a text says about a signal, or raise ValueError."""
    value = text
    if about.labels is None and _NUMBER.fullmatch(text):
        value = int(text) if text.lstrip("-").isdecimal() else float(text)
    about.reading(value)
    return value


def _read(raw, about, source, at):
    """Return the reading in the output of ``source``, and its time.

    That is a number or a word. In a JSON object it can have a time of its own.
    """
    if len(raw) > _LONGEST:
        raise ValueError(f"{source}: too large for a reading")
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise ValueError(f"{source}: this is no text") from None
    if not text:
        raise ValueError(f"{source}: it says nothing")
    try:
        if not text.startswith("{"):
            return _understand(text, about), at
        found = read_object(raw)
        check_object(found, "a reading with a time", "value", "timestamp")
        about.reading(found["value"])
        if type(found["timestamp"]) is not str:
            raise ValueError("timestamp: needs a text")
        try:
            return found["value"], read_time(found["timestamp"])
        except ValueError as error:
            raise ValueError(f"timestamp: {error}") from None
    except (ValueError, *MISTAKES) as error:
        raise ValueError(f"{source}: {error}") from None


async def _run(command, seconds):
    """Return what a command prints. After so many seconds it ends, with everything that
    it has started."""
    name, raw, is_over = command[0], b"", False
    process = await asyncio.create_subprocess_exec(
        *command, stdin=DEVNULL, stdout=PIPE, start_new_session=True
    )
    try:
        async with asyncio.timeout(seconds):
            while len(raw) <= _LONGEST and (
                part := await process.stdout.read(_LONGEST)
            ):
                raw += part
            if len(raw) <= _LONGEST:
                code = await process.wait()
                is_over = True
    except TimeoutError:
        unit = "second" if seconds == 1 else "seconds"
        raise ValueError(f"{name}: no end after {seconds:g} {unit}") from None
    finally:
        if not is_over:
            # Its group can be empty by now. A Mac says then that this is not permitted.
            with suppress(ProcessLookupError, PermissionError):
                os.killpg(process.pid, signal.SIGKILL)
            with suppress(TimeoutError):
                async with asyncio.timeout(_KILLED):
                    await process.wait()
    if is_over and code:
        raise ValueError(f"{name}: it ended with {code}")
    return raw


async def _measure(options, feed, about):
    """Return what the source says now, and when that was so."""
    if options.value is not None:
        return _understand(options.value, about), _now()
    if options.file is not None:
        raw, at = read_dated(options.file, limit=_LONGEST)
        return _read(raw, about, options.file, at // 10**6)
    at = _now()
    raw = await _run(options.command, _patience(feed))
    return _read(raw, about, options.command[0], at)


def _once(options):
    async def report(sensor):
        value, at = await _measure(options, *sensor.find(options.feed))
        await sensor.report(options.feed, value, observed_at=at)
        return value, at

    try:
        value, at = ask_as(options, Sensor, report)
    except KeyboardInterrupt:
        raise Mistake("stopped before the answer came") from None
    print(f"Reported {value} for {options.feed}, as of {write_time(at)}.")


def joining(options):
    """Return a function that makes the sensor from the files as they are now. It asks for
    a passphrase only once."""
    ask = cache(lambda: ask_passphrase(options, "Your passphrase"))

    def join():
        declaration, identity = join_zone(options.directory, options.identity, ask)
        return Sensor(identity, declaration)

    return join


def _say(text):
    print(f"{write_time(_now())}  {printable(text)}", file=sys.stderr, flush=True)


async def watch(options, join, sensor):
    """Report again and again, as often as the rules declare, until this is cancelled.

    Each trouble is said once, and also that it is over. After each one, all files of the
    zone and of the sensor are read again. They can be newer, and know what the Oracle or
    the source means.
    """
    feed, _ = sensor.find(options.feed)
    said, last = deque(maxlen=_REMEMBERED), None
    try:
        while True:
            began, pause = _steady(), feed.interval_ms / 1000
            try:
                if sensor is None:
                    sensor = join()
                last = await _pass_on(options, sensor, last)
            except (CallFailed, Refused, OSError, ValueError, *MISTAKES) as error:
                text = reason(error)
                if (about := getattr(error, "about", text)) not in said:
                    said.append(about)
                    _say(text)
                if isinstance(error, (CallFailed, Refused)):
                    # A fast feed must not be silent for one lost call.
                    wait = min(getattr(error, "wait", None) or 0, _LONGEST_PAUSE)
                    pause = max(pause, min(_PAUSE, _patience(feed) / 2), wait)
                if sensor is not None:
                    await sensor.close()
                    sensor = None
            else:
                if said:
                    said.clear()
                    _say(f"{options.feed} is reported again")
            if sensor is not None:
                with suppress(ValueError):
                    feed, _ = sensor.find(options.feed)
            await asyncio.sleep(max(0, began + pause - _steady()))
    finally:
        if sensor is not None:
            await sensor.close()


async def _pass_on(options, sensor, last):
    """Report what the source says, and return it with its time. ``last`` is what this
    returned before. Raise ValueError if the source says nothing new any more."""
    feed, about = sensor.find(options.feed)
    value, at = await _measure(options, feed, about)
    source = options.file or options.command[0]
    if last is not None and last != (value, at) and at <= last[1]:
        # The Oracle would keep the one before. Some disks know only the second when a
        # file was written.
        raise _Old(f"{source}: this is not newer than the one of", last[1])
    if _now() - at > _patience(feed) * 1000:
        raise _Old(f"{source}: it says nothing new since", at)
    try:
        await sensor.report(feed.name, value, observed_at=at)
    except Refused as error:
        # The Oracle has this one already. After a start of its own it has not.
        if error.code != "CONFLICT":
            raise
    return value, at


async def _until_stopped(running):
    task = asyncio.ensure_future(running)
    for number in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(number, task.cancel)
    with suppress(asyncio.CancelledError):
        await task


def _again(options):
    join = joining(options)
    sensor = join()
    try:
        sensor.find(options.feed)
    except ValueError as error:
        raise Mistake(str(error)) from None
    asyncio.run(_until_stopped(watch(options, join, sensor)))


def _report(options):
    (_again if options.every else _once)(options)


def _parser():
    parser = argparse.ArgumentParser(
        prog="ktp-sensor", description="Report as a sensor of a KTP zone."
    )
    commands = parser.add_subparsers(title="commands", required=True, metavar="COMMAND")
    text = "Report a reading, or one after the other"
    found = commands.add_parser(
        "report", help=text, description=text, parents=[passphrase_option()]
    )
    found.set_defaults(run=_report)
    asking_options(found)
    found.add_argument("feed", help="the feed, as the rules name it")
    source = found.add_mutually_exclusive_group(required=True)
    source.add_argument("--value", help="a number, or a word that the rules declare")
    source.add_argument(
        "--file",
        type=Path,
        help="a file with that. It counts from when it was written",
    )
    source.add_argument(
        "--run",
        dest="command",
        nargs=argparse.REMAINDER,
        help="a command that prints that. Everything after this belongs to it",
    )
    found.add_argument(
        "--every",
        action="store_true",
        help="go on, as often as the rules declare for this feed",
    )
    return parser


def main(arguments=None):
    return run_command(_parser(), arguments, check=_check)


def _check(parser, options):
    if options.every and options.value is not None:
        parser.error("--every needs --file or --run, because a value never changes")
    if options.command == []:
        parser.error("--run needs a command")
