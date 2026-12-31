"""A sensor that reports numbers, from Python and from the command line."""

import asyncio
import copy
import json
import os
import re
import signal
import sys
import time
import unittest
from asyncio.subprocess import PIPE
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from kinetic_trust_service.server import sense_command
from kinetic_trust_service.server.common.client import CallFailed, Refused, Reply
from kinetic_trust_service.server.common.declaration import (
    load_declaration,
    read_operator_key,
)
from kinetic_trust_service.server.common.files import FileRefused, write_private
from kinetic_trust_service.server.common.records import read_time, write_time
from kinetic_trust_service.server.common.sealed import seal
from kinetic_trust_service.server.sense import Sensor

from .test_admin import Commands
from .test_oracle import OracleCase
from .zone import PASSPHRASE, SECRET, with_backup

ANOMALY = "world.security.anomaly_score"
FIRST = "1970-01-01T00:00:01.000Z"


def milliseconds():
    return int(time.time() * 1000)


class SensorCase(OracleCase):
    def setUp(self):
        super().setUp()
        self.identity = self.zone.issue("sensor", "monitor")

    async def end(self):
        """Stop the Oracle."""
        stop, task = self.stopping
        stop.set()
        await task
        self.oracle.program.close()

    def sensor(self, identity=None):
        directory = self.zone.directory
        declaration = load_declaration(
            (directory / "declaration.json").read_bytes(),
            read_operator_key(directory)[0],
        )
        found = Sensor(identity or self.identity, declaration)
        self.addAsyncCleanup(found.close)
        return found

    def newest(self, feed="anomaly"):
        """Return the newest reading that the Oracle has, or None."""
        found = self.oracle.knowledge.readings.newest().get(feed)
        return found and next(iter(found.values()))


class Reporting(SensorCase):
    async def test_a_number(self):
        await self.begin()
        sensor = self.sensor()
        before = milliseconds()
        await sensor.report("anomaly", 12)
        found = self.newest()
        self.assertEqual(found["raw"], 12)
        self.assertTrue(before <= found["observed_at_ms"] <= milliseconds())
        # The caller can know better when it was so.
        at = found["observed_at_ms"] + 1
        while milliseconds() < at:
            await asyncio.sleep(0.001)
        await sensor.report("anomaly", 13, observed_at=at)
        self.assertEqual(self.newest()["observed_at_ms"], at)

    async def test_a_word(self):
        await self.begin()
        await self.sensor().report("controller", "reachable")
        self.assertEqual(self.newest("controller")["normalized"], 0)

    async def test_what_the_rules_do_not_know(self):
        """That is clear before anything is sent."""
        await self.begin()
        sensor = self.sensor()
        with patch.object(sensor._oracle, "ask", self.fail):
            for feed, value, text in (
                ("nothing", 5, "no feed nothing"),
                (ANOMALY, 5, "no feed"),
                ("anomaly", "5", "a number"),
                ("anomaly", True, "a number"),
                ("controller", "perhaps", "one of"),
            ):
                with self.subTest(feed=feed, value=value):
                    with self.assertRaisesRegex(ValueError, text):
                        await sensor.report(feed, value)
            other = self.sensor(self.zone.issue("sensor", "other"))
            with self.assertRaisesRegex(ValueError, "no feed anomaly for sensor:"):
                await other.report("anomaly", 5)

    async def test_only_a_sensor_can_be_one(self):
        await self.begin()
        with self.assertRaisesRegex(ValueError, "is no sensor"):
            self.sensor(self.zone.issue("operator", "somebody"))

    async def test_the_oracle_refuses(self):
        await self.begin()
        sensor, at = self.sensor(), milliseconds()
        await sensor.report("anomaly", 5, observed_at=at)
        with self.assertRaisesRegex(Refused, "newer reading"):
            await sensor.report("anomaly", 5, observed_at=at)

    async def test_nobody_answers(self):
        await self.begin()
        sensor = self.sensor()
        await self.end()
        with self.assertRaises(CallFailed):
            await sensor.report("anomaly", 5)


class CommandCase(Commands, SensorCase):
    main = staticmethod(sense_command.main)

    def setUp(self):
        super().setUp()
        self.desk = self.identity.certificate.parent
        write_private(self.desk / "secret", SECRET)
        self.number = self.desk / "number"

    def words(self, *more, feed="anomaly"):
        return ("report", self.zone.directory, "--as", self.desk, feed, *more)

    async def reports(self, *more, **others):
        return await asyncio.to_thread(self.do, *self.words(*more, **others))

    async def fails(self, text, *more, **others):
        words = self.words(*more, **others)
        return await asyncio.to_thread(self.refused, text, *words)

    @staticmethod
    def runs(process):
        try:
            os.kill(process, 0)
        except ProcessLookupError:
            return False
        return True

    def write(self, text, *, late=0):
        """Write the file that the sensor reads, as if some time ago."""
        self.number.write_text(text)
        at = time.time() - late
        os.utime(self.number, (at, at))
        return int(self.number.stat().st_mtime_ns // 1_000_000)


class Once(CommandCase):
    async def test_a_value(self):
        await self.begin()
        printed = await self.reports("--value", "12.5")
        self.assertRegex(printed, r"\AReported 12\.5 for anomaly, as of \S+Z\.\n\Z")
        self.assertEqual(self.newest()["raw"], 12.5)
        printed = await self.reports("--value", "13")
        self.assertRegex(printed, "Reported 13 for")
        await self.reports("--value", "reachable", feed="controller")
        self.assertIsNotNone(self.newest("controller"))

    async def test_a_file_counts_from_when_it_was_written(self):
        await self.begin()
        at = self.write("7\n", late=2)
        await self.reports("--file", self.number)
        found = self.newest()
        self.assertEqual((found["raw"], found["observed_at_ms"]), (7, at))
        # The same number again is no news.
        await self.fails("There is a newer reading", "--file", self.number)

    async def test_a_file_that_says_when_it_looked(self):
        await self.begin()
        at = write_time(milliseconds() - 3000)
        self.write(json.dumps({"value": 7, "timestamp": at}))
        await self.reports("--file", self.number)
        found = self.newest()
        self.assertEqual((found["raw"], found["observed_at_ms"]), (7, read_time(at)))

    async def test_a_command_counts_from_when_it_began(self):
        await self.begin()
        code = "import time; time.sleep(0.3); print(7)"
        before = milliseconds()
        await self.reports("--run", sys.executable, "-c", code)
        found = self.newest()
        self.assertEqual(found["raw"], 7)
        self.assertTrue(before <= found["observed_at_ms"] <= milliseconds() - 300)

    async def test_what_is_no_reading(self):
        await self.begin()
        for text, says in (
            ("", "says nothing"),
            ("\n", "says nothing"),
            ("5 6", "a number"),
            ("NaN", "a number"),
            ("Infinity", "a number"),
            ("[5]", "a number"),
            ("null", "a number"),
            ('{"value": 5}', "timestamp"),
            ('{"value": 5, "timestamp": 5}', "timestamp"),
            ('{"value": 5, "timestamp": "today"}', "timestamp"),
            ('{"value": 5, "timestamp": "2027-01-15T08:00:00Z", "x": 1}', "x"),
            ('{"value": "x", "timestamp": "2027-01-15T08:00:00Z"}', "a number"),
            ("5" * 70_000, "too large"),
        ):
            self.write(text)
            with self.subTest(text=text[:40]):
                printed = await self.fails(says, "--file", self.number)
                # Everything about a source begins with its name.
                self.assertIn(f"ktp-sensor: {self.number}: ", printed)
        await self.fails("nowhere", "--file", self.desk / "nowhere")
        self.assertIsNone(self.newest())

    async def test_the_longest_reading(self):
        await self.begin()
        text = "7".ljust(sense_command._LONGEST)
        self.write(text)
        await self.reports("--file", self.number)
        code = f"import sys; sys.stdout.write({'8'!r}.ljust({len(text)}))"
        await self.reports("--run", sys.executable, "-c", code)
        self.assertEqual(self.newest()["raw"], 8)
        # How it ended counts here as well.
        code += "; sys.exit(3)"
        await self.fails("ended with 3", "--run", sys.executable, "-c", code)

    async def test_a_word_that_looks_like_a_number(self):
        def reading(value):
            if value not in ("0", "1"):
                raise ValueError(value)

        about = SimpleNamespace(labels={"0": 0, "1": 100}, reading=reading)
        self.assertEqual(sense_command._understand("1", about), "1")
        with self.assertRaises(ValueError):
            sense_command._understand("2", about)

    async def test_a_command_that_has_ended_gets_no_signal(self):
        """Another program can have its number by now."""
        with patch.object(sense_command.os, "killpg", self.fail):
            self.assertEqual(await sense_command._run(["echo", "5"], 10), b"5\n")

    async def test_a_command_that_fails(self):
        await self.begin()
        python = (sys.executable, "-c")
        for code, says in (
            ("import sys; print(5); sys.exit(3)", "ended with 3"),
            ("import os, signal; print(5); os.kill(os.getpid(), 9)", "ended with -9"),
            ("pass", "says nothing"),
            ("print('5' * 70_000)", "too large"),
            (r"import sys; sys.stdout.buffer.write(b'\xff')", "no text"),
            # It never ends, but nobody has to wait for that.
            ("while True: print('5' * 1000)", "too large"),
        ):
            with self.subTest(code=code):
                await self.fails(says, "--run", *python, code)
        await self.fails("No such file", "--run", self.desk / "nowhere")
        self.assertIsNone(self.newest())

    async def test_a_command_that_never_ends(self):
        """What it has started ends as well."""
        await self.begin()
        code = (
            "import subprocess, sys, time;"
            "found = subprocess.Popen([sys.executable, '-c', 'import time;"
            " time.sleep(60)']);"
            f"open({str(self.number)!r}, 'w').write(str(found.pid));"
            "time.sleep(60)"
        )
        with patch.object(sense_command, "_patience", lambda feed: 1):
            await self.fails(
                "no end after 1 second\n", "--run", sys.executable, "-c", code
            )
        with self.assertRaisesRegex(ValueError, r"^sleep: no end after 0\.1 seconds$"):
            await sense_command._run(["sleep", "60"], 0.1)
        child = int(self.number.read_text())
        async with asyncio.timeout(10):
            while self.runs(child):
                await asyncio.sleep(0.02)

    async def test_options_that_do_not_fit(self):
        for more in (
            (),
            ("--value", 5, "--file", self.number),
            ("--every", "--value", 5),
            ("--run",),
        ):
            with self.subTest(more=more):
                words = self.words(*more)
                code, printed = await asyncio.to_thread(self.run_command, *words)
                self.assertEqual(code, 2, printed)


class Stopping(CommandCase):
    """A signal ends the command, also while it asks for nothing or waits."""

    async def start_command(self, *more):
        words = [str(word) for word in self.words("--every", *more)]
        code = (
            f"import sys; from {sense_command.__name__} import main; sys.exit(main())"
        )
        process = await asyncio.create_subprocess_exec(
            *(sys.executable, "-c", code, *words), stderr=PIPE
        )

        async def end():
            if process.returncode is None:
                process.kill()
            await process.communicate()

        self.addAsyncCleanup(end)
        return process

    async def test_what_the_source_runs_ends_too(self):
        code = (
            f"import os, time; path = {str(self.number)!r};"
            "open(path + '.new', 'w').write(str(os.getpid()));"
            "os.rename(path + '.new', path); time.sleep(60)"
        )
        for number in (signal.SIGTERM, signal.SIGINT):
            process = await self.start_command("--run", sys.executable, "-c", code)
            await self.until(self.number.exists)
            child = int(self.number.read_text())
            self.number.unlink()
            process.send_signal(number)
            _, said = await process.communicate()
            with self.subTest(number=number):
                self.assertEqual((process.returncode, said), (0, b""))
                await self.until(lambda child=child: not self.runs(child))

    async def test_it_says_when(self):
        process = await self.start_command("--file", self.number)
        line = (await process.stderr.readline()).decode()
        path = re.escape(str(self.number))
        self.assertRegex(
            line, rf"\A\d{{4}}-\S+Z  {path}: No such file or directory\n\Z"
        )

    async def test_a_feed_that_nobody_knows(self):
        await self.fails("no feed nothing", "--every", "--file", "x", feed="nothing")


class Troubles(unittest.IsolatedAsyncioTestCase):
    """What it does about each of them, without waiting."""

    def setUp(self):
        self.said, self.pauses, self.made = [], [], 0
        self.enterContext(patch.object(sense_command, "_say", self.said.append))
        self.options = SimpleNamespace(feed="anomaly", file=None, command=["tool"])
        self.feed = SimpleNamespace(name="anomaly", interval_ms=5000)

    def join(self):
        self.made += 1
        sensor = Mock(find=Mock(return_value=(self.feed, None)))
        sensor.close = AsyncMock()
        return sensor

    async def watch(self, *troubles):
        """Let each round go wrong in one way, or well for None."""
        await self.watch_with(self.join, *troubles, rounds=len(troubles))

    async def watch_with(self, join, *troubles, rounds):
        """The same, with another way to begin again."""
        self.pauses.clear()

        async def sleep(seconds):
            self.pauses.append(round(seconds))
            if len(self.pauses) == rounds:
                raise asyncio.CancelledError

        passing = AsyncMock(side_effect=troubles)
        with (
            patch.object(sense_command, "_pass_on", passing),
            patch.object(sense_command.asyncio, "sleep", sleep),
            self.assertRaises(asyncio.CancelledError),
        ):
            await sense_command.watch(self.options, join, self.join())

    @staticmethod
    def refusal(code="RATE_LIMITED", **headers):
        raw = json.dumps({"error": {"code": code, "message": "x"}}).encode()
        return Refused("the Oracle", Reply(429, headers, raw))

    async def test_the_same_trouble_twice(self):
        """It is said again only if it was over in between."""
        lost = ValueError("nothing new")
        await self.watch(lost, lost, None, lost, lost)
        self.assertEqual(
            self.said, ["nothing new", "anomaly is reported again", "nothing new"]
        )

    async def test_the_files_are_read_again_after_each_trouble(self):
        """The rules can know the feed or the word by now."""
        await self.watch(None, None)
        self.assertEqual(self.made, 1)
        for trouble in (CallFailed("away"), ValueError("no feed anomaly")):
            self.made = 0
            await self.watch(trouble, None, None)
            with self.subTest(trouble=trouble):
                self.assertEqual(self.made, 2)

    async def test_each_sensor_ends(self):
        """Also the last one, and none that could not begin."""
        broken = FileRefused("declaration.json: too large")
        first = self.join()
        joining = Mock(side_effect=[broken, broken, second := self.join()])
        with patch.object(self, "join", Mock(side_effect=[first])):
            passing = [ValueError("no number"), None, None]
            await self.watch_with(joining, *passing, rounds=5)
        for sensor in (first, second):
            sensor.close.assert_awaited_once()
        self.assertEqual(
            self.said, ["no number", str(broken), "anomaly is reported again"]
        )
        # Nobody has to stay away for a trouble of its own.
        self.assertEqual(self.pauses, [5] * 5)

    async def test_a_fast_feed(self):
        """After a lost call it waits longer, but the source can be right again soon."""
        self.feed.interval_ms = 300
        await self.watch(ValueError("no number"), CallFailed("away"), None)
        self.assertEqual(self.pauses, [0, 1, 0])

    async def test_a_new_declaration_with_another_pace(self):
        slower = SimpleNamespace(name="anomaly", interval_ms=9000)
        other = self.join()
        other.find.return_value = slower, None
        first = self.join()
        with patch.object(self, "join", Mock(side_effect=[first])):
            passing = [ValueError("no number"), None, None]
            await self.watch_with(Mock(side_effect=[other]), *passing, rounds=3)
        self.assertEqual(self.pauses, [5, 5, 9])

    async def test_a_reading_at_the_last_moment(self):
        """The Oracle calls a feed silent after that, and not before."""
        limit = int(sense_command._patience(self.feed) * 1000)
        for late, is_old in ((limit, False), (limit + 1, True)):
            sensor = self.join()
            sensor.report = AsyncMock()
            measured = AsyncMock(return_value=(5, 1000))
            with (
                self.subTest(late=late),
                patch.object(sense_command, "_measure", measured),
                patch.object(sense_command, "_now", lambda late=late: 1000 + late),
            ):
                if is_old:
                    with self.assertRaisesRegex(ValueError, "nothing new since"):
                        await sense_command._pass_on(self.options, sensor, None)
                else:
                    await sense_command._pass_on(self.options, sensor, None)
                self.assertEqual(sensor.report.await_count, not is_old)

    async def test_a_source_that_is_always_late(self):
        """The time is another one each time, but the trouble is the same."""
        sensor, times = self.join(), iter(range(1000, 9000, 1000))
        measured = AsyncMock(side_effect=lambda *_: (5, next(times)))
        with patch.object(sense_command, "_measure", measured):
            found = []
            for _ in range(3):
                with self.assertRaises(ValueError) as raised:
                    await sense_command._pass_on(self.options, sensor, None)
                found.append(raised.exception)
        self.assertEqual(len({str(each) for each in found}), 3)
        await self.watch(*found)
        self.assertEqual(self.said, ["tool: it says nothing new since " + FIRST])

    async def test_a_source_with_a_new_trouble_each_time(self):
        """It cannot fill the memory."""
        with patch.object(sense_command, "_REMEMBERED", 2):
            await self.watch(*(ValueError(each) for each in "abcba"))
        self.assertEqual(self.said, ["a", "b", "c", "a"])

    async def test_the_oracle_says_how_long_to_stay_away(self):
        await self.watch(self.refusal(**{"retry-after": "30"}), None)
        self.assertEqual(self.pauses, [30, 5])

    async def test_a_refusal_that_is_no_repetition(self):
        """Only for a reading that the Oracle has already, everything is all right."""
        sensor = self.join()
        measured = AsyncMock(return_value=(5, milliseconds()))
        with patch.object(sense_command, "_measure", measured):
            sensor.report = AsyncMock(side_effect=self.refusal("CONFLICT"))
            await sense_command._pass_on(self.options, sensor, None)
            sensor.report = AsyncMock(side_effect=self.refusal("BAD_REQUEST"))
            with self.assertRaises(Refused):
                await sense_command._pass_on(self.options, sensor, None)

    async def test_a_command_that_says_nothing_new(self):
        at = milliseconds() - 1000
        measured = AsyncMock(return_value=(5, at))
        with patch.object(sense_command, "_measure", measured):
            with self.assertRaisesRegex(ValueError, "^tool: .* not newer than "):
                await sense_command._pass_on(self.options, self.join(), (6, at))


class Watching(CommandCase):
    """It goes on until somebody stops it."""

    def setUp(self):
        super().setUp()
        # A slow computer must not make a feed silent.
        rules = with_backup(ANOMALY)
        for feed in rules["sensors"][ANOMALY]["feeds"]:
            feed["interval_ms"] = 300
        self.body = self.zone.declare(rules=rules)
        sealed = seal(SECRET, PASSPHRASE, purpose="program-secret")
        write_private(self.desk / "secret", sealed, replace=True)

    async def begin(self):
        await super().begin()
        self.said = []
        self.passphrases = 0

        def ask(prompt):
            self.passphrases += 1
            return PASSPHRASE

        options = sense_command._parser().parse_args(
            [str(each) for each in self.words("--file", self.number, "--every")]
        )
        for change in (
            patch("getpass.getpass", ask),
            patch.object(sense_command, "_say", self.said.append),
        ):
            change.start()
            self.addCleanup(change.stop)
        join = sense_command.joining(options)
        self.running = asyncio.create_task(sense_command.watch(options, join, join()))
        self.addAsyncCleanup(self.stop)

    def write(self, value, *, at=None):
        """Some disks know only the second of a file, so the file says it itself."""
        at = milliseconds() if at is None else at
        text = json.dumps({"value": value, "timestamp": write_time(at)})
        new = self.number.with_suffix(".new")
        new.write_text(text)
        new.rename(self.number)
        self.last = at
        return at

    async def stop(self):
        self.running.cancel()
        await asyncio.gather(self.running, return_exceptions=True)

    def has(self, value):
        return self.newest() is not None and self.newest()["raw"] == value

    async def arrives(self, value):
        """Write it again and again, like a sensor. A slow computer looks late."""
        async with asyncio.timeout(20):
            while not self.has(value):
                self.write(value)
                await asyncio.sleep(0.1)

    async def test_each_new_number(self):
        self.write(5)
        await self.begin()
        for value in (5, 6, 7):
            await self.arrives(value)
        self.assertEqual(self.said, [])

    async def test_two_numbers_of_the_same_time(self):
        """On some disks a file has only the second when it was written."""
        self.write(5)
        await self.begin()
        await self.arrives(5)
        await self.until(lambda: self.newest()["observed_at_ms"] == self.last)
        at = self.last
        self.write(90, at=at)
        await self.until(lambda: self.said)
        self.assertIn(f"not newer than the one of {write_time(at)}", self.said[0])
        self.write(90, at=at - 1)
        await asyncio.sleep(0.7)
        self.assertFalse(self.has(90))
        await self.arrives(90)

    async def test_an_old_number_never_becomes_a_new_one(self):
        self.write(5)
        await self.begin()
        await self.arrives(5)
        at = self.write(5)
        await self.until(lambda: self.said)
        self.assertLessEqual(self.newest()["observed_at_ms"], at)
        # It says so once, and once that it is over.
        await asyncio.sleep(0.7)
        self.assertEqual(
            self.said, [f"{self.number}: it says nothing new since {write_time(at)}"]
        )
        await self.arrives(6)
        await self.until(lambda: len(self.said) == 2)
        self.assertEqual(self.said[1], "anomaly is reported again")

    async def test_the_file_is_away_for_a_while(self):
        await self.begin()
        await self.until(lambda: self.said)
        self.assertRegex(self.said[0], "number: No such file")
        await self.arrives(5)

    async def test_a_feed_that_is_away_for_one_declaration(self):
        self.write(5)
        await self.begin()
        await self.arrives(5)
        good = self.body["rules"]
        other = copy.deepcopy(good)
        other["sensors"][ANOMALY]["feeds"][0]["feed"] = "renamed"
        await self.start_again(2, other)
        await self.until(lambda: any("no feed anomaly" in each for each in self.said))
        await self.start_again(3, good)
        await self.arrives(6)

    async def start_again(self, version, rules):
        self.zone.declare(version=version, rules={**rules, "version": version})
        await self.end()
        await OracleCase.begin(self)

    async def test_the_oracle_starts_again_with_another_declaration(self):
        """Nobody has to type the passphrase again for that."""
        self.write(5)
        await self.begin()
        await self.arrives(5)
        self.zone.declare(version=2, rules=self.body["rules"])
        await self.end()
        await OracleCase.begin(self)
        await self.arrives(6)
        self.assertEqual(self.passphrases, 1)
        self.assertRegex(self.said[0], "^oracle:zone:test:oracle-1: ")


if __name__ == "__main__":
    unittest.main()
