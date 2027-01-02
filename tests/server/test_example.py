"""The example sets up a whole zone with the real commands and programs."""

import asyncio
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def load_example():
    where = ROOT / "examples" / "one_report.py"
    found = importlib.util.spec_from_file_location("one_report", where)
    module = importlib.util.module_from_spec(found)
    found.loader.exec_module(module)
    return module


class Example(unittest.TestCase):
    def says(self, name, *texts):
        """Run an example. It has to say all of this, in this order."""
        done = subprocess.run(
            [sys.executable, ROOT / "examples" / name],
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
            capture_output=True,
            text=True,
            timeout=600,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stderr, "")
        left = done.stdout
        for text in texts:
            with self.subTest(text=text):
                self.assertRegex(left, text)
            left = left[re.search(text, left).end() :]

    def test_each_program_has_a_port_of_its_own(self):
        """The system can offer one again as long as nobody uses it."""
        module, offered = load_example(), iter([8443, 8445, 8447])
        found = {"oracle": {"port": 8443}, "pep": {"port": 8445}}
        with patch.object(
            module.socket.socket,
            "getsockname",
            lambda free: ("127.0.0.1", next(offered)),
        ):
            self.assertEqual(module.free_port(found), 8447)

    def test_from_an_empty_directory_to_a_checked_record(self):
        self.says(
            "one_report.py",
            r"request-[0-9a-f-]+ was done, by the decision dr-",
            r"the enforcement point refuses: SOVEREIGNTY_CONSTRAINT|"
            r"the Oracle refuses: AUTHZ_SOUL_VETO",
            r"write-report: written",
            r"signatures_checked: [12]\n",
            r"verified: True",
            r"Everything is stopped",
        )

    def test_from_a_breach_to_the_next_report(self):
        self.says(
            "one_repair.py",
            r"request-[0-9a-f-]+ was done, by the decision dr-",
            r"Entered breach-",
            r"the Oracle refuses: POLICY_VIOLATION: A breach of this agent is not",
            r"Entered: seek, by Team",
            r"Entered: acknowledge, by Team",
            r"Entered: harm, by Customer",
            r"Entered: verify, by Example Audit",
            r"closed at \S+: the standing is at most 27\.",
            r"the Oracle refuses: POLICY_VIOLATION: This action needs a readiness test",
            r"The agent itself has to look at it again, until \S+Z: ",
            r'"text": "All programs are running."',
            r"agreed to request-",
            r"request-[0-9a-f-]+ was done, by the decision dr-",
            r"Everything is stopped",
        )

    def test_from_an_attestation_to_the_judge(self):
        refused = r"the enforcement point refuses: TIER_RESTRICTION"
        self.says(
            "one_attestation.py",
            refused,
            r"Entered attestation-\S+: person:dana stands behind agent:",
            r"request-[0-9a-f-]+ was done, by the decision dr-",
            r"Entered: withdraw-for-cause, by person:dana",
            r"the Oracle refuses: POLICY_VIOLATION: A breach of this agent is not",
            r"Entered: finding, by Review Board",
            r"withdrawn, but Review Board found that they had no cause",
            refused,
            r"Everything is stopped",
        )

    def test_from_a_question_to_an_agreement(self):
        self.says(
            "one_agreement.py",
            r"Nothing waits for you",
            r"needs somebody who agrees",
            r"about (request-\S+): supervisor:zone:example:supervisor-1",
            r"request-\S+  until \S+Z  assisted  agent:",
            r"PUT /reports/2026",
            r'"text": "All programs are running."',
            r"supervisor:zone:example:supervisor-1 has not answered",
            r"supervisor:zone:example:supervisor-1 agreed to request-",
            r"request-[0-9a-f-]+ was done, by the decision dr-",
            r"verified: True",
            r"Everything is stopped",
        )

    def test_from_a_lost_disk_to_a_checked_chain(self):
        self.says(
            "one_restore.py",
            r"Created \S+/recorder\.zone\.example\.recorder-1\.\S+ with \d+ bytes\.",
            r"Created \S+/oracle\.zone\.example\.oracle-1\.\S+ with",
            r"Created \S+/pep\.zone\.example\.pep-1\.\S+ with",
            r"After that, the council forbids the action",
            r"AUTHZ_SOUL_VETO",
            r"The disk with all three programs is lost",
            r"This was recorder:zone:example:recorder-1 until \S+Z",
            r"The copy misses (up to )?\d+ records?, by the witness of the former program",
            r"Confirmed\. The program works again",
            r"This was oracle:zone:example:oracle-1 until \S+Z",
            r"  \S+Z  soul_answered  \{",
            r"This was pep:zone:example:pep-1 until \S+Z",
            # What was forbidden after the copy stays so.
            r"AUTHZ_SOUL_VETO",
            r"The council allows it again",
            r"the Oracle refuses: AGENT_HIBERNATING",
            r"Every agent sleeps after a restore",
            r"request-[0-9a-f-]+ was done, by the decision dr-",
            r"verified: True",
            r"Everything is stopped",
        )

    def test_from_a_killed_oracle_to_the_next_report(self):
        self.says(
            "one_standby.py",
            r"oracle-1 is in charge\.",
            r"oracle-2 has everything, and can take over",
            r"request-[0-9a-f-]+ was done, by the decision dr-",
            r"The Oracle in charge is killed",
            r"oracle:zone:example:oracle-2: not in charge",
            r"oracle-2 is in charge\.",
            r"oracle-1 misses changes, and cannot take over",
            r"request-[0-9a-f-]+ was done, by the decision dr-",
            r"oracle-1 has everything, and can take over",
            r"It follows oracle:zone:example:oracle-2, and can take over",
            r"signatures_checked: 2\n",
            r"verified: True",
            r"Everything is stopped",
        )

    def act(self, *results):
        """Act while the commands have these results. Return how often it asked."""
        module = load_example()
        waits, left = [], list(results)

        async def do(example, *words, fails=False):
            if (result := left.pop(0)) != "done":
                raise module.Failed(result)
            return result

        async def sleep(seconds):
            waits.append(seconds)

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(module.Example, "do", do),
            patch.object(module.asyncio, "sleep", sleep),
            patch("builtins.print"),
        ):
            try:
                asyncio.run(module.Example(Path(directory)).act())
            except module.Failed as error:
                return len(results) - len(left), str(error)
        self.assertTrue(all(waits))
        return len(waits) + 1, None

    def test_an_agent_asks_again_if_the_computer_was_too_slow(self):
        """The facts for an action count for a tenth of a second only."""
        slow = "the enforcement point refuses: ORACLE_UNAVAILABLE: no current answer"
        self.assertEqual(self.act("done"), (1, None))
        self.assertEqual(self.act(slow, slow, "done"), (3, None))
        self.assertEqual(self.act(*[slow] * 50), (10, slow))
        other = "the enforcement point refuses: TRUST_INSUFFICIENT"
        self.assertEqual(self.act(other, "done"), (1, other))

    def run_part(self, module):
        """Run it until it fails. Return the error and how each program ended."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        home = Path(directory.name)
        home.chmod(0o700)
        example = module.Example(home)

        async def run():
            try:
                await example.run()
            finally:
                await example.stop()

        with (
            patch.dict(os.environ, {"PYTHONPATH": str(ROOT / "src")}),
            patch("builtins.print"),
            self.assertRaises(module.Failed) as caught,
        ):
            asyncio.run(run())
        return str(caught.exception), [one.returncode for one in example.running]

    def test_a_program_that_died(self):
        """The first error is the one that is said, and the others end cleanly."""
        module = load_example()

        async def work(example):
            example.running[0].kill()
            await example.running[0].wait()
            raise module.Failed("the reason")

        with patch.object(module.Example, "work", work):
            self.assertEqual(self.run_part(module), ("the reason", [-9, 0, 0]))

    def test_what_the_programs_logged_is_shown(self):
        """The directory with it is deleted, and it can hold the real reason."""
        module = load_example()
        for error in (module.Failed, module.CallFailed):

            async def work(example, error=error):
                with (example.home / "pep.log").open("a") as log:
                    log.write("the computer is too slow\n")
                raise error("the agent was refused")

            with (
                self.subTest(error=error),
                patch.dict(os.environ, {"PYTHONPATH": str(ROOT / "src")}),
                patch("builtins.print"),
                patch.object(module.Example, "work", work),
                self.assertRaisesRegex(
                    module.Failed, "^the agent was refused\n"
                ) as seen,
            ):
                asyncio.run(module.main())
            text = r"(?s)\n== oracle\n.*\n== pep\n.*\nthe computer is too slow\n"
            self.assertRegex(str(seen.exception), text)

    def test_a_sensor_that_the_oracle_does_not_know(self):
        """Without this, the next step would fail and say something else."""
        module = load_example()
        with patch.object(module, "CALM", {"unknown": 1}):
            error, ends = self.run_part(module)
        self.assertIn("unknown", error)
        self.assertEqual(ends, [0, 0, 0])


if __name__ == "__main__":
    unittest.main()
