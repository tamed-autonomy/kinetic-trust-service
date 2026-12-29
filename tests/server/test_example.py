"""The example sets up a whole zone with the real commands and programs."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class Example(unittest.TestCase):
    def test_from_an_empty_directory_to_a_checked_record(self):
        done = subprocess.run(
            [sys.executable, ROOT / "examples" / "one_report.py"],
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
            capture_output=True,
            text=True,
            timeout=300,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stderr, "")
        for text in (
            r"request-[0-9a-f-]+ was done, by the decision dr-",
            r"the enforcement point refuses: SOVEREIGNTY_CONSTRAINT|"
            r"the Oracle refuses: AUTHZ_SOUL_VETO",
            r"write-report: written",
            r"signatures_checked: [12]\n",
            r"verified: True",
            r"Everything is stopped",
        ):
            with self.subTest(text=text):
                self.assertRegex(done.stdout, text)


if __name__ == "__main__":
    unittest.main()
