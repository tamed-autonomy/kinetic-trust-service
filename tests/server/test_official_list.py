"""Every official case is in the document, with the test that runs it or a reason."""

import re
import unittest
from pathlib import Path

from . import test_official_cases, test_official_repairs, test_official_roots
from .official import SUITES

MODULES = test_official_cases, test_official_repairs, test_official_roots
GUIDE = Path(__file__).parents[2] / "docs" / "official-cases.md"


def run_by(module):
    """Return the file and the name of each case that a module of tests runs."""
    return {
        (suite, case)
        for group in vars(module).values()
        if isinstance(group, type) and issubclass(group, unittest.TestCase)
        for name, test in vars(group).items()
        if name.startswith("test_")
        for suite, case, _ in getattr(test, "official", ())
    }


class Listed(unittest.TestCase):
    """The document and the tests name the same cases."""

    def test_every_case_is_run_or_has_a_reason(self):
        found = set().union(*map(run_by, MODULES))
        text = GUIDE.read_text(encoding="utf-8")
        total = sum(len(suite.cases) for suite in SUITES.values())
        said = re.search(r"Of their (\d+) cases, (\d+) are run", text)
        self.assertEqual((int(said[1]), int(said[2])), (total, len(found)))
        parts = re.split(r"^## `(.*)`$", text, flags=re.M)[1:]
        self.assertEqual(parts[::2], [*SUITES])
        for suite, part in zip(parts[::2], parts[1::2]):
            _, done, others = re.split(r"^### (?:Run|Not run)$", part, flags=re.M)
            listed = [
                [
                    name
                    for item in re.split(r"^- ", section, flags=re.M)[1:]
                    for name in re.findall(r"`(\S+)`", item.partition(":\n")[0])
                ]
                for section in (done, others)
            ]
            run = {case for name, case in found if name == suite}
            with self.subTest(suite=suite):
                self.assertCountEqual(listed[0], run)
                self.assertCountEqual(listed[0] + listed[1], SUITES[suite].cases)


if __name__ == "__main__":
    unittest.main()
