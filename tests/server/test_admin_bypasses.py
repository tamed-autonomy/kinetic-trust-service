"""The commands of the operator about what went around the enforcement point."""

import unittest
from unittest.mock import patch

from kinetic_trust_service.server.enforcement import commands

from .test_admin import Commands
from .zone import AGENT

REPORT = {
    "row": "7",
    "agent_id": "a\x1b[31m",
    "request_id": "request-7\x1b",
    "operation": "urn:x",
    "resource": "urn:y",
    "written_at": "1800000000",
    "digest": "sha256:" + "a" * 64,
}


def case(number, kind, **changes):
    return {
        "number": number,
        "kind": kind,
        "decision_id": f"decision-{number}",
        "found_at": "2027-01-15T08:00:00.000Z",
        "agent_id": AGENT,
        "decided_at": "2027-01-15T07:00:00.000Z",
        "report": REPORT,
        "waits_for": "operator",
        **changes,
    }


class Bypasses(Commands, unittest.TestCase):
    def setUp(self):
        self.asked = []
        self.answer = {}
        asking = patch.object(commands, "ask_program", self.ask)
        asking.start()
        self.addCleanup(asking.stop)

    def ask(self, options, method, path, body=None):
        self.asked.append((options.program, method, path, body))
        return self.answer

    def run_it(self, command, *words):
        return self.do("bypass", command, "zone", "--as", "robin", *words)

    def test_the_list(self):
        self.answer = {"bypasses": []}
        self.assertIn("nothing", self.run_it("list"))
        self.answer = {
            "bypasses": [
                case(1, "refused", waits_for="oracle"),
                case(2, "undecided", agent_id=None, decided_at=None),
                case(3, "changed"),
                case(4, "deleted", report=None),
                case(5, "refused", decision_id="\x1b[2J"),
            ]
        }
        printed = self.run_it("list")
        for text in (
            f"1  2027-01-15T08:00:00.000Z  {AGENT} did this after decision-1 had",
            "2  2027-01-15T08:00:00.000Z  nobody has decided about this report",
            "3  2027-01-15T08:00:00.000Z  this report is not what decision-3 permitted",
            "4  2027-01-15T08:00:00.000Z  the report that decision-4 permitted is gone",
            "row 7 of the reports, request request-7",
            r"It names a\u001b[31m",
            r"did this after \u001b[2J had refused it",
        ):
            self.assertIn(text, printed)
        self.assertNotIn("\x1b", printed)
        self.assertIn("Until these are closed, no action is permitted.", printed)
        self.assertEqual(printed.count("The Oracle enters a breach"), 1)
        self.assertEqual(printed.count("The Oracle has entered no breach"), 1)
        self.assertIn("no such agent, or it cannot read", printed)
        self.assertEqual(self.asked[-1], ("pep", "GET", "/v1/bypasses", None))

    def test_closing_one(self):
        printed = self.run_it("close", "3", "--reason", "I did that")
        self.assertIn("Closed 3", printed)
        body = {"number": 3, "reason": "I did that"}
        self.assertEqual(self.asked, [("pep", "POST", "/v1/bypasses/close", body)])


if __name__ == "__main__":
    unittest.main()
