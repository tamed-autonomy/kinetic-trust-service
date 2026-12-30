"""What an operator reads about the two Oracles of a zone, and says about them."""

import io
import unittest
from contextlib import nullcontext, redirect_stdout
from unittest.mock import patch

from kinetic_trust_service.server import admin
from kinetic_trust_service.server.common.command import Mistake
from kinetic_trust_service.server.enforcement import commands

from .test_admin import Commands

ONE, TWO = (f"oracle:zone:test:oracle-{number}" for number in (1, 2))


class Charge(Commands, unittest.TestCase):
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
        return self.do("oracle", command, "zone", "--as", "robin", *words)

    def show(self, **changes):
        self.answer = {
            "declared": [ONE, TWO],
            "number": 3,
            "in_charge": ONE,
            "complete": TWO,
            "silent_seconds": 2,
            "why": None,
            "trouble": None,
            "newest": None,
            **changes,
        }
        return self.run_it("show")

    def test_one_can_take_over(self):
        self.assertEqual(
            self.show(),
            "oracle-1 is in charge.\n"
            "  It said so 2 seconds ago.\n"
            "oracle-2 has everything, and can take over.\n",
        )
        self.assertEqual(self.asked, [("pep", "GET", "/v1/charge", None)])

    def test_one_misses_changes(self):
        self.assertEqual(
            self.show(in_charge=TWO, complete=None).splitlines()[::2],
            [
                "oracle-2 is in charge.",
                "oracle-1 misses changes, and cannot take over.",
            ],
        )

    def test_one_has_everything_and_does_not_run(self):
        self.assertEqual(
            self.show(trouble="it is away").splitlines()[2],
            "oracle-2 has everything, but could not take over now: it is away",
        )

    def test_which_one_knows_more(self):
        nobody = {"in_charge": None, "complete": None, "why": "nobody knows"}
        every = "  It has everything that the other one has."
        less = "  It can miss something that the other one has."
        for newest, expected in (
            ([ONE, TWO], [every, every]),
            ([TWO], [less, every]),
            ([], [less, less]),
            (None, []),
        ):
            with self.subTest(newest=newest):
                found = self.show(**nobody, newest=newest).splitlines()[1:]
                names = [line for line in found if line.startswith("oracle")]
                self.assertEqual(
                    names, [f"oracle-{n} is not in charge." for n in (1, 2)]
                )
                self.assertEqual([x for x in found if x.startswith(" ")], expected)

    def test_nobody_is_in_charge(self):
        why = "no Oracle is in charge: \x1b[2J"
        printed = self.show(in_charge=None, complete=None, why=why)
        self.assertEqual(
            printed.splitlines(),
            [
                r"Look at this: no Oracle is in charge: \u001b[2J",
                "oracle-1 is not in charge.",
                "oracle-2 is not in charge.",
            ],
        )

    def test_a_zone_with_one_oracle(self):
        printed = self.show(declared=[ONE], complete=None)
        self.assertEqual(
            printed,
            "oracle-1 is in charge.\n"
            "The zone declares no other Oracle, so nobody can take over.\n",
        )
        printed = self.show(declared=[ONE], in_charge=None, newest=[ONE])
        self.assertEqual(
            printed,
            "oracle-1 is not in charge.\n"
            "The zone declares no other Oracle, so nobody can take over.\n",
        )

    def test_giving_it_to_another_one(self):
        for more, loses in (((), False), (("--lose-changes",), True)):
            self.asked.clear()
            printed = self.run_it("give", "oracle-2", "--reason", "It burns", *more)
            self.assertIn("oracle-2 is in charge now.", printed)
            self.assertEqual("10 seconds" in printed, loses)
            body = {"oracle": "oracle-2", "reason": "It burns", "loses": loses}
            self.assertEqual(self.asked, [("pep", "POST", "/v1/charge/give", body)])


class Keys(unittest.TestCase):
    def test_which_oracle_has_which(self):
        def keys(name):
            key = {"key_id": name, "valid_until": "2027", "status": "active"}
            return {"keys": [key]}

        one, two = {"oracle-1": keys("a")}, {"oracle-2": keys("b")}
        for answers, troubles, expected in (
            (one, [], ["a  until 2027  active"]),
            (
                one | two,
                [],
                ["oracle-1:", "  a  until 2027  active"]
                + ["oracle-2:", "  b  until 2027  active"],
            ),
            (two, ["oracle-1: away"], ["oracle-2:", "  b  until 2027  active"]),
        ):
            printed = io.StringIO()
            refused = (
                self.assertRaisesRegex(Mistake, "^oracle-1: away$")
                if troubles
                else nullcontext()
            )
            with (
                self.subTest(names=[*answers]),
                patch.object(admin, "ask_each", return_value=(answers, troubles)),
                redirect_stdout(printed),
                refused,
            ):
                admin._key_list(None)
            self.assertEqual(printed.getvalue().splitlines(), expected)


class Status(unittest.TestCase):
    def test_what_is_wrong_with_each_of_them(self):
        def state(name, problems=(), warnings=()):
            about = {"component_id": f"oracle:zone:test:{name}", "charge": None}
            return {**about, "problems": problems, "warnings": warnings}

        found = {
            "oracle-1": state("oracle-1", ["no \x1b[2J clock"], ["little room"]),
            "oracle-2": state("oracle-2"),
        }
        with (
            patch.object(admin, "ask_each", return_value=(found, ["oracle-3: away"])),
            redirect_stdout(io.StringIO()) as printed,
            self.assertRaisesRegex(Mistake, "^oracle-3: away$"),
        ):
            admin._program_status(None)
        self.assertEqual(
            printed.getvalue().splitlines(),
            [
                "oracle:zone:test:oracle-1 is not healthy.",
                r"  problem: no \u001b[2J clock",
                "  look at: little room",
                "oracle:zone:test:oracle-2 is healthy.",
            ],
        )

    def test_which_part_an_oracle_has(self):
        one, two = "oracle:zone:test:one", "oracle:zone:test:two"
        leads = {"in_charge": True, "standby": two, "complete": True}
        follows = {"in_charge": False, "follows": one, "complete": True}
        for found, expected in (
            (leads, f"It is in charge, and {two} can take over."),
            (
                {**leads, "complete": False},
                f"It is in charge, and {two} cannot take over now.",
            ),
            # The zone has declared a second one before.
            ({**leads, "standby": None, "complete": False}, "It is in charge."),
            (follows, f"It follows {one}, and can take over."),
            (
                {**follows, "complete": False},
                f"It follows {one}, and cannot take over now.",
            ),
            ({**follows, "follows": None, "complete": False}, "It is not in charge."),
            # It has just heard that somebody else is.
            ({**leads, "in_charge": False}, "It is not in charge."),
        ):
            with self.subTest(expected=expected, found=found):
                self.assertEqual(admin._describe_charge(found), expected)


if __name__ == "__main__":
    unittest.main()
