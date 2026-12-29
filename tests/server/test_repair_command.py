"""``ktp-repair``: what somebody does who takes part in the repair of a breach."""

import io
import json
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_service.server.common.people import read_people
from kinetic_trust_service.server.common.jws import check_over
from kinetic_trust_service.server.repair.command import main
from kinetic_trust_service.server.repair.statements import STATEMENT, check_statement

from .repairing import CUSTOMER, OWNER
from .test_admin import Commands
from .test_repair_statements import ORDER
from .zone import PASSPHRASE


class RepairCommands(Commands, unittest.TestCase):
    main = staticmethod(main)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.order = {**ORDER, "issued_at": int(time.time()) - 5}
        self.file = self.write(self.order)
        self.people = {}

    def write(self, order):
        path = self.home / "order.json"
        path.write_text(json.dumps(order))
        return path

    def make_key(self, person):
        name = person.replace(" ", "-")
        key, public = self.home / f"{name}.key", self.home / f"{name}.json"
        printed = self.do("key", key, "--person", person, "--out", public)
        self.assertNotIn(PASSPHRASE, printed)
        self.assertIn(str(public), printed)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.people |= json.loads(public.read_text())
        return key

    def sign(self, kind, person, *more, check=None, answers=(PASSPHRASE,)):
        key = self.home / f"{person.replace(' ', '-')}.key"
        if not key.exists():
            self.make_key(person)
        self.out = self.home / f"{kind}.json"
        words = (kind, self.file, "--key", key, "--out", self.out, *more)
        if check is None:
            return self.do(*words, answers=answers)
        return self.refused(check, *words, answers=answers)

    def signed(self):
        found = json.loads(self.out.read_text())
        check_statement(found, self.order)
        kid, now = found["key_id"], int(time.time())
        jwk = read_people(self.people).keys_of(found["person"], at=now)[kid]
        self.assertTrue(check_over(found, jwk, kid=kid, kind=STATEMENT))
        self.assertAlmostEqual(found["signed_at"], now, delta=30)
        return found

    @staticmethod
    def day(days):
        return (datetime.now(UTC) + timedelta(days=days)).date().isoformat()

    def test_a_key_is_for_the_operator_to_enter(self):
        self.make_key(CUSTOMER)
        ((kid, entry),) = self.people.items()
        self.assertRegex(kid, r"\Akey-[0-9a-f]{16}\Z")
        self.assertEqual(entry["person"], CUSTOMER)
        # Only the operator decides who may verify a repair.
        self.assertIs(entry["verifies"], False)
        self.assertEqual(entry["not_before"][:10], self.day(0))
        self.assertEqual(entry["not_after"][:10], self.day(365))
        self.assertTrue(read_people(self.people).knows(CUSTOMER))

    def test_no_file_is_written_over(self):
        key = self.make_key(CUSTOMER)
        before = key.read_bytes()
        words = ("key", key, "--person", "x", "--out", self.home / "other.json")
        self.refused(str(key), *words)
        self.assertEqual(key.read_bytes(), before)
        self.assertFalse((self.home / "other.json").exists())

    def test_there_is_no_key_without_its_public_half(self):
        """Nobody is even asked for a passphrase."""
        there = self.write(self.order)
        for file, out in ((self.home / "new.key", there), (there, self.home / "new")):
            with self.subTest(file):
                words = ("key", file, "--person", "x", "--out", out)
                self.refused(str(there), *words, answers=())
                self.assertEqual(list(self.home.iterdir()), [there])

    def test_who_answers_for_the_agent_asks_and_takes_part(self):
        printed = self.sign("seek", OWNER, "--until", self.day(9))
        self.assertIn(f"{self.day(9)}T23:59:59Z", printed)
        self.assertIn("another breach", printed)
        found = self.signed()
        self.assertEqual((found["kind"], found["person"]), ("seek", OWNER))
        end = datetime.fromtimestamp(found["attend_until"], UTC)
        self.assertEqual(end.isoformat(), f"{self.day(9)}T23:59:59+00:00")
        self.sign("acknowledge", OWNER)
        self.assertEqual(self.signed()["kind"], "acknowledge")

    def test_an_affected_party_says_which_harm_remains(self):
        for more, harm, unrepaired in (
            (("--remains", "One report is lost"), "One report is lost", False),
            (("--unrepairable",), "unrepairable", False),
            (("--remains", "All of it", "--unrepaired"), "All of it", True),
        ):
            with self.subTest(harm):
                printed = self.sign("harm", CUSTOMER, *more)
                self.assertIn(harm, printed)
                self.assertEqual("costs the agent more" in printed, unrepaired)
                found = self.signed()
                self.assertEqual(found["residual_harm"], harm)
                self.assertIs(found["unrepaired"], unrepaired)
                self.out.unlink()

    def test_an_affected_party_never_has_to_take_part(self):
        self.sign("decline", CUSTOMER)
        self.assertEqual(self.signed()["kind"], "decline")

    def test_the_harm_has_to_be_said_in_one_way(self):
        self.make_key(CUSTOMER)
        key = self.home / "customer-12.key"
        for more in ((), ("--remains", "x", "--unrepairable")):
            with self.subTest(more):
                words = ("harm", self.file, "--key", key, "--out", self.home / "x")
                code, _ = self.run_command(*words, *more)
                self.assertEqual(code, 2)

    def test_everybody_sees_the_order_before_the_passphrase(self):
        key = self.make_key(CUSTOMER)
        out = self.home / "signed.json"
        words = ("decline", self.file, "--key", key, "--out", out)
        seen = []

        def ask(prompt):
            seen.append(sys.stdout.getvalue())
            return "a wrong one"

        with (
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
            patch("getpass.getpass", ask),
        ):
            self.assertEqual(main([str(word) for word in words]), 1)
        (printed,) = seen
        breach = self.order["breach"]
        for text in (
            *(breach[name] for name in breach),
            *(self.order[name] for name in ("order_id", "route", "seeker", "verifier")),
            *self.order["affected"],
        ):
            self.assertIn(text, printed)
        self.assertIn("You do not take part", printed)
        self.assertFalse(out.exists())

    def test_an_order_cannot_change_what_the_screen_shows(self):
        self.order["breach"] = {**self.order["breach"], "reason": "\x1b[2K\u0430"}
        self.order["affected"] = {**self.order["affected"], "\x1b[1A": ["\u0430"]}
        self.write(self.order)
        printed = self.sign("decline", CUSTOMER)
        self.assertTrue(printed.isascii())
        self.assertNotIn("\x1b", printed)
        self.assertIn(r"\u001b[2K\u0430", printed)

    def test_only_an_order_is_signed(self):
        self.write({**self.order, "nonce": 5})
        self.sign("decline", CUSTOMER, check="no order of a repair", answers=())

    def test_nobody_signs_for_somebody_else(self):
        """The key file says whose it is."""
        self.sign("harm", OWNER, "--unrepairable", check="does not name them")
        self.sign("seek", CUSTOMER, "--until", self.day(1), check="who answers for")
        self.assertFalse(self.out.exists())

    def test_a_clock_that_is_behind_is_named(self):
        self.write({**self.order, "issued_at": int(time.time()) + 100})
        self.sign("decline", CUSTOMER, check="before the order")

    def test_a_day_in_the_past_is_none_to_take_part(self):
        self.sign("seek", OWNER, "--until", self.day(-1), check="attend_until")
        self.sign("seek", OWNER, "--until", "soon", check="soon")


if __name__ == "__main__":
    unittest.main()
