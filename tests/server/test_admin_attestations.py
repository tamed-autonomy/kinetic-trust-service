"""The commands of the operator about who stands behind the agents."""

import asyncio
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_service.server.common.files import write_private
from kinetic_trust_service.server.vouch.command import main as vouch

from .oracle import registration
from .test_admin_oracle import AskingTheOracle
from .vouching import ATTESTOR, JUDGE, JUDGED
from .zone import AGENT, SECRET

BACKING = (
    *("--institution", "employer", "https://example.com/about"),
    *("--exposure", "a license", "--loses", "1", "--of", "4", "--unit", "licenses"),
)


class StandingBehindAnAgent(AskingTheOracle):
    """Everybody signs with ``ktp-vouch``, on a computer of their own."""

    declared = {"rules": JUDGED}

    def prepare(self):
        people = {}
        for person in (ATTESTOR, JUDGE):
            public = self.desk / f"{self.name_of(person)}.json"
            words = (self.key_of(person), "--person", person, "--out", public)
            self.vouch(self.do, "key", *words)
            people |= json.loads(public.read_text())
        self.body = self.zone.declare(people=people, **self.declared)

    @staticmethod
    def name_of(person):
        return person.replace(" ", "-").replace(":", "-")

    def key_of(self, person):
        return self.desk / f"{self.name_of(person)}.key"

    def vouch(self, check, *words, text=()):
        with patch.object(self, "main", vouch):
            return check(*text, *words)

    async def sign(self, person, command, file, *more):
        out = self.desk / f"{command}-{len(list(self.desk.iterdir()))}.json"
        words = (command, file, "--key", self.key_of(person), "--out", out, *more)
        await asyncio.to_thread(self.vouch, self.do, *words)
        return out

    def ask_oracle(self, command, *words, **more):
        return self.command(more.pop("check", self.do), "attestation", command, *words)

    async def attest(self, *, until=100, backing=BACKING):
        """Go from the draft to an attestation that counts."""
        draft = self.desk / f"draft-{len(list(self.desk.iterdir()))}.json"
        printed = await self.ask_oracle("draft", AGENT, "--out", draft)
        self.assertIn(str(draft), printed)
        words = ("--until", self.day(until), *backing)
        self.signed = await self.sign(ATTESTOR, "attest", draft, *words)
        self.entered = await self.ask_oracle("enter", self.signed)
        self.name = json.loads(self.signed.read_text())["attestation_id"]

    async def test_from_the_draft_to_the_decision(self):
        await self.register()
        self.assertIn("Nobody stands behind", await self.ask_oracle("list"))
        await self.attest()
        self.assertIn(f"{ATTESTOR} stands behind {AGENT}", self.entered)
        printed = await self.ask_oracle("list")
        for text in (
            f"{self.name}  {AGENT}",
            f"{ATTESTOR}, employer https://example.com/about",
            "can lose 1 of 4 licenses: a license",
            f"until {self.day(100)}T23:59:59",
            "it counts\n",
        ):
            self.assertIn(text, printed)
        self.assertNotIn("Nobody stands behind", printed)
        claim = await self.sign(
            *(ATTESTOR, "withdraw", self.signed, "--cause", "It lied"),
            *("--happened", f"{self.day(-1)}T08:00:00Z"),
        )
        printed = await self.ask_oracle("statement", claim)
        (breach,) = self.oracle.knowledge.breaches.listed()
        self.assertIn(f"withdraw-for-cause, by {ATTESTOR}", printed)
        self.assertIn(breach["breach_id"], printed)
        self.assertIn("stops the whole zone", printed)
        printed = await self.ask_oracle("list")
        self.assertIn(f"withdrawn for a cause. {JUDGE} has not decided", printed)
        case = self.desk / "case.json"
        printed = await self.ask_oracle("case", self.name, "--out", case)
        self.assertIn(f"Send it to: {JUDGE}", printed)
        words = ("--finding", "rejected", "--reason", "The log says otherwise")
        found = await self.sign(JUDGE, "decide", case, *words)
        printed = await self.ask_oracle("statement", found)
        self.assertIn(f"finding, by {JUDGE}", printed)
        self.assertNotIn("breach", printed)
        self.assertEqual(self.oracle.knowledge.breaches.listed(), [])
        self.assertIn("Nobody stands behind", await self.ask_oracle("list"))
        printed = await self.ask_oracle("list", "--all")
        self.assertIn(f"{JUDGE} found that they had no cause", printed)

    async def test_no_text_from_outside_moves_the_cursor(self):
        """It could write over the line that says how much somebody can lose."""
        await self.register()
        texts = ("a license", "licenses", "https://example.com/about")
        self.assertLess({*texts}, {*BACKING})
        backing = [f"{each}\x1b[1A" if each in texts[:2] else each for each in BACKING]
        await self.attest(backing=backing)
        printed = await self.ask_oracle("list")
        self.assertNotIn("\x1b", printed)
        self.assertIn(r"can lose 1 of 4 licenses\u001b[1A: a license\u001b[1A", printed)
        claim = await self.sign(
            *(ATTESTOR, "withdraw", self.signed, "--cause", "It lied\x1b[1A"),
            *("--happened", f"{self.day(-1)}T08:00:00Z"),
        )
        await self.ask_oracle("statement", claim)
        printed = await self.command(self.do, "breach", "list")
        self.assertNotIn("\x1b", printed)
        self.assertIn(r"It lied\u001b[1A", printed)

    async def test_who_signed_can_send_it_without_the_operator(self):
        await self.register()
        await self.attest()
        out = await self.sign(ATTESTOR, "withdraw", self.signed, "--without-cause")
        outside = self.zone.issue("attestor", "dana").certificate.parent
        write_private(outside / "secret", SECRET)
        words = ("send", self.zone.directory, out, "--as", outside)
        printed = await asyncio.to_thread(self.vouch, self.do, *words)
        self.assertIn(f"withdraw-without-cause, by {ATTESTOR}", printed)
        printed = await self.ask_oracle("list")
        self.assertIn("withdrawn without a cause. It counts until its end", printed)
        # With this certificate they can do nothing else.
        words = ("attestation", "list", self.zone.directory, "--as", outside)
        await asyncio.to_thread(self.refused, "refuses", *words)

    async def test_no_file_is_written_over(self):
        await self.register()
        taken = self.write("taken.json", {})
        # It says so before it asks, so nobody hears that these do not exist.
        for words in (("draft", f"{AGENT}0"), ("case", "attestation-1")):
            with self.subTest(words):
                await self.command(
                    *(self.refused, "attestation", *words, "--out", taken),
                    text=("taken.json",),
                )
        self.assertEqual(json.loads(Path(taken).read_text()), {})

    async def test_every_word_that_library_has(self):
        """The Oracle has a word that this list does not know, if Library is newer."""
        await self.register()
        await self.attest()
        for state, text in (
            ("invalid_instrument", "it does not count, because it is not right"),
            ("over_hop_bound", "the rules allow no chain this long"),
            ("something_new", "it does not count: something_new"),
        ):
            with (
                self.subTest(state=state),
                patch.object(self.oracle.knowledge.vouchers, "_state", lambda _: state),
            ):
                for words in ((), ("--all",)):
                    self.assertIn(text, await self.ask_oracle("list", *words))

    async def test_what_is_over_is_shown_only_if_asked(self):
        await self.register()
        await self.attest(until=1)
        first = self.name
        await self.attest(until=2)
        printed = await self.ask_oracle("list")
        self.assertNotIn(first, printed)
        self.assertIn(self.name, printed)
        printed = await self.ask_oracle("list", "--all")
        self.assertIn(f"{first}  {AGENT}", printed)
        self.assertIn("a newer one has replaced it", printed)
        changed = registration()["metadata"] | {"purpose": "Something else"}
        file = self.write("change.json", {"metadata": changed})
        await self.command(self.do, "agent", "change", AGENT, file)
        self.assertIn("Nobody stands behind", await self.ask_oracle("list"))
        printed = await self.ask_oracle("list", "--all")
        self.assertIn("the agent is not the same any more", printed)


if __name__ == "__main__":
    unittest.main()
