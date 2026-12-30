"""``ktp-vouch``: what somebody does who stands behind an agent, and the judge."""

import json
import re
import tempfile
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_service.server.common.documents import moment
from kinetic_trust_service.server.common.people import read_people
from kinetic_trust_service.server.common.roots import Attestations
from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.repair.command import main as repair
from kinetic_trust_service.server.vouch.case import make_case
from kinetic_trust_service.server.vouch.command import main

from .oracle import AGENT
from .test_admin import Commands
from .test_repair_statements import ORDER
from .vouching import ATTESTOR, DRAFT, JUDGE, SECOND
from .zone import PASSPHRASE

LICENSE = "a license that its holder can lose"
WORDS = (
    *("--institution", "licensing_body", "https://example.com/register"),
    *("--exposure", LICENSE, "--loses", "1", "--of", "4", "--unit", "licenses"),
)


class Vouching(Commands, unittest.TestCase):
    """Somebody with a key of their own, and with files from the operator."""

    main = staticmethod(main)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.people = {}
        self.draft = self.write("draft.json", DRAFT)

    def write(self, name, value):
        path = self.home / name
        path.write_text(json.dumps(value))
        return path

    def key_of(self, person):
        """Return the key file of somebody, which they make if there is none."""
        name = re.sub(r"\W+", "-", person)
        key, public = self.home / f"{name}.key", self.home / f"{name}.json"
        if not key.exists():
            self.do("key", key, "--person", person, "--out", public)
            self.people |= json.loads(public.read_text())
        return key

    def sign(self, command, file, person, *more, check=None):
        self.out = self.home / f"{command}-{len(list(self.home.iterdir()))}.json"
        words = (command, file, "--key", self.key_of(person), "--out", self.out, *more)
        if check is None:
            return self.do(*words, answers=(PASSPHRASE,))
        printed = self.refused(check, *words, answers=(PASSPHRASE,))
        self.assertFalse(self.out.exists())
        return printed

    def attest(self, *more, person=ATTESTOR, until=100, check=None):
        words = ("--until", self.day(until), *(more or WORDS))
        return self.sign("attest", self.draft, person, *words, check=check)

    def signed(self):
        return json.loads(self.out.read_text())

    @staticmethod
    def day(days):
        return (datetime.now(UTC) + timedelta(days=days)).date().isoformat()

    def zone(self):
        """Return what checks the signatures in the zone."""
        return Attestations("zone:test", read_people(self.people), JUDGE)

    def case(self, *statements):
        """Return the file that the operator sends to the judge."""
        people = read_people(self.people)

        def key(signed, at):
            return people.keys_of(signed["person"], at=at)[signed["key_id"]]

        return self.write(
            "case.json",
            make_case(self.attestation, list(statements), key),
        )


class Keys(Vouching):
    def test_the_key_is_the_one_for_repairs_as_well(self):
        """Who withdraws for a cause was affected by a breach."""
        key = self.key_of(ATTESTOR)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        ((_, entry),) = self.people.items()
        self.assertEqual((entry["person"], entry["verifies"]), (ATTESTOR, False))
        self.main = repair
        order = {**ORDER, "affected": {ATTESTOR: [ATTESTOR]}}
        order["issued_at"] = int(time.time()) - 5
        self.sign("decline", self.write("order.json", order), ATTESTOR)
        self.assertEqual(self.signed()["person"], ATTESTOR)

    def test_no_file_is_written_over(self):
        key = self.key_of(ATTESTOR)
        words = ("key", key, "--person", "x", "--out", self.home / "new")
        self.refused(str(key), *words, answers=())


class Attesting(Vouching):
    def test_what_somebody_signs_counts_in_the_zone(self):
        self.attest()
        signed = self.signed()
        self.assertIsNotNone(self.zone().check(AGENT, signed, ()))
        self.assertRegex(signed["attestation_id"], r"\Aattestation-[0-9a-f-]{36}\Z")
        self.assertEqual(signed["person"], ATTESTOR)
        self.assertEqual(signed["agent"], DRAFT["agent"])
        self.assertEqual(
            signed["institution"],
            {"kind": "licensing_body", "reference": "https://example.com/register"},
        )
        self.assertEqual(
            signed["exposure"],
            {
                "class": LICENSE,
                "amount": 1,
                "capacity": 4,
                "unit": "licenses",
                "cannot_be_shed": True,
            },
        )
        self.assertAlmostEqual(signed["start_time"], time.time(), delta=30)
        end = datetime.fromtimestamp(signed["end_time"], UTC)
        self.assertEqual(end.isoformat(), f"{self.day(100)}T23:59:59+00:00")

    def test_everything_is_shown_before(self):
        """The person signs for what the operator wrote as well."""
        printed = self.attest()
        for text in (
            *DRAFT["agent"].values(),
            *("zone:test", JUDGE, ATTESTOR, LICENSE),
            "licensing_body, https://example.com/register",
            "1 of 4 licenses",
            f"{self.day(100)}T23:59:59Z",
            "cannot renew it",
            "nobody can take over",
            "You stand behind this agent:\n  agent: ",
            "This stands behind you:\n  institution: ",
        ):
            with self.subTest(text):
                self.assertIn(text, printed)

    def test_nobody_is_asked_for_a_file_that_is_there_already(self):
        """Nor for the words of a key."""
        words = ("--key", self.key_of(ATTESTOR), "--out", self.draft)
        end = ("--until", self.day(9))
        self.refused(
            "draft.json", "attest", self.draft, *words, *end, *WORDS, answers=()
        )
        more = ("--without-cause",)
        self.refused("draft.json", "withdraw", self.draft, *words, *more, answers=())
        more = ("--finding", "sustained", "--reason", "x")
        self.refused("draft.json", "decide", self.draft, *words, *more, answers=())

    def test_an_amount_can_have_decimals(self):
        words = [*WORDS]
        words[words.index("--loses") + 1] = "0.5"
        self.attest(*words)
        self.assertEqual(self.signed()["exposure"]["amount"], 0.5)

    def test_somebody_can_lose_everything(self):
        words = [*WORDS]
        words[words.index("--loses") + 1] = "4"
        self.attest(*words)
        self.assertEqual(self.signed()["exposure"]["amount"], 4)

    def test_what_the_zone_would_not_take_is_not_signed(self):
        def words(option, *values):
            found = [*WORDS]
            start = found.index(option) + 1
            found[start : start + len(values)] = values
            return found

        for text, more in (
            ("--until", {"until": -1}),
            ("end_time", {"until": 400}),
            ("is no address", {"person": "dana"}),
            ("does not start with person:", {"person": "https://example.com/dana"}),
            ("own case", {"person": JUDGE}),
            ("own case", {"judge": "Team-Reports"}),
            ("more than --of 4", {"more": words("--loses", "5")}),
            ("institution.kind", {"more": words("--institution", "friend")}),
            ("is no person", {"more": words("--institution", "board", SECOND)}),
            ("--loses", {"more": words("--loses", "much")}),
            ("exposure.amount", {"more": words("--loses", "0")}),
            ("--loses", {"more": words("--loses", "nan")}),
        ):
            with self.subTest(text, **more):
                judge = more.pop("judge", JUDGE)
                if more.get("person") == JUDGE:
                    # The zone could name one by an address like this as well.
                    judge, more = SECOND, {"person": SECOND}
                self.draft = self.write("draft.json", {**DRAFT, "adjudicator": judge})
                self.attest(*more.pop("more", ()), check=text, **more)

    def test_a_file_that_is_no_draft_is_refused(self):
        self.draft = self.write("draft.json", {**DRAFT, "more": 1})
        self.attest(check="no draft")

    def test_an_end_is_later_than_now(self):
        end = f"{self.day(3)}T12:00:00Z"
        now = datetime.fromisoformat(end).timestamp()
        words = ("attest", self.draft, ATTESTOR, "--until", end, *WORDS)
        self.key_of(ATTESTOR)
        with patch("time.time", return_value=now):
            self.sign(*words, check="this is over")
        with patch("time.time", return_value=now - 1):
            self.sign(*words)

    def test_an_end_can_be_a_moment(self):
        moment = f"{self.day(3)}T12:00:00Z"
        self.sign("attest", self.draft, ATTESTOR, "--until", moment, *WORDS)
        end = datetime.fromtimestamp(self.signed()["end_time"], UTC)
        self.assertEqual(end.isoformat(), f"{self.day(3)}T12:00:00+00:00")


class Later(Vouching):
    """Somebody has signed an attestation."""

    def setUp(self):
        super().setUp()
        self.attest()
        self.file, self.attestation = self.out, self.signed()

    def withdraw(self, *more, person=ATTESTOR, check=None):
        self.sign("withdraw", self.file, person, *more, check=check)
        return None if check else self.signed()

    def because(self, **more):
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self.withdraw("--cause", "It sent it", "--happened", now, **more)

    def decide(self, finding, *statements, person=JUDGE, check=None):
        words = ("--finding", finding, "--reason", "We heard both")
        return self.sign("decide", self.case(*statements), person, *words, check=check)

    def test_a_withdrawal_without_a_cause(self):
        signed = self.withdraw("--without-cause")
        self.assertEqual(signed["kind"], "withdraw-without-cause")
        self.assertIsNotNone(self.zone().check(AGENT, self.attestation, [signed]))

    def test_a_withdrawal_for_a_cause(self):
        signed = self.because()
        self.assertEqual(signed["kind"], "withdraw-for-cause")
        self.assertEqual(signed["reason"], "It sent it")
        self.assertLessEqual(signed["happened_at"], signed["signed_at"])
        self.assertIsNotNone(self.zone().check(AGENT, self.attestation, [signed]))

    def test_it_says_what_a_withdrawal_means(self):
        printed = self.sign("withdraw", self.file, ATTESTOR, "--without-cause")
        self.assertIn(f"counts until {self.day(100)}T23:59:59Z", printed)
        self.assertIn("cannot renew it", printed)
        self.assertIn(DRAFT["agent"]["agent_id"], printed)
        name, start = self.attestation["attestation_id"], self.attestation["start_time"]
        for line in (
            f"The attestation {name}:",
            f"  stands behind it: {ATTESTOR}",
            f"  from: {moment(start)}",
            f"  until: {self.day(100)}T23:59:59Z",
        ):
            self.assertIn(line, printed.splitlines())
        now = f"{self.day(0)}T00:00:00Z"
        words = ("--cause", "", "--happened", now)
        self.sign("withdraw", self.file, ATTESTOR, *words, check="--cause")
        words = ("--cause", "It lied\x1b[2J", "--happened", now)
        printed = self.sign("withdraw", self.file, ATTESTOR, *words)
        for text in ("It lied\\u001b", "breach of the agent", "at once", "judge"):
            self.assertIn(text, printed)

    def test_a_cause_says_when_it_was(self):
        self.withdraw("--cause", "x", check="--happened")
        now = f"{self.day(0)}T00:00:00Z"
        self.withdraw("--without-cause", "--happened", now, check="--happened")
        self.withdraw("--cause", "x", "--happened", "then", check="--happened then")
        self.withdraw("--cause", "x", "--happened", self.day(2), check="happened_at")

    def test_who_withdraws_sees_what_they_have_signed(self):
        """Somebody can have changed the file since. Their own key can tell."""
        other = {**self.attestation, "end_time": self.attestation["end_time"] - 1}
        right, self.file = self.file, self.write("changed.json", other)
        self.withdraw("--without-cause", check="signature")
        # With another key of theirs, nothing here can tell.
        self.file = right
        self.assertNotIn("another key", self.withdraw_shown())
        (self.home / "person-dana.key").unlink()
        (self.home / "person-dana.json").unlink()
        self.assertIn("another key", self.withdraw_shown())

    def withdraw_shown(self):
        return self.sign("withdraw", self.file, ATTESTOR, "--without-cause")

    def test_who_reads_an_attestation_sees_the_judge(self):
        self.assertIn(f"  judge: {JUDGE}\n", self.withdraw_shown())
        printed = self.decide("misattestation")
        self.assertIn(f"  judge: {JUDGE}\n", printed)
        # The judge has not signed it, and has checked it with the key in the case.
        self.assertNotIn("another key", printed)

    def test_only_who_attested_can_withdraw(self):
        self.withdraw("--without-cause", person="person:kim", check="only person:dana")

    def test_what_is_no_attestation_is_refused(self):
        self.file = self.draft
        self.withdraw("--without-cause", check="no attestation")

    def test_the_judge_decides_about_a_cause(self):
        claim = self.because()
        printed = self.decide("rejected", claim)
        finding = self.signed()
        self.assertEqual((finding["person"], finding["finding"]), (JUDGE, "rejected"))
        checked = self.zone().check(AGENT, self.attestation, [claim, finding])
        self.assertEqual(finding["claim_digest"], digest(claim))
        self.assertEqual(len(checked.events), 2)
        for text in (
            *("It sent it", "We heard both", ATTESTOR, LICENSE, "1 of 4 licenses"),
            *(entry["x"] for entry in self.people.values() if entry["person"] != JUDGE),
        ):
            with self.subTest(text):
                self.assertIn(text, printed)

    def test_the_judge_sees_everything_that_was_signed(self):
        ended, claim = self.withdraw("--without-cause"), self.because()
        self.decide("sustained", ended, claim)
        judged = self.signed()
        printed = self.decide("misattestation", ended, claim, judged).splitlines()
        start = printed.index("What was signed about it:")
        keys = {entry["person"]: entry["x"] for entry in self.people.values()}
        self.assertEqual(printed[start - 1], f"    signed with: {keys[ATTESTOR]}")
        self.assertEqual(
            printed[start + 1 : start + 11],
            [
                f"  {ATTESTOR} withdrew it without a cause",
                f"    signed at: {moment(ended['signed_at'])}",
                f"    signed with: {keys[ATTESTOR]}",
                f"  {ATTESTOR} withdrew it for a cause: It sent it",
                f"    when that was: {moment(claim['happened_at'])}",
                f"    signed at: {moment(claim['signed_at'])}",
                f"    signed with: {keys[ATTESTOR]}",
                f"  {JUDGE} found sustained: We heard both",
                f"    signed at: {moment(judged['signed_at'])}",
                f"    signed with: {keys[JUDGE]}",
            ],
        )

    def test_it_says_what_a_finding_without_a_cause_means(self):
        answers, false = "answers the withdrawal", "attested something false"
        for before in ((), (self.withdraw("--without-cause"),)):
            with self.subTest(before):
                printed = self.decide("misattestation", *before)
                self.assertIn(false, printed)
                self.assertNotIn(answers, printed)
                self.assertEqual("was signed about it" in printed, bool(before))
                # It says nothing about what nobody can sign.
                refused = self.decide("rejected", *before, check="only misattestation")
                self.assertNotIn("Your reason", refused)
        self.assertIn(answers, self.decide("misattestation", self.because()))

    def test_a_finding_has_a_reason(self):
        words = ("--finding", "misattestation", "--reason", "")
        file = self.case()
        self.sign("decide", file, JUDGE, *words, check="--reason")

    def test_it_says_what_a_finding_means(self):
        claim = self.because()
        for finding, text in (
            ("sustained", "had a cause"),
            ("rejected", "had no cause"),
            ("misattestation", "attested something false"),
        ):
            with self.subTest(finding):
                self.assertIn(text, self.decide(finding, claim))

    def test_the_judge_can_find_that_an_attestation_was_false(self):
        self.decide("misattestation")
        finding = self.signed()
        self.assertIsNotNone(self.zone().check(AGENT, self.attestation, [finding]))
        self.decide("rejected", check="only misattestation fits")
        withdrawn = self.withdraw("--without-cause")
        self.decide("sustained", withdrawn, check="only misattestation fits")

    def test_what_is_decided_already_is_not_decided_again(self):
        """After that, only something else in the attestation can be false."""
        claim = self.because()
        self.decide("sustained", claim)
        finding = self.signed()
        self.decide("rejected", claim, finding, check="only misattestation fits")
        self.decide("misattestation", claim, finding)
        self.assertNotEqual(self.signed()["claim_digest"], finding["claim_digest"])

    def test_nobody_else_judges(self):
        claim = self.because()
        self.decide("sustained", claim, person=ATTESTOR, check=JUDGE)
        # The zone names the judge, and the case does so as well.
        self.decide("sustained", claim, person="Somebody", check=JUDGE)

    def test_a_case_with_a_wrong_signature_is_refused(self):
        claim = self.because()
        self.decide("sustained", claim)
        finding = self.signed()
        case = json.loads(self.case(claim, finding).read_text())
        case["statements"] = [claim]
        other = next(iter(read_people(self.people).keys_of(ATTESTOR, at=time.time())))
        self.key_of(SECOND)
        (wrong,) = (
            {
                name: value
                for name, value in entry.items()
                if name in ("alg", "crv", "kty", "x")
            }
            for entry in self.people.values()
            if entry["person"] == SECOND
        )
        words = ("--finding", "sustained", "--reason", "x")
        right = case["keys"][other]
        longer = {**self.attestation, "end_time": self.attestation["end_time"] + 1}
        self.attest()
        self.file, one = self.out, self.signed()
        elsewhere = self.withdraw("--without-cause")
        self.assertNotEqual(one, self.attestation)
        for text, changes in (
            ("Ed25519", {"keys": {other: {**right, "alg": "ES256"}}}),
            ("signature", {"attestation": longer, "statements": []}),
            ("another attestation", {"statements": [elsewhere]}),
            ("none of person:dana", {"keys": {other: wrong}}),
            ("no key", {"keys": {}}),
            ("key", {"keys": {other: {**wrong, "x": "a"}}}),
            ("key", {"keys": {other: None}}),
            ("keys", {"keys": []}),
            ("statements", {"statements": None}),
            ("statements", {"statements": [None]}),
            ("signature", {"statements": [{**claim, "reason": "Another"}]}),
            ("no attestation", {"attestation": claim}),
            ("attestation", {"attestation": None}),
            ("case_version", {"case_version": "x"}),
            ("claim_digest", {"statements": [claim, {**finding, "claim_digest": []}]}),
            ("more", {"more": 1}),
        ):
            with self.subTest(text, **changes):
                file = self.write("wrong.json", {**case, **changes})
                printed = self.sign("decide", file, JUDGE, *words, check=text)
                self.assertIn("this is no case", printed)


if __name__ == "__main__":
    unittest.main()
