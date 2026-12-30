"""What Library hears about the people outside the zone who stand behind an agent."""

import json
import unittest
from decimal import Decimal

import rfc8785
from kinetic_trust_library.v3.api import AuthenticatedRootInstrument, RootLifecycleEvent

from kinetic_trust_service.server.common.documents import moment
from kinetic_trust_service.server.common.people import read_people
from kinetic_trust_service.server.common.roots import Attestations
from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.common.sources import Roots, no_credit_reason

from .oracle import AGENT, NOW
from .vouching import (
    ATTESTOR,
    END,
    ENTRIES,
    EXPOSURE,
    INSTITUTION,
    JUDGE,
    KEYS,
    KIDS,
    SECOND,
    attested,
    found,
    judged_by,
    stated,
)

OTHER = AGENT.replace(AGENT.rsplit(":", 1)[1], "another")


def root(attestation, *statements):
    return {"attestation": attestation, "statements": list(statements)}


def attestations(entries=ENTRIES, *, zone="zone:test", judge=JUDGE):
    return Attestations(zone, read_people(entries), judge)


def entered(kid, **changes):
    """Return the entries of the declaration with another key of somebody."""
    return {**ENTRIES, kid: {**ENTRIES[kid], **changes}}


class Signatures(unittest.TestCase):
    """Only what the right person signed, with a key that counted then, is anything."""

    def setUp(self):
        self.signed = attested()

    def read(self, *statements, agent=AGENT, signed=None, **zone):
        raw, instrument = attestations(**zone).read(
            agent, root(signed or self.signed, *statements)
        )
        self.assertEqual(raw, rfc8785.dumps(signed or self.signed))
        return instrument

    def test_library_hears_what_somebody_signed(self):
        claim = stated(self.signed, "withdraw-for-cause")
        judged = found(self.signed, "sustained", claim)
        ended = stated(self.signed, "withdraw-without-cause", at=NOW + 5)
        instrument = self.read(ended, claim, judged)
        self.assertIs(type(instrument), AuthenticatedRootInstrument)
        self.assertEqual(
            json.loads(instrument.body_bytes),
            {
                "kind": "external_attestation",
                "id": "attestation-1",
                "issuer": ATTESTOR,
                "subject": AGENT,
                "root_person": ATTESTOR,
                "terminator": INSTITUTION,
                "chain_length": 2,
                "inputs": {
                    "exposure_class": EXPOSURE["class"],
                    "declared_exposure": 25,
                    "anchored_capacity": 100,
                },
                "start_time": NOW,
                "end_time": END,
            },
        )
        about = digest(self.signed), AGENT
        self.assertEqual(
            instrument.events,
            (
                RootLifecycleEvent(
                    digest(ended), *about, NOW + 5, "withdraw_without_cause"
                ),
                RootLifecycleEvent(
                    digest(claim), *about, NOW + 10, "withdraw_for_cause"
                ),
                RootLifecycleEvent(
                    digest(judged),
                    *(*about, NOW + 20, "finding", digest(claim), "sustained"),
                ),
            ),
        )

    def test_it_is_for_this_agent_of_this_zone(self):
        self.assertIsNotNone(self.read())
        self.assertIsNone(self.read(agent=OTHER))
        self.assertIsNone(self.read(zone="zone:other"))

    def test_a_key_that_did_not_count_signs_nothing(self):
        kid = KIDS[ATTESTOR]
        after, before = "2027-01-15T08:00:01Z", "2027-01-15T08:00:00Z"
        self.assertEqual(NOW, 1_800_000_000)
        for changes, counts in (
            ({"not_before": before}, True),
            ({"not_before": after}, False),
            ({"not_after": moment(END)}, True),
            # Who has no key any more could not withdraw it.
            ({"not_after": moment(END - 1)}, False),
            ({"not_after": before}, False),
            ({"person": SECOND}, False),
            ({"x": ENTRIES[KIDS[JUDGE]]["x"], "person": JUDGE}, False),
        ):
            with self.subTest(changes):
                instrument = self.read(entries=entered(kid, **changes))
                self.assertEqual(instrument is not None, counts)

    def test_without_the_key_nothing_counts_any_more(self):
        """So the operator can end everything that a stolen key has signed."""
        less = {kid: ENTRIES[kid] for kid in ENTRIES if kid != KIDS[ATTESTOR]}
        self.assertIsNone(self.read(entries=less))

    def test_nobody_can_change_what_was_signed(self):
        more = {**self.signed, "end_time": END + 1}
        self.assertIsNone(self.read(signed=more))
        other = attested(key=KEYS[SECOND])
        self.assertIsNone(self.read(signed=other))
        unknown = attested(kid="key-99")
        self.assertIsNone(self.read(signed=unknown))
        self.assertIsNone(self.read(signed={**self.signed, "extra": 1}))
        for name in self.signed:
            with self.subTest(name):
                less = {**self.signed}
                del less[name]
                self.assertIsNone(self.read(signed=less))

    def test_a_statement_that_nobody_can_verify_ends_the_credit(self):
        """Nobody leaves it out. It could be a withdrawal."""
        ended = stated(self.signed, "withdraw-without-cause")
        self.assertIsNotNone(self.read(ended))
        for wrong in (
            {**ended, "signed_at": NOW + 11},
            stated(self.signed, "withdraw-without-cause", key=KEYS[SECOND]),
            stated(attested(name="attestation-2"), "withdraw-without-cause"),
            {"kind": "withdraw-without-cause"},
        ):
            with self.subTest(wrong):
                self.assertIsNone(self.read(wrong))
        # The other key of who attested did not count any more when they withdrew it.
        for until, counts in ((NOW + 11, True), (NOW + 10, False)):
            other = {"person": ATTESTOR, "not_after": moment(until)}
            entries = entered(KIDS[SECOND], **other)
            by_old = stated(
                *(self.signed, "withdraw-without-cause"),
                key=KEYS[SECOND],
                kid=KIDS[SECOND],
            )
            instrument = self.read(by_old, entries=entries)
            self.assertEqual(instrument is not None, counts)

    def test_what_a_statement_answers_is_a_text(self):
        """Somebody outside the zone wrote it, and nobody has checked it before."""
        claim = stated(self.signed, "withdraw-for-cause")
        judged = found(self.signed, "rejected", claim)
        for wrong in ([], {}, None, 5):
            self.assertIsNone(self.read(claim, {**judged, "claim_digest": wrong}))

    def test_only_the_judge_of_the_rules_decides(self):
        claim = stated(self.signed, "withdraw-for-cause")
        judged = found(self.signed, "rejected", claim)
        self.assertIsNotNone(self.read(claim, judged))
        # Who attested it knew who would judge that.
        self.assertIsNone(self.read(claim, judged, judge="Somebody else"))
        self.assertIsNone(self.read(judge="Somebody else"))
        self.assertIsNotNone(self.read(judged_by(JUDGE, self.signed)))
        self.assertIsNone(self.read(judged_by(SECOND, self.signed)))
        # An answer needs what it answers.
        self.assertIsNone(self.read(judged))

    def test_a_finding_can_come_without_a_withdrawal_for_cause(self):
        false = found(self.signed, "misattestation")
        ended = stated(self.signed, "withdraw-without-cause")
        claim = stated(self.signed, "withdraw-for-cause")
        for before in ((), (ended,), (claim,)):
            instrument = self.read(*before, false)
            self.assertEqual(instrument.events[-1].finding, "misattestation")


class Credit(unittest.TestCase):
    """What Library makes of all attestations together."""

    def choose(self, *roots, at=NOW + 50, generation=7, hop_bound=3, **zone):
        """Return the credit, and what a proof says about where it comes from."""
        read = attestations(**zone).read
        made = Roots(
            AGENT,
            "sha256",
            [read(AGENT, root) for root in roots],
            generation=generation,
            lineage="guarantor",
            hop_bound=hop_bound,
        )
        selection = made.select(evaluated_at=at)
        context = selection.context_bytes
        inventory = made.resolve(context_bytes=context, evaluated_at=at)
        if selection.selected is None:
            reason = no_credit_reason(selection)
            self.assertEqual(inventory.no_credit_reason, reason)
            return 0, reason
        said = json.loads(selection.selected.projection_bytes)
        return selection.selected.score, (said["attestation_id"], said["status"])

    def test_the_credit_is_what_somebody_can_lose_of_what_they_stand_for(self):
        for amount, capacity, score in (
            (25, 100, 25),
            (1, 3, Decimal("33.33333333333333333333333333333333")),
            (200, 100, 100),
        ):
            signed = attested(
                exposure={**EXPOSURE, "amount": amount, "capacity": capacity}
            )
            credit, said = self.choose(root(signed))
            self.assertEqual(credit, score)
            self.assertEqual(said, ("attestation-1", "current"))

    def test_without_any_there_is_none(self):
        self.assertEqual(self.choose(), (0, "missing"))

    def test_it_counts_from_its_start_to_before_its_end(self):
        only = root(attested())
        for at, credit, said in (
            (NOW - 1, 0, "invalid_instrument"),
            (NOW, 25, ("attestation-1", "current")),
            (END - 1, 25, ("attestation-1", "current")),
            (END, 0, "expired"),
        ):
            with self.subTest(at):
                self.assertEqual(self.choose(only, at=at), (credit, said))

    def test_who_asks_says_for_what(self):
        """Library checks a proof with the facts that this names, and not with ours."""
        read = attestations().read(AGENT, root(attested()))
        about = {"generation": 7, "lineage": "guarantor"}
        near, far = (
            Roots(AGENT, "sha256", [read], **about, hop_bound=bound) for bound in (1, 3)
        )
        context = near.select(evaluated_at=NOW).context_bytes
        found = far.resolve(context_bytes=context, evaluated_at=NOW)
        self.assertNotEqual(found.no_credit_reason, "missing")
        self.assertEqual(
            found.no_credit_reason,
            no_credit_reason(near.select(evaluated_at=NOW)),
        )

    def test_the_strongest_counts_alone(self):
        half = {**EXPOSURE, "amount": 50}
        first = attested()
        second = attested(person=SECOND, name="attestation-2", exposure=half)
        for both in ((root(first), root(second)), (root(second), root(first))):
            credit, said = self.choose(*both)
            self.assertEqual((credit, said), (50, ("attestation-2", "current")))
        # It is a hedge: the other one still counts.
        gone = root(second, stated(second, "withdraw-for-cause"))
        self.assertEqual(
            self.choose(root(first), gone), (25, ("attestation-1", "current"))
        )

    def test_what_each_statement_does(self):
        signed = attested()
        claim = stated(signed, "withdraw-for-cause")
        ended = stated(signed, "withdraw-without-cause")
        # Somebody has said it all the same, with a clock that was ahead.
        early = 0, "unverifiable"
        for statements, at, expected in (
            ((ended,), NOW + 9, early),
            ((ended,), NOW + 10, (25, ("attestation-1", "non_renewable"))),
            ((ended,), END - 1, (25, ("attestation-1", "non_renewable"))),
            ((ended,), END, (0, "expired")),
            ((claim,), NOW + 9, early),
            ((claim,), NOW + 10, (0, "for_cause_pending")),
            ((claim,), END, (0, "unresolved_lapse")),
            ((ended, claim), NOW + 50, (0, "for_cause_pending")),
            (
                (claim, found(signed, "sustained", claim)),
                NOW + 50,
                (0, "for_cause_sustained"),
            ),
            (
                (claim, found(signed, "rejected", claim)),
                NOW + 50,
                (0, "for_cause_rejected"),
            ),
            (
                (claim, found(signed, "misattestation", claim)),
                NOW + 50,
                (0, "misattestation"),
            ),
            ((claim, found(signed, "rejected", claim)), END, (0, "expired")),
            ((found(signed, "misattestation"),), NOW + 50, (0, "misattestation")),
            ((found(signed, "misattestation"),), NOW + 19, early),
        ):
            with self.subTest(said=[s["kind"] for s in statements], at=at):
                self.assertEqual(
                    self.choose(root(signed, *statements), at=at), expected
                )

    def test_the_newest_says_why_none_counts(self):
        first, second = attested(), attested(person=SECOND, name="attestation-2")
        gone = root(second, stated(second, "withdraw-for-cause"))
        unknown = root({**first, "end_time": END + 1})
        self.assertEqual(self.choose(unknown, gone), (0, "for_cause_pending"))
        self.assertEqual(self.choose(gone, unknown), (0, "unverifiable"))

    def test_the_zone_and_the_agent_have_to_fit(self):
        only = root(attested())
        self.assertEqual(self.choose(only, hop_bound=2)[0], 25)
        self.assertEqual(self.choose(only, hop_bound=1), (0, "over_hop_bound"))
        self.assertEqual(self.choose(only, generation=2), (0, "invalid_instrument"))
        self.assertEqual(self.choose(only, zone="zone:x"), (0, "unverifiable"))


if __name__ == "__main__":
    unittest.main()
