"""How the Oracle keeps who stands behind an agent, and what they say later."""

import copy
import json
import re
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import rfc8785

from kinetic_trust_service.server.common.documents import moment
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.common.sources import Roots, no_credit_reason
from kinetic_trust_service.server.vouch.case import check_case

from .oracle import AGENT, NOW, OPERATOR, OTHER, KnowledgeCase, registration
from .oracle import digest as some_digest
from .vouching import (
    ATTESTOR,
    CAUSE,
    DAY,
    DRAFT,
    END,
    ENTRIES,
    EXPOSURE,
    JUDGE,
    JUDGED,
    KEYS,
    KIDS,
    SECOND,
    attested,
    found,
    judged_by,
    stated,
)

HALF = {**EXPOSURE, "amount": 50}


class VoucherCase(KnowledgeCase):
    entries = ENTRIES
    usual_rules = JUDGED

    def setUp(self):
        super().setUp()
        self.register_reporter()

    def change(self, **changes):
        self.knowledge.agents.change(AGENT, changes, by=OPERATOR)

    def register_reporter(self):
        self.register(
            metadata={
                "name": "Reporter",
                "purpose": "Writes the weekly report",
                "owner": "team-reports",
            }
        )

    @property
    def vouchers(self):
        return self.knowledge.vouchers

    def enter(self, signed=None):
        signed = signed or attested()
        self.vouchers.enter(signed, by=OPERATOR)
        return signed

    def state(self, signed):
        return self.vouchers.state(signed, by=OPERATOR)

    def pass_time(self, seconds):
        self.now += seconds * 1000

    def known(self, agent=AGENT):
        """Return what goes to Library about an agent, without the signed texts."""
        with self.store.read() as db:
            roots = self.vouchers.known(db, agent)
        return [
            (
                root["attestation"]["attestation_id"],
                *(statement["kind"] for statement in root["statements"]),
            )
            for root in roots
        ]

    def breaches(self):
        return self.knowledge.breaches.listed()

    def states(self):
        return [each["state"] for each in self.vouchers.listed()]


def found_by(judge, signed):
    """Return what somebody with a key would find about an attestation, or None."""
    if judge not in KEYS:
        return None
    named = {**signed, "adjudicator": judge, "person": SECOND}
    body = found(named, "misattestation", person=judge, at=NOW)
    return {**body, "attestation_digest": digest(signed)}


class Drafting(VoucherCase):
    def test_the_draft_says_what_somebody_would_stand_behind(self):
        self.assertEqual(self.vouchers.draft(AGENT), {**DRAFT, "zone_id": "zone:test"})

    def test_there_is_none_for_a_stranger(self):
        self.refused(404, "no such agent", self.vouchers.draft, OTHER)
        self.refused(404, "no such agent", self.vouchers.draft, [AGENT])


class Entering(VoucherCase):
    def test_what_somebody_signed_counts_and_stands_in_the_record(self):
        self.assertEqual(self.known(), [])
        signed = self.enter()
        self.assertEqual(self.known(), [("attestation-1",)])
        self.assertEqual(self.known(OTHER), [])
        record = self.records()[-1]
        self.assertEqual(record["record_type"], "system_event")
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(
            record["content"],
            {
                "event": "attestation_entered",
                "by": OPERATOR,
                "attestation": signed,
                "attestation_digest": digest(signed),
                "replaces": None,
            },
        )

    def test_it_stays_after_a_start(self):
        signed = self.enter()
        self.state(stated(signed, "withdraw-without-cause", at=NOW))
        self.open()
        self.assertEqual(self.known(), [("attestation-1", "withdraw-without-cause")])

    def test_a_crash_leaves_nothing_behind(self):
        with self.assertRaises(OSError):
            self.fail_to_record().vouchers.enter(attested(), by=OPERATOR)
        self.assertEqual(self.known(), [])

    def test_what_does_not_count_is_not_entered(self):
        less = {**DRAFT, "agent": {**DRAFT["agent"], "purpose": "Something else"}}
        for text, signed in (
            ("no attestation: .*signature", {"attestation_id": "x"}),
            ("no attestation: .*extra", {**attested(), "extra": 1}),
            ("signature: this is none of person:dana", attested(key=KEYS[SECOND])),
            ("signature: this is none of person:dana", attested(kid="key-9")),
            ("another agent or zone", attested({**DRAFT, "zone_id": "zone:x"})),
            ("in the future", attested(at=NOW + 1)),
            ("agent.purpose: .*Writes the weekly report", attested(less)),
        ):
            with self.subTest(text):
                self.refused(400, text, self.vouchers.enter, signed, by=OPERATOR)

    def test_the_agent_has_to_be_registered(self):
        draft = {**DRAFT, "agent": {**DRAFT["agent"], "agent_id": OTHER}}
        self.refused(
            404, "no such agent", self.vouchers.enter, attested(draft), by=OPERATOR
        )

    def test_one_that_has_ended_is_too_late(self):
        signed = attested(end_time=NOW + 10)
        self.pass_time(10)
        self.refused(400, "has ended", self.vouchers.enter, signed, by=OPERATOR)

    def key_until(self, at):
        """Start again with a key that ends then."""
        kid = KIDS[ATTESTOR]
        ended = {**ENTRIES[kid], "not_after": write_time(at * 1000)}
        self.entries = {**ENTRIES, kid: ended}
        self.open()

    def test_nobody_stands_behind_an_agent_longer_than_their_key_counts(self):
        """KTP-CORE 5.1: they are able to revoke. Without a key they are not."""
        self.key_until(NOW + 60)
        signed = attested(end_time=NOW + 61)
        self.refused(400, "end_time: .*key", self.vouchers.enter, signed, by=OPERATOR)
        self.enter(attested(end_time=NOW + 60))
        # Another declaration can let the key end earlier.
        self.key_until(NOW + 59)
        (found,) = self.vouchers.listed()
        self.assertEqual(found["state"], "unverifiable")

    def test_the_zone_has_the_judge_whom_somebody_knew(self):
        """They could be judged by anybody otherwise, or judge themselves."""
        signed = self.enter()
        for judge in ("Another Board", ATTESTOR, "team-reports"):
            with self.subTest(judge):
                rules = copy.deepcopy(JUDGED)
                rules["external_root"]["adjudicator"] = judge
                self.open(rules)
                (found,) = self.vouchers.listed()
                self.assertEqual(found["state"], "unverifiable")
                other = attested(name="attestation-2")
                text = f"adjudicator: {judge} is the judge"
                self.refused(400, text, self.vouchers.enter, other, by=OPERATOR)
                false = found_by(judge, signed)
                if false is not None:
                    text = "does not fit any more"
                    self.refused(409, text, self.vouchers.state, false, by=OPERATOR)

    def test_what_was_signed_for_an_earlier_registration_does_not_count(self):
        """It could describe the agent as it is again since."""
        self.pass_time(5)
        early = attested(at=NOW + 4)
        remove = self.knowledge.agents.remove
        change = self.knowledge.agents.change

        def rename(name):
            change(AGENT, {"metadata": {"name": name}}, by=OPERATOR)

        def there_and_back():
            rename("Somebody else")
            rename("Reporter")

        def register_again():
            remove(AGENT, by=OPERATOR)
            self.pass_time(1)
            self.register_reporter()

        for happens in (there_and_back, register_again):
            with self.subTest(happens.__name__):
                happens()
                enter = self.vouchers.enter
                self.refused(400, "start_time: .*changed", enter, early, by=OPERATOR)
        now = self.now // 1000
        change(AGENT, {"assurance_level": 3}, by=OPERATOR)
        self.pass_time(5)
        change(AGENT, {"transaction_count": 9}, by=OPERATOR)
        # Nobody has signed for that.
        self.enter(attested(at=now))

    def test_a_change_there_and_back_in_the_same_second_counts(self):
        signed = attested()
        for owner in ("team-others", "team-reports"):
            self.now += 100
            changes = {"metadata": {"owner": owner}}
            self.knowledge.agents.change(AGENT, changes, by=OPERATOR)
        self.refused(400, "since", self.vouchers.enter, signed, by=OPERATOR)
        self.pass_time(1)
        self.enter(attested(at=NOW + 1))

    def test_who_signs_in_the_second_of_the_registration(self):
        """A signature has whole seconds, and nothing else was there before."""
        self.now += 500
        self.register(agent_id=OTHER)
        signed = self.enter(attested(self.vouchers.draft(OTHER), at=NOW))
        self.assertEqual(self.known(OTHER), [(signed["attestation_id"],)])

    def test_a_zone_can_take_no_chain_this_long(self):
        rules = copy.deepcopy(JUDGED)
        rules["external_root"]["hop_bound"] = 1
        self.open(rules)
        self.refused(
            400, "over_hop_bound", self.vouchers.enter, attested(), by=OPERATOR
        )

    def test_no_name_is_there_twice(self):
        signed = self.enter()
        self.refused(409, "already", self.vouchers.enter, signed, by=OPERATOR)
        other = attested(person=SECOND)
        self.refused(409, "already", self.vouchers.enter, other, by=OPERATOR)

    def test_every_proof_of_the_agent_ends(self):
        """It says who stood behind the agent before."""
        told = []
        self.knowledge.agents.changed.append(lambda db, agent: told.append(agent))
        signed = self.enter()
        self.assertEqual(told, [AGENT])
        self.state(stated(signed, "withdraw-without-cause", at=NOW))
        self.assertEqual(told, [AGENT, AGENT])


class Replacing(VoucherCase):
    def test_two_people_can_stand_behind_an_agent(self):
        self.enter()
        self.enter(attested(person=SECOND, name="attestation-2"))
        self.assertEqual(self.known(), [("attestation-1",), ("attestation-2",)])

    def test_a_new_one_of_the_same_person_takes_the_place_of_the_old_one(self):
        """So they can correct what they said, and not only add to it."""
        self.enter(attested(exposure=HALF))
        self.enter(attested(name="attestation-2"))
        self.assertEqual(self.known(), [("attestation-2",)])
        content = self.records()[-1]["content"]
        self.assertEqual(content["replaces"], "attestation-1")

    def test_one_that_is_over_is_not_replaced(self):
        """What ended it stays the reason."""
        self.enter(attested(end_time=NOW + 60))
        self.pass_time(60)
        self.enter(attested(name="attestation-2", at=NOW + 60))
        self.assertIsNone(self.records()[-1]["content"]["replaces"])
        for purpose in ("Something else", DRAFT["agent"]["purpose"]):
            changes = {"metadata": {"purpose": purpose}}
            self.knowledge.agents.change(AGENT, changes, by=OPERATOR)
        self.enter(attested(name="attestation-3", at=NOW + 60))
        self.assertIsNone(self.records()[-1]["content"]["replaces"])
        self.pass_time(1)
        self.enter(attested(name="attestation-4", at=NOW + 61))
        self.assertEqual(self.records()[-1]["content"]["replaces"], "attestation-3")
        states = [each["state"] for each in self.vouchers.listed()]
        self.assertEqual(states, ["expired", "agent_changed", "replaced", "current"])

    def test_an_older_one_replaces_nothing(self):
        older = attested(name="attestation-0")
        self.pass_time(5)
        self.enter(attested(at=NOW + 5))
        self.refused(409, "newer", self.vouchers.enter, older, by=OPERATOR)

    def test_an_older_one_does_not_come_back_after_the_end(self):
        """KTP-CORE wants a new one after that."""
        older = attested(name="attestation-0")
        self.pass_time(5)
        self.enter(attested(at=NOW + 5, end_time=NOW + 60))
        self.pass_time(60)
        self.refused(409, "newer", self.vouchers.enter, older, by=OPERATOR)

    def test_what_was_signed_before_somebody_spoke_does_not_count_after_that(self):
        """Otherwise the operator could keep one, and nobody could really withdraw."""
        for finding in ("sustained", "rejected", "misattestation", None):
            for late in (0, 1):
                with self.subTest(finding=finding, late=late):
                    self.setUp()
                    signed = self.enter()
                    self.pass_time(20)
                    claim = stated(signed, "withdraw-for-cause")
                    if finding is not None:
                        self.state(claim)
                        self.state(found(signed, finding, claim))
                    else:
                        self.state(found(signed, "misattestation"))
                    self.pass_time(1)
                    new = attested(name="attestation-2", at=NOW + 20 + late)
                    if late:
                        self.enter(new)
                        self.assertEqual(self.known()[-1], ("attestation-2",))
                    else:
                        text = f"{JUDGE} .*attestation-1"
                        self.refused(409, text, self.vouchers.enter, new, by=OPERATOR)

    def test_neither_another_key_nor_a_cause_lets_anybody_renew(self):
        """KTP-CORE 5.1: irrevocably non-renewable."""
        signed = self.enter()
        self.state(stated(signed, "withdraw-without-cause", at=NOW))
        self.pass_time(20)
        claim = stated(signed, "withdraw-for-cause")
        self.state(claim)
        self.state(found(signed, "rejected", claim))
        self.pass_time(10)
        text, enter = "cannot be renewed", self.vouchers.enter
        new = attested(name="attestation-2", at=NOW + 30)
        self.refused(409, text, enter, new, by=OPERATOR)

        self.setUp()
        signed = self.enter()
        self.state(stated(signed, "withdraw-without-cause", at=NOW))
        self.pass_time(10)
        self.replace_key()
        new = attested(name="attestation-2", at=NOW + 10, **self.new_key)
        self.refused(409, text, self.vouchers.enter, new, by=OPERATOR)

    def replace_key(self):
        """Start again with another key for who attested, and without the last one."""
        entry = {**ENTRIES[KIDS[SECOND]], "person": ATTESTOR}
        others = {k: v for k, v in ENTRIES.items() if k == KIDS[JUDGE]}
        self.entries = {**others, "key-new": entry}
        self.new_key = {"key": KEYS[SECOND], "kid": "key-new"}
        self.open()

    def test_another_key_answers_no_cause(self):
        signed = self.enter()
        self.pass_time(10)
        self.state(stated(signed, "withdraw-for-cause"))
        self.replace_key()
        self.pass_time(10)
        new = attested(name="attestation-2", at=NOW + 20, **self.new_key)
        self.refused(409, JUDGE, self.vouchers.enter, new, by=OPERATOR)

    def test_who_withdrew_without_a_cause_cannot_renew(self):
        """KTP-CORE 5.1: irrevocably non-renewable. It holds until its end."""
        signed = self.enter()
        self.state(stated(signed, "withdraw-without-cause", at=NOW))
        self.pass_time(DAY)
        new = attested(name="attestation-2", at=NOW + DAY)
        self.refused(409, "cannot be renewed", self.vouchers.enter, new, by=OPERATOR)
        self.enter(attested(person=SECOND, name="attestation-3", at=NOW + DAY))
        self.now = (END - 1) * 1000
        late = attested(name="attestation-4", at=END - 1, end_time=END + DAY)
        self.refused(409, "cannot be renewed", self.vouchers.enter, late, by=OPERATOR)
        self.pass_time(1)
        self.enter(attested(name="attestation-5", at=END, end_time=END + DAY))

    def test_what_was_signed_before_the_end_does_not_count_after_it(self):
        """Otherwise somebody could keep it until the last one has ended."""
        for kind in ("withdraw-without-cause", CAUSE_KIND):
            with self.subTest(kind=kind):
                self.setUp()
                signed = self.enter(attested(end_time=NOW + 100))
                self.pass_time(15)
                self.state(stated(signed, kind, at=NOW + 15))
                self.pass_time(85)
                for at in (NOW + 40, NOW + 99):
                    new = attested(name="attestation-2", at=at)
                    enter = self.vouchers.enter
                    self.refused(409, "attestation-1", enter, new, by=OPERATOR)
                self.enter(attested(name="attestation-3", at=NOW + 100))

    def test_one_that_was_replaced_can_still_be_found_false(self):
        """KTP-CORE 5.1: at any time before its declared end."""
        signed = self.enter()
        self.pass_time(10)
        self.enter(attested(name="attestation-2", at=NOW + 10))
        self.pass_time(10)
        self.state(found(signed, "misattestation", at=NOW + 9))
        self.assertEqual(self.states(), ["misattestation", "current"])
        self.assertEqual(
            self.known(), [("attestation-1", "finding"), ("attestation-2",)]
        )

    def test_what_is_over_already_is_not_overtaken(self):
        for ending in ("agent_changed", "expired"):
            with self.subTest(ending):
                self.setUp()
                signed = self.enter()
                self.pass_time(10)
                self.enter(
                    attested(name="attestation-2", at=NOW + 10, end_time=NOW + 20)
                )
                if ending == "agent_changed":
                    self.change(metadata={"name": "Somebody else"})
                self.pass_time(9 if ending == "agent_changed" else 10)
                self.state(stated(signed, "withdraw-for-cause"))
                self.assertEqual(self.states(), ["for_cause_pending", ending])

    def test_the_order_of_entering_two_files_changes_nothing(self):
        """Otherwise the operator could keep one back, and choose what counts."""
        for kind, at, state in (
            ("finding", NOW + 10, "misattestation"),
            ("finding", NOW + 20, "misattestation"),
            ("withdraw-for-cause", NOW + 9, "for_cause_pending"),
            ("withdraw-for-cause", NOW + 20, "for_cause_pending"),
        ):
            for new_one_first in (True, False):
                with self.subTest(kind=kind, at=at, new_one_first=new_one_first):
                    self.setUp()
                    signed = self.enter()
                    new = attested(name="attestation-2", at=NOW + 10)
                    self.pass_time(20)
                    if kind == "finding":
                        said = found(signed, "misattestation", at=at)
                    else:
                        said = stated(signed, kind, at=at)
                    if new_one_first:
                        self.enter(new)
                        self.state(said)
                        self.assertEqual(self.states(), [state, "overtaken"])
                        contents = [record["content"] for record in self.records()]
                        self.assertIn(
                            {
                                "event": "attestation_ended",
                                "attestation_id": "attestation-2",
                                "why": "overtaken",
                            },
                            contents,
                        )
                    else:
                        self.state(said)
                        text = "attestation-1"
                        self.refused(409, text, self.vouchers.enter, new, by=OPERATOR)
                    self.assertEqual(self.known(), [("attestation-1", kind)])
                    self.assertEqual(
                        len(self.breaches()), int(kind == "withdraw-for-cause")
                    )

    def test_what_is_said_about_one_ends_no_other_attestation(self):
        signed = self.enter()
        self.enter(attested(person=SECOND, name="attestation-2"))
        self.register(agent_id=OTHER)
        about = {**DRAFT["agent"], "agent_id": OTHER, **self.other_names()}
        self.enter(attested({**DRAFT, "agent": about}, name="attestation-3"))
        self.pass_time(20)
        self.state(stated(signed, "withdraw-for-cause"))
        self.assertEqual(self.states(), ["for_cause_pending", "current", "current"])
        # Library hears of both, whoever has the last word.
        self.assertEqual(
            self.known(),
            [("attestation-1", "withdraw-for-cause"), ("attestation-2",)],
        )

    def other_names(self):
        with self.store.read() as db:
            found = self.knowledge.agents.find(db, OTHER)
        return {"lineage_id": found["lineage_id"], **found["metadata"]}

    def test_one_that_was_found_false_stays_that(self):
        signed = self.enter()
        self.pass_time(20)
        self.state(found(signed, "misattestation"))
        self.pass_time(1)
        self.enter(attested(name="attestation-2", at=NOW + 21))
        states = [each["state"] for each in self.vouchers.listed()]
        self.assertEqual(states, ["misattestation", "current"])

    def test_nobody_withdraws_for_cause_and_attests_again_before_the_decision(self):
        signed = self.enter()
        self.pass_time(10)
        claim = stated(signed, "withdraw-for-cause")
        self.state(claim)
        new = attested(name="attestation-2", at=NOW + 10)
        self.refused(409, JUDGE, self.vouchers.enter, new, by=OPERATOR)
        self.pass_time(10)
        self.state(found(signed, "rejected", claim))
        self.pass_time(1)
        self.enter(attested(name="attestation-2", at=NOW + 21))
        self.assertEqual(self.known()[-1], ("attestation-2",))


class Withdrawing(VoucherCase):
    def setUp(self):
        super().setUp()
        self.signed = self.enter()
        self.pass_time(10)
        self.claim = stated(self.signed, "withdraw-for-cause")

    def test_without_a_cause_it_holds_until_its_end(self):
        ended = stated(self.signed, "withdraw-without-cause")
        self.assertIsNone(self.state(ended))
        self.assertEqual(self.known(), [("attestation-1", "withdraw-without-cause")])
        self.assertEqual(self.breaches(), [])
        record = self.records()[-1]
        self.assertEqual(record["record_type"], "system_event")
        self.assertEqual(
            record["content"],
            {
                "event": "attestation_statement_entered",
                "by": OPERATOR,
                "statement": ended,
                "statement_digest": digest(ended),
                "breach_id": None,
            },
        )

    def test_a_cause_is_a_breach_of_the_agent(self):
        """KTP-REPAIR: by the act that gave the cause, and not by the withdrawal."""
        name = self.state(self.claim)
        (breach,) = self.breaches()
        self.assertEqual(breach["breach_id"], name)
        self.assertEqual(breach["agent_id"], AGENT)
        self.assertEqual(breach["entry_class"], "withdrawal-for-cause")
        self.assertEqual(breach["reason"], CAUSE["reason"])
        self.assertEqual(breach["breached_at"], write_time(CAUSE["happened_at"] * 1000))
        self.assertEqual(breach["affected"], [ATTESTOR])
        self.assertEqual(breach["parties"], {ATTESTOR: [ATTESTOR]})
        self.assertEqual(
            self.events()[-2:], ["breach_entered", "attestation_statement_entered"]
        )
        self.assertEqual(self.records()[-1]["content"]["breach_id"], name)
        self.assertEqual(self.known(), [("attestation-1", "withdraw-for-cause")])

    def test_a_crash_leaves_no_half_of_it(self):
        with self.assertRaises(OSError):
            self.fail_to_record().vouchers.state(self.claim, by=OPERATOR)
        self.assertEqual(self.known(), [("attestation-1",)])
        self.assertEqual(self.breaches(), [])

    def test_the_judge_decides_whether_there_was_a_breach(self):
        for finding, stays in (
            ("sustained", True),
            ("rejected", False),
            ("misattestation", False),
        ):
            with self.subTest(finding):
                self.setUp()
                name = self.state(self.claim)
                self.pass_time(10)
                self.state(found(self.signed, finding, self.claim))
                left = [breach["breach_id"] for breach in self.breaches()]
                self.assertEqual(left, [name] if stays else [])
                self.assertEqual("breach_withdrawn" in self.events(), not stays)

    def test_only_the_judge_takes_back_a_breach_for_a_cause(self):
        """Somebody else has signed that there was one."""
        name = self.state(self.claim)
        withdraw = self.knowledge.breaches.withdraw
        text = f"{JUDGE}.* repair"
        self.refused(409, text, withdraw, name, "It was a mistake", by=OPERATOR)
        self.pass_time(10)
        self.state(found(self.signed, "sustained", self.claim))
        self.refused(409, text, withdraw, name, "It was a mistake", by=OPERATOR)
        self.assertEqual([b["breach_id"] for b in self.breaches()], [name])

    def test_a_false_attestation_is_no_breach_of_the_agent(self):
        self.state(self.claim)
        self.pass_time(10)
        self.state(found(self.signed, "misattestation"))
        self.assertEqual(len(self.breaches()), 1)
        kinds = ("attestation-1", "withdraw-for-cause", "finding")
        self.assertEqual(self.known(), [kinds])

    def test_nothing_is_said_twice(self):
        ended = stated(self.signed, "withdraw-without-cause")
        self.state(ended)
        again = stated(self.signed, "withdraw-without-cause", at=NOW + 9)
        self.refused(409, "already", self.vouchers.state, again, by=OPERATOR)
        # Who learns of a cause later can still say so.
        self.state(self.claim)
        for kind in ("withdraw-without-cause", "withdraw-for-cause"):
            more = stated(self.signed, kind, at=NOW + 9)
            self.refused(409, "already", self.vouchers.state, more, by=OPERATOR)
        self.pass_time(10)
        self.state(found(self.signed, "sustained", self.claim))
        other = found(self.signed, "rejected", self.claim)
        self.refused(409, "already", self.vouchers.state, other, by=OPERATOR)
        self.state(found(self.signed, "misattestation"))
        self.setUp()
        self.state(self.claim)
        self.refused(409, "already", self.vouchers.state, ended, by=OPERATOR)
        self.state(found(self.signed, "misattestation", at=NOW + 10))
        self.refused(
            409,
            "already",
            self.vouchers.state,
            found(self.signed, "misattestation", at=NOW + 9),
            by=OPERATOR,
        )

    def test_what_is_wrong_changes_nothing(self):
        for status, text, signed in (
            (404, "no such attestation", {}),
            (404, "no such attestation", {"attestation_id": ["x"]}),
            (404, "no such attestation", {**self.claim, "attestation_id": "x"}),
            (400, "kind", {**self.claim, "kind": "forgive"}),
            (400, "another attestation", {**self.claim, "zone_id": "x"}),
            (400, "signature", {**self.claim, "reason": "Something else"}),
            (400, "signature", stated(self.signed, CAUSE_KIND, key=KEYS[SECOND])),
            (400, "in the future", stated(self.signed, CAUSE_KIND, at=NOW + 11)),
            (
                400,
                "another withdrawal",
                found(self.signed, "sustained", self.claim, at=NOW + 10),
            ),
            (
                400,
                f"{SECOND}: .*{JUDGE}",
                judged_by(SECOND, self.signed),
            ),
        ):
            with self.subTest(text):
                self.refused(status, text, self.vouchers.state, signed, by=OPERATOR)

    def test_a_key_that_has_ended_says_nothing_new(self):
        """Whoever finds it later could write any date before its end."""
        kid = KIDS[JUDGE]
        ended = {**ENTRIES[kid], "not_after": write_time((NOW + 30) * 1000)}
        self.entries = {**ENTRIES, kid: ended}
        self.open()
        self.state(self.claim)
        judged = found(self.signed, "rejected", self.claim, at=NOW + 29)
        self.now = (NOW + 30) * 1000
        self.refused(
            400, "key does not count any more", self.vouchers.state, judged, by=OPERATOR
        )
        self.now -= 1
        self.state(judged)

    def test_a_claim_digest_is_a_text(self):
        for wrong in ([], {}, 1):
            signed = {**self.claim, "claim_digest": wrong}
            self.refused(
                400, "extra|unknown|claim", self.vouchers.state, signed, by=OPERATOR
            )

    def test_who_signed_nothing_learns_nothing(self):
        """Everybody with a certificate for that can ask."""
        self.enter(attested(name="attestation-2", at=NOW + 10))
        wrong = {**self.claim, "reason": "Something else"}
        self.refused(400, "signature", self.vouchers.state, wrong, by=OPERATOR)
        self.now = END * 1000
        self.refused(400, "signature", self.vouchers.state, wrong, by=OPERATOR)

    def test_a_declaration_that_does_not_fit_names_nobody(self):
        """Whoever asks can be outside the zone, and has to sign something first."""
        other = copy.deepcopy(JUDGED)
        other["external_root"]["adjudicator"] = SECOND
        without = {kid: ENTRIES[kid] for kid in ENTRIES if kid != KIDS[ATTESTOR]}
        for entries, body in ((without, None), (ENTRIES, other)):
            self.entries = entries
            self.open(body)
            with self.assertRaises(Refusal) as caught:
                self.vouchers.state(self.claim, by=OPERATOR)
            self.assertEqual(caught.exception.status, 409)
            text = str(caught.exception.args)
            for name in (ATTESTOR, SECOND, JUDGE, "key-"):
                self.assertNotIn(name, text)

    def test_after_the_end_nobody_can_say_anything(self):
        """KTP-CORE 5.1: a finding comes before the declared end."""
        self.state(self.claim)
        late = found(self.signed, "sustained", self.claim)
        self.now = END * 1000
        self.refused(409, "has ended", self.vouchers.state, late, by=OPERATOR)
        self.pass_time(-1)
        self.state(late)


CAUSE_KIND = "withdraw-for-cause"


class Changing(VoucherCase):
    """Somebody stands behind an agent as they know it."""

    def test_other_software_changes_nothing(self):
        self.enter()
        software = {**registration()["software"], "model_digest": some_digest(9)}
        self.change(software=software)
        self.assertEqual(self.known(), [("attestation-1",)])

    def test_another_name_purpose_or_owner_ends_it_for_good(self):
        for name in ("name", "purpose", "owner"):
            with self.subTest(name):
                self.setUp()
                self.enter()
                before = DRAFT["agent"][name]
                self.change(metadata={name: "Something else"})
                self.assertEqual(self.known(), [])
                contents = [record["content"] for record in self.records()]
                self.assertIn(
                    {
                        "event": "attestation_ended",
                        "attestation_id": "attestation-1",
                        "why": "agent_changed",
                    },
                    contents,
                )
                self.change(metadata={name: before})
                self.assertEqual(self.known(), [])
                self.assertEqual(self.events().count("attestation_ended"), 1)
                self.enter(attested(name="attestation-2"))
                self.assertEqual(self.known(), [("attestation-2",)])

    def test_all_of_them_end_then(self):
        self.enter()
        self.enter(attested(person=SECOND, name="attestation-2"))
        self.change(metadata={"name": "Something else"})
        self.assertEqual(self.known(), [])
        states = [each["state"] for each in self.vouchers.listed()]
        self.assertEqual(states, ["agent_changed", "agent_changed"])

    def test_a_change_hides_no_cause(self):
        """external-root.md: the proof says that it is open, and later that it was."""
        kinds = ("attestation-1", "withdraw-for-cause")
        for first in ("cause", "change"):
            with self.subTest(first=first):
                self.setUp()
                claim = stated(self.enter(), "withdraw-for-cause")
                self.pass_time(10)
                steps = [
                    lambda claim=claim: self.state(claim),
                    lambda: self.change(metadata={"name": "Something else"}),
                ]
                for step in steps if first == "cause" else reversed(steps):
                    step()
                self.assertEqual(self.known(), [kinds])
                (shown,) = self.vouchers.listed()
                self.assertEqual(shown["state"], "for_cause_pending")
                self.now = END * 1000
                self.assertEqual(self.known(), [kinds])
                (shown,) = self.vouchers.listed()
                self.assertEqual(shown["state"], "unresolved_lapse")

    def test_one_that_has_ended_does_not_end_again(self):
        self.enter()
        self.now = END * 1000
        self.change(metadata={"name": "Something else"})
        self.assertNotIn("attestation_ended", self.events())

    def test_who_is_removed_starts_without_any(self):
        self.enter()
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.assertIn("attestation_ended", self.events())
        self.register(
            metadata=dict(
                name="Reporter",
                purpose="Writes the weekly report",
                owner="team-reports",
            )
        )
        self.assertEqual(self.known(), [])

    def test_a_change_saves_no_agent_from_a_cause(self):
        signed = self.enter()
        self.pass_time(6)
        self.change(metadata={"name": "Somebody else"})
        self.pass_time(10)
        claim = stated(signed, "withdraw-for-cause")
        self.assertIsNotNone(self.state(claim))
        self.assertEqual(len(self.breaches()), 1)
        self.pass_time(10)
        self.state(found(signed, "rejected", claim))
        self.assertEqual(self.breaches(), [])

    def test_a_change_right_before_they_signed_ends_nothing(self):
        """They signed in the same second, for what the agent was by then."""
        for way in ("changed", "registered"):
            with self.subTest(way):
                self.setUp()
                if way == "changed":
                    self.change(metadata={"owner": "team-others"})
                    self.pass_time(10)
                    self.change(metadata={"owner": "team-reports"})
                else:
                    # As if nobody had known it before.
                    with self.store.write() as db:
                        db.execute("DELETE FROM agents")
                    self.now += 10_500
                    self.register_reporter()
                self.pass_time(1)
                signed = self.enter(attested(at=NOW + 10))
                self.pass_time(10)
                late = stated(signed, CAUSE_KIND, at=NOW + 21, happened_at=NOW + 15)
                self.state(late)
                (breach,) = self.breaches()
                self.assertEqual(breach["terminator"], "team-reports")

    def test_a_cause_from_after_the_change_is_none_of_theirs(self):
        """They have signed for something else, and the breach would be somebody's who
        has nothing to do with it."""
        others = {"metadata": {"owner": "team-others"}, "lineage_id": "lineage-2"}
        for replaced in (False, True):
            for change in ("owner", "lineage"):
                with self.subTest(replaced=replaced, change=change):
                    self.setUp()
                    signed = self.enter()
                    if replaced:
                        self.enter(attested(name="attestation-2"))
                    self.pass_time(10)
                    if change == "owner":
                        self.change(metadata=others["metadata"])
                    else:
                        self.knowledge.agents.remove(AGENT, by=OPERATOR)
                        self.register(
                            metadata={
                                name: DRAFT["agent"][name]
                                for name in ("name", "purpose", "owner")
                            },
                            lineage_id="lineage-2",
                        )
                    self.pass_time(10)
                    late = stated(signed, CAUSE_KIND, at=NOW + 20, happened_at=NOW + 10)
                    self.refused(
                        409, "had changed", self.vouchers.state, late, by=OPERATOR
                    )
                    self.assertEqual(self.breaches(), [])
                    before = stated(
                        signed, CAUSE_KIND, at=NOW + 20, happened_at=NOW + 9
                    )
                    self.state(before)
                    (breach,) = self.breaches()
                    self.assertEqual(breach["lineage_id"], "lineage-1")
                    self.assertEqual(breach["terminator"], "team-reports")

    def test_no_way_back_from_a_change(self):
        """The attestation ended with the first change."""
        for way in ("changed", "removed", "registered again"):
            for replaced in (False, True):
                with self.subTest(way=way, replaced=replaced):
                    self.setUp()
                    signed = self.enter()
                    if replaced:
                        self.enter(attested(name="attestation-2"))
                    self.pass_time(10)
                    if way == "changed":
                        self.change(metadata={"owner": "team-others"})
                        self.pass_time(5)
                        self.change(metadata={"owner": "team-reports"})
                    else:
                        self.knowledge.agents.remove(AGENT, by=OPERATOR)
                        self.pass_time(5)
                        if way == "registered again":
                            self.register_reporter()
                    self.pass_time(5)
                    for happened in (10, 12, 17):
                        late = stated(
                            signed, CAUSE_KIND, happened_at=NOW + happened, at=NOW + 20
                        )
                        state = self.vouchers.state
                        self.refused(409, "had changed", state, late, by=OPERATOR)
                    self.state(
                        stated(signed, CAUSE_KIND, happened_at=NOW + 9, at=NOW + 20)
                    )
                    self.assertEqual(len(self.breaches()), 1)

    def test_other_changes_end_nothing(self):
        signed = self.enter()
        self.pass_time(5)
        self.change(assurance_level=2)
        self.pass_time(5)
        self.change(assurance_level=1)
        self.pass_time(10)
        self.state(stated(signed, CAUSE_KIND, happened_at=NOW + 17, at=NOW + 20))
        self.assertEqual(len(self.breaches()), 1)

    def test_a_cause_from_before_belongs_to_who_answered_then(self):
        self.pass_time(10)
        self.change(metadata={"owner": "team-others"})
        self.pass_time(10)
        about = {**DRAFT["agent"], "owner": "team-others"}
        signed = self.enter(attested({**DRAFT, "agent": about}, at=NOW + 20))
        self.state(stated(signed, CAUSE_KIND, at=NOW + 20, happened_at=NOW + 5))
        self.assertEqual(self.breaches()[0]["terminator"], "team-reports")

    def test_the_judge_cannot_become_the_owner_and_judge(self):
        signed = self.enter()
        self.pass_time(10)
        claim = stated(signed, CAUSE_KIND)
        self.state(claim)
        self.change(metadata={"owner": JUDGE.upper()})
        self.pass_time(10)
        for finding in (
            found(signed, "rejected", claim),
            found(signed, "misattestation"),
        ):
            text = "their own case"
            self.refused(409, text, self.vouchers.state, finding, by=OPERATOR)
        self.assertEqual(len(self.breaches()), 1)
        self.change(metadata={"owner": "team-reports"})
        self.state(found(signed, "rejected", claim))
        self.assertEqual(self.breaches(), [])

    def test_the_judge_takes_back_no_breach_of_their_own(self):
        """They answered for the agent when it happened, and somebody else does now."""
        self.change(metadata={"owner": JUDGE.lower()})
        self.pass_time(10)
        self.change(metadata={"owner": "team-reports"})
        self.pass_time(10)
        signed = self.enter(attested(at=NOW + 20))
        self.pass_time(5)
        claim = stated(signed, CAUSE_KIND, happened_at=NOW + 5, at=NOW + 22)
        self.state(claim)
        for remove in (False, True):
            if remove:
                self.knowledge.agents.remove(AGENT, by=OPERATOR)
            for finding in ("rejected", "sustained", "misattestation"):
                with self.subTest(finding=finding, remove=remove):
                    said = found(signed, finding, claim, at=NOW + 24)
                    state = self.vouchers.state
                    self.refused(409, "their own case", state, said, by=OPERATOR)
        (breach,) = self.breaches()
        self.assertEqual(breach["terminator"], JUDGE.lower())

    def test_the_judge_can_decide_about_an_agent_that_was_removed(self):
        signed = self.enter()
        self.pass_time(10)
        claim = stated(signed, CAUSE_KIND)
        self.state(claim)
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.pass_time(10)
        self.state(found(signed, "rejected", claim))
        self.assertEqual(self.breaches(), [])

    def test_a_replaced_one_is_over(self):
        signed = self.enter()
        self.enter(attested(name="attestation-2"))
        ended = stated(signed, "withdraw-without-cause", at=NOW)
        self.refused(409, "attestation-2", self.vouchers.state, ended, by=OPERATOR)


class Ending(VoucherCase):
    def test_the_last_one_says_why_there_is_none(self):
        self.enter()
        self.enter(attested(person=SECOND, name="attestation-2", end_time=NOW + 10))
        self.pass_time(9)
        self.assertEqual(self.known(), [("attestation-1",), ("attestation-2",)])
        self.pass_time(1)
        self.assertEqual(self.known(), [("attestation-1",)])
        self.now = END * 1000
        self.assertEqual(self.known(), [("attestation-1",)])

    def test_of_two_that_end_together_the_newer_one_says_it(self):
        self.enter()
        self.enter(attested(person=SECOND, name="attestation-2"))
        self.now = END * 1000
        self.assertEqual(self.known(), [("attestation-2",)])

    def test_with_a_clock_that_nobody_trusts_nothing_has_lapsed(self):
        signed = self.enter()
        self.pass_time(10)
        self.state(stated(signed, "withdraw-for-cause"))
        self.now = END * 1000
        self.clock.distrust()
        self.vouchers.look()
        self.assertNotIn("attestation_claim_unresolved", self.events())
        self.clock.trust()
        self.vouchers.look()
        self.assertIn("attestation_claim_unresolved", self.events())

    def test_a_cause_that_nobody_judged_is_recorded_as_unresolved(self):
        signed = self.enter()
        self.pass_time(10)
        claim = stated(signed, "withdraw-for-cause")
        name = self.state(claim)
        self.now = END * 1000 - 1
        self.vouchers.look()
        self.assertNotIn("attestation_claim_unresolved", self.events())
        self.pass_time(1)
        self.vouchers.look()
        self.vouchers.look()
        self.assertEqual(self.events().count("attestation_claim_unresolved"), 1)
        record = self.records()[-1]
        self.assertEqual(record["record_type"], "system_event")
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(
            record["content"],
            {
                "event": "attestation_claim_unresolved",
                "attestation_id": "attestation-1",
                "claim_digest": digest(claim),
            },
        )
        # KTP-CORE 5.1: this decides nothing. So the breach stays as well.
        self.assertEqual([b["breach_id"] for b in self.breaches()], [name])

    def test_a_judged_one_is_not(self):
        signed = self.enter()
        self.pass_time(20)
        claim = stated(signed, "withdraw-for-cause")
        self.state(claim)
        self.state(found(signed, "sustained", claim))
        self.now = END * 1000
        self.vouchers.look()
        self.assertNotIn("attestation_claim_unresolved", self.events())

    def test_a_finding_about_the_attestation_answers_no_cause(self):
        signed = self.enter()
        self.pass_time(20)
        self.state(stated(signed, "withdraw-for-cause"))
        self.state(found(signed, "misattestation"))
        self.now = END * 1000
        self.vouchers.look()
        self.assertIn("attestation_claim_unresolved", self.events())

    def test_the_jobs_of_the_oracle_look(self):
        self.assertIn(self.vouchers.look, self.knowledge.jobs)


class Showing(VoucherCase):
    def test_the_file_for_the_judge_has_everything(self):
        signed = self.enter()
        self.pass_time(10)
        claim = stated(signed, "withdraw-for-cause")
        self.state(claim)
        self.pass_time(10)
        self.state(found(signed, "sustained", claim))
        case = self.vouchers.case("attestation-1")
        self.assertEqual(case["attestation"], signed)
        self.assertEqual(case["statements"][0], claim)
        self.assertEqual(set(case["keys"]), {KIDS[ATTESTOR], KIDS[JUDGE]})
        check_case(case)
        self.refused(404, "no such attestation", self.vouchers.case, "x")

    def test_no_file_for_the_judge_without_the_key_of_who_signed(self):
        """Without it the judge can check nothing."""
        self.enter()
        self.entries = {kid: ENTRIES[kid] for kid in ENTRIES if kid != KIDS[ATTESTOR]}
        self.open()
        self.refused(409, f"no key of {ATTESTOR}", self.vouchers.case, "attestation-1")

    def test_what_the_operator_sees(self):
        signed = self.enter()
        self.pass_time(10)
        about = {
            "attestation_id": "attestation-1",
            "agent_id": AGENT,
            "person": ATTESTOR,
            "adjudicator": JUDGE,
            "institution": signed["institution"],
            "exposure": signed["exposure"],
            "start_time": write_time(NOW * 1000),
            "end_time": write_time(END * 1000),
        }
        self.assertEqual(self.vouchers.listed(), [{**about, "state": "current"}])
        self.state(stated(signed, "withdraw-without-cause"))
        self.assertEqual(self.vouchers.listed()[0]["state"], "non_renewable")
        self.state(stated(signed, "withdraw-for-cause"))
        self.assertEqual(self.vouchers.listed()[0]["state"], "for_cause_pending")
        self.now = END * 1000
        self.assertEqual(self.vouchers.listed()[0]["state"], "unresolved_lapse")

    def test_one_that_was_replaced_or_whose_agent_changed(self):
        self.enter()
        self.enter(attested(name="attestation-2"))
        states = [each["state"] for each in self.vouchers.listed()]
        self.assertEqual(states, ["replaced", "current"])
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        states = [each["state"] for each in self.vouchers.listed()]
        self.assertEqual(states, ["replaced", "agent_changed"])

    def warned(self):
        return [
            text
            for text in self.vouchers.warnings()
            if "attest" in text or "stands behind" in text
        ]

    def test_the_status_says_what_ends_soon(self):
        signed = self.enter()
        self.assertEqual(self.warned(), [])
        self.now = (END - 14 * DAY) * 1000
        (text,) = self.warned()
        self.assertRegex(text, f"{ATTESTOR} .*{AGENT}.* until ")
        # Somebody else stands behind it for longer.
        self.enter(
            attested(
                person=SECOND,
                name="attestation-2",
                at=END - 14 * DAY,
                end_time=END + 90 * DAY,
            )
        )
        self.assertEqual(self.warned(), [])
        self.assertEqual(signed["end_time"], END)

    def test_one_that_was_replaced_does_not_hide_that(self):
        self.enter()
        self.enter(attested(name="attestation-2", end_time=NOW + DAY))
        (text,) = self.warned()
        self.assertRegex(text, f"{ATTESTOR} stands behind {AGENT} until")

    def test_the_status_says_who_has_to_decide(self):
        signed = self.enter()
        self.pass_time(20)
        claim = stated(signed, "withdraw-for-cause")
        self.state(claim)
        (text,) = self.warned()
        self.assertRegex(text, f"{JUDGE} has to decide .*attestation-1")
        # After the end it is too late.
        self.now, before = END * 1000, self.now
        self.assertEqual(self.warned(), [])
        self.now = before
        self.state(found(signed, "sustained", claim))
        self.assertEqual(self.warned(), [])

    def test_neither_a_finding_nor_a_key_hides_that(self):
        signed = self.enter()
        self.pass_time(20)
        self.state(stated(signed, "withdraw-for-cause"))
        self.state(found(signed, "misattestation"))
        self.assertRegex(self.warned()[0], f"{JUDGE} has to decide .*attestation-1")
        self.assertEqual(len(self.warned()), 2)
        self.entries = {kid: ENTRIES[kid] for kid in ENTRIES if kid != KIDS[ATTESTOR]}
        self.open()
        self.assertRegex(self.warned()[0], f"{JUDGE} has to decide .*attestation-1")

    def test_without_a_key_or_with_another_judge_what_was_said_stays_visible(self):
        """The status page itself wants the key of who attested something false gone."""
        other = copy.deepcopy(JUDGED)
        other["external_root"]["adjudicator"] = SECOND
        without = {kid: ENTRIES[kid] for kid in ENTRIES if kid != KIDS[ATTESTOR]}
        for said, state, text in (
            ("cause", "for_cause_pending", f"{JUDGE} has to decide .*attestation-1"),
            ("false", "misattestation", f"{JUDGE} has to decide .*attestation-1"),
            ("sustained", "for_cause_sustained", None),
            ("rejected", "for_cause_rejected", "attested something false"),
            ("misattestation", "misattestation", "attested something false"),
            ("both", "misattestation", "attested something false"),
        ):
            for change in ("key", "judge"):
                with self.subTest(said=said, change=change):
                    self.entries = ENTRIES
                    self.setUp()
                    signed = self.enter()
                    self.pass_time(20)
                    claim = stated(signed, "withdraw-for-cause")
                    if said != "misattestation":
                        self.state(claim)
                    if said in ("both", "false"):
                        self.state(found(signed, "misattestation"))
                    if said == "both":
                        self.state(found(signed, "sustained", claim))
                    elif said not in ("cause", "false"):
                        answered = None if said == "misattestation" else claim
                        self.state(found(signed, said, answered))
                    self.assertEqual(self.by_library(), state)
                    self.assertEqual(self.states(), [state])
                    self.entries = ENTRIES if change == "judge" else without
                    self.open(other if change == "judge" else None)
                    self.assertEqual(self.states(), [state])
                    warned = self.warned()
                    if text is not None:
                        self.assertTrue(any(re.search(text, each) for each in warned))
                    self.assertEqual(
                        any("can withdraw it or judge" in each for each in warned),
                        said in ("cause", "false"),
                    )
                    self.now = END * 1000
                    expected = "unresolved_lapse" if said == "cause" else state
                    self.assertEqual(self.states(), [expected])

    def by_library(self):
        """Return why nobody gives an agent credit, in the word of Library."""
        with self.store.read() as db:
            roots = self.vouchers.known(db, AGENT)
        known = SimpleNamespace(roots=roots, agent={"generation": 3})
        found = Roots.of(self.rules.policy, AGENT, known)
        return no_credit_reason(found.select(evaluated_at=self.now // 1000))

    def test_nobody_but_the_judge_of_an_attestation_is_named(self):
        """The rules can name another one since."""
        signed = self.enter()
        self.pass_time(10)
        name = self.state(stated(signed, "withdraw-for-cause"))
        other = copy.deepcopy(JUDGED)
        other["external_root"]["adjudicator"] = SECOND
        self.open(other)
        (shown,) = self.vouchers.listed()
        self.assertEqual(shown["adjudicator"], JUDGE)
        self.assertTrue(any(f"{JUDGE} has to decide" in e for e in self.warned()))
        text = f"Only {JUDGE}"
        self.refused(
            409, text, self.knowledge.breaches.withdraw, name, "x", by=OPERATOR
        )
        draft = self.vouchers.draft(AGENT)
        new = attested(draft, name="attestation-2", at=NOW + 10)
        self.refused(409, f"First {JUDGE}", self.vouchers.enter, new, by=OPERATOR)

    def test_the_status_says_that_nobody_can_judge(self):
        self.entries = {kid: ENTRIES[kid] for kid in ENTRIES if kid != KIDS[JUDGE]}
        self.open()
        self.assertEqual(self.vouchers.warnings(), [])
        self.enter()
        (text,) = self.vouchers.warnings()
        self.assertRegex(text, f"no key of {JUDGE}")
        self.now = END * 1000
        self.assertEqual(self.vouchers.warnings(), [])

    def test_the_status_says_who_attested_something_false(self):
        signed = self.enter()
        self.pass_time(20)
        self.state(found(signed, "misattestation"))
        (text,) = self.warned()
        self.assertRegex(text, f"{ATTESTOR} attested something false")

    def test_a_zone_that_takes_no_chain_this_long_any_more(self):
        self.enter()
        rules = json.loads(json.dumps(JUDGED))
        rules["external_root"]["hop_bound"] = 1
        self.open(rules)
        self.assertEqual(self.states(), ["over_hop_bound"])
        (text,) = self.warned()
        self.assertRegex(text, "attestation-1 .*hop_bound")

    def test_the_status_warns_only_of_what_would_count_otherwise(self):
        rules = copy.deepcopy(JUDGED)
        rules["external_root"]["hop_bound"] = 1
        first = self.enter()
        self.enter(attested(name="attestation-2"))
        self.open(rules)
        self.now = (END - 1) * 1000
        # The first one was replaced, and neither one gives any credit that could end.
        (text,) = self.warned()
        self.assertRegex(text, "attestation-2 .*hop_bound")
        self.now = NOW * 1000
        self.open(JUDGED)
        self.pass_time(20)
        second = attested(name="attestation-2")
        self.assertNotEqual(first, second)
        self.state(stated(second, CAUSE_KIND, at=NOW + 20, happened_at=NOW + 10))
        self.open(rules)
        self.assertFalse([text for text in self.warned() if "hop_bound" in text])

    def test_one_from_a_clock_that_was_ahead(self):
        self.pass_time(10)
        self.enter(attested(at=NOW + 10))
        self.pass_time(-5)
        self.assertEqual(self.states(), ["invalid_instrument"])
        (text,) = self.warned()
        self.assertIn(f"attestation-1 does not count before {moment(NOW + 10)}", text)
        self.pass_time(5)
        self.assertEqual(self.states(), ["current"])
        self.assertEqual(self.warned(), [])

    def test_the_status_says_that_a_key_is_gone(self):
        self.enter()
        self.entries = {kid: ENTRIES[kid] for kid in ENTRIES if kid != KIDS[ATTESTOR]}
        self.open()
        (text,) = self.warned()
        self.assertRegex(text, "attestation-1 .*people")
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.assertEqual(self.warned(), [])


class Standing(VoucherCase):
    """What all of this does to an agent."""

    def base(self):
        return self.knowledge.shown(AGENT)["current_e_base"]

    def test_somebody_who_stands_behind_an_agent_raises_it(self):
        before = self.base()
        signed = self.enter(attested(exposure=HALF))
        with_one = self.base()
        self.assertGreater(with_one, before)
        self.state(stated(signed, "withdraw-without-cause", at=NOW))
        self.assertEqual(self.base(), with_one)
        self.now = END * 1000
        self.assertEqual(self.base(), before)

    def test_a_cause_takes_it_away_at_once(self):
        self.enter(attested(exposure=HALF))
        self.pass_time(10)
        self.state(stated(attested(exposure=HALF), "withdraw-for-cause"))
        self.assertIsNone(self.base())

    def at_breach(self, at):
        """Return the standing that a breach at a moment is measured by."""
        name = self.knowledge.breaches.enter(
            {
                "agent_id": AGENT,
                "entry_class": "act-outside-decision",
                "breached_at": write_time(at * 1000),
                "affected": ["zone:test"],
                "reason": "It acted without asking",
            },
            by=OPERATOR,
        )
        found = self.records()[-1]["content"]["standing_at_breach"]
        self.knowledge.breaches.withdraw(name, "Only a test", by=OPERATOR)
        return found

    def test_a_breach_is_measured_by_the_standing_of_its_moment(self):
        """KTP-REPAIR: by the standing at the breach. Later changes do not count."""
        without = self.base()
        first = attested(exposure=HALF, end_time=NOW + 60)
        self.pass_time(10)
        self.enter(first)
        raised = self.base()
        self.assertGreater(raised, without)
        self.pass_time(10)
        self.assertEqual(self.at_breach(NOW + 9), without)
        self.assertEqual(self.at_breach(NOW + 10), raised)
        # Withdrawn for a cause, but not yet at that moment.
        claim = stated(first, "withdraw-for-cause", at=NOW + 11)
        self.state(claim)
        # The cause was before the zone knew of anybody.
        entered = self.records()[-2]["content"]
        self.assertEqual(entered["standing_at_breach"], without)
        self.state(found(first, "rejected", claim, at=NOW + 11))
        # Who says so later does not change what the zone knew then.
        self.assertEqual(self.at_breach(NOW + 19), raised)
        self.assertEqual(self.at_breach(NOW + 20), without)
        self.pass_time(40)
        self.assertEqual(self.at_breach(NOW + 59), without)

    def test_the_cause_itself_is_measured_with_the_attestation(self):
        signed = self.enter(attested(exposure=HALF))
        raised = self.base()
        self.pass_time(10)
        self.state(stated(signed, "withdraw-for-cause"))
        entered = self.records()[-2]["content"]
        self.assertEqual(entered["event"], "breach_entered")
        self.assertEqual(entered["standing_at_breach"], raised)

    def test_one_that_was_replaced_counted_until_then(self):
        self.enter(attested(exposure=HALF))
        raised = self.base()
        self.pass_time(10)
        self.enter(attested(name="attestation-2", at=NOW + 10))
        lower = self.base()
        self.assertGreater(raised, lower)
        self.pass_time(10)
        self.assertEqual(self.at_breach(NOW + 9), raised)
        self.assertEqual(self.at_breach(NOW + 10), lower)

    def test_a_clock_that_was_ahead_does_not_date_who_stood_behind_an_agent(self):
        """Without time servers, nobody notices it before the operator does."""
        self.enter(attested(exposure=HALF))
        self.now += 50 * DAY * 1000
        self.enter(attested(name="attestation-2", at=NOW + 10))
        lower = self.base()
        self.now = (NOW + 20) * 1000
        for _ in range(2):
            self.open()
        self.pass_time(10)
        (corrected,) = (
            record["content"]
            for record in self.records()
            if record["content"]["event"] == "times_corrected"
        )
        names = ["attestation-1", "attestation-2"]
        self.assertEqual(corrected["attestations"], names)
        self.assertEqual(self.at_breach(NOW + 25), lower)

    def test_a_standing_can_have_more_digits_than_library_takes(self):
        """Whoever signs chooses the numbers, and the operator needs the status page."""
        before = self.base()
        self.enter(attested(exposure={**EXPOSURE, "amount": 1e-60, "capacity": 1}))
        self.assertEqual(self.base(), before)
        found = [text for text in self.knowledge.warnings() if "no agent" in text]
        self.assertRegex(found[0], "the highest standing is 12.7")

    def test_who_spoke_before_a_breach_counts_by_a_clock_that_was_ahead(self):
        """The date of what somebody said comes back to now as well."""
        signed = self.enter(attested(exposure=HALF))
        self.pass_time(10)
        self.now += 50 * DAY * 1000
        self.state(stated(signed, "withdraw-for-cause"))
        self.now = (NOW + 20) * 1000
        self.open()
        self.pass_time(10)
        lower = self.at_breach(NOW + 25)
        self.assertGreater(self.at_breach(NOW + 15), lower)

    def said_ahead(self, make, kind, state, *, counts):
        """The clocks of the Oracle and of who signs can both be ahead. For KTP such a
        statement does not count yet, but this zone has taken it already."""
        end = NOW + 55 * DAY
        before = self.base()
        signed = self.enter(attested(exposure=HALF, end_time=end))
        raised = self.base()
        self.assertGreater(raised, before)
        self.now += 50 * DAY * 1000
        self.state(make(signed, kind, at=self.now // 1000))
        self.now = (NOW + 20) * 1000
        self.open()
        self.pass_time(10)
        self.assertEqual(self.states(), [state])
        self.assertEqual(self.known(), [("attestation-1", kind)] if counts else [])
        self.now = (NOW + 45 * DAY) * 1000
        self.open()
        warned = [text for text in self.knowledge.warnings() if "nobody does" in text]
        self.assertEqual(len(warned), int(counts))
        then = self.at_breach(NOW + 25)
        self.assertEqual(then, raised if counts else before)

    def test_a_finding_from_a_clock_that_was_ahead_gives_no_credit_back(self):
        self.said_ahead(found, "misattestation", "misattestation", counts=False)

    def test_a_cause_from_a_clock_that_was_ahead_gives_no_credit_back(self):
        self.said_ahead(stated, "withdraw-for-cause", "for_cause_pending", counts=False)

    def test_who_leaves_without_a_cause_gives_credit_until_the_end(self):
        self.said_ahead(stated, "withdraw-without-cause", "current", counts=True)

    def test_the_standing_follows_the_time(self):
        """Nobody has to change anything for an attestation to end."""
        before = self.base()
        self.enter(attested(exposure=HALF, end_time=NOW + 10))
        self.assertGreater(self.base(), before)
        self.pass_time(9)
        self.assertGreater(self.base(), before)
        self.pass_time(1)
        self.assertEqual(self.base(), before)

    def test_the_evidence_has_it(self):
        signed = self.enter()
        report = next(iter(self.rules.actions))
        found = self.knowledge.evidence(AGENT, report)
        self.assertEqual(found.roots, [{"attestation": signed, "statements": []}])
        # The record of the attestation has all of it.
        short = found.shortened("sha256")["roots"]
        whole = rfc8785.dumps(found.roots[0])
        self.assertEqual(len(short), 1)
        self.assertRegex(short[0], "^sha256:[0-9a-f]{64}$")
        self.assertLess(len(short[0]), len(whole))


if __name__ == "__main__":
    unittest.main()


class Forgetting(VoucherCase):
    """Nobody needs to know for ever who stood behind an agent, and what they said."""

    LONGEST = 366 * DAY

    def left(self):
        with self.store.read() as db:
            return [
                db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                for table in ("attestations", "attestation_statements")
            ]

    def forget(self):
        self.vouchers.forget()
        return self.left()

    def test_it_stays_while_an_older_one_could_come_back(self):
        """Somebody can have signed it before, for as long as KTP lets them."""
        self.kept_days = 1
        self.open()
        signed = self.enter(attested(end_time=NOW + 10 * DAY))
        self.now = (NOW + 5 * DAY) * 1000
        said = stated(signed, "withdraw-without-cause", at=NOW + 5 * DAY)
        self.state(said)
        self.now = (NOW + 5 * DAY + self.LONGEST) * 1000 - 1
        self.assertEqual(self.forget(), [1, 1])
        self.pass_time(1)
        self.assertEqual(self.forget(), [0, 0])

    def test_without_anything_said_its_start_counts(self):
        self.kept_days = 1
        self.open()
        self.enter(attested(end_time=NOW + 10 * DAY))
        self.now = (NOW + self.LONGEST) * 1000 - 1
        self.assertEqual(self.forget(), [1, 0])
        self.pass_time(1)
        self.assertEqual(self.forget(), [0, 0])

    def test_it_stays_for_the_days_of_the_declaration(self):
        self.kept_days = 400
        self.open()
        self.enter(attested(end_time=NOW + 10 * DAY))
        self.now = (NOW + 410 * DAY) * 1000 - 1
        self.assertEqual(self.forget(), [1, 0])
        self.pass_time(1)
        self.assertEqual(self.forget(), [0, 0])

    def test_a_cause_stays_until_its_breach_is_forgotten(self):
        """Without it the operator could take the breach back."""
        self.kept_days = 1
        self.open()
        signed = self.enter()
        self.pass_time(10)
        name = self.state(stated(signed, "withdraw-for-cause"))
        self.now = (NOW + 1000 * DAY) * 1000
        self.assertEqual(self.forget(), [1, 1])
        with self.store.write() as db:
            db.execute(
                """INSERT INTO reconciled (breach_id, record_id, repairer, anchor,
                       anchored_at, facts) VALUES (?, 'x', 1, 'x', ?, '{}')""",
                (name, self.now),
            )
        self.assertEqual(self.forget(), [1, 1])
        with self.store.write() as db:
            db.execute("UPDATE reconciled SET forgotten = 1")
        self.assertEqual(self.forget(), [0, 0])

    def test_a_breach_that_was_none_keeps_nothing(self):
        self.kept_days = 1
        self.open()
        signed = self.enter()
        self.pass_time(20)
        claim = stated(signed, "withdraw-for-cause")
        self.state(claim)
        self.state(found(signed, "rejected", claim))
        self.now = (NOW + 1000 * DAY) * 1000
        self.assertEqual(self.forget(), [0, 0])

    def test_only_with_a_clock_that_somebody_trusts(self):
        self.enter()
        self.now = (NOW + 1000 * DAY) * 1000
        self.clock.distrust()
        self.assertEqual(self.forget(), [1, 0])
        self.clock.trust()
        with patch.object(self.knowledge.calendar, "pause", return_value=9):
            self.assertEqual(self.forget(), [1, 0])
        self.assertEqual(self.forget(), [0, 0])
        self.assertTrue(self.store.untidy)

    def test_it_is_a_job_of_the_oracle_after_the_look(self):
        jobs = self.knowledge.jobs
        self.assertLess(
            jobs.index(self.vouchers.look), jobs.index(self.vouchers.forget)
        )
