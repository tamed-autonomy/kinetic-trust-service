"""What somebody can do who has only the key of the enforcement point.

Without the Oracle, no action can look as if the system could take it.
"""

import copy
import json
import unittest
from base64 import urlsafe_b64decode

import rfc8785
from kinetic_trust_library.v3.decision_geometry import digest_geometry_body

from kinetic_trust_service.server.common.execution import KIND
from kinetic_trust_service.server.common.geometry import GEOMETRY
from kinetic_trust_service.server.common.keys import segment, sign_es256
from kinetic_trust_service.server.common.proof_check import EXECUTION
from kinetic_trust_service.server.common.records import (
    new_name,
    new_record,
    write_time,
)
from kinetic_trust_service.server.common.rules import digest

from .oracle import OPERATOR
from .supervising import METACOGNITIVE, SupervisedCase
from .test_signatures import (
    DAY,
    OTHER_PEP,
    SignedCase,
    given_up,
    handed_over,
    sign_again,
)


OTHER = "sha256:" + "0" * 64
OTHER_ORACLE = "oracle:zone:test:oracle-2"
NOT_SIGNED = "not signed by the Oracle"
NOT_THEN = "did not count at that moment"
# Keys could have these names, but nobody has announced them.
UNKNOWN = f"{EXECUTION}-{'0' * 16}"
UNKNOWN_CARRIER = f"{GEOMETRY}-{'0' * 16}"
NO_NAMES = "made-up", "", 1, None, ["x"], UNKNOWN[:-1], f"{UNKNOWN}0", UNKNOWN + "\n"


class ForgingCase(SignedCase):
    def forge(
        self,
        change=lambda content: None,
        *,
        name=None,
        kid=...,
        signed=lambda body: None,
        end=None,
        last=None,
        end_of_time=None,
        **members,
    ):
        """Return another record about the last decision, signed by this program.

        With ``kid``, it says that this other key has signed it. ``signed`` changes what
        is signed, and ``end`` is the signature then. From the second ``end_of_time`` on,
        what is signed does not count any more.
        """
        last = last or self.decisions()[-1]
        record = {**copy.deepcopy(last), **members}
        record["record_id"] = name or new_name("authorization_decision")
        change(record["content"])
        head, payload, _ = record["carrier"].split(".")
        body = json.loads(urlsafe_b64decode(payload + "=="))
        body["geometry"]["decision_id"] = record["record_id"]
        signed(body["geometry"])
        if kid is not ...:
            named = json.loads(urlsafe_b64decode(head + "=="))
            head = segment(rfc8785.dumps({**named, "kid": kid}))
        if end_of_time is not None:
            body["expires_at"] = end_of_time
        body["geometry_digest"] = digest_geometry_body(
            body["geometry"], algorithm="sha256"
        )
        text = f"{head}.{segment(rfc8785.dumps(body))}"
        private = self.pep_keys._state.signing[GEOMETRY][1]
        signature = sign_es256(private, text.encode()) if end is None else end
        return {**record, "carrier": f"{text}.{segment(signature)}"}

    def begin(self):
        """Let one action be done, and store all about it."""
        self.assertEqual(self.send().status, 200)
        self.deliver()
        self.assertSignatures(1)

    def instead(self, change=lambda content: None, **members):
        """Store a forged record in place of the right one."""
        self.renew_recorder(new_name("system_event"))
        key, *_, decision = self.sent()
        self.assertEqual(key["content"]["event"], "key_created")
        self.store_record(key)
        self.store_record(self.forge(change, name=decision["record_id"], **members))


class Again(ForgingCase):
    """The Oracle has decided once, about one action."""

    def test_for_another_record(self):
        self.begin()
        first = self.decisions()[-1]["record_id"]
        number = self.store_record(self.forge()).position
        problem = f"record {number} is wrong: .*was used before, in {first}"
        self.assertSignatures(1, problem=problem)

    def test_much_later(self):
        self.begin()
        for days in (30, -30):
            at = write_time(self.now + days * DAY)
            with self.subTest(days=days):
                self.instead(timestamp=at)
                self.assertSignatures(0, problem=NOT_THEN)

    def test_a_clock_that_goes_back_a_little(self):
        """A program trusts it all the same, if it is less than a second."""
        self.begin()
        for late, right in (
            (-3, 1),
            (60_000, 1),
            (-60_000, 1),
            (61_000, 0),
            (-61_000, 0),
        ):
            with self.subTest(late=late):
                self.instead(timestamp=write_time(self.now + late))
                self.assertSignatures(right, problem=None if right else NOT_THEN)


class Late(ForgingCase):
    """The Oracle has decided about something that was not done then. Much later, somebody
    says that it was."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.send().status, 200)
        self.old = self.decisions()[-1]
        key, _ = self.sent()
        self.store_record(key)

    def next_one(self, seconds):
        """Let another action be done, and return the number of its record."""
        self.pass_time(seconds)
        self.proof = self.issue()
        self.assertEqual(self.send(request_id="request-2").status, 200)
        return self.store_record(self.sent()[-1]).position

    def test_after_another_one(self):
        before = self.next_one(3600)
        self.assertSignatures(1)
        number = self.store_record(self.forge(last=self.old)).position
        problem = f"record {number} is wrong: .*before that of record {before}"
        self.assertSignatures(1, problem=problem)

    def test_records_of_one_moment_come_in_any_order(self):
        for seconds, right in ((60, True), (61, False)):
            with self.subTest(seconds=seconds):
                self.doCleanups()
                self.setUp()
                self.next_one(seconds)
                self.store_record(self.old)
                problem = None if right else "before that of record"
                self.assertSignatures(2 if right else 1, problem=problem)

    def test_what_another_program_has_sent_says_nothing(self):
        self.next_one(3600)
        key, *_ = self.sent()
        for record in (handed_over(key), self.old):
            self.store_record(record, OTHER_PEP)
        self.assertSignatures(2)

    def test_a_refusal_says_nothing(self):
        """Its time can be wrong, if the clock was."""
        self.pass_time(3600)
        self.proof = self.issue()
        self.suspend_test()
        self.assertNotEqual(self.send(request_id="request-2").status, 200)
        self.store_record(self.sent()[-1])
        self.store_record(self.old)
        self.assertSignatures(2)

    def test_the_clock_was_ahead(self):
        """An operator has put it right since. So the times begin again, and from then on
        each action comes in its order as before."""
        for back, right in ((3600, True), (61, True), (60, False)):
            with self.subTest(back=back):
                self.doCleanups()
                self.setUp()
                self.next_one(3600)
                self.now -= back * 1000
                self.store_record(self.old)
                problem = None if right else "before that of record"
                self.assertSignatures(2 if right else 1, problem=problem)

    def test_the_clock_goes_back_in_small_steps(self):
        """Together, they are as much as one large step."""
        self.next_one(3600)
        key, *_ = self.sent()
        self.now -= 40 * 1000
        self.store_record(handed_over(key), OTHER_PEP)
        self.now -= 40 * 1000
        self.store_record(self.old)
        self.assertSignatures(2)

    def test_then_they_come_in_their_order_again(self):
        begin = self.now
        records = []
        for number, seconds in ((2, 1800), (3, 3600)):
            self.pass_time(seconds)
            self.proof = self.issue()
            answer = self.send(request_id=f"request-{number}")
            self.assertEqual(answer.status, 200)
            records.append(self.sent()[-1])
        self.store_record(records[1])
        self.now = begin + 1800 * 1000
        number = self.store_record(records[0]).position
        self.assertSignatures(2)
        self.store_record(self.old)
        self.assertSignatures(2, problem=f"before that of record {number}")

    def test_only_the_clock_of_the_program_was_ahead(self):
        """The Flight Recorder has received it before the time that it names."""
        self.pass_time(3600)
        self.proof = self.issue()
        self.assertEqual(self.send(request_id="request-2").status, 200)
        self.now -= 3600 * 1000
        self.store_record(self.sent()[-1])
        self.store_record(self.old)
        self.assertSignatures(2)


class TooEarly(ForgingCase):
    def test_what_nobody_can_check_makes_no_later_one_wrong(self):
        """Or somebody with a key of their own could do that."""
        self.assertEqual(self.send().status, 200)
        key, now = self.sent()[0], self.now
        self.pass_time(3600)
        self.proof = self.issue()
        self.assertEqual(self.send(request_id="request-2").status, 200)
        self.store_record(key)
        self.store_record(self.forge(kid=UNKNOWN_CARRIER))
        self.assertGreater(self.now, now)
        self.store_record(self.sent()[1])
        self.assertSignatures(1, unchecked=1)


class MadeUp(ForgingCase):
    """A name for a key that the chain does not have makes no wrong record unknown."""

    def made_up(self, kid=UNKNOWN, *, end=b"b" * 64, head=None, signed=None, **changes):
        """Return a change to a decision of the Oracle that somebody else has signed."""

        def change(content):
            decision = content["execution"]["decision"]
            del decision["signature"]
            for path, value in changes.items():
                *way, last = path.split("__")
                place = decision
                for name in way:
                    place = place[name]
                place[last] = value
            decision["request_digest"] = digest(decision["request_binding"])
            named = {"alg": "ES256", "kid": kid, "typ": KIND, **(head or {})}
            body = decision if signed is None else signed
            parts = rfc8785.dumps(named), rfc8785.dumps(body), end
            decision["signature"] = ".".join(map(segment, parts))

        return change

    def test_nobody_knows_it_only_if_the_rest_is_right(self):
        self.begin()
        self.instead(self.made_up())
        found = self.assertSignatures(0, unchecked=1)
        self.assertEqual(found.first_unchecked, self.decisions()[-1]["record_id"])

    def test_the_first_one_has_a_name(self):
        self.begin()
        self.assertIsNone(self.signatures().first_unchecked)
        self.instead(self.made_up())
        self.pass_time(1)
        self.proof = self.issue()
        self.send(request_id="request-2")
        self.store_record(self.forge(self.made_up()))
        found = self.assertSignatures(0, unchecked=2)
        self.assertEqual(found.first_unchecked, self.decisions()[0]["record_id"])

    def test_the_same_decision_with_another_signature(self):
        self.begin()
        self.instead(self.made_up())
        number = self.store_record(self.forge(self.made_up(end=b"c" * 64))).position
        problem = f"record {number} is wrong: .*was used before"
        self.assertSignatures(0, unchecked=1, problem=problem)

    def test_what_is_wrong_without_any_key(self):
        self.begin()
        for problem, changes in (
            ("about something else", {"request_binding__resource_id": "urn:other"}),
            ("about something else", {"proof_digest": OTHER}),
            ("did not permit", {"result__environmentalCapacity": 99}),
            ("did not permit", {"result__environmentalCapacity": 0}),
            ("did not permit", {"result__environmentalCapacity": 20}),
            ("about something else", {"result__autonomyDemand": 100}),
            ("did not permit", {"result__repairPathVerified": False}),
            ("did not permit", {"result__policyCode": "KINETIC_CAPACITY_EXCEEDED"}),
            (NOT_THEN, {"expires_at": 1, "evaluated_at": 0}),
            # The Oracle never signs one that lasts longer.
            (NOT_THEN, {"expires_at": self.now // 1000 + 3}),
            (NOT_SIGNED, {"issuer_id": "oracle:zone:test:"}),
            (NOT_SIGNED, {"result": None}),
            (NOT_SIGNED, {"more": 1}),
            (NOT_SIGNED, {"evidence_digest": "x"}),
            (NOT_SIGNED, {"signed": {}}),
            (NOT_SIGNED, {"end": b"b" * 63}),
            (NOT_SIGNED, {"end": b"b" * 65}),
            (NOT_SIGNED, {"head": {"alg": "none"}}),
            (NOT_SIGNED, {"head": {"typ": "other"}}),
            (NOT_SIGNED, {"head": {"more": 1}}),
        ):
            with self.subTest(changes):
                self.instead(self.made_up(**changes))
                self.assertSignatures(0, problem=problem)

    def test_a_name_that_no_key_can_have(self):
        self.begin()
        for kid in (*NO_NAMES, UNKNOWN_CARRIER):
            with self.subTest(kid=kid):
                self.instead(self.made_up(kid))
                self.assertSignatures(0, problem=NOT_SIGNED)

    def test_neither_key_is_there_and_the_decision_is_wrong(self):
        """What is wrong for certain comes first."""
        self.assertEqual(self.send().status, 200)
        self.heard = len(self.records())
        self.store_record(self.forge(self.made_up(proof_digest=OTHER)))
        self.assertSignatures(0, problem="about something else")


class MadeUpCarrier(ForgingCase):
    """The same for what the enforcement point signs."""

    def assertInstead(self, problem, **members):
        self.instead(kid=UNKNOWN_CARRIER, **members)
        if problem is None:
            self.assertSignatures(0, unchecked=1)
        else:
            self.assertSignatures(0, problem=problem)

    def test_nobody_knows_it_only_if_the_rest_is_right(self):
        self.begin()

        def veto(body):
            body["result"]["supervision"] = "silent_veto"

        for problem, members in (
            (None, {}),
            (None, {"end": b"b" * 64}),
            ("DG_CARRIER", {"end": b"b" * 63}),
            ("DG_CARRIER", {"end": b"b" * 65}),
            (
                "DG_CARRIER_TIME",
                {"signed": lambda body: body.update(evaluated_at=2**50)},
            ),
            ("does not permit", {"signed": veto}),
            ("nobody can see who agreed", {"supervision": METACOGNITIVE}),
            ("another decision", {"agent_id": "agent:other"}),
            ("another decision", {"change": lambda c: c.update(proof_id="other")}),
            ("about something else", {"action": "other"}),
        ):
            with self.subTest(problem, members=list(members)):
                self.assertInstead(problem, **members)

    def test_it_has_to_count_at_that_moment(self):
        """With a key that is there, and with one that is not."""
        self.pass_time(1)
        self.begin()
        now = self.now // 1000
        for more in ({}, {"kid": UNKNOWN_CARRIER}):
            for end, right in ((now, False), (now + 1, True)):
                with self.subTest(end=end - now, **more):
                    self.instead(end_of_time=end, **more)
                    found = self.signatures()
                    if right:
                        self.assertIsNone(found.problem)
                    else:
                        self.assertRegex(found.problem, NOT_THEN)

    def test_it_was_signed_only_afterwards(self):
        self.begin()
        now = self.now // 1000
        for more in ({}, {"kid": UNKNOWN_CARRIER}):
            for late, right in ((0, True), (1, False)):

                def later(body, at=now + late):
                    body["evaluated_at"] = at

                with self.subTest(late=late, **more):
                    self.instead(signed=later, end_of_time=now + 5, **more)
                    found = self.signatures()
                    if right:
                        self.assertIsNone(found.problem)
                    else:
                        self.assertRegex(found.problem, NOT_THEN)

    def test_a_name_that_no_key_can_have(self):
        self.begin()
        for kid in (*NO_NAMES, UNKNOWN):
            with self.subTest(kid=kid):
                self.instead(kid=kid)
                self.assertSignatures(0, problem="DG_CARRIER")

    def test_a_key_that_ends_before_it_begins(self):
        self.assertEqual(self.send().status, 200)
        key, decision = self.sent()
        for record in (given_up(key), decision, key):
            self.store_record(record)
        self.assertSignatures(0, problem="DG_CARRIER_KEY")


class OtherRecords(ForgingCase):
    """Only a decision about an action can say that it was permitted."""

    def test_what_looks_like_one(self):
        for right, members in (
            (True, {"content": {"event": "x"}}),
            (True, {"content": {"event": "x", "outcome": "other"}}),
            (False, {"content": {"event": "x", "outcome": "written"}}),
            (False, {"content": {"event": "x"}, "supervision": "stable"}),
            (False, {"content": {"event": "x"}, "supervision": METACOGNITIVE}),
            # That of a framework's veto has this level.
            (True, {"content": {"event": "x"}, "supervision": "silent_veto"}),
            (
                False,
                {"content": {"outcome": "written"}, "supervision": "silent_veto"},
            ),
        ):
            with self.subTest(members):
                self.renew_recorder(new_name("system_event"))
                self.store_record(new_record("system_event", at=self.now, **members))
                problem = None if right else "only a decision about an action can"
                self.assertSignatures(0, problem=problem)

    def test_a_veto(self):
        """The program writes a second record about that."""
        self.answer("veto")
        self.assertEqual(self.send().status, 403)
        self.assertEqual(self.sent()[-1]["record_type"], "soul_veto")
        self.deliver()
        found = self.signatures()
        self.assertEqual((found.unchecked, found.problem), (0, None))

    def test_one_with_a_signature(self):
        self.begin()
        for kind in ("system_event", "attestation", "soul_veto"):
            for changes, problem in (
                ({}, "only a decision about an action can"),
                (
                    {"supervision": None, "content": {"event": "x"}},
                    "only a decision about an action has",
                ),
            ):
                with self.subTest(kind=kind, problem=problem):
                    self.renew_recorder(new_name("system_event"))
                    self.store_record(self.sent()[0])
                    self.store_record(
                        {**self.forge(record_type=kind, name=new_name(kind)), **changes}
                    )
                    self.assertSignatures(0, problem=problem)


class Silent(ForgingCase, SupervisedCase):
    """A sensor is silent, so nobody knows the trust of now. Everybody has agreed."""

    level = METACOGNITIVE

    @property
    def authority(self):
        return self.people["agent"].authority

    def setUp(self):
        super().setUp()
        self.now += 4000
        self.report(drift=None)
        self.proof = self.issue()
        self.now += 2000
        asked = self.ask_first()
        self.agree(asked)
        self.assertEqual(self.send(self.again(asked)).status, 200)

    def test_what_nobody_knows_is_no_contradiction(self):
        self.assertIsNone(self.decisions()[-1]["content"]["live_e_trust"])
        self.deliver()
        self.assertIsNone(self.signatures().problem)


class Trust(ForgingCase):
    def test_a_record_without_it(self):
        self.begin()
        for missing in (("e_trust", "live_e_trust"), ("e_trust",), ("live_e_trust",)):
            with self.subTest(missing):
                self.instead(lambda c, m=missing: c.update(dict.fromkeys(m)))
                self.assertSignatures(0, problem="did not permit")

    def test_a_record_that_leaves_out_a_size(self):
        self.begin()
        for change in (
            lambda sizes: sizes.clear(),
            lambda sizes: sizes.pop("effectBytes"),
            lambda sizes: sizes.update(more=0),
        ):
            self.instead(lambda c, change=change: change(c["execution"]["sizes"]))
            self.assertSignatures(0, problem="did not permit")


class Restricted(ForgingCase):
    def test_what_the_operator_had_restricted(self):
        """Here the record itself says that the action was not permitted."""
        self.begin()
        size = self.decisions()[-1]["content"]["execution"]["sizes"]["effectBytes"]
        for more, problem in (
            ({"limits": {"effectBytes": size}}, None),
            ({"limits": {"effectBytes": size - 1}}, "did not permit"),
            ({"supervision": "assisted"}, "did not permit"),
            ({"supervision": "silent_veto"}, "did not permit"),
        ):
            one = {"number": 1, "supervision": None, "limits": {}, "set_at": 0, **more}
            with self.subTest(**more):
                self.instead(
                    lambda c, one=one: c["execution"]["restrictions"].append(one)
                )
                self.assertSignatures(int(problem is None), problem=problem)

    def test_what_is_no_restriction(self):
        """None of these would change what the action may be."""
        self.begin()
        one = {"number": 1, "supervision": None, "limits": {}, "set_at": 0}
        for wrong in (
            {"number": 1},
            {},
            [{"number": 1}],
            [{**one, "more": 1}],
            [{**one, "number": 0}],
            [{**one, "limits": {"more": 1}}],
            [one, one],
        ):
            with self.subTest(wrong):
                self.instead(
                    lambda c, wrong=wrong: c["execution"].update(restrictions=wrong)
                )
                with self.assertLogs("kinetic_trust_service.server", "ERROR"):
                    self.assertSignatures(0, problem="cannot be checked")


class Keys(ForgingCase):
    """What a record about a key can change."""

    def test_an_end_that_stands_before_the_key(self):
        self.assertEqual(self.send().status, 200)
        end = {
            **given_up(self.key_of_the_oracle()),
            "timestamp": write_time(self.now - DAY),
        }
        self.store_record(end, OTHER_ORACLE)
        self.deliver()
        self.assertSignatures(0, problem=NOT_SIGNED)

    def test_it_waited_while_its_key_was_given_up(self):
        """The clock was ahead. Whoever put it right has also replaced the key, and the
        chain has heard of that first. The decision can be from before that."""
        for ahead, waited, unknown in (
            (60, 0, False),
            (61, 0, True),
            (3600, 0, True),
            (3600, 3599, True),
        ):
            with self.subTest(ahead=ahead, waited=waited):
                self.doCleanups()
                self.setUp()
                self.assertEqual(self.send().status, 200)
                end = given_up(self.key_of_the_oracle())
                self.now -= ahead * 1000
                self.deliver_oracle()
                end["timestamp"] = write_time(self.now)
                self.store_record(end, self.owner)
                self.now += waited * 1000
                self.deliver()
                self.assertSignatures(1 - unknown, unchecked=int(unknown))

    def test_nothing_else_is_unknown_then(self):
        """Neither who signed it, nor what. And what comes only at its own time is not
        from before the end."""
        self.assertEqual(self.send().status, 200)
        key, _ = self.sent()
        end, moment = given_up(self.key_of_the_oracle()), self.now

        def other(content):
            content["execution"]["decision"]["result"]["autonomyDemand"] += 1

        def refused(content):
            veto = {"result__supervision": "silent_veto"}
            sign_again(self.facts, self.keys, content, **veto)

        for late, record, problem in (
            (0, self.forge(other), NOT_SIGNED),
            (0, self.forge(refused), "did not permit"),
            (3600, self.forge(), NOT_SIGNED),
        ):
            with self.subTest(problem, late=late):
                self.renew_recorder(new_name("system_event"))
                self.now = moment - 3600 * 1000
                self.deliver_oracle()
                end["timestamp"] = write_time(self.now)
                self.store_record(end, self.owner)
                self.now += late * 1000
                self.store_record(key)
                self.store_record(record)
                self.assertSignatures(0, problem=problem)

    def test_the_end_of_the_own_key_that_stands_before_it(self):
        self.assertEqual(self.send().status, 200)
        key, decision = self.sent()
        for record in (given_up(key), key, decision):
            self.store_record(record)
        self.assertSignatures(0, problem="DG_CARRIER_KEY")

    def test_another_key_with_the_same_name(self):
        """The name is made from the key."""
        self.assertEqual(self.send().status, 200)
        self.deliver()
        key = self.key_of_the_oracle()
        self.keys.rotate(EXECUTION, by=OPERATOR)
        other = self.keys.current(EXECUTION).jwk
        content = {**key["content"], "public_key": other}
        name = new_name("system_event")
        self.store_record({**key, "record_id": name, "content": content}, OTHER_ORACLE)
        self.assertSignatures(1)

    def test_the_same_key_once_more_with_another_time(self):
        """Nobody can make it end earlier by naming it again."""
        self.assertEqual(self.send().status, 200)
        self.deliver()
        key = self.key_of_the_oracle()
        content = {**key["content"], "not_after": key["content"]["not_before"]}
        name = new_name("system_event")
        self.deliver_oracle()
        self.store_record({**key, "record_id": name, "content": content}, OTHER_ORACLE)
        self.assertSignatures(1)

    def test_a_decision_from_outside_the_time_of_its_key(self):
        self.assertEqual(self.send().status, 200)
        key = self.key_of_the_oracle()["content"]
        decision = self.decisions()[-1]["content"]["execution"]["decision"]
        now, ends = decision["evaluated_at"], decision["expires_at"]
        for name, at, right in (
            ("not_before", now, 1),
            ("not_before", now + 1, 0),
            ("not_after", ends, 1),
            ("not_after", ends - 1, 0),
        ):
            with self.subTest(name, at=at - now):
                self.renew_recorder(new_name("system_event"))
                self.deliver()

                def change(record, name=name, at=at):
                    if record["content"] != key:
                        return record
                    content = {**key, name: write_time(at * 1000)}
                    return {**record, "content": content}

                self.deliver_oracle(change)
                self.assertSignatures(right, problem=None if right else NOT_SIGNED)

    def test_a_digest_in_another_form(self):
        self.assertEqual(self.send().status, 200)
        for name in ("policy_digest", "execution_profile_digest"):
            with self.subTest(name):
                self.instead(
                    lambda c, name=name: c["execution"]["decision"][
                        "request_binding"
                    ].update({name: "x"})
                )
                self.assertSignatures(0, problem=NOT_SIGNED)


if __name__ == "__main__":
    unittest.main()
