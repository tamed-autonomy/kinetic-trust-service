"""The Flight Recorder checks what the enforcement point signed, also years later."""

import json
import unittest
from base64 import urlsafe_b64decode, urlsafe_b64encode

import rfc8785

from kinetic_trust_service.server.common.records import new_name, pack_record
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.recorder.chain import CHAIN_TABLES, Chain
from kinetic_trust_service.server.recorder.signatures import ANNOUNCED

from .enforcing import GEOMETRY, EnforcingCase
from .oracle import OPERATOR, OTHER

RECORDER = "recorder:zone:test:recorder-1"
OTHER_PEP = "pep:zone:test:pep-2"
YEAR = 365 * 24 * 60 * 60


class SignedCase(EnforcingCase):
    """What the enforcement point sends is stored in a real chain."""

    def setUp(self):
        super().setUp()
        path = self.path.with_name("recorder.db")
        Store.create(path, owner=RECORDER, upgrades=(CHAIN_TABLES,))
        self.recorder_store = Store(path, owner=RECORDER, upgrades=(CHAIN_TABLES,))
        self.addCleanup(self.recorder_store.close)
        self.chain = Chain(self.recorder_store, owner=RECORDER, now=lambda: self.now)
        self.last = {}
        self.delivered = 0

    def store_record(self, record, sender=None):
        sender = sender or self.pep
        after = self.last.get(sender)
        receipt = self.chain.append(record, sender=sender, after=after)
        self.last[sender] = receipt.position, receipt.record_hash
        return receipt

    def deliver(self, change=lambda record: record, sender=None):
        """Store what the enforcement point has sent since the last time."""
        for record in self.sent()[self.delivered :]:
            self.store_record(change(record), sender)
            self.delivered += 1

    def signatures(self, *part):
        report = self.chain.verify(*part, signatures=True)
        self.assertIsNone(report.problem)
        return report.signatures

    def assertSignatures(self, checked, unchecked=0, problem=None):
        found = self.signatures()
        self.assertEqual((found.checked, found.unchecked), (checked, unchecked))
        if problem is None:
            self.assertIsNone(found.problem)
        else:
            self.assertRegex(found.problem, problem)
        return found


class Right(SignedCase):
    def test_every_signature_is_checked(self):
        self.send()
        self.suspend_test()
        self.send(request_id="request-2")
        self.deliver()
        self.assertSignatures(2)

    def test_a_decision_without_one_does_not_count(self):
        self.send(path="/reports/1")
        self.deliver()
        self.assertSignatures(0)

    def test_nobody_asks_for_it_when_the_chain_is_checked(self):
        """The recorder checks its whole chain every hour, and this is slow."""
        self.send()
        self.deliver()
        self.assertIsNone(self.chain.verify().signatures)

    def test_long_after_the_proof_and_the_key_have_ended(self):
        self.send()
        self.deliver()
        self.now += 5 * YEAR * 1000
        self.assertSignatures(1)

    def test_the_keys_are_found_without_reading_every_decision(self):
        """A program has a few keys, and can have millions of decisions."""
        with self.recorder_store.read() as db:
            plan = db.execute(f"EXPLAIN QUERY PLAN {ANNOUNCED}", (self.pep,)).fetchall()
        self.assertIn("by_program", plan[0][3])

    def test_a_part_of_the_chain_needs_no_key_in_it(self):
        self.send()
        self.send(request_id="request-2")
        self.deliver()
        name = self.decisions()[-1]["record_id"]
        report = self.chain.verify(name, name, signatures=True)
        self.assertEqual((report.checked, report.signatures.checked), (1, 1))

    def test_each_record_belongs_to_the_key_of_its_time(self):
        self.send()
        self.pass_time(1)
        self.pep_keys.rotate(GEOMETRY, by=OPERATOR)
        self.proof = self.issue()
        self.send(request_id="request-2")
        self.pass_time(1)
        kid = self.pep_keys.current(GEOMETRY).kid
        self.pep_keys.revoke(kid, "key_compromise", by=OPERATOR)
        self.proof = self.issue()
        self.send(request_id="request-3")
        self.deliver()
        self.assertSignatures(3)


class Wrong(SignedCase):
    def altered(self, record, **members):
        """Return the record with something else in the part that was signed."""
        if record["carrier"] is None:
            return record
        head, body, signature = record["carrier"].split(".")
        payload = json.loads(self.decoded(body))
        payload["geometry"].update(members)
        raw = urlsafe_b64encode(rfc8785.dumps(payload)).rstrip(b"=").decode()
        return {**record, "carrier": f"{head}.{raw}.{signature}"}

    @staticmethod
    def decoded(segment):
        return urlsafe_b64decode(segment + "=" * (-len(segment) % 4))

    def test_the_content_was_changed_before_it_came(self):
        self.send()
        self.deliver(lambda record: self.altered(record, margin=0.9))
        self.assertSignatures(0, problem="record 2.*DG_CARRIER_SIGNATURE")

    def test_the_signature_belongs_to_another_decision(self):
        self.send()
        self.send(request_id="request-2")
        first, second = self.decisions()
        self.deliver(
            lambda record: (
                {**record, "carrier": first["carrier"]}
                if record["record_id"] == second["record_id"]
                else record
            )
        )
        self.assertSignatures(1, problem="record 3.*another decision")

    def test_the_rest_of_the_record_names_somebody_else(self):
        """Only a part of the record is signed. The rest has to fit it."""
        for change in (
            lambda r: {**r, "agent_id": OTHER},
            lambda r: {**r, "content": {**r["content"], "proof_id": "proof-2"}},
            lambda r: {**r, "content": {}},
        ):
            with self.subTest():
                self.doCleanups()
                self.setUp()
                self.send()
                self.deliver(lambda r, c=change: c(r) if r["carrier"] else r)
                self.assertSignatures(0, problem="record 2.*another decision")

    def test_a_name_that_no_record_can_hold(self):
        self.send()

        def change(record):
            if record["carrier"] is None:
                return record
            head, body, signature = record["carrier"].split(".")
            payload = json.loads(self.decoded(body))
            payload["geometry"]["evaluator"] = "\ud800"
            raw = urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=")
            return {**record, "carrier": f"{head}.{raw.decode()}.{signature}"}

        self.deliver(change)
        self.assertSignatures(0, problem="DG_CARRIER_FORMAT")

    def test_what_is_no_signature(self):
        self.send()
        (key, decision) = self.sent()
        head, body, signature = decision["carrier"].split(".")
        deep = b"[" * 100_000
        texts = ["", "a", "a.b.c", "a.b.c.d", f"{head}.{body}"]
        for part in (b"[]", b"5", b"{}", b'{"geometry": 5}', b'{"geometry": {}}', deep):
            odd = urlsafe_b64encode(part).rstrip(b"=").decode()
            texts += [f"{head}.{odd}.{signature}", f"{odd}.{body}.{signature}"]
        self.store_record(key)
        for number, text in enumerate(texts):
            name = f"{decision['record_id'][:-2]}{number:02}"
            self.store_record({**decision, "record_id": name, "carrier": text})
        # All of them are looked at, and the first one is named.
        self.assertSignatures(0, problem="record 2 is wrong: DG_CARRIER_FORMAT")
        for number in range(len(texts)):
            name = f"{decision['record_id'][:-2]}{number:02}"
            with self.subTest(text=texts[number][:200]):
                found = self.signatures(name, name)
                self.assertRegex(found.problem, "DG_CARRIER_(FORMAT|BINDING|KEY)")

    def test_a_key_of_another_program(self):
        """Each program can only announce its own keys."""
        self.send()
        key, decision = self.sent()
        self.store_record(key, OTHER_PEP)
        self.store_record(decision)
        self.assertSignatures(0, unchecked=1)

    def test_a_key_that_was_announced_later(self):
        self.send()
        key, decision = self.sent()
        self.store_record(decision)
        self.store_record(key)
        self.assertSignatures(0, unchecked=1)

    def test_a_key_that_was_given_up_before(self):
        for change in ("rotate", "revoke"):
            with self.subTest(change=change):
                self.doCleanups()
                self.setUp()
                self.send()
                self.pass_time(1)
                if change == "rotate":
                    self.pep_keys.rotate(GEOMETRY, by=OPERATOR)
                else:
                    kid = self.pep_keys.current(GEOMETRY).kid
                    self.pep_keys.revoke(kid, "key_compromise", by=OPERATOR)
                created, decision, *changes = self.sent()
                for record in (created, *changes, decision):
                    self.store_record(record)
                self.assertSignatures(0, problem="DG_CARRIER_KEY")

    def test_only_a_program_event_announces_a_key(self):
        """An agent's own words can stand in another record of the same program."""
        self.send()
        key, decision = self.sent()
        name = "dr-" + key["record_id"][3:]
        forged = {
            **decision,
            "record_id": name,
            "carrier": None,
            "content": key["content"],
        }
        self.store_record(forged)
        self.store_record(decision)
        self.assertSignatures(0, unchecked=1)

    def test_a_strange_announcement_announces_nothing(self):
        """That is no reason to call the chain broken."""
        self.send()
        key, decision = self.sent()
        good = key["content"]
        jwk = good["public_key"]
        for number, members in enumerate(
            (
                {"public_key": None},
                {"public_key": "P-256"},
                {"public_key": {**jwk, "crv": 5}},
                {"public_key": {n: v for n, v in jwk.items() if n != "crv"}},
                {"not_before": 5},
                {"not_before": "yesterday"},
                {"not_after": None},
                {"key_id": ["a"]},
            )
        ):
            content = {**good, "key_id": f"key-{number}", **members}
            name = f"{key['record_id'][:-1]}{number}"
            self.store_record({**key, "record_id": name, "content": content})
        without = {n: v for n, v in good.items() if n != "not_after"}
        name = f"{key['record_id'][:-1]}8"
        self.store_record({**key, "record_id": name, "content": without})
        self.store_record(decision)
        self.assertSignatures(0, unchecked=1)

    def test_a_strange_name_in_what_was_signed(self):
        self.send()
        for name, value in (("evaluator", 5), ("audience", None), ("evaluator", {})):
            with self.subTest(name=name, value=value):
                self.doCleanups()
                self.setUp()
                self.send()
                self.deliver(lambda r, m={name: value}: self.altered(r, **m))
                self.assertSignatures(0, problem="DG_CARRIER_KEY")

    def test_a_key_that_signs_something_else(self):
        self.send()
        key, decision = self.sent()
        content = {**key["content"], "purpose": "trust-proof"}
        self.store_record({**key, "content": content})
        self.store_record(decision)
        self.assertSignatures(0, unchecked=1)

    def test_nobody_replaces_a_key_under_its_name(self):
        self.send()
        key, decision = self.sent()
        other = {**key["content"], "public_key": self.other_key()}
        name = new_name("system_event")
        self.store_record(key)
        self.store_record({**key, "record_id": name, "content": other})
        self.store_record(decision)
        self.assertSignatures(1)

    def other_key(self):
        self.pep_keys.rotate(GEOMETRY, by=OPERATOR)
        return self.pep_keys.current(GEOMETRY).jwk

    def test_a_key_stays_given_up(self):
        """It was replaced, and only later revoked. In between it signed nothing."""
        self.send()
        self.pass_time(1)
        kid = self.pep_keys.current(GEOMETRY).kid
        self.pep_keys.rotate(GEOMETRY, by=OPERATOR)
        self.pep_keys.revoke(kid, "key_compromise", by=OPERATOR)
        created, decision, *more, revoked = self.sent()
        self.assertEqual(revoked["content"]["event"], "key_revoked")
        for record in (created, *more, decision, revoked):
            self.store_record(record)
        self.assertSignatures(0, problem="DG_CARRIER_KEY")

    def test_a_key_that_somebody_changed_in_the_file(self):
        """The record of the key can lie outside the part that is checked."""
        self.send()
        key, decision = self.sent()
        self.store_record(key)
        self.store_record(decision)
        _, raw = pack_record({**key, "reason": "Something else"})
        with self.recorder_store.write() as db:
            db.execute("UPDATE contents SET raw = ? WHERE position = 1", (raw,))
        name = decision["record_id"]
        found = self.signatures(name, name)
        self.assertEqual((found.checked, found.unchecked), (0, 1))

    def test_a_key_whose_record_is_gone(self):
        self.send()
        self.deliver()
        first = "SELECT position FROM contents WHERE position = 1"
        self.assertEqual(self.chain.delete(first, (), reason="old"), 1)
        self.assertSignatures(0, unchecked=1)

    def test_all_are_checked_even_after_a_wrong_one(self):
        self.send()
        self.send(request_id="request-2")
        wrong = self.decisions()[0]["record_id"]
        self.deliver(
            lambda r: self.altered(r, margin=0.9) if r["record_id"] == wrong else r
        )
        self.assertSignatures(1, problem="record 2")


if __name__ == "__main__":
    unittest.main()
