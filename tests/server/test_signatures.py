"""The Flight Recorder checks what the enforcement point signed, also years later."""

import copy
import json
import unittest
import unittest.mock
from base64 import urlsafe_b64decode, urlsafe_b64encode
from dataclasses import replace
from datetime import UTC, datetime
from unittest.mock import patch

import rfc8785

from kinetic_trust_service.server.common.execution import KIND
from kinetic_trust_service.server.common.proof_check import EXECUTION
from kinetic_trust_service.server.common.records import (
    RECORD_TYPES,
    new_name,
    new_record,
    pack_record,
    write_time,
)
from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.common.supervisors import (
    read_statement,
    sign_statement,
)
from kinetic_trust_service.server.recorder import signatures
from kinetic_trust_service.server.recorder.chain import CHAIN_TABLES, Chain
from kinetic_trust_service.server.recorder.retention import HOLD_TABLES, Retention
from kinetic_trust_service.server.recorder.signatures import (
    KEY_EVENTS,
    SIGNATURE_TABLES,
)

from .enforcing import GEOMETRY, EnforcingCase, geometry_of
from .oracle import OPERATOR, OTHER
from .test_oracle_acts import STRESS
from .supervising import ASSISTED, METACOGNITIVE, REGULATED, SupervisedCase
from .test_rules import changed
from .zone import AGENT, REPORT, Zone

RECORDER = "recorder:zone:test:recorder-1"
OTHER_PEP = "pep:zone:test:pep-2"
YEAR = 365 * 24 * 60 * 60
DAY = 24 * 60 * 60 * 1000


def handed_over(record):
    """Return what a restored program sends about the key of the former one."""
    content = {**record["content"], "event": "key_handed_over"}
    return {**record, "record_id": new_name("system_event"), "content": content}


def given_up(record):
    content = {"event": "key_retired", "key_id": record["content"]["key_id"]}
    return {**record, "record_id": new_name("system_event"), "content": content}


def sign_again(facts, keys, content, **changes):
    """Let the Oracle sign another decision for the content of a record."""
    body = copy.deepcopy(content["execution"]["decision"])
    del body["signature"]
    for path, value in changes.items():
        *way, last = (
            int(part) if part.isdigit() else part for part in path.split("__")
        )
        place = body
        for name in way:
            place = place[name]
        place[last] = value
    if "request_digest" not in changes:
        body["request_digest"] = digest(body["request_binding"])
    signed = facts._sign(body, EXECUTION, KIND, keys.current(EXECUTION))
    content["execution"]["decision"] = signed


class SignedCase(EnforcingCase):
    """What the enforcement point sends is stored in a real chain."""

    # Whoever issues the certificates in the zone. Most tests have none.
    authority = None

    def setUp(self):
        super().setUp()
        self.renew_recorder("recorder")

    def renew_recorder(self, name):
        """Begin with an empty chain."""
        path = self.path.with_name(f"{name}.db")
        tables = CHAIN_TABLES, HOLD_TABLES, SIGNATURE_TABLES
        Store.create(path, owner=RECORDER, upgrades=tables)
        self.recorder_store = Store(path, owner=RECORDER, upgrades=tables)
        self.addCleanup(self.recorder_store.close)
        self.chain = Chain(
            self.recorder_store,
            owner=RECORDER,
            now=lambda: self.now,
            authority=self.authority,
        )
        self.last = {}
        self.delivered = self.heard = 0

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

    def deliver_oracle(self, change=lambda record: record, sender=None):
        """Store what the Oracle has sent. Nobody knows which program's records come
        first, so these come last here."""
        for record in self.records()[self.heard :]:
            self.store_record(change(record), sender or self.owner)
            self.heard += 1

    def key_of_the_oracle(self):
        """Return the record that announced its first key for decisions."""
        return next(
            record
            for record in self.records()
            if record["content"].get("purpose") == EXECUTION
        )

    def signatures(self, *part):
        self.deliver_oracle()
        report = self.chain.verify(*part, signatures=True)
        self.assertIsNone(report.problem)
        return report.signatures

    def assertSignatures(self, checked, unchecked=0, unsigned=0, problem=None):
        found = self.signatures()
        self.assertEqual(
            (found.checked, found.unchecked, found.unsigned),
            (checked, unchecked, unsigned),
        )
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

    def test_a_refusal_without_one_is_counted(self):
        self.send(path="/reports/1")
        self.deliver()
        self.assertSignatures(0, unsigned=1)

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
        """A zone has a few keys, and can have millions of decisions and proofs."""
        with self.recorder_store.read() as db:
            plan = db.execute(f"EXPLAIN QUERY PLAN {KEY_EVENTS}").fetchall()
        self.assertRegex(plan[0][3], "SCAN contents USING INDEX by_key")
        self.send()
        self.deliver()
        self.deliver_oracle()
        with self.recorder_store.read() as db:
            found = db.execute(KEY_EVENTS).fetchall()
            query = "SELECT count(*) FROM chain WHERE record_type = 'system_event'"
            (events,) = db.execute(query).fetchone()
        said = [json.loads(row[-1])["content"]["event"] for row in found]
        self.assertEqual(set(said), {"key_created"})
        self.assertGreater(events, len(said))

    def test_a_part_of_the_chain_needs_no_key_in_it(self):
        self.send()
        self.send(request_id="request-2")
        self.deliver()
        self.deliver_oracle()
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

    def test_an_action_was_done_without_a_signature(self):
        """The enforcement point does nothing that it cannot sign."""
        for change in (
            {},
            {"supervision": "silent_veto"},
            {"content": {"outcome": "denied"}},
        ):
            with self.subTest(change=change):
                self.doCleanups()
                self.setUp()
                self.send()
                self.deliver(
                    lambda r, c=change: (
                        r if r["carrier"] is None else {**r, "carrier": None, **c}
                    )
                )
                self.assertSignatures(0, problem="record 2 is wrong: it is missing")

    def test_what_was_signed_does_not_permit_it(self):
        self.open(changed(f"actions/{REPORT}/demand", 33))
        self.answer()
        self.assess()
        self.pass_time(1)
        self.proof = self.issue()
        for name, change in (
            ("none", None),
            ("level", {"supervision": "stable"}),
            ("outcome", {"content": {"outcome": "written"}}),
        ):
            with self.subTest(name=name):
                self.renew_recorder(f"recorder-{name}")
                self.start()
                self.send(request_id=name)
                created, *_, decision = self.sent()
                signed = geometry_of(decision)["result"]["supervision"]
                self.assertNotEqual(signed, "stable")
                self.store_record(created)
                if change is None:
                    self.store_record(decision)
                    self.assertSignatures(1)
                    continue
                content = {**decision["content"], **change.pop("content", {})}
                self.store_record({**decision, "content": content, **change})
                self.assertSignatures(0, problem="it does not permit this")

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

    def test_those_that_a_restored_program_sends_for_the_former_one(self):
        """It shows the key first, which is not its own, and takes it back at the end."""
        self.send()
        self.send(request_id="request-2")
        key, *decisions = self.sent()
        self.store_record(key)
        self.store_record(handed_over(key), OTHER_PEP)
        self.store_record(decisions[0], OTHER_PEP)
        self.assertSignatures(1)
        self.store_record(given_up(key), OTHER_PEP)
        last = self.store_record(decisions[1], OTHER_PEP).position
        self.assertSignatures(1, problem=f"record {last} is wrong: DG_CARRIER_KEY")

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
            "supervision": "silent_veto",
            "carrier": None,
            "content": key["content"],
        }
        self.store_record(forged)
        self.store_record(decision)
        self.assertSignatures(0, unchecked=1, unsigned=1)

    def test_a_strange_announcement_announces_nothing(self):
        """That is no reason to call the chain broken."""
        self.send()
        key, decision = self.sent()
        good = key["content"]
        jwk = good["public_key"]
        nested = {}
        for _ in range(40):
            nested = {"a": nested}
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
                {"public_key": {**jwk, "more": nested}},
                {"public_key": {**jwk, "d": "secret"}},
            )
        ):
            content = {**good, "key_id": f"key-{number}", **members}
            name = new_name("system_event")
            self.store_record({**key, "record_id": name, "content": content})
        without = {n: v for n, v in good.items() if n != "not_after"}
        name = new_name("system_event")
        self.store_record({**key, "record_id": name, "content": without})
        self.store_record(decision)
        self.assertSignatures(0, unchecked=1)

    def test_a_strange_announcement_does_not_take_the_name(self):
        """The real one can still come, and counts."""
        self.send()
        key, decision = self.sent()
        for more in ({"crv": 5}, {"more": "x"}, {"d": "secret"}):
            jwk = {**key["content"]["public_key"], **more}
            content = {**key["content"], "public_key": jwk}
            name = new_name("system_event")
            self.store_record({**key, "record_id": name, "content": content})
        self.store_record(key)
        self.store_record(decision)
        self.assertSignatures(1)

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

    def test_a_strange_name_gives_up_no_key(self):
        """That is no reason to call the chain broken either."""
        self.send()
        key, decision = self.sent()
        self.store_record(key)
        for name in ([], {}, None, 5):
            content = {"event": "key_revoked", "key_id": name}
            record = {**key, "record_id": new_name("system_event"), "content": content}
            self.store_record(record)
        self.store_record(decision)
        self.assertSignatures(1)

    def test_whatever_goes_wrong_is_about_the_signature(self):
        """The chain has nothing to do with it, and all the rest is still checked."""
        self.send()
        self.send(request_id="request-2")
        self.deliver()
        real, calls = signatures.verify_archived_carrier, []

        def fail(*arguments, **more):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("something private")
            return real(*arguments, **more)

        with (
            unittest.mock.patch.object(signatures, "verify_archived_carrier", fail),
            self.assertLogs("kinetic_trust_service.server", "ERROR") as log,
        ):
            found = self.assertSignatures(1, problem="record 2 .*cannot be checked")
        self.assertNotIn("private", found.problem + "".join(log.output))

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


class Weighed(SignedCase):
    """An action also needs the Oracle's word that the system could take it."""

    def rewritten(self, change):
        """Store the records anew. ``change`` gets the content of the last decision."""
        self.renew_recorder(f"recorder-{new_name('system_event')}")
        *_, last = self.decisions()

        def changed(record):
            if record["record_id"] != last["record_id"]:
                return record
            content = copy.deepcopy(record["content"])
            change(content)
            return {**record, "content": content}

        self.deliver(changed)

    def signed(self, **changes):
        """Change what the Oracle has signed, and let it sign that."""

        def change(content):
            sign_again(self.facts, self.keys, content, **changes)

        self.rewritten(change)

    def test_without_the_key_nobody_knows(self):
        self.send()
        self.deliver()
        # It is not enough that any program has announced it.
        for sender in (OTHER_PEP, "agent:guarantor:7gen:optimized:a1b2c3d4"):
            with self.subTest(sender):
                self.deliver_oracle(sender=sender)
                self.assertSignatures(0, unchecked=1)
                self.renew_recorder(f"without-{sender[:3]}")
                self.deliver()
        self.deliver_oracle()
        self.assertSignatures(1)

    def test_a_key_that_another_oracle_has_sent(self):
        """A restored one sends again what was still waiting."""
        self.send()
        self.deliver()
        self.deliver_oracle(sender="oracle:zone:test:oracle-2")
        self.assertSignatures(1)

    def test_an_action_without_it(self):
        self.send()

        def nothing(content):
            del content["execution"]

        for change in (
            nothing,
            lambda content: content.update(execution=None),
            lambda content: content["execution"].update(decision=None),
        ):
            self.rewritten(change)
            self.assertSignatures(0, problem="nobody can see that the system could")

    def test_a_refusal_needs_none(self):
        self.suspend_test()
        self.send()
        self.rewritten(lambda content: content.update(execution=None))
        self.assertSignatures(1)

    def test_somebody_else_has_signed_it(self):
        self.send()

        def change(content):
            content["execution"]["decision"]["result"]["environmentalCapacity"] += 1

        self.rewritten(change)
        self.assertSignatures(0, problem="not signed by the Oracle")
        for other in (self.pep, "oracle:zone:b:oracle-1", "oracle:zone:test", "x"):
            with self.subTest(other):
                self.signed(issuer_id=other)
                self.assertSignatures(0, problem="not signed by the Oracle")

    def test_what_is_no_decision(self):
        self.send()
        for wrong in (1, "x", [], {}, {"signature": "a.b.c"}, {"signature": None}):
            with self.subTest(wrong=wrong):
                self.rewritten(
                    lambda content, w=wrong: content["execution"].update(decision=w)
                )
                found = self.assertSignatures(0, problem="not signed by the Oracle")
                self.assertEqual(found.unchecked, 0)
        for wrong in (1, "x", [1]):
            with self.subTest(execution=wrong):
                self.rewritten(lambda content, w=wrong: content.update(execution=w))
                self.assertSignatures(0, problem="record 2 is wrong")

    def test_the_rest_of_the_record_is_about_something_else(self):
        self.send()
        other = "sha256:" + "0" * 64
        for changes in (
            {"proof_digest": other},
            {"request_digest": other},
            {"prerequisite_digests": [other]},
            {"request_binding__request_id": "request-2"},
            {"request_binding__actor_id": OTHER},
            {"request_binding__workload_id": OTHER},
            {"request_binding__operation_id": "urn:ktp:operation:other"},
            {"request_binding__resource_id": "urn:ktp:resource:other"},
            {"request_binding__parameters_digest": other},
            {"request_binding__identity_session_digest": other},
            {"result__autonomyDemand": 19},
        ):
            with self.subTest(changes=changes):
                self.signed(**changes)
                self.assertSignatures(
                    0, problem="the Oracle has decided about something"
                )

    def test_it_did_not_count_then(self):
        self.pass_time(3)
        self.send()
        now = self.now // 1000
        for evaluated_at, expires_at in ((now + 1, now + 2), (now - 2, now)):
            with self.subTest(evaluated_at=evaluated_at):
                self.signed(evaluated_at=evaluated_at, expires_at=expires_at)
                self.assertSignatures(0, problem="did not count at that moment")

    def test_it_does_not_permit_the_action(self):
        self.send()
        trust = self.decisions()[-1]["content"]["live_e_trust"]
        for changes in (
            {"result__supervision": "metacognitive"},
            {"result__supervision": "silent_veto"},
            {"result__environmentalCapacity": trust + 0.1},
            {"result__tightenedConstraints__ceilings__0__max": 35},
        ):
            with self.subTest(changes=changes):
                self.signed(**changes)
                self.assertSignatures(0, problem="the Oracle did not permit this")

    def test_the_lower_one_of_two_trust_values_is_the_limit(self):
        self.open(changed(f"actions/{REPORT}/demand", 18))
        self.answer()
        self.assess()
        for name, before, now in (("proof", STRESS, {}), ("live", {}, STRESS)):
            with self.subTest(name):
                self.pass_time(1, **before)
                self.proof = self.issue()
                self.pass_time(1, **now)
                self.start()
                self.assertEqual(self.send(request_id=name).status, 200)
                content = self.decisions()[-1]["content"]
                trust = {"proof": content["e_trust"], "live": content["live_e_trust"]}
                self.assertEqual(min(trust, key=trust.get), name)
                self.signed(result__environmentalCapacity=sum(trust.values()) / 2)
                self.assertRegex(
                    self.signatures().problem, "the Oracle did not permit this"
                )

    def test_a_key_that_the_oracle_had_given_up(self):
        """What counts is the time that the Oracle has written."""
        self.send()
        key = self.keys.current(EXECUTION).kid
        self.pass_time(1)
        self.keys.rotate(EXECUTION, by=OPERATOR)
        self.keys.revoke(key, "hardware_retired", by=OPERATOR)
        self.deliver()
        self.assertSignatures(1)
        # It goes on with the former key until the new one is on its disk.
        for earlier, right in ((61_000, 1), (61_001, 0)):
            with self.subTest(earlier=earlier):
                self.renew_recorder(f"recorder-{earlier}")

                def change(record, by=earlier):
                    # The second end does not bring it back.
                    if record["content"]["event"] != "key_retired":
                        return record
                    return {**record, "timestamp": write_time(self.now - by)}

                self.deliver_oracle(change)
                self.deliver()
                self.assertSignatures(
                    right, problem=None if right else "not signed by the Oracle"
                )

    def test_a_key_that_was_made_while_the_clock_was_ahead(self):
        """The operator puts it right, and replaces the key, as the guide says. So its end
        has an earlier time than what it has signed, and comes after that."""
        self.send()
        self.deliver()
        self.deliver_oracle()
        self.now -= 3_600_000
        key = self.key_of_the_oracle()
        self.store_record(
            {**given_up(key), "timestamp": write_time(self.now)}, self.owner
        )
        self.assertSignatures(1)

    def test_a_key_that_the_next_oracle_has_given_up(self):
        """Its own Oracle has done that as well, and names a later time."""
        self.pass_time(1)
        self.send()
        self.keys.rotate(EXECUTION, by=OPERATOR)
        self.deliver()
        self.deliver_oracle()
        self.assertSignatures(1)
        end = {
            **given_up(self.key_of_the_oracle()),
            "timestamp": write_time(self.now - 61_000),
        }
        self.renew_recorder("another")
        # Its name comes first, and its records do not.
        self.deliver_oracle()
        self.store_record(end, "oracle:zone:test:a")
        self.deliver()
        self.assertSignatures(0, problem="not signed by the Oracle")

    def test_a_key_for_something_else(self):
        self.send()
        self.deliver()

        def change(record):
            content = record["content"]
            if content.get("purpose") != EXECUTION:
                return record
            return {**record, "content": {**content, "purpose": "readiness-decision"}}

        self.deliver_oracle(change)
        self.assertSignatures(0, unchecked=1)


class Kept(SignedCase):
    """A signature is worth nothing without the key, so the key stays as long."""

    def setUp(self):
        super().setUp()
        self.days = {**dict.fromkeys(RECORD_TYPES, 1000), "chain": 9000}
        self.days |= {"authorization_decision": 900, "system_event": 30}
        self.hours = 0
        self.renew_retention()

    def renew_retention(self):
        self.retention = Retention(
            self.recorder_store,
            self.chain,
            days=self.days,
            declaration="1 sha256:0",
            sure=lambda: True,
            now=lambda: self.now,
            steady=lambda: self.hours * 3600,
        )

    def later(self, days):
        self.now += days * DAY
        for _ in range(2):
            self.hours += 1
            self.retention.look()

    def said_by(self, sender):
        """Return the position and the content of what a program said of itself."""
        with self.recorder_store.read() as db:
            rows = db.execute(
                """SELECT position, raw FROM chain JOIN contents USING (position)
                   WHERE sender = ? AND record_type = 'system_event'
                   ORDER BY position""",
                (sender,),
            ).fetchall()
        return [(position, json.loads(raw)["content"]) for position, raw in rows]

    def kept(self):
        return [(number, said["event"]) for number, said in self.said_by(self.pep)]

    def test_as_long_as_a_decision_needs_it(self):
        self.send()
        self.deliver()
        self.later(899)
        self.assertSignatures(1)
        self.later(2)
        self.assertEqual(self.kept(), [])

    def of_oracle(self):
        found = [said for _, said in self.said_by(self.owner)]
        return [(each["event"], each.get("purpose")) for each in found]

    def test_the_key_of_the_oracle(self):
        self.send()
        self.now += 2 * DAY
        self.keys.rotate(EXECUTION, by=OPERATOR)
        self.deliver()
        self.deliver_oracle()
        # Another decision, for which nobody needs the first key.
        self.now += 2 * DAY
        self.store_record(self.another(self.decisions()[-1]))
        self.later(300)
        kept = [("key_created", EXECUTION), ("key_retired", None)]
        self.assertCountEqual(self.of_oracle(), [*kept, kept[0]])
        self.later(595)
        self.assertCountEqual(self.of_oracle(), [*kept, kept[0]])
        self.later(2)
        self.assertEqual(self.of_oracle(), kept[:1])
        self.later(4)
        self.assertEqual(self.of_oracle(), [])

    def test_a_key_that_has_signed_nothing_yet(self):
        """The first decision with it can still come."""
        self.days["system_event"] = 1
        self.deliver_oracle()
        ends = self.keys.current(EXECUTION).not_after
        days = (ends - self.now // 1000) * 1000 // DAY
        self.assertGreater(days, 3)
        self.later(days - 1)
        self.assertEqual(self.of_oracle(), [("key_created", EXECUTION)])
        self.later(2)
        self.assertEqual(self.of_oracle(), [])

    def test_a_key_that_was_given_up_and_has_signed_nothing(self):
        self.days["system_event"] = 1
        self.keys.rotate(EXECUTION, by=OPERATOR)
        self.deliver_oracle()
        self.assertIn(("key_retired", None), self.of_oracle())
        self.later(2)
        self.assertEqual(self.of_oracle(), [("key_created", EXECUTION)])

    def test_a_key_of_the_enforcement_point_that_was_given_up_unused(self):
        self.days["system_event"] = 1
        self.pep_keys.rotate(GEOMETRY, by=OPERATOR)
        self.deliver()
        self.assertEqual(len(self.kept()), 3)
        self.later(2)
        self.assertEqual([event for _, event in self.kept()], ["key_created"])

    def test_the_clocks_of_two_programs_differ(self):
        """The decision with this key can be in a record from before or after it."""
        self.days["system_event"] = 1
        self.assertEqual(self.send().status, 200)
        decision = self.decisions()[-1]
        self.pass_time(1)
        self.keys.rotate(EXECUTION, by=OPERATOR)
        for hours, kept in ((23, True), (-23, True), (25, False), (-25, False)):
            with self.subTest(hours=hours):
                self.renew_recorder(f"recorder-{hours}")
                self.renew_retention()
                self.deliver_oracle()
                at = write_time(self.now + hours * DAY // 24)
                self.store_record({**decision, "timestamp": at})
                before = self.now
                self.later(3)
                self.now = before
                self.assertEqual(("key_retired", None) in self.of_oracle(), kept)

    def test_a_key_from_a_clock_that_was_ahead(self):
        """Its end has an earlier time than its beginning."""
        self.days["system_event"] = 1
        self.send()
        self.deliver()
        self.deliver_oracle()
        end = given_up(self.key_of_the_oracle())
        early = write_time(self.now - 40 * DAY)
        self.store_record({**end, "timestamp": early}, self.owner)
        self.later(899)
        self.assertSignatures(1)
        self.later(2)
        self.assertEqual(self.of_oracle(), [])

    def test_a_key_from_before_the_clock_was_ahead(self):
        """Its decision has a later time than its end, and comes before that."""
        for ahead in (2, 5, 300):
            with self.subTest(ahead=ahead):
                self.doCleanups()
                self.setUp()
                self.now += ahead * DAY
                self.report()
                self.answer()
                self.assess()
                self.proof = self.issue()
                self.assertEqual(self.send().status, 200)
                self.deliver()
                end = given_up(self.key_of_the_oracle())
                self.now -= (ahead - 1) * DAY
                self.deliver_oracle()
                self.store_record(
                    {**end, "timestamp": write_time(self.now)}, self.owner
                )
                self.later(890)
                self.assertSignatures(1)
                self.later(30 + ahead)
                self.assertNotIn(("key_retired", None), self.of_oracle())

    def test_the_clock_was_put_right_and_nothing_shows_it_but_the_chain(self):
        """Also without the content, a record says when it was received."""
        begin, records = self.now, []
        for number in (1, 2):
            self.assertEqual(self.send(request_id=f"request-{number}").status, 200)
            records.append(self.sent()[-1])
            self.pass_time(100)
            self.proof = self.issue()
        key, *_ = self.sent()
        self.store_record(key)
        self.now = begin + 100 * 1000
        self.store_record(records[1])
        self.now = begin
        note = new_record("system_event", at=self.now, content={"event": "x"})
        self.store_record(note, OTHER_PEP)
        self.now = begin + 45 * 1000
        self.store_record(records[0])
        self.assertSignatures(2)
        self.later(31)
        self.assertEqual(self.said_by(OTHER_PEP), [])
        self.assertSignatures(2)

    def test_a_hold_on_the_decision_is_enough(self):
        self.days["authorization_decision"] = 30
        self.send()
        self.deliver()
        self.later(20)
        self.retention.place(
            {
                **dict.fromkeys(("record_type", "start", "end")),
                "agent_id": AGENT,
                "authority": "Court order 12",
                "reason": "A dispute",
                "reviewer": "The head of audit",
                "review_at": write_time(self.now + 30 * DAY),
                "ends_at": write_time(self.now + 366 * DAY),
            },
            by=OPERATOR,
        )
        self.later(365)
        self.assertSignatures(1)
        self.later(2)
        self.assertEqual(self.kept(), [])

    def test_the_key_of_a_former_program(self):
        """It stays as long as what the next one has sent for it."""
        self.send()
        key, decision = self.sent()
        self.pep = OTHER_PEP
        for record in (handed_over(key), decision, given_up(key)):
            self.store_record(record)
        self.later(899)
        self.assertSignatures(1)
        self.later(2)
        self.assertEqual(self.kept(), [])

    def another(self, decision):
        name, now = new_name("authorization_decision"), write_time(self.now)
        return {**decision, "record_id": name, "timestamp": now}

    def test_only_its_own_decisions_keep_it(self):
        """Not those of another program, and not those of the next key."""
        self.send()
        self.deliver()
        _, decision = self.sent()
        self.later(100)
        self.store_record(self.another(decision), f"{self.pep}-b")
        self.pep_keys.rotate(GEOMETRY, by=OPERATOR)
        self.deliver()
        events = ["key_created", "key_retired", "key_created"]
        self.assertCountEqual([event for _, event in self.kept()], events)
        self.store_record(self.another(decision))
        self.later(801)
        self.assertEqual([event for _, event in self.kept()], ["key_created"])

    def test_what_ended_the_key_stays_with_it(self):
        """Or the key would seem to be good again."""
        self.send()
        self.pass_time(1)
        old = self.pep_keys.current(GEOMETRY).kid
        self.pep_keys.rotate(GEOMETRY, by=OPERATOR)
        self.pep_keys.revoke(old, "key_compromise", by=OPERATOR)
        self.deliver()
        self.store_record(
            new_record("system_event", at=self.now, content={"event": "x"})
        )
        events = [event for _, event in self.kept()]
        self.assertEqual(events.pop(), "x")
        # The new key can sign for a year, although it has signed nothing yet.
        self.later(300)
        self.assertEqual([event for _, event in self.kept()], events)
        self.later(100)
        kept = [event for _, event in self.kept()]
        self.assertEqual(kept, ["key_created", "key_retired", "key_revoked"])

    def test_a_key_that_signs_no_decisions_is_like_any_other_event(self):
        self.send()
        key, decision = self.sent()
        self.store_record(
            {**key, "content": {**key["content"], "purpose": "trust-proof"}}
        )
        self.store_record(decision)
        self.later(31)
        self.assertEqual(self.kept(), [])


# Instead of a member that a statement does not have.
MISSING = object()


class Agreed(SupervisedCase, SignedCase):
    """An action above ``stable`` needs the word of everybody who was asked."""

    @property
    def authority(self):
        return self.people["agent"].authority

    def setUp(self):
        super().setUp()
        self.asked = self.ask_first()
        self.compact = [self.statement(self.asked, f"checker-{n}") for n in (1, 2)]
        self.agree(self.asked)
        self.assertEqual(self.send(self.again(self.asked)).status, 200)
        self.tries = 0

    def rewritten(self, *, name=None, **changes):
        """Store the records with another agreement, or only that about ``name``."""
        self.tries += 1
        self.renew_recorder(f"recorder-{self.tries}")

        def change(record):
            found = record["content"].get("agreement")
            if not found or name not in (None, found["request_id"]):
                return record
            content = {**record["content"], "agreement": {**found, **changes}}
            return {**record, "content": content}

        self.deliver(change)

    def wrong(self, **changes):
        self.rewritten(**changes)
        self.assertSignatures(1, problem="nobody can see who agreed")

    def said(self, *compacts):
        """Return what a record says of these statements."""
        names = self.asked.asked
        return [
            {"participant": name, "favorable": True, "statement": compact}
            for name, compact in zip(names, compacts)
        ]

    def test_everybody_has_agreed(self):
        self.deliver()
        self.assertSignatures(2)
        self.now += 5 * YEAR * 1000
        self.assertSignatures(2)

    def test_what_an_agent_says_about_itself(self):
        self.raise_need(METACOGNITIVE)
        asked = self.ask_first(request_id="request-2")
        self.say(asked, "agent")
        self.assertEqual(self.send(self.again(asked)).status, 200)
        self.deliver()
        self.assertSignatures(4)

    def test_a_level_that_stays_after_it_is_not_needed(self):
        """More was signed for than the action needed in the end."""
        self.pass_time(1, stability=0.8)
        self.proof = self.issue()
        asked = self.ask_first(request_id="request-2")
        self.assertEqual(asked.level, REGULATED)
        self.pass_time(1)
        self.proof = self.issue()
        self.say(asked, "approver")
        self.assertEqual(self.send(self.again(asked)).status, 200)
        self.assertEqual(self.decisions()[-1]["supervision"], REGULATED)
        self.deliver()
        self.assertSignatures(4)

    def test_nobody_has_agreed(self):
        for changes in (
            {"statements": []},
            {"statements": self.said(self.compact[0])},
            {"asked": []},
            {"asked": [], "statements": []},
            {"level": REGULATED},
            {"request_id": "request-1"},
            {"statements": self.said(*reversed(self.compact))},
        ):
            with self.subTest(changes=changes):
                self.wrong(**changes)

    def later_action(self):
        """Use a proof for seconds, and let the question come after it."""
        self.pass_time(2)
        self.asked = self.ask_first(request_id="request-2")
        self.pass_time(1)
        self.compact = [self.statement(self.asked, f"checker-{n}") for n in (1, 2)]
        self.agree(self.asked)
        self.pass_time(2)
        self.assertEqual(self.send(self.again(self.asked)).status, 200)

    def test_a_question_after_the_proof(self):
        """The agent uses a proof for many requests. So it can be older than what
        somebody signs."""
        self.later_action()
        self.deliver()
        self.assertSignatures(4)

    def test_what_counted_at_the_time_of_the_action(self):
        self.later_action()
        now = self.now // 1000
        usual = self.compact
        for changes, counts in (
            ({"exp": now + 1}, True),
            ({"exp": now}, False),
            ({"iat": now}, True),
            ({"iat": now + 1}, False),
        ):
            found = [self.sign_again(n, **changes) for n in (0, 1)]
            with self.subTest(changes=changes):
                self.rewritten(name=self.asked.request_id, statements=self.said(*found))
                problem = None if counts else "nobody can see who agreed"
                self.assertSignatures(4 if counts else 3, problem=problem)
        self.compact = usual

    def test_the_time_of_the_action_is_none(self):
        """It is not in the signed part, but it cannot be before that, or far after the
        record."""
        self.later_action()
        now = self.now // 1000
        said = self.said(*(self.sign_again(n, iat=now - 60) for n in (0, 1)))
        late, unreadable = "did not count at that moment", "cannot be checked"
        for at, problem in (
            (now, None),
            # The supervisors had agreed by then. The Oracle had not.
            (now - 5, late),
            (now - 6, late),
            # A clock can go back by a second, and every program trusts it all the same.
            (now + 1, None),
            (now + 60, late),
            (now + 61, late),
            (None, unreadable),
            (str(now), unreadable),
        ):

            def change(record, at=at):
                content = record["content"]
                if content.get("request_id") != self.asked.request_id:
                    return record
                live = {**content["live_reading"], "evaluated_at": at}
                agreement = {**content["agreement"], "statements": said}
                changes = {"live_reading": live, "agreement": agreement}
                return {**record, "content": {**content, **changes}}

            with self.subTest(at=at):
                self.renew_recorder(f"recorder-{type(at).__name__}-{at}")
                self.deliver(change)
                self.assertSignatures(3 if problem else 4, problem=problem)

    def test_there_is_no_agreement(self):
        def change(record):
            content = {**record["content"], "agreement": None}
            return {**record, "content": content}

        self.deliver(change)
        self.assertSignatures(1, problem="nobody can see who agreed")

    def sign_again(self, number, *, by=None, **changes):
        """Return what one of the two has signed, with other members."""
        body = self.compact[number].split(".")[1]
        content = json.loads(urlsafe_b64decode(body + "=="))
        by = by or self.people[f"checker-{number + 1}"]
        content = {
            name: value
            for name, value in {**content, **changes}.items()
            if value is not MISSING
        }
        return sign_statement(content, by)

    def test_what_was_signed_is_something_else(self):
        """Everybody has to sign for the same thing, and for this decision."""
        now, usual = self.now // 1000, self.compact[0]
        for changes in (
            {"favorable": False},
            {"level": REGULATED},
            {"kind": "approval"},
            {"zone_id": "zone:other"},
            {"actor": OTHER},
            {"participant_id": self.asked.asked[0]},
            {"exp": now},
            {"iat": now + 1},
            {"operation_digest": "sha256:" + "0" * 64},
            {"cnf_jkt": "another"},
            {"grant_digest": "sha256:" + "0" * 64},
            {"topology_epoch": 3},
        ):
            with self.subTest(changes=changes):
                found = self.sign_again(1, **changes)
                self.wrong(statements=self.said(usual, found))
        self.rewritten(statements=self.said(usual, self.sign_again(1)))
        self.assertSignatures(2)

    def test_a_statement_of_another_form(self):
        """The enforcement point would not have taken it."""
        body = json.loads(urlsafe_b64decode(self.compact[0].split(".")[1] + "=="))
        for changes in (
            {"more": 1},
            {"jti": MISSING},
            {"jti": None},
            {"jti": ""},
            {"jti": "a b"},
            {"iat": 0.5},
            {"iat": True},
            {"iat": -1},
            {"exp": float(body["exp"]) + 0.5},
            {"topology_epoch": True},
            {"topology_epoch": -1},
            {"cnf_jkt": ""},
            {"cnf_jkt": 1},
            {"grant_digest": "none"},
            {"grant_digest": None},
        ):
            both = [self.sign_again(number, **changes) for number in (0, 1)]
            with self.subTest(changes=changes):
                self.wrong(statements=self.said(*both))
        both = [self.sign_again(number, topology_epoch=0) for number in (0, 1)]
        self.rewritten(statements=self.said(*both))
        self.assertSignatures(2)

    def test_a_statement_for_longer_than_any_zone_can_declare(self):
        now = self.now // 1000
        for seconds, counts in ((3600, True), (3601, False)):
            both = [self.sign_again(n, iat=now, exp=now + seconds) for n in (0, 1)]
            with self.subTest(seconds=seconds):
                if counts:
                    self.rewritten(statements=self.said(*both))
                    self.assertSignatures(2)
                else:
                    self.wrong(statements=self.said(*both))

    def test_both_signed_for_another_action(self):
        """The record names the digest of the action that was done."""
        for changes in (
            {"operation_digest": "sha256:" + "0" * 64},
            {"actor": OTHER},
        ):
            found = [self.sign_again(number, **changes) for number in (0, 1)]
            with self.subTest(changes=changes):
                self.wrong(statements=self.said(*found))
        for other in ("sha256:" + "0" * 64, None):
            with self.subTest(other=other):
                self.wrong(operation_digest=other)

    def test_who_agrees_is_no_supervisor(self):
        """The enforcement point could name anybody as asked."""
        people = [
            self.certify("operator", "operator-1"),
            self.certify("agent", "agent-2", identifier=OTHER),
        ]
        names = [person.caller().ktp_id for person in people]
        found = [
            self.sign_again(number, by=person, participant_id=person.caller().ktp_id)
            for number, person in enumerate(people)
        ]
        statements = [
            {"participant": name, "favorable": True, "statement": compact}
            for name, compact in zip(names, found, strict=True)
        ]
        self.wrong(asked=names, statements=statements)

    def test_another_agent_looks_again(self):
        """Only the agent itself can do that."""
        self.raise_need(METACOGNITIVE)
        asked = self.ask_first(request_id="request-2")
        compact = self.statement(asked, "agent")
        self.say(asked, "agent")
        self.assertEqual(self.send(self.again(asked)).status, 200)
        other = self.certify("agent", "agent-2", identifier=OTHER)
        self.compact = [compact]
        found = self.sign_again(
            0, by=other, participant_id=OTHER, cnf_jkt=other.caller().key_id
        )
        said = {"participant": OTHER, "favorable": True, "statement": found}
        self.rewritten(name=asked.request_id, asked=[OTHER], statements=[said])
        self.assertSignatures(3, problem="nobody can see who agreed")

    def test_an_agent_looks_again_with_another_key(self):
        """Its proof names one key, and the same one has to sign."""
        self.raise_need(METACOGNITIVE)
        asked = self.ask_first(request_id="request-2")
        self.compact = [self.statement(asked, "agent")]
        self.say(asked, "agent")
        self.assertEqual(self.send(self.again(asked)).status, 200)
        other = self.certify("agent", "agent-1")
        self.assertNotEqual(other.caller().key_id, self.people["agent"].caller().key_id)
        found = self.sign_again(0, by=other)
        said = {"participant": AGENT, "favorable": True, "statement": found}
        self.rewritten(name=asked.request_id, statements=[said])
        self.assertSignatures(3, problem="nobody can see who agreed")

    def test_somebody_signs_for_another(self):
        found = self.sign_again(1, by=self.people["approver"])
        self.wrong(statements=self.said(self.compact[0], found))

    def test_the_agent_is_one_of_them(self):
        """Its own word is no consensus, whatever name its certificate has."""
        key = self.people["checker-1"].caller().key_id
        found = [self.sign_again(number, cnf_jkt=key) for number in (0, 1)]
        self.wrong(statements=self.said(*found))

    def test_two_of_them_have_one_key(self):
        one = self.people["checker-1"]
        with patch.object(signatures, "read_statement") as read:
            read.side_effect = lambda compact, **more: replace(
                found := read_statement(compact, **more),
                signer=replace(found.signer, key_id=one.caller().key_id),
            )
            self.wrong()

    def test_a_certificate_of_another_zone(self):
        other = Zone(self, now=datetime.fromtimestamp(self.now // 1000 - 60, UTC))
        elsewhere = other.issue(
            "supervisor",
            "checker-2",
            now=datetime.fromtimestamp(self.now // 1000 - 30, UTC),
        )
        found = self.sign_again(1, by=elsewhere)
        self.wrong(statements=self.said(self.compact[0], found))

    def test_the_record_names_a_lower_level(self):
        for level in ("stable", METACOGNITIVE, "silent_veto"):
            with self.subTest(level=level):
                self.renew_recorder(f"recorder-{level}")
                self.deliver(
                    lambda record: (
                        {**record, "supervision": level}
                        if record["supervision"] == ASSISTED
                        else record
                    )
                )
                self.assertSignatures(1, problem="it does not permit this")


if __name__ == "__main__":
    unittest.main()
