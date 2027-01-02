"""A program's signing keys: encrypted, replaced each year, and revoked at once."""

import base64
import json
import sqlite3
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import load_der_public_key
from kinetic_trust_library.v3._jws_keys import public_key

from kinetic_trust_service.server.common.geometry import GEOMETRY, geometry_keys
from kinetic_trust_service.server.common.keys import (
    KEY_TABLES,
    KeyRefused,
    Keys,
    is_es256,
    sign_es256,
)
from kinetic_trust_service.server.common.records import (
    check_record,
    read_time,
    write_time,
)
from kinetic_trust_service.server.common.sealed import SealRefused
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.v3.clock import ClockReading

OWNER = "oracle:zone:test:oracle-1"
SECRET = bytes(range(32))
NOW = 1_800_000_000
DAY = 24 * 60 * 60
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


class Clock:
    def __init__(self):
        self.latest = 0
        self.time, self.healthy = NOW, True

    @property
    def time(self):
        return self._time

    @time.setter
    def time(self, value):
        self._time = value
        self.latest = max(self.latest, value)

    def read(self):
        return ClockReading(self.time, self.healthy)


def verify(jwk, message, signature):
    r, s = (int.from_bytes(signature[i : i + 32], "big") for i in (0, 32))
    assert len(signature) == 64 and s <= ORDER // 2
    public_key(jwk).verify(encode_dss_signature(r, s), message, ec.ECDSA(SHA256()))


class KeysCase(unittest.TestCase):
    purposes = ("trust-proof", "readiness-decision")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "state.db"
        Store.create(self.path, owner=OWNER, upgrades=(KEY_TABLES,))
        self.clock = Clock()
        self.records = []
        self.store = None
        self.keys = self.open()
        self.keys.make_missing()

    def open(self, *, secret=SECRET, owner=OWNER, purposes=None):
        """Open the keys as after a restart."""
        if self.store is not None:
            self.store.close()
        self.store = Store(self.path, owner=OWNER, upgrades=(KEY_TABLES,))
        self.addCleanup(self.store.close)
        return Keys(
            self.store,
            secret,
            zone="zone:test",
            owner=owner,
            purposes=purposes or self.purposes,
            clock=self.clock,
            record=self.record,
        )

    def record(self, db, record):
        check_record(record)
        self.records.append(record)

    def change(self, statement, *values):
        """Change the file behind the program's back."""
        self.store.close()
        db = sqlite3.connect(self.path)
        with db:
            db.execute(statement, values)
        db.close()

    def later(self, days):
        self.clock.time += days * DAY

    def assertSigns(self, keys, purpose="trust-proof"):
        kid = keys.current(purpose).kid
        signature = keys.signer(purpose).sign(b"text", algorithm="ES256", kid=kid)
        verify(keys.listed(purpose)[kid].jwk, b"text", signature)
        return kid


class Making(KeysCase):
    def test_each_purpose_has_its_own_key(self):
        kids = {self.assertSigns(self.keys, purpose) for purpose in self.purposes}
        self.assertEqual(len(kids), 2)
        for purpose in self.purposes:
            key = self.keys.current(purpose)
            self.assertEqual((key.not_before, key.not_after), (NOW, NOW + 365 * DAY))
            self.assertEqual(list(self.keys.listed(purpose)), [key.kid])
        self.assertIsNone(self.keys.problem())

    def test_the_keys_survive_a_restart(self):
        before = self.assertSigns(self.keys)
        keys = self.open()
        keys.make_missing()
        self.assertEqual(self.assertSigns(keys), before)

    def test_a_new_purpose_gets_a_key_and_the_others_keep_theirs(self):
        before = self.assertSigns(self.keys)
        keys = self.open(purposes=("trust-proof", "decision-geometry"))
        self.assertRegex(keys.problem(), "decision-geometry")
        keys.make_missing()
        self.assertIsNone(keys.problem())
        self.assertEqual(self.assertSigns(keys), before)
        self.assertSigns(keys, "decision-geometry")

    def test_no_key_is_dated_by_a_clock_that_nobody_trusts(self):
        keys = self.open(purposes=("decision-geometry",))
        self.clock.healthy = False
        keys.make_missing()
        self.assertIsNone(keys.current("decision-geometry"))
        self.assertRegex(keys.problem(), "no key")
        with self.assertRaises(KeyRefused):
            keys.signer("decision-geometry").sign(b"", algorithm="ES256", kid="a")

    def test_a_key_as_others_check_decisions_with_it(self):
        keys = self.open(purposes=(GEOMETRY,))
        keys.make_missing()
        old = keys.current(GEOMETRY)
        self.later(1)
        keys.revoke(old.kid, "key_compromise", by="operator")
        found = geometry_keys(
            keys.listed(GEOMETRY).values(), evaluator="us", audience="them"
        )
        self.assertEqual(len(found), 2)
        for kid, entry in found.items():
            with self.subTest(old=kid == old.kid):
                self.assertEqual((entry["issuer"], entry["audience"]), ("us", "them"))
                self.assertIs(entry["revoked"], kid == old.kid)
                start = old.not_before if kid == old.kid else self.clock.time
                self.assertEqual(entry["not_before"], start)

    def test_an_unknown_purpose_is_a_mistake(self):
        with self.assertRaises(ValueError):
            self.open(purposes=("anything",))


class Opening(KeysCase):
    def test_nothing_in_the_file_is_readable(self):
        """Neither the raw number nor the usual encoding of a private key."""
        private = self.keys._state.signing["trust-proof"][1].private_numbers()
        self.store.close()
        raw = b"".join(p.read_bytes() for p in self.path.parent.iterdir())
        self.assertNotIn(private.private_value.to_bytes(32, "big"), raw)

    def test_another_secret_does_not_open_them(self):
        with self.assertRaises(SealRefused):
            self.open(secret=bytes(32))

    def test_the_keys_of_another_program_are_refused(self):
        with self.assertRaises(SealRefused):
            self.open(owner="oracle:zone:test:oracle-2")

    def test_a_damaged_key_is_refused(self):
        (raw,) = self.sealed("trust-proof")
        self.change("UPDATE signing_keys SET sealed = ?", raw[:-20] + b"A" + raw[-19:])
        with self.assertRaises(SealRefused):
            self.open()

    def sealed(self, purpose):
        with self.store.read() as db:
            return db.execute(
                "SELECT sealed FROM signing_keys WHERE purpose = ?", (purpose,)
            ).fetchone()

    def test_two_exchanged_keys_are_refused(self):
        (one,), (two,) = map(self.sealed, self.purposes)
        for purpose, raw in zip(self.purposes, (two, one), strict=True):
            self.change(
                "UPDATE signing_keys SET sealed = ? WHERE purpose = ?", raw, purpose
            )
        with self.assertRaises(SealRefused):
            self.open()

    def test_a_public_key_that_does_not_belong_to_its_name_is_refused(self):
        other = self.keys.current("readiness-decision").jwk
        self.change(
            "UPDATE signing_keys SET jwk = ? WHERE purpose = 'trust-proof'",
            json.dumps(other),
        )
        with self.assertRaises(KeyRefused):
            self.open()


class Signing(KeysCase):
    def test_only_the_current_key_signs_and_only_this_way(self):
        kid = self.keys.current("trust-proof").kid
        other = self.keys.current("readiness-decision").kid
        signer = self.keys.signer("trust-proof")
        for algorithm, name in (("EdDSA", kid), ("ES256", other), ("ES256", "x")):
            with self.subTest(algorithm=algorithm, name=name):
                with self.assertRaises(KeyRefused):
                    signer.sign(b"text", algorithm=algorithm, kid=name)

    def test_the_same_content_gets_the_same_signature(self):
        """KTP-CRYPTO requires it: a repeated random number would show the key."""
        keys = self.open()
        kid = keys.current("trust-proof").kid
        sign = keys.signer("trust-proof").sign
        signatures = {sign(b"text", algorithm="ES256", kid=kid) for _ in range(5)}
        self.assertEqual(len(signatures), 1)

    def test_signing_ends_with_the_year(self):
        self.later(365)
        self.clock.time -= 1
        self.assertSigns(self.keys)
        self.clock.time += 1
        with self.assertRaises(KeyRefused):
            self.assertSigns(self.keys)
        self.assertRegex(self.keys.problem(), "trust-proof.* ended")

    def test_no_signature_before_the_key_begins(self):
        self.clock.time -= 1
        with self.assertRaises(KeyRefused):
            self.assertSigns(self.keys)

    def test_no_signature_with_a_clock_that_nobody_trusts(self):
        self.clock.healthy = False
        with self.assertRaises(KeyRefused):
            self.assertSigns(self.keys)

    def test_a_warning_comes_thirty_days_before(self):
        self.later(334)
        self.assertEqual(self.keys.warnings(), [])
        self.later(1)
        self.assertEqual(len(self.keys.warnings()), 2)
        self.assertRegex(self.keys.warnings()[0], "trust-proof")
        self.assertIsNone(self.keys.problem())
        self.keys.rotate("trust-proof", by="operator")
        self.assertEqual(len(self.keys.warnings()), 1)


class OneSignature(unittest.TestCase):
    def test_a_shorter_spelling_of_the_same_numbers(self):
        """Otherwise one signature in about 128 would have two texts."""
        key = ec.generate_private_key(ec.SECP256R1())
        for number in range(10_000):
            message = str(number).encode()
            signature = sign_es256(key, message)
            if signature[32] == 0:
                break
        self.assertTrue(is_es256(key.public_key(), signature, message))
        shorter = signature[:32] + signature[33:]
        self.assertFalse(is_es256(key.public_key(), shorter, message))


class Waiting(KeysCase):
    """Another change can take a while. Meanwhile the former key goes on signing."""

    def setUp(self):
        super().setUp()
        write = self.store.write

        @contextmanager
        def after_a_while(**more):
            with write(**more) as db:
                self.clock.time += 5
                yield db

        self.enterContext(patch.object(self.store, "write", after_a_while))

    def assertEnds(self, event):
        (at,) = (r["timestamp"] for r in self.records if r["content"]["event"] == event)
        self.assertEqual(read_time(at) // 1000, NOW + 5)

    def test_a_planned_rotation(self):
        self.keys.rotate("trust-proof", by="operator")
        self.assertEnds("key_retired")
        self.assertEqual(self.keys.current("trust-proof").not_before, NOW + 5)

    def test_a_revocation(self):
        kid = self.keys.current("trust-proof").kid
        self.keys.revoke(kid, "key_compromise", by="operator")
        self.assertEnds("key_revoked")
        self.assertEqual(self.keys.listed("trust-proof")[kid].revoked_at, NOW + 5)


class Rotating(KeysCase):
    def test_the_new_key_signs_at_once_and_the_old_one_stays_valid(self):
        old = self.assertSigns(self.keys)
        self.later(100)
        self.keys.rotate("trust-proof", by="operator")
        for keys in (self.keys, self.open()):
            new = self.assertSigns(keys)
            self.assertNotEqual(new, old)
            listed = keys.listed("trust-proof")
            self.assertEqual(set(listed), {old, new})
            self.assertEqual(listed[old].not_after, self.clock.time + 7 * DAY)
            self.assertEqual(listed[new].not_before, self.clock.time)
            self.assertFalse(listed[old].revoked)
            with self.assertRaises(KeyRefused):
                keys.signer("trust-proof").sign(b"", algorithm="ES256", kid=old)

    def test_the_old_private_key_is_gone(self):
        with self.store.read() as db:
            (sealed,) = db.execute("SELECT sealed FROM signing_keys").fetchone()
        part = json.loads(sealed)["ciphertext"][40:104].encode()

        def files():
            return b"".join(p.read_bytes() for p in self.path.parent.iterdir())

        self.assertIn(part, files())
        self.keys.rotate("trust-proof", by="operator")
        self.assertNotIn(part, files())
        with self.store.read() as db:
            found = db.execute(
                "SELECT count(*) FROM signing_keys WHERE sealed IS NOT NULL"
            ).fetchone()
        self.assertEqual(found, (2,))

    def test_the_old_key_is_listed_for_thirty_more_days(self):
        old = self.keys.current("trust-proof").kid
        self.keys.rotate("trust-proof", by="operator")
        self.clock.time += 37 * DAY - 1
        self.assertIn(old, self.keys.listed("trust-proof"))
        self.clock.time += 1
        self.assertNotIn(old, self.keys.listed("trust-proof"))

    def test_a_late_rotation_does_not_prolong_the_old_key(self):
        old = self.keys.current("trust-proof")
        self.later(363)
        self.keys.rotate("trust-proof", by="operator")
        self.assertEqual(
            self.keys.listed("trust-proof")[old.kid].not_after, old.not_after
        )
        self.later(5)
        self.keys.rotate("readiness-decision", by="operator")
        self.assertSigns(self.keys, "readiness-decision")

    def test_a_rotation_that_fails_changes_nothing(self):
        """Whatever breaks, all of it counts or nothing."""
        old = self.assertSigns(self.keys)
        for table, event in (
            ("signing_keys", "INSERT"),
            ("signing_keys", "UPDATE"),
        ):
            with self.subTest(table=table, event=event):
                with self.store.write() as db:
                    db.execute(
                        f"CREATE TRIGGER stop AFTER {event} ON {table} "
                        "BEGIN SELECT RAISE(ABORT, 'stop'); END"
                    )
                with self.assertRaises(sqlite3.Error):
                    self.keys.rotate("trust-proof", by="operator")
                self.assertEqual(self.assertSigns(self.keys), old)
                self.keys = self.open()
                self.assertEqual(self.assertSigns(self.keys), old)
                self.assertEqual(set(self.keys.listed("trust-proof")), {old})
                with self.store.write() as db:
                    db.execute("DROP TRIGGER stop")

    def test_a_change_that_cannot_be_recorded_does_not_happen(self):
        kid = self.assertSigns(self.keys)
        for number in range(1, 3):
            keys = self.open()
            done = []

            def record(db, record, number=number, done=done):
                done.append(record)
                if len(done) == number:
                    raise sqlite3.OperationalError("the disk is full")

            keys._record = record
            with self.subTest(number=number), self.assertRaises(sqlite3.Error):
                keys.rotate("trust-proof", by="operator")
            self.assertEqual(self.assertSigns(keys), kid)
            self.assertEqual(self.assertSigns(self.open()), kid)

    def test_a_clock_that_was_set_back_brings_no_key_back(self):
        self.keys.rotate("trust-proof", by="operator")
        self.later(38)
        before = self.keys.public_list()
        self.assertEqual(len(before["keys"]), 2)
        self.later(-34)
        self.clock.healthy = False
        self.assertEqual(self.keys.public_list(), before)
        self.assertEqual(len(self.keys.listed("trust-proof")), 1)

    def test_a_key_from_the_future_is_a_problem_until_it_is_replaced(self):
        """The operator set the clock right, but this key does not sign yet."""
        self.clock.time = NOW + 400 * DAY
        self.keys.rotate("trust-proof", by="operator")
        self.clock.latest = 0
        self.clock.time = NOW + DAY
        self.assertIn("not valid before", self.keys.problem())
        future = self.keys.current("trust-proof").kid
        self.assertNotIn(future, self.keys.listed("trust-proof"))
        purposes = [key["purpose"] for key in self.keys.public_list()["keys"]]
        self.assertEqual(purposes.count("trust-proof"), 1)
        self.keys.rotate("trust-proof", by="operator")
        self.assertIsNone(self.keys.problem())
        self.assertSigns(self.keys)
        for key in self.keys.public_list()["keys"]:
            self.assertLess(key["valid_from"], key["valid_until"])
        # Whatever it signed meanwhile must fail as revoked, not as unknown.
        self.keys.revoke(future, "key_compromise", by="operator")
        self.assertTrue(self.keys.listed("trust-proof")[future].revoked)

    def test_a_rotation_needs_a_trusted_clock_and_a_key(self):
        with self.assertRaises(KeyRefused):
            self.keys.rotate("decision-geometry", by="operator")
        self.clock.healthy = False
        with self.assertRaises(KeyRefused):
            self.keys.rotate("trust-proof", by="operator")


class Revoking(KeysCase):
    def test_the_current_key_is_replaced_at_once(self):
        old = self.assertSigns(self.keys)
        self.later(1)
        self.keys.revoke(old, "key_compromise", by="operator")
        for keys in (self.keys, self.open()):
            new = self.assertSigns(keys)
            self.assertNotEqual(new, old)
            self.assertTrue(keys.listed("trust-proof")[old].revoked)
            with self.assertRaises(KeyRefused):
                keys.signer("trust-proof").sign(b"", algorithm="ES256", kid=old)

    def test_a_former_key_can_be_revoked_and_the_current_one_stays(self):
        old = self.assertSigns(self.keys)
        self.keys.rotate("trust-proof", by="operator")
        new = self.assertSigns(self.keys)
        self.keys.revoke(old, "key_compromise", by="operator")
        self.assertEqual(self.assertSigns(self.keys), new)

    def test_a_key_is_revoked_at_a_time_that_has_surely_come(self):
        """What it has signed before stays right, whatever the clock says now."""
        for wrong in (-9999, 9999):
            with self.subTest(wrong=wrong):
                kid = self.assertSigns(self.keys)
                self.clock._time, self.clock.healthy = NOW + wrong, False
                self.keys.revoke(kid, "key_compromise", by="operator")
                self.assertEqual(self.keys.listed("trust-proof")[kid].revoked_at, NOW)
                self.assertEqual(
                    self.records[-1]["timestamp"], "2027-01-15T08:00:00.000Z"
                )
                self.clock._time, self.clock.healthy = NOW, True
                self.keys.make_missing()

    def test_a_revoked_key_is_never_forgotten(self):
        """Its proofs must fail as revoked, not as unknown."""
        old = self.assertSigns(self.keys)
        self.keys.rotate("trust-proof", by="operator")
        self.keys.revoke(old, "key_compromise", by="operator")
        self.later(1000)
        self.assertTrue(self.keys.listed("trust-proof")[old].revoked)

    def test_a_revoked_key_never_signs_from_memory(self):
        """The file has the revocation, but this program cannot read it any more."""
        kid = self.keys.current("trust-proof").kid
        with (
            patch.object(self.store, "read", side_effect=sqlite3.OperationalError),
            self.assertRaises(sqlite3.OperationalError),
        ):
            self.keys.revoke(kid, "key_compromise", by="operator")
        for purpose in self.purposes:
            self.assertIsNone(self.keys.current(purpose))
        self.assertRegex(self.keys.problem(), "no key")
        # The next look finds what is still good, and replaces the revoked one.
        other = self.stored("readiness-decision")
        self.keys.make_missing()
        self.assertNotEqual(self.assertSigns(self.keys), kid)
        self.assertEqual(self.assertSigns(self.keys, "readiness-decision"), other)

    def stored(self, purpose):
        with self.store.read() as db:
            return db.execute(
                "SELECT kid FROM signing_keys WHERE purpose = ? AND sealed IS NOT NULL",
                (purpose,),
            ).fetchone()[0]

    def test_two_threads_that_miss_a_key_make_one(self):
        """The program looks for missing keys just when the operator revokes one."""
        kid = self.keys.current("trust-proof").kid
        with patch.object(self.keys, "make_missing"):
            self.keys.revoke(kid, "key_compromise", by="operator")
        write = self.store.write

        @contextmanager
        def late():
            self.store.write = write
            self.keys.make_missing()
            with write() as db:
                yield db

        self.store.write = late
        self.keys.make_missing()
        self.assertEqual(self.assertSigns(self.keys), self.stored("trust-proof"))

    def test_a_revocation_counts_even_if_the_old_key_cannot_be_overwritten(self):
        kid = self.keys.current("trust-proof").kid
        with (
            self.store.read() as reader,
            self.assertLogs("kinetic_trust_service.server", "WARNING"),
        ):
            reader.execute("SELECT * FROM signing_keys").fetchall()
            self.keys.revoke(kid, "key_compromise", by="operator")
        self.assertNotEqual(self.assertSigns(self.keys), kid)

    def test_a_revocation_never_changes(self):
        old = self.assertSigns(self.keys)
        self.keys.revoke(old, "key_compromise", by="operator")
        before = self.keys.revocation_list()["revoked_keys"]
        self.later(1)
        with self.assertRaisesRegex(KeyRefused, "revoked already"):
            self.keys.revoke(old, "role_changed", by="operator")
        self.assertEqual(self.keys.revocation_list()["revoked_keys"], before)

    def test_mistakes(self):
        kid = self.keys.current("trust-proof").kid
        for name, reason, text in (
            ("unknown", "key_compromise", "no such key"),
            (kid, "because", "reason: use one of"),
        ):
            with self.subTest(name=name, reason=reason):
                with self.assertRaisesRegex(KeyRefused, text):
                    self.keys.revoke(name, reason, by="operator")
        self.assertFalse(self.keys.listed("trust-proof")[kid].revoked)

    def test_a_revocation_does_not_wait_for_a_trusted_clock(self):
        """The key stops at once. A new one starts when the clock is trusted."""
        kid = self.keys.current("trust-proof").kid
        self.clock.healthy = False
        self.keys.revoke(kid, "key_compromise", by="operator")
        self.assertTrue(self.keys.listed("trust-proof")[kid].revoked)
        self.assertRegex(self.keys.problem(), "no key")
        self.clock.healthy = True
        self.keys.make_missing()
        self.assertSigns(self.keys)
        (entry,) = self.keys.revocation_list()["revoked_keys"]
        self.assertEqual(
            entry["replacement_key_id"], self.keys.current("trust-proof").kid
        )


class Publishing(KeysCase):
    def test_the_list_of_keys(self):
        old = self.keys.current("trust-proof").kid
        self.later(1)
        self.keys.rotate("trust-proof", by="operator")
        new = self.keys.current("trust-proof").kid
        found = {key["key_id"]: key for key in self.keys.public_list()["keys"]}
        self.assertEqual(self.keys.public_list()["zone_id"], "zone:test")
        self.assertEqual(len(found), 3)
        self.assertEqual(
            {name: text for name, text in found[new].items() if name != "public_key"},
            {
                "key_id": new,
                "purpose": "trust-proof",
                "algorithm": "ES256",
                "valid_from": "2027-01-16T08:00:00Z",
                "valid_until": "2028-01-16T08:00:00Z",
                "status": "active",
            },
        )
        loaded = load_der_public_key(base64.b64decode(found[new]["public_key"]))
        self.assertEqual(loaded, public_key(self.keys.current("trust-proof").jwk))
        self.assertEqual(found[old]["status"], "active")
        self.later(7)
        found = {key["key_id"]: key for key in self.keys.public_list()["keys"]}
        self.assertEqual(found[old]["status"], "grace_period")
        self.keys.revoke(old, "key_compromise", by="operator")
        kids = [key["key_id"] for key in self.keys.public_list()["keys"]]
        self.assertNotIn(old, kids)

    def test_the_signed_list_of_revoked_keys(self):
        old = self.keys.current("trust-proof").kid
        self.keys.revoke(old, "key_compromise", by="operator")
        found = self.keys.revocation_list()
        key = self.keys.current("trust-proof")
        signature = found.pop("signature")
        self.assertEqual(
            found,
            {
                "version": 1,
                "zone_id": "zone:test",
                "issued_at": "2027-01-15T08:00:00Z",
                "next_update": "2027-01-15T09:00:00Z",
                "revoked_keys": [
                    {
                        "key_id": old,
                        "revoked_at": "2027-01-15T08:00:00Z",
                        "reason": "key_compromise",
                        "replacement_key_id": key.kid,
                    }
                ],
            },
        )
        header, payload, raw = signature.split(".")

        def decode(text):
            return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

        self.assertEqual(
            json.loads(decode(header)),
            {"alg": "ES256", "kid": key.kid, "typ": "ktp-key-revocation-list-v1"},
        )
        self.assertEqual(decode(payload), rfc8785.dumps(found))
        verify(key.jwk, f"{header}.{payload}".encode(), decode(raw))
        with self.assertRaises(InvalidSignature):
            verify(key.jwk, b"other", decode(raw))

    def test_every_event_becomes_a_record(self):
        old = self.keys.current("trust-proof").kid
        self.assertEqual(
            [(r["content"]["event"], r["content"]["by"]) for r in self.records],
            [("key_created", OWNER)] * 2,
        )
        self.records.clear()
        self.later(1)
        self.keys.rotate("trust-proof", by="robin")
        new = self.keys.current("trust-proof")
        self.keys.revoke(old, "key_compromise", by="robin")
        self.assertEqual(
            {(r["timestamp"], r["record_type"]) for r in self.records},
            {(write_time((NOW + DAY) * 1000), "system_event")},
        )
        self.assertEqual(
            [r["content"] for r in self.records],
            [
                {
                    "event": "key_created",
                    "key_id": new.kid,
                    "by": "robin",
                    "purpose": "trust-proof",
                    "public_key": new.jwk,
                    "not_before": "2027-01-16T08:00:00Z",
                    "not_after": "2028-01-16T08:00:00Z",
                },
                {"event": "key_retired", "key_id": old, "by": "robin"},
                {
                    "event": "key_revoked",
                    "key_id": old,
                    "by": "robin",
                    "reason": "key_compromise",
                },
            ],
        )
