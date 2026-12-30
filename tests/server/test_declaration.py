"""The zone declaration: what the operator decided, and which version counts."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

import rfc8785
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from kinetic_trust_service.server.common.declaration import (
    RECORDS,
    DeclarationRefused,
    check_declaration,
    create_operator_key,
    load_declaration,
    open_operator_key,
    read_operator_key,
    sign_declaration,
)
from kinetic_trust_service.server.common.files import FileRefused
from kinetic_trust_service.server.common.sealed import SealRefused

from .zone import PASSPHRASE, REPORT, person_key, zone_rules

BODY = {
    "zone": "zone:test",
    "version": 3,
    "authority": "sha256:" + "0" * 64,
    "programs": {
        kind: {
            "name": f"{kind}-1",
            "listen": "127.0.0.1",
            "host": "localhost",
            "port": port,
        }
        for kind, port in (("oracle", 8443), ("pep", 8445), ("recorder", 8447))
    },
    "time_servers": [{"host": "time.example.com", "port": 123}],
    "limits": {"connections": 8, "requests": 100},
    "replay_domain": 1,
    "rules": zone_rules(),
    "records": {**RECORDS, "owner": "Audit", "authority": "The data policy"},
}


def changed(path, value):
    """Return the body with one member replaced, or removed if the value is None."""
    body = copy.deepcopy(BODY)
    *parents, last = path.split(".")
    part = body
    for name in parents:
        part = part[int(name) if name.isdigit() else name]
    if value is None:
        del part[last]
    else:
        part[int(last) if last.isdigit() else last] = value
    return body


class Content(unittest.TestCase):
    def test_two_programs_with_one_witness(self):
        """Each would take the files of the other for a mistake of its own."""
        body = changed("programs.pep.witness", "/mnt/one")
        for same in ("/mnt/one/", "//mnt/one", "/mnt/./one", "/MNT/One"):
            body["programs"]["oracle"]["witness"] = same
            with self.subTest(same=same):
                with self.assertRaisesRegex(DeclarationRefused, "one witness"):
                    check_declaration(body)
        body["programs"]["oracle"]["witness"] = "/mnt/two"
        check_declaration(body)

    def test_a_complete_body_is_accepted(self):
        check_declaration(BODY)
        check_declaration(changed("time_servers", []))
        check_declaration(changed("programs.pep.listen", "::1"))
        check_declaration(changed("programs.pep.witness", "/mnt/other disk/pep"))
        for host in ("127.0.0.1", "x" * 63 + ".a-b.example", ".".join(["ab"] * 84)):
            check_declaration(changed("programs.pep.host", host))

    def test_a_standby_is_a_program_of_its_own(self):
        """It has a name, an address and a witness that no other program has."""
        there = {**BODY["programs"]["oracle"], "name": "oracle-2", "port": 8444}
        check_declaration(changed("programs.oracle.standby", there))
        for change, why in (
            ({"name": "oracle-1"}, "one name"),
            ({"port": 8443}, "one address"),
            ({"port": 8447}, "one address"),
            ({"witness": "/mnt/one"}, "one witness"),
            ({"standby": there}, "standby"),
            ({"port": None}, "standby.port"),
        ):
            body = changed("programs.oracle.standby", {**there, **change})
            body["programs"]["oracle"]["witness"] = "/mnt/one"
            with self.subTest(change=change):
                with self.assertRaisesRegex(DeclarationRefused, why):
                    check_declaration(body)
        body = changed("programs.oracle.standby", {**there, "witness": "/mnt/two"})
        with self.assertRaisesRegex(DeclarationRefused, "read a witness"):
            check_declaration({**body, "published": "/mnt"})
        # Only an Oracle has one.
        with self.assertRaisesRegex(DeclarationRefused, "pep"):
            check_declaration(changed("programs.pep.standby", there))

    def test_every_member_is_checked(self):
        for path, value in (
            ("zone", None),
            ("zone", "a b"),
            ("zone", 5),
            ("extra", 1),
            ("version", 0),
            ("version", True),
            ("version", "3"),
            ("version", 2**53),
            ("authority", None),
            ("authority", "0" * 64),
            ("programs.pep", None),
            ("programs.other", {}),
            ("programs.pep.name", "Pep 1"),
            ("programs.pep.listen", "localhost"),
            ("programs.pep.listen", 2130706433),
            ("programs.pep.host", "pep..example"),
            ("programs.pep.host", "pep.-example"),
            ("programs.pep.host", "a" * 64 + ".example"),
            ("programs.pep.host", ".".join(["a" * 63] * 4)),
            ("programs.pep.host", "Local_host"),
            ("programs.pep.host", ""),
            ("programs.pep.port", 0),
            ("programs.pep.port", 65_536),
            ("programs.pep.port", 8443),
            ("programs.pep.port", None),
            ("programs.pep.extra", 1),
            ("programs.pep.witness", ""),
            ("programs.pep.witness", 5),
            ("programs.pep.witness", "witness"),
            ("programs.pep.witness", "/mnt/../srv"),
            ("programs.pep.witness", "/mnt/a\x00b"),
            ("programs.pep.witness", "/" + "a" * 1024),
            ("programs", []),
            ("time_servers", None),
            ("time_servers", {}),
            ("time_servers.0.host", None),
            ("time_servers.0.port", "123"),
            ("time_servers", [BODY["time_servers"][0]] * 2),
            ("limits", None),
            ("limits.requests", 0),
            ("limits.requests", 1.5),
            ("limits.connections", None),
            ("limits.body", 1),
            ("limits.requests", 10_001),
            ("limits.connections", 10_001),
            ("limits.daily_requests", 0),
            ("limits.daily_requests", 1_000_001),
            ("replay_domain", None),
            ("replay_domain", 0),
            ("replay_domain", "1"),
            ("rules", None),
            ("rules", []),
            ("rules.version", 0),
            ("rules.mass_ceiling", None),
            # Only Library knows that this is too much.
            ("rules.risk_factors.trust_trend.weight", 0.5),
            ("records", None),
            ("records.owner", ""),
            ("records.authority", " "),
            ("records.authority", 5),
            ("records.extra", "x"),
            ("records.kept.soul_veto", None),
            ("records.kept.other", {"days": 1, "purpose": "x"}),
            ("records.kept.soul_veto.days", 0),
            ("records.kept.soul_veto.days", 1.5),
            ("records.kept.soul_veto.purpose", ""),
            ("records.kept.soul_veto.owner", "x"),
            # The chain has to be there as long as the longest content.
            ("records.kept.chain.days", 2556),
        ):
            with (
                self.subTest(path=path, value=value),
                self.assertRaisesRegex(DeclarationRefused, path.split(".")[0]),
            ):
                check_declaration(changed(path, value))
        with self.assertRaises(DeclarationRefused):
            check_declaration([])


class People(unittest.TestCase):
    """The keys of people stand beside the rules, because a readiness test counts for
    one version of the rules, and a new key must not end it."""

    @staticmethod
    def load(people):
        key = Ed25519PrivateKey.from_private_bytes(bytes(32))
        raw = sign_declaration({**BODY, "people": people}, key)
        return load_declaration(raw, key.public_key())

    def test_nobody_has_to_be_there(self):
        key = Ed25519PrivateKey.from_private_bytes(bytes(32))
        found = load_declaration(sign_declaration(BODY, key), key.public_key())
        self.assertEqual(found.people.keys_of("team-reports", at=0), {})
        self.assertEqual(self.load({}).rules.digest, found.rules.digest)

    def test_a_key_counts_for_its_person_and_its_time(self):
        start = 1_767_225_600  # 2026-01-01
        times = {
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2026-01-02T00:00:00Z",
        }
        _, entry = person_key("Team Reports", 1, **times)
        people = self.load({"key-1": entry}).people
        public = {name: entry[name] for name in ("alg", "kty", "crv", "x")}
        for at, found in (
            (start - 1, {}),
            (start, {"key-1": public}),
            (start + 86_399, {"key-1": public}),
            (start + 86_400, {}),
        ):
            with self.subTest(at=at):
                self.assertEqual(people.keys_of("Team Reports", at=at), found)
        self.assertEqual(people.keys_of("team reports", at=start), {})
        self.assertTrue(people.knows("Team Reports"))
        self.assertFalse(people.knows("team reports"))

    def test_only_some_may_verify(self):
        entries = {
            "key-1": person_key("Verifier", 1, verifies=True)[1],
            "key-2": person_key("Verifier", 2)[1],
        }
        people = self.load(entries).people
        self.assertEqual(set(people.keys_of("Verifier", at=0)), set())
        now = 1_800_000_000
        self.assertEqual(set(people.keys_of("Verifier", at=now)), {"key-1", "key-2"})
        found = people.keys_of("Verifier", at=now, verifies=True)
        self.assertEqual(set(found), {"key-1"})

    def test_a_key_belongs_to_one_person(self):
        _, entry = person_key("a", 1)
        self.load({"key-1": entry, "key-2": person_key("a", 2)[1]})
        with self.assertRaisesRegex(DeclarationRefused, "people.key-2: .* a already"):
            self.load({"key-1": entry, "key-2": {**entry, "person": "b"}})
        found = self.load({"key-1": entry}).people
        self.assertEqual(found.holder(entry["x"]), "a")
        self.assertIsNone(found.holder("x"))

    def test_every_member_is_checked(self):
        for name, value in (
            ("person", ""),
            ("person", " a"),
            ("person", None),
            # Only one kind of key, because no program of this package makes another.
            ("alg", "ES256"),
            ("crv", "Ed448"),
            ("x", "A" * 43),
            ("x", None),
            ("not_after", "2020-01-01T00:00:00Z"),
            ("not_after", "soon"),
            ("verifies", 1),
            ("verifies", None),
            ("extra", 1),
        ):
            entry = {**person_key("a", 1)[1], name: value}
            with (
                self.subTest(name=name, value=value),
                self.assertRaisesRegex(DeclarationRefused, r"\Apeople\.key-1"),
            ):
                self.load({"key-1": entry})
        _, entry = person_key("a", 1)
        for wrong in ([], None, {"key 1": entry}, {"key-1": []}, {"": entry}):
            with (
                self.subTest(wrong),
                self.assertRaisesRegex(DeclarationRefused, r"\Apeople"),
            ):
                self.load(wrong)


class Signed(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.raw = sign_declaration(BODY, self.key)

    def load(self, raw=None, key=None):
        return load_declaration(
            self.raw if raw is None else raw, key or self.key.public_key()
        )

    def test_a_signed_declaration_opens(self):
        found = self.load()
        self.assertEqual(found.body, BODY)
        self.assertEqual((found.zone, found.version), ("zone:test", 3))
        self.assertRegex(found.digest, r"\Asha256:[0-9a-f]{64}\Z")
        self.assertEqual(found.program("pep")["port"], 8445)
        self.assertEqual(found.tag, f"3 {found.digest}")
        self.assertEqual(list(found.rules.actions), [REPORT])

    def test_who_can_be_in_charge(self):
        self.assertIsNone(self.load().standby)
        self.assertEqual(
            [p["name"] for p in self.load().programs("oracle")], ["oracle-1"]
        )
        there = {**BODY["programs"]["oracle"], "name": "oracle-2", "port": 8444}
        body = changed("programs.oracle.standby", there)
        found = self.load(sign_declaration(body, self.key))
        self.assertEqual(found.standby, there)
        self.assertEqual(found.programs("oracle"), [BODY["programs"]["oracle"], there])
        # It is one Trust Oracle for everybody who reads a proof.
        self.assertEqual(found.rules.issuer, self.load().rules.issuer)
        self.assertEqual(found.rules.digest, self.load().rules.digest)

    def test_a_day_has_a_limit_in_any_case(self):
        """Those from before it had a place for it stay valid."""
        self.assertEqual(self.load().daily_requests, 20_000)
        for most in (1, 1_000_000):
            raw = sign_declaration(changed("limits.daily_requests", most), self.key)
            self.assertEqual(self.load(raw).daily_requests, most)

    def test_the_digest_stands_for_the_content(self):
        again = self.load(sign_declaration(copy.deepcopy(BODY), self.key))
        self.assertEqual(again.digest, self.load().digest)
        other = self.load(sign_declaration(changed("limits.requests", 99), self.key))
        self.assertNotEqual(other.digest, self.load().digest)

    def test_nobody_can_change_what_was_loaded(self):
        found = self.load()
        found.body["limits"]["requests"] = 1
        found.program("pep")["port"] = 1
        self.assertEqual(found.body, BODY)

    def test_every_changed_byte_is_noticed(self):
        for position in range(0, len(self.raw), 7):
            raw = bytearray(self.raw)
            raw[position] ^= 1
            with self.subTest(position=position), self.assertRaises(DeclarationRefused):
                self.load(bytes(raw))

    def test_the_layout_of_the_file_does_not_matter(self):
        raw = json.dumps(json.loads(self.raw), indent=4).encode()
        self.assertEqual(self.load(raw).digest, self.load().digest)

    def test_another_key_or_purpose_is_refused(self):
        with self.assertRaises(DeclarationRefused):
            self.load(key=Ed25519PrivateKey.generate().public_key())
        file = json.loads(self.raw)
        # A signature over the body alone could come from another document.
        file["signature"] = self.key.sign(rfc8785.dumps(BODY)).hex()
        with self.assertRaises(DeclarationRefused):
            self.load(json.dumps(file).encode())

    def test_a_file_in_another_form_is_refused(self):
        file = json.loads(self.raw)
        for change in (
            {"format": "ktp-zone-declaration-v2"},
            {"extra": 1},
            {"signature": "x"},
            {"signature": None},
            {"declaration": []},
        ):
            with self.subTest(change=change), self.assertRaises(DeclarationRefused):
                self.load(json.dumps({**file, **change}).encode())
        for raw in (b"", b"[]", b"\xff"):
            with self.subTest(raw=raw), self.assertRaises(DeclarationRefused):
                self.load(raw)

    def test_a_signed_body_is_still_checked(self):
        """The key could have signed it with another version of this package."""
        body = changed("programs.pep.port", 0)
        content = {"format": "ktp-zone-declaration-v1", "declaration": body}
        file = {**content, "signature": self.key.sign(rfc8785.dumps(content)).hex()}
        with self.assertRaisesRegex(DeclarationRefused, "programs"):
            self.load(json.dumps(file).encode())
        with self.assertRaises(DeclarationRefused):
            sign_declaration(body, self.key)

    def test_an_older_version_is_refused(self):
        found = self.load()
        for name, (version, digest) in found.editions.items():
            for floor, fits in (
                ((0, ""), True),
                ((version - 1, "sha256:other"), True),
                ((version, digest), True),
                ((version + 1, digest), False),
                ((version, "sha256:other"), False),
            ):
                floors = {**found.editions, name: floor}
                with self.subTest(name=name, floor=floor):
                    if fits:
                        found.check_floors(floors.get)
                        continue
                    with self.assertRaisesRegex(DeclarationRefused, f"^{name}"):
                        found.check_floors(floors.get)

    def test_the_rules_have_a_version_of_their_own(self):
        """A readiness test counts for one version of them, so nothing else ends it."""
        before = self.load().editions
        other = self.load(sign_declaration(changed("limits.requests", 99), self.key))
        self.assertNotEqual(other.editions["declaration"], before["declaration"])
        self.assertEqual(other.editions["rules"], before["rules"])
        other = self.load(sign_declaration(changed("rules.mass_ceiling", 90), self.key))
        self.assertNotEqual(other.editions["rules"], before["rules"])

    def test_other_software_than_declared_is_refused(self):
        self.load().check_software()
        for name in ("service", "library"):
            body = changed(f"rules.software.{name}", "9.9.9")
            found = self.load(sign_declaration(body, self.key))
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(DeclarationRefused, "9.9.9"),
            ):
                found.check_software()


class OperatorKey(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        (self.path / "private").mkdir(mode=0o700)

    def test_only_the_passphrase_opens_it(self):
        create_operator_key(self.path, PASSPHRASE)
        key = open_operator_key(self.path, PASSPHRASE)
        public, digest = read_operator_key(self.path)
        load_declaration(sign_declaration(BODY, key), public)
        self.assertRegex(digest, r"\Asha256:[0-9a-f]{64}\Z")
        with self.assertRaises(SealRefused):
            open_operator_key(self.path, "another passphrase")
        self.assertEqual(
            (self.path / "private" / "operator.key").stat().st_mode & 0o777, 0o600
        )

    def test_it_is_never_replaced(self):
        create_operator_key(self.path, PASSPHRASE)
        before = read_operator_key(self.path)[1]
        with self.assertRaises(FileRefused):
            create_operator_key(self.path, PASSPHRASE)
        self.assertEqual(read_operator_key(self.path)[1], before)

    def test_something_else_is_not_the_operators_key(self):
        other = ec.generate_private_key(ec.SECP256R1()).public_key()
        pem = other.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        for raw in (b"", pem):
            (self.path / "operator.pem").write_bytes(raw)
            with self.subTest(raw=raw[:9]), self.assertRaises(DeclarationRefused):
                read_operator_key(self.path)


if __name__ == "__main__":
    unittest.main()
