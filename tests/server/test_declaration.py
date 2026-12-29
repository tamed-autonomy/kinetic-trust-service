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

from .zone import PASSPHRASE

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
    def test_a_complete_body_is_accepted(self):
        check_declaration(BODY)
        check_declaration(changed("time_servers", []))
        check_declaration(changed("programs.pep.listen", "::1"))
        for host in ("127.0.0.1", "x" * 63 + ".a-b.example", ".".join(["ab"] * 84)):
            check_declaration(changed("programs.pep.host", host))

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
        for floor in ((0, ""), (2, "sha256:other"), (3, found.digest)):
            with self.subTest(floor=floor):
                found.check_floor(floor)
        for floor in ((4, found.digest), (3, "sha256:other")):
            with self.subTest(floor=floor), self.assertRaises(DeclarationRefused):
                found.check_floor(floor)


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
