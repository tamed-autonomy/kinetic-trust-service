"""Who has to agree to an action, and what a signed answer looks like."""

import copy
import hashlib
import json
import time
import unittest
from base64 import b64decode, b64encode, urlsafe_b64decode, urlsafe_b64encode
from datetime import UTC, datetime, timedelta

import rfc8785
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import load_pem_x509_certificate
from kinetic_trust_library.v3.supervision_evidence import InstalledSupervisionVerifier

from kinetic_trust_service.server.common.certificates import (
    Revocations,
    RevocationsUnavailable,
)
from kinetic_trust_service.server.common.declaration import (
    DeclarationRefused,
    check_declaration,
    load_declaration,
    read_operator_key,
)
from kinetic_trust_service.server.common.keys import sign_es256
from kinetic_trust_service.server.common.records import new_record, pack_record
from kinetic_trust_service.server.common.rules import ALGORITHM
from kinetic_trust_service.server.common.supervisors import (
    StatementRefused,
    fill_in,
    read_statement,
    sign_statement,
)

from .zone import AGENT, ZONE, Zone

SUPERVISION = {
    "open_seconds": 300,
    "scope": "Every report before it is written",
    "authority": "They agree to one request, or stop it",
    "conflicts": "No supervisor runs on behalf of an agent's owner",
    "assisted": ["checker-1", "checker-2"],
    "regulated": ["approver"],
}
CHECKER = f"supervisor:{ZONE}:checker-1"


def supervision(**changes):
    return {**copy.deepcopy(SUPERVISION), **changes}


class Declared(unittest.TestCase):
    """The operator says who supervises, beside the rules."""

    def setUp(self):
        self.zone = Zone(self)

    def declare(self, **changes):
        self.zone.declare(**changes)
        directory = self.zone.directory
        raw = (directory / "declaration.json").read_bytes()
        return load_declaration(raw, read_operator_key(directory)[0])

    def test_nobody_is_declared(self):
        self.assertIsNone(self.declare().supervisors)

    def test_who_is_asked(self):
        found = self.declare(supervision=supervision()).supervisors
        self.assertEqual(found.open_seconds, 300)
        for level, asked in (
            ("metacognitive", (AGENT,)),
            ("assisted", (CHECKER, f"supervisor:{ZONE}:checker-2")),
            ("regulated", (f"supervisor:{ZONE}:approver",)),
        ):
            with self.subTest(level=level):
                self.assertEqual(found.asked(level, AGENT), asked)

    def test_library_takes_the_profile(self):
        """Also one without any supervisor, because an agent can check itself."""
        none = {"assisted": [], "regulated": []}
        empty = dict.fromkeys(("scope", "authority", "conflicts"), "")
        for body in (supervision(), supervision(**none), supervision(**none, **empty)):
            with self.subTest(body=body):
                declared = self.declare(supervision=body)
                deployment = declared.rules.policy.deployment
                profile = declared.supervisors.profile(declared.rules)
                source = type("Source", (), {"resolve": None, "verify": None})
                source.resolve = source.verify = lambda *_, **__: None
                InstalledSupervisionVerifier(
                    *(deployment, profile, source(), source(), ALGORITHM)
                )
                found = json.loads(profile)
                self.assertEqual(found["maximum_statement_seconds"], 300)
                self.assertEqual(found["zone_id"], ZONE)

    def test_each_answer_of_the_operator_is_in_the_profile(self):
        def profile(**changes):
            declared = self.declare(supervision=supervision(**changes))
            return declared.supervisors.profile(declared.rules)

        usual = profile()
        self.assertEqual(profile(), usual)
        for changes in (
            {"open_seconds": 301},
            {"scope": "Something else"},
            {"authority": "Something else"},
            {"conflicts": "Something else"},
            {"assisted": ["checker-1"]},
            {"regulated": ["checker-1"]},
        ):
            with self.subTest(changes=changes):
                self.assertNotEqual(profile(**changes), usual)

    def test_another_supervisor_ends_no_readiness_test(self):
        first = self.declare(supervision=supervision())
        second = self.declare(version=2, supervision=supervision(assisted=["other"]))
        self.assertEqual(first.editions["rules"], second.editions["rules"])
        self.assertEqual(first.rules.deployment_digest, second.rules.deployment_digest)

    def test_what_cannot_be_declared(self):
        for changes, problem in (
            ({"open_seconds": 0}, "open_seconds: needs a whole number from 10 to 3600"),
            ({"open_seconds": 9}, "open_seconds"),
            ({"open_seconds": 3601}, "open_seconds"),
            ({"open_seconds": "300"}, "open_seconds"),
            ({"scope": ""}, "scope: say what the supervisors look at"),
            ({"authority": " "}, "authority: say what they can do"),
            ({"conflicts": None}, "conflicts: say how"),
            ({"conflicts": "a\nb"}, "conflicts: .* does not fit"),
            ({"assisted": [], "regulated": [], "scope": None}, "scope: say what"),
            ({"assisted": "checker-1"}, "assisted: list"),
            ({"assisted": ["Checker"]}, "assisted"),
            ({"assisted": [1]}, "assisted"),
            ({"assisted": ["a", "a"]}, "assisted: something is listed twice"),
            ({"regulated": [f"s-{n}" for n in range(65)]}, "regulated: .*64"),
            ({"more": 1}, "more is unknown"),
        ):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(DeclarationRefused, problem):
                    # The operator hears it before anything is signed.
                    self.zone.declare(supervision=supervision(**changes))
        for name in SUPERVISION:
            body = supervision()
            del body[name]
            with self.subTest(missing=name):
                with self.assertRaisesRegex(DeclarationRefused, f"{name} is missing"):
                    self.declare(supervision=body)
        with self.assertRaisesRegex(DeclarationRefused, "supervision: needs an object"):
            self.declare(supervision=None)

    def test_the_most_that_can_be_declared(self):
        most = [f"s-{number}" for number in range(64)]
        for changes in (
            {"open_seconds": 10},
            {"open_seconds": 3600},
            {"assisted": most, "regulated": most},
        ):
            with self.subTest(changes=changes):
                body = self.zone.declare(supervision=supervision(**changes))
                check_declaration(body)


class Signing(unittest.TestCase):
    """The key of a certificate signs, and the certificate comes with it."""

    def setUp(self):
        self.zone = Zone(self)
        self.checker = self.zone.issue("supervisor", "checker-1")
        self.agent = self.zone.issue("agent", "somebody")
        # Before that, the certificates do not count yet.
        self.now = int(time.time())
        self.terms = {
            "kind": "consensus",
            "level": "assisted",
            "zone_id": ZONE,
            "exp": self.now + 300,
            "operation_digest": "sha256:" + "1" * 64,
            "actor": AGENT,
            "cnf_jkt": self.agent.caller().key_id,
            "grant_digest": "sha256:" + "2" * 64,
            "topology_epoch": 1,
        }

    def sign(self, identity=None, **changes):
        identity = identity or self.checker
        body = fill_in(
            self.terms, identity.caller().ktp_id, favorable=True, now=self.now
        )
        return sign_statement({**body, **changes}, identity)

    def read(self, compact, **changes):
        revoked = Revocations(self.checker.revoked, self.checker.authority)
        usual = {
            "authority": self.checker.authority,
            "zone": ZONE,
            "at": self.now,
            "revoked": revoked.contains,
        }
        return read_statement(compact, **{**usual, **changes})

    def refused(self, problem, compact, **changes):
        with self.assertRaisesRegex(StatementRefused, problem):
            self.read(compact, **changes)

    def test_what_is_signed(self):
        found = self.read(self.sign())
        self.assertEqual(found.signer, self.checker.caller())
        body = json.loads(found.payload)
        self.assertRegex(body.pop("jti"), r"\Astatement-[0-9a-f-]{36}\Z")
        self.assertEqual(
            body,
            {
                **self.terms,
                "participant_id": CHECKER,
                "favorable": True,
                "iat": self.now,
            },
        )
        self.assertEqual(found.payload, rfc8785.dumps(json.loads(found.payload)))

    def test_an_agent_signs_about_itself(self):
        found = self.read(self.sign(self.agent))
        self.assertEqual(found.signer.ktp_id, AGENT)
        self.assertEqual(found.signer.key_id, self.terms["cnf_jkt"])

    def test_each_statement_has_a_name_of_its_own(self):
        names = {json.loads(self.read(self.sign()).payload)["jti"] for _ in range(3)}
        self.assertEqual(len(names), 3)

    def test_the_name_of_a_key(self):
        """RFC 7638: the digest of its public members, in one order."""
        raw = self.checker.certificate.read_bytes()
        numbers = load_pem_x509_certificate(raw).public_key().public_numbers()

        def part(raw):
            return urlsafe_b64encode(raw).rstrip(b"=").decode()

        x, y = (part(number.to_bytes(32, "big")) for number in (numbers.x, numbers.y))
        members = f'{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}'
        digest = hashlib.sha256(members.encode()).digest()
        self.assertEqual(self.checker.caller().key_id, part(digest))

    def test_another_content(self):
        head, body, signature = self.sign().split(".")
        content = json.loads(urlsafe_b64decode(body + "=="))
        content["favorable"] = False
        changed = urlsafe_b64encode(rfc8785.dumps(content)).rstrip(b"=").decode()
        self.refused("signature", f"{head}.{changed}.{signature}")

    def test_the_certificate_of_somebody_else(self):
        other = self.zone.issue("supervisor", "checker-2")
        _, body, signature = self.sign().split(".")
        head, *_ = self.sign(other).split(".")
        self.refused("signature", f"{head}.{body}.{signature}")

    def test_a_certificate_of_another_zone(self):
        other = Zone(self)
        self.refused("authority", self.sign(other.issue("supervisor", "checker-1")))
        named = Zone(self, zone="zone:other")
        self.refused("authority", self.sign(named.issue("supervisor", "checker-1")))

    def test_a_certificate_that_does_not_count(self):
        compact = self.sign()
        caller = self.checker.caller()
        self.read(compact, at=caller.expires_at - 1)
        self.refused("ended", compact, at=caller.expires_at)
        early = self.zone.issue(
            *("supervisor", "checker-3"), now=datetime.now(UTC) + timedelta(days=2)
        )
        self.refused("not begun", self.sign(early))
        self.zone.revoke(self.checker)
        self.refused("revoked", compact)

    def test_nobody_can_tell_what_is_revoked(self):
        def unknown(serial, at):
            raise RevocationsUnavailable("it has ended")

        self.refused("revoked certificates", self.sign(), revoked=unknown)

    def test_what_is_no_statement(self):
        compact = self.sign()
        head, body, signature = compact.split(".")
        opened = json.loads(urlsafe_b64decode(head + "=="))

        def encode(raw):
            return urlsafe_b64encode(raw).rstrip(b"=").decode()

        def headed(**changes):
            """Its signature is right, so nothing but the head is wrong."""
            message = f"{encode(rfc8785.dumps({**opened, **changes}))}.{body}"
            signature = sign_es256(self.checker.private_key(), message.encode("ascii"))
            return f"{message}.{encode(signature)}"

        self.assertEqual(self.read(headed()).signer.ktp_id, CHECKER)
        for compact in (
            "",
            "a.b",
            "a.b.c",
            f"{head}.{body}",
            f"{head}.{body}.{signature}.{signature}",
            f"{head}.{body}.",
            f"{head}.{body}.{signature}=",
            f"{head}.{body}.{signature[:-4]}",
            f"{head}.{body}.é",
            f"{head}=.{body}.{signature}",
            headed(alg="none"),
            headed(alg="HS256"),
            headed(typ="ktp-trust-proof+jwt"),
            headed(x5c=[]),
            headed(x5c=opened["x5c"] * 2),
            headed(x5c=["AAAA"]),
            headed(x5c=[1]),
            headed(x5c=opened["x5c"][0]),
            headed(jwk={}),
            headed(crit=["exp"], exp=1),
            "a" * 20_000,
            None,
            compact.encode(),
        ):
            with self.subTest(compact=compact and compact[:60]):
                with self.assertRaises(StatementRefused):
                    self.read(compact)

    def test_a_signature_for_something_else(self):
        """A program signs its copies with the same key."""
        other = {"identity": self.checker, "kind": "ktp-copy-v1"}
        self.refused("has not the form", sign_statement(self.terms, **other))
        self.refused("has not the form", self.sign(), kind="ktp-copy-v1")

    def test_a_certificate_of_another_version(self):
        """Some packages cannot even name such a version."""
        head, body, signature = self.sign().split(".")
        opened = json.loads(urlsafe_b64decode(head + "=="))
        raw = b64decode(opened["x5c"][0])
        version = b"\xa0\x03\x02\x01\x02"
        self.assertEqual(raw.count(version), 1)
        for number in (b"\x03", b"\x07", b"\x7f"):
            opened["x5c"] = [
                b64encode(raw.replace(version, version[:-1] + number)).decode()
            ]
            head = urlsafe_b64encode(rfc8785.dumps(opened)).rstrip(b"=").decode()
            with self.subTest(number=number):
                self.refused("authority", f"{head}.{body}.{signature}")

    def test_a_long_one(self):
        self.read(self.sign(jti="s" * 1000))
        self.refused("not a long one", self.sign(jti="s" * 20_000))

    def test_the_longest_ones_of_everybody_fit_into_a_record(self):
        """If not, the action could not be recorded, and the program would stop."""
        longest = max(
            (
                found
                for size in range(1000, 20_000, 100)
                if self.is_read(found := self.sign(jti="s" * size))
            ),
            key=len,
        )
        content = {
            "statements": [longest] * 64,
            # And there is room for all else.
            "evidence": "e" * 2**18,
        }
        pack_record(new_record("system_event", at=self.now * 1000, content=content))

    def is_read(self, compact):
        try:
            return self.read(compact)
        except StatementRefused:
            return None

    def test_another_head_is_none_even_with_a_signature(self):
        # Base64 has a second spelling only if the number of bytes is no multiple of 3.
        certificate = "none yet"
        while not certificate.endswith("="):
            self.checker = self.zone.issue("supervisor", "checker-1")
            self.now = int(time.time())
            head, body, _ = self.sign().split(".")
            opened = json.loads(urlsafe_b64decode(head + "=="))
            (certificate,) = opened["x5c"]
        letters = certificate.rstrip("=")
        second = letters[:-1] + chr(ord(letters[-1]) + 1)
        second += certificate[len(letters) :]
        self.assertEqual(b64decode(second), b64decode(certificate))
        wide = json.dumps(opened).encode()

        def signed(raw):
            message = f"{urlsafe_b64encode(raw).rstrip(b'=').decode()}.{body}"
            ending = sign_es256(self.checker.private_key(), message.encode())
            return f"{message}.{urlsafe_b64encode(ending).rstrip(b'=').decode()}"

        self.assertEqual(
            self.read(signed(rfc8785.dumps(opened))).signer.ktp_id, CHECKER
        )
        for raw, problem in (
            (rfc8785.dumps({**opened, "typ": "ktp-trust-proof+jwt"}), "form"),
            (rfc8785.dumps({**opened, "jwk": {}}), "form"),
            (rfc8785.dumps({**opened, "x5c": [second]}), "form"),
            (wide, "canonical"),
        ):
            with self.subTest(raw=raw[:60]):
                self.refused(problem, signed(raw))

    def test_every_spelling_is_the_only_one(self):
        """Nobody can hand in the same statement again as another one."""
        head, body, signature = self.sign().split(".")
        content = json.loads(urlsafe_b64decode(body + "=="))
        loose = json.dumps(content).encode()
        spelled = urlsafe_b64encode(loose).rstrip(b"=").decode()
        signed = sign_es256(self.checker.private_key(), f"{head}.{spelled}".encode())
        ending = urlsafe_b64encode(signed).rstrip(b"=").decode()
        self.refused("canonical", f"{head}.{spelled}.{ending}")
        # The last letter of 64 bytes has four bits that say nothing.
        last = signature[:-1] + chr(ord(signature[-1]) + 1)
        self.assertEqual(
            urlsafe_b64decode(last + "=="), urlsafe_b64decode(signature + "==")
        )
        self.refused("form", f"{head}.{body}.{last}")

    def test_the_higher_of_two_signatures(self):
        """Whoever has one signature of ECDSA can calculate another one."""
        order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
        head, body, signature = self.sign().split(".")
        raw = urlsafe_b64decode(signature + "==")
        other = order - int.from_bytes(raw[32:], "big")
        raw = raw[:32] + other.to_bytes(32, "big")
        changed = urlsafe_b64encode(raw).rstrip(b"=").decode()
        self.refused("signature", f"{head}.{body}.{changed}")

    def test_the_certificate_is_the_one_in_the_file(self):
        head, *_ = self.sign().split(".")
        (sent,) = json.loads(urlsafe_b64decode(head + "=="))["x5c"]
        raw = load_pem_x509_certificate(self.checker.certificate.read_bytes())
        self.assertEqual(b64decode(sent), raw.public_bytes(Encoding.DER))


if __name__ == "__main__":
    unittest.main()
