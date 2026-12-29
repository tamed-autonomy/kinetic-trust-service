"""A signature over canonical JSON counts for all of it, and for nothing else."""

import string
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kinetic_trust_service.server.common.jws import check_over, segment, sign_over

KEY = Ed25519PrivateKey.from_private_bytes(bytes(32))
OTHER = Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
BODY = {"key_id": "key-1", "person": "Zoë", "amount": 1.5}
KIND = "test-statement"


def public(key=KEY):
    x = segment(key.public_key().public_bytes_raw())
    return {"alg": "EdDSA", "kty": "OKP", "crv": "Ed25519", "x": x}


def signed(body=BODY, *, key=KEY, kid="key-1", kind=KIND, algorithm="EdDSA"):
    return sign_over(body, algorithm=algorithm, kid=kid, kind=kind, sign=key.sign)


class Checking(unittest.TestCase):
    def check(self, value, key=None, *, kid="key-1", kind=KIND):
        return check_over(value, key or public(), kid=kid, kind=kind)

    def test_what_somebody_signed_counts(self):
        self.assertTrue(self.check(signed()))

    def test_nothing_else_counts(self):
        right = signed()
        head, payload, end = right["signature"].split(".")
        for name, value in (
            ("another content", {**right, "amount": 2}),
            ("one member more", {**right, "more": 1}),
            ("one member less", {n: v for n, v in right.items() if n != "amount"}),
            ("another key", signed(key=OTHER)),
            ("another name of the key", signed(kid="key-2")),
            ("another kind", signed(kind="other")),
            ("another algorithm", signed(algorithm="ES256")),
            ("no signature", BODY),
            ("no text", {**BODY, "signature": None}),
            ("an empty one", {**BODY, "signature": ""}),
            ("two parts", {**BODY, "signature": f"{head}.{payload}"}),
            ("four parts", {**BODY, "signature": f"{right['signature']}."}),
            ("a cut one", {**BODY, "signature": right["signature"][:-4]}),
            ("padding", {**BODY, "signature": f"{right['signature']}=="}),
            ("a line feed", {**BODY, "signature": f"{right['signature']}\n"}),
            ("beyond ASCII", {**BODY, "signature": f"{head}.{payload}.é"}),
            ("the wrong order", {**BODY, "signature": f"{payload}.{head}.{end}"}),
        ):
            with self.subTest(name):
                self.assertFalse(self.check(value))

    def test_the_last_character_has_one_spelling(self):
        """It carries two bits only, so 15 others decode to the same signature."""
        right = signed()
        *_, last = text = right["signature"]
        alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits
        index = alphabet.index(last)
        self.assertEqual(index % 16, 0)
        for other in alphabet[index + 1 : index + 14]:
            value = {**right, "signature": "".join(text[:-1]) + other}
            self.assertFalse(self.check(value), other)

    def test_every_character_of_the_signature_counts(self):
        right = signed()
        text = right["signature"]
        for index in range(len(text)):
            for other in "AQgw-":
                if other != text[index]:
                    changed = text[:index] + other + text[index + 1 :]
                    value = {**right, "signature": changed}
                    self.assertFalse(self.check(value), (index, other))


if __name__ == "__main__":
    unittest.main()
