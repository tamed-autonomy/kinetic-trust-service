"""Basic needs no other tools. Standard and Full need their FROST thresholds."""

import json
import os
from base64 import urlsafe_b64decode
from pathlib import Path
from unittest import main, skipUnless

from kinetic_trust_service.v3 import local
from tests.test_local_v3 import LocalCase

FROST = os.environ.get("KTP_FROST_TOOLS")


def header(action):
    segment = action.invocation.compact_proof.split(".")[0]
    return json.loads(urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


class LevelTests(LocalCase):
    def oracle(self, level):
        return local.LocalOracle(level, clock=self.clock)

    def test_basic_is_the_default_and_signs_with_es256(self):
        self.assertEqual(local.LocalOracle().level, 1)
        for number, options in enumerate(
            ({}, {"cross_zone": True}, {"oracle": self.oracle(1)})
        ):
            with self.subTest(**options):
                action = self.action(f"basic-{number}", **options)
                self.assertEqual(header(action)["alg"], "ES256")
                association = json.loads(action.invocation.association_bytes)
                self.assertTrue(association["proof_digest"].startswith("sha256:"))
                outcome = action.dispatch(self.target)
                self.assertTrue(outcome.dispatched)
                self.assertEqual(outcome.assurance, "classical_artifacts")

    def test_every_es256_signature_is_in_low_s_form(self):
        """Library refuses the other form, which half of all signatures start in."""
        for number in range(16):
            self.action(f"signed-{number}")

    def test_threshold_levels_need_frost_tools(self):
        for level, threshold in ((2, "2-of-3"), (3, "3-of-5")):
            with self.subTest(level=level):
                with self.assertRaisesRegex(
                    local.UnsupportedDeployment, f"Level {level} .*{threshold} FROST"
                ):
                    self.action(oracle=self.oracle(level))

    def test_basic_does_not_claim_a_threshold(self):
        with self.assertRaisesRegex(local.UnsupportedDeployment, "Level 1 .*FROST"):
            self.action(frost_tools=self.root)

    def test_unknown_level_is_refused(self):
        for level in (0, 4, "1", None):
            with self.subTest(level=level), self.assertRaises(ValueError):
                self.oracle(level)

    @skipUnless(FROST, "set KTP_FROST_TOOLS to the built FROST tools")
    def test_threshold_levels_with_frost_tools(self):
        for level, algorithm, assurance in (
            (2, "sha256:", "classical_and_threshold_participation"),
            (3, "sha384:", "hybrid_proof_and_threshold_participation"),
        ):
            for transport in (False, True):
                with self.subTest(level=level, transport=transport):
                    action = self.action(
                        f"level-{level}-{transport}",
                        oracle=self.oracle(level),
                        frost_tools=Path(FROST),
                    )
                    self.assertEqual(header(action)["alg"], "EdDSA")
                    association = json.loads(action.invocation.association_bytes)
                    self.assertTrue(association["proof_digest"].startswith(algorithm))
                    outcome = action.dispatch(self.target, transport=transport)
                    self.assertTrue(outcome.dispatched, outcome.reason)
                    self.assertEqual(outcome.assurance, assurance)


if __name__ == "__main__":
    main()
