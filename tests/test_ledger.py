"""Durable admission through independent SQLite connections."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from kinetic_trust_service.v3.storage import ReplayLedger


class ReplayTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "ledger.sqlite"
        self.scope = dict(
            replay_domain="shared",
            request_id="one",
            request_digest="a",
            proof_digest="p",
            issuer="oracle",
            proof_jti="first",
        )

    def reserve(self, **changes):
        return ReplayLedger(self.path).reserve(**{**self.scope, **changes})

    def test_distinguishes_replay_and_collisions(self):
        self.assertEqual(self.reserve(), "RB_BOUND")
        self.assertEqual(self.reserve(), "RB_REPLAY")
        self.assertEqual(self.reserve(request_digest="b"), "RB_COLLISION")
        self.assertEqual(self.reserve(proof_digest="q"), "RB_COLLISION")
        self.assertEqual(self.reserve(request_id="two"), "RB_JTI_COLLISION")
        self.assertEqual(self.reserve(request_id="two", proof_jti="second"), "RB_BOUND")

    def test_simultaneous_attempts_have_one_winner(self):
        ReplayLedger(self.path)
        with ThreadPoolExecutor(2) as pool:
            attempts = [pool.submit(self.reserve) for _ in range(2)]
        self.assertCountEqual([a.result() for a in attempts], ["RB_BOUND", "RB_REPLAY"])
