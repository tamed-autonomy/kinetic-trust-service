"""Planned rotation keeps valid proofs. Emergency revocation stops them at once."""

import json
import os
from base64 import urlsafe_b64decode, urlsafe_b64encode
from copy import copy
from pathlib import Path
from unittest import main, skipUnless

import rfc8785

from kinetic_trust_service.v3 import local
from tests.test_local_v3 import LocalCase

DAY = 24 * 60 * 60
FROST = os.environ.get("KTP_FROST_TOOLS")


def decode(segment):
    return json.loads(urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def encode(raw):
    return urlsafe_b64encode(raw).rstrip(b"=").decode()


class KeyTests(LocalCase):
    def setUp(self):
        super().setUp()
        self.oracle = local.LocalOracle(clock=self.clock)

    def issue(self, request_id, **options):
        return self.action(request_id, oracle=self.oracle, **options)

    def kid(self, action):
        return decode(action.invocation.compact_proof.split(".")[0])["kid"]

    def refused(self, action, proof_reason):
        outcome = action.dispatch(self.target)
        self.assertEqual(
            (outcome.dispatched, outcome.reason, outcome.proof_reason),
            (False, "RB_PROOF", proof_reason),
        )

    def test_planned_rotation_keeps_valid_proofs(self):
        before = self.issue("before")
        self.oracle.rotate()
        after = self.issue("after")
        self.assertNotEqual(self.kid(before), self.kid(after))
        self.assertTrue(before.dispatch(self.target).dispatched)
        self.assertTrue(after.dispatch(self.target).dispatched)

    def test_replaced_key_never_signs_again(self):
        before = self.kid(self.issue("before"))
        self.oracle.rotate()
        with self.assertRaisesRegex(ValueError, "inactive key"):
            self.oracle.sign(b"input", algorithm=self.oracle.algorithm, kid=before)

    def test_replaced_key_follows_the_overlap_and_grace_periods(self):
        """KTP-CRYPTO: seven days of overlap, then thirty days to verify only."""
        action = self.issue("first")
        first = action.invocation.compact_proof
        header, payload, _ = first.split(".")
        # Another Oracle node that still holds the former key.
        former = copy(self.oracle)
        self.oracle.rotate()
        verifier, _, _ = self.oracle.install(self.profile["operation"], "sha256")

        def verify(proof, now):
            return verifier.verify(proof, now=now, clock_healthy=True).reason

        def signed_at(now):
            claims = {**decode(payload), "iat": now, "exp": now + 8}
            signed = header + "." + encode(rfc8785.dumps(claims))
            signature = former.sign(
                signed.encode(), algorithm=former.algorithm, kid=self.kid(action)
            )
            return signed + "." + encode(signature)

        overlap = 1000 + 7 * DAY
        grace = overlap + 30 * DAY
        self.assertEqual(verify(signed_at(overlap - 8), overlap - 8), "TP_CLEAR")
        # The key no longer covers a proof that ends after the overlap.
        self.assertEqual(verify(signed_at(overlap - 7), overlap - 7), "TP_TIME")
        # An old proof has expired, but its signature can still be verified.
        self.assertEqual(verify(first, grace - 1), "TP_TIME")
        self.assertEqual(verify(first, grace), "TP_KEY_UNTRUSTED")

    def test_emergency_revocation_stops_valid_proofs_at_once(self):
        before = self.issue("before")
        self.oracle.revoke()
        self.refused(before, "TP_KEY_REVOKED")
        after = self.issue("after")
        self.assertNotEqual(self.kid(before), self.kid(after))
        self.assertTrue(after.dispatch(self.target).dispatched)

    def test_replaced_key_can_still_be_revoked(self):
        before = self.issue("before")
        self.oracle.rotate()
        after = self.issue("after")
        self.oracle.revoke(self.kid(before))
        self.refused(before, "TP_KEY_REVOKED")
        self.assertTrue(after.dispatch(self.target).dispatched)
        self.assertEqual(self.kid(self.issue("later")), self.kid(after))

    def test_planned_rotation_needs_a_healthy_clock(self):
        """The overlap could not be measured. An emergency does not wait for it."""
        before = self.kid(self.issue("before"))
        self.clock.healthy = False
        with self.assertRaisesRegex(ValueError, "healthy clock"):
            self.oracle.rotate()
        self.clock.healthy = True
        self.assertEqual(self.kid(self.issue("after")), before)
        self.clock.healthy = False
        self.oracle.revoke()
        self.clock.healthy = True
        self.assertNotEqual(self.kid(self.issue("later")), before)

    def test_key_made_while_the_clock_was_wrong_works_once_it_is_right(self):
        """Its dates come from the first time that can be trusted."""
        cases = (("early", 1000), ("late", 3 * 10**9), ("right", 2 * 10**9))
        for name, wrong in cases:
            for replaced in (False, True):
                with self.subTest(clock=name, replaced=replaced):
                    self.clock = local.SimulatedClock(2 * 10**9)
                    self.clock.healthy = replaced
                    if not replaced:
                        self.clock.time = wrong
                    self.oracle = local.LocalOracle(clock=self.clock)
                    if replaced:
                        self.clock.time, self.clock.healthy = wrong, False
                        self.oracle.revoke()
                    request_id = f"{name}-{replaced}"
                    with self.assertRaisesRegex(local.IssuanceFailure, "healthy"):
                        self.issue(request_id)
                    self.clock.time, self.clock.healthy = 2 * 10**9, True
                    target = self.root / f"{request_id}.sqlite"
                    action = self.issue(request_id)
                    self.assertTrue(action.dispatch(target).dispatched)
                    # The year starts now, not at the wrong time.
                    self.clock.advance(365 * DAY - 8)
                    self.issue(request_id + "-last")
                    self.clock.advance(1)
                    with self.assertRaisesRegex(local.IssuanceFailure, "TP_TIME"):
                        self.issue(request_id + "-late")

    def test_key_without_dates_can_be_rotated_and_revoked(self):
        self.clock.healthy = False
        self.oracle = local.LocalOracle(clock=self.clock)
        self.oracle.revoke()
        self.clock.healthy = True
        self.oracle.rotate()
        self.assertTrue(self.issue("next").dispatch(self.target).dispatched)

    def test_key_without_dates_does_not_disturb_valid_proofs(self):
        action = self.issue("before")
        self.oracle.rotate()
        self.clock.healthy = False
        self.oracle.revoke()
        self.clock.healthy = True
        self.assertTrue(action.dispatch(self.target).dispatched)

    def test_revoked_key_stays_listed_after_its_grace_period(self):
        """Its proofs then fail as revoked, not as signed by an unknown key."""
        action = self.issue("before")
        self.oracle.rotate()
        self.oracle.revoke(self.kid(action))
        verifier, _, _ = self.oracle.install(self.profile["operation"], "sha256")
        late = verifier.verify(
            action.invocation.compact_proof, now=1000 + 37 * DAY, clock_healthy=True
        )
        self.assertEqual(late.reason, "TP_KEY_REVOKED")

    def test_signing_key_lasts_a_year(self):
        self.clock.advance(365 * DAY - 8)
        self.assertTrue(self.issue("last").dispatch(self.target).dispatched)
        self.clock.advance(1)
        with self.assertRaisesRegex(local.IssuanceFailure, "TP_TIME"):
            self.issue("late")
        self.oracle.rotate()
        self.assertTrue(self.issue("next").dispatch(self.target).dispatched)

    @skipUnless(FROST, "set KTP_FROST_TOOLS to the built FROST tools")
    def test_level_3_rotation_and_revocation(self):
        self.oracle = local.LocalOracle(3, clock=self.clock)
        before = self.issue("before", frost_tools=Path(FROST))
        revoked = self.issue("revoked", frost_tools=Path(FROST))
        self.oracle.rotate()
        self.assertTrue(before.dispatch(self.target).dispatched)
        self.oracle.revoke(self.kid(revoked))
        self.refused(revoked, "TP_KEY_REVOKED")


if __name__ == "__main__":
    main()
