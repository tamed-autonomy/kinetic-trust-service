"""Planned rotation keeps valid proofs. Emergency revocation stops them at once."""

import json
import os
import sqlite3
from base64 import urlsafe_b64decode, urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from copy import copy
from dataclasses import replace
from pathlib import Path
from threading import Event
from time import monotonic, sleep
from unittest import main, skipUnless
from unittest.mock import patch

import rfc8785

from kinetic_trust_service.v3 import local
from kinetic_trust_service.v3.flight_recorder import FlightRecorder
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
        verifier, _, _ = self.oracle.install(self.profile["operation"], "sha256", {})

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

    def test_one_proof_can_be_revoked(self):
        first, second = self.issue("first"), self.issue("second")
        self.oracle.revoke_proof("proof-first")
        self.refused(first, "TP_PROOF_REVOKED")
        self.assertTrue(second.dispatch(self.target).dispatched)
        self.assertEqual(self.kid(self.issue("later")), self.kid(first))

    def test_a_proof_can_be_revoked_before_it_is_issued(self):
        self.oracle.revoke_proof("proof-first")
        with self.assertRaisesRegex(local.IssuanceFailure, "TP_PROOF_REVOKED"):
            self.issue("first")

    def test_a_proof_is_revoked_by_a_readable_id(self):
        for proof_id in (None, "", 1, b"proof-first"):
            with self.subTest(proof_id=proof_id):
                with self.assertRaisesRegex(ValueError, "by its ID"):
                    self.oracle.revoke_proof(proof_id)

    def test_a_proof_revoked_during_the_last_check_stops_the_write(self):
        action = self.issue("first")
        check = local.PendingAction._check_again

        def revoking(action):
            result = check(action)
            self.oracle.revoke_proof("proof-first")
            return result

        with patch.object(local.PendingAction, "_check_again", revoking):
            self.refused(action, "TP_PROOF_REVOKED")
        self.assertEqual(self.written(), [])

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
                    self.ledger = self.root / f"{request_id}-ledger.sqlite"
                    action = self.issue(request_id)
                    self.assertTrue(action.dispatch(target).dispatched)
                    # The year starts now, not at the wrong time.
                    self.clock.advance(365 * DAY - 8)
                    self.issue(request_id + "-last")
                    self.clock.advance(1)
                    with self.assertRaisesRegex(local.IssuanceFailure, "TP_TIME"):
                        self.issue(request_id + "-late")

    def test_a_pending_action_also_dates_the_key(self):
        """Its reading is the first healthy one, so the key's year starts there."""
        action = self.issue("before")
        self.oracle.rotate()
        self.clock.healthy = False
        self.oracle.revoke()
        self.clock.healthy = True
        self.assertTrue(action.dispatch(self.target).dispatched)
        self.clock.advance(365 * DAY - 8)
        self.issue("last")
        self.clock.advance(1)
        with self.assertRaisesRegex(local.IssuanceFailure, "TP_TIME"):
            self.issue("late")

    def test_replacement_and_issuance_at_once(self):
        """Nobody sees a key ID before its key. A refused attempt is recorded."""
        making, go_on = Event(), Event()
        make = self.oracle._public_key

        def slowly(*args):
            making.set()
            go_on.wait(5)
            return make(*args)

        with ThreadPoolExecutor(2) as pool:
            with patch.object(self.oracle, "_public_key", slowly):
                rotation = pool.submit(self.oracle.rotate)
                self.assertTrue(making.wait(5))
                # Whoever signs or lists the keys now has to wait.
                if free := self.oracle.keys_held.acquire(blocking=False):
                    self.oracle.keys_held.release()
                issuance = pool.submit(self.issue, "meanwhile")
                sleep(0.2)
                go_on.set()
                rotation.result(5)
                action = issuance.result(5)
        self.assertFalse(free)
        self.assertTrue(action.dispatch(self.target).dispatched)
        (record,) = local.recover_issuances(self.ledger)
        self.assertEqual(record["outcome"], "issued")

    def test_a_key_that_cannot_be_made_changes_nothing_but_a_revocation(self):
        earlier = self.issue("earlier")
        broken = patch.object(self.oracle, "_public_key", side_effect=OSError("no key"))
        with broken, self.assertRaises(OSError):
            self.oracle.rotate()
        self.clock.advance(1)
        self.assertTrue(self.issue("same-key").dispatch(self.target).dispatched)
        with broken, self.assertRaises(OSError):
            self.oracle.revoke()
        outcome = earlier.dispatch(self.target)
        self.assertEqual(
            (outcome.dispatched, outcome.proof_reason), (False, "TP_KEY_REVOKED")
        )
        with self.assertRaises(local.IssuanceFailure):
            self.issue("revoked-key")

    def test_revocation_waits_for_a_write_that_was_already_checked(self):
        """A key is revoked either before the last check or after the commit."""
        action = self.issue("first")
        self.oracle.rotate()
        checked, order = Event(), []
        record = FlightRecorder.record

        def slowly(recorder, *args, **options):
            checked.set()
            sleep(0.3)
            order.append("written")
            return record(recorder, *args, **options)

        def revoke():
            self.assertTrue(checked.wait(5))
            self.oracle.revoke(self.kid(action))
            order.append("revoked")
            return self.written()

        with (
            ThreadPoolExecutor(1) as pool,
            patch.object(FlightRecorder, "record", slowly),
        ):
            seen_after_revocation = pool.submit(revoke)
            self.assertTrue(action.dispatch(self.target).dispatched)
            self.assertEqual(seen_after_revocation.result(5), ["first"])
        self.assertEqual(order, ["written", "revoked"])

    def test_revocation_does_not_wait_for_a_slow_last_check(self):
        """It returns at once. What the check found before then permits nothing."""
        action = self.issue("first")
        checked, go_on = Event(), Event()
        check = local.PendingAction._check_again

        def slowly(action):
            result = check(action)
            checked.set()
            go_on.wait(5)
            return result

        with (
            ThreadPoolExecutor(1) as pool,
            patch.object(local.PendingAction, "_check_again", slowly),
        ):
            waiting = pool.submit(action.dispatch, self.target)
            self.assertTrue(checked.wait(5))
            started = monotonic()
            self.oracle.revoke()
            took = monotonic() - started
            go_on.set()
            outcome = waiting.result(10)
        self.assertLess(took, 1)
        self.assertEqual(
            (outcome.dispatched, outcome.proof_reason), (False, "TP_KEY_REVOKED")
        )
        self.assertEqual(self.written(), [])

    def test_a_source_that_revokes_the_key_itself_stops_the_write(self):
        action = self.issue("first")
        check = local.PendingAction._check_again
        kid = self.kid(action)

        def revoking(action):
            result = check(action)
            self.oracle.revoke(kid)
            return result

        with patch.object(local.PendingAction, "_check_again", revoking):
            outcome = action.dispatch(self.target)
        self.assertEqual(
            (outcome.dispatched, outcome.proof_reason), (False, "TP_KEY_REVOKED")
        )

    def test_revoking_another_key_does_not_stop_the_write(self):
        earlier = self.kid(self.issue("earlier"))
        self.oracle.rotate()
        action = self.issue("first")
        check, checks = local.PendingAction._check_again, []

        def revoking(action):
            result = check(action)
            if not checks:
                self.oracle.revoke(earlier)
            checks.append(result.reason)
            return result

        with patch.object(local.PendingAction, "_check_again", revoking):
            self.assertTrue(action.dispatch(self.target).dispatched)
        self.assertEqual(len(checks), 1)

    def test_revoking_other_proofs_does_not_repeat_the_last_check(self):
        """Both databases are locked for it, so others wait until it ends."""
        action = self.issue("first")
        check, checks = local.PendingAction._check_again, []

        def revoking(action):
            self.oracle.revoke_proof(f"proof-of-another-{len(checks)}")
            checks.append(check(action).reason)
            self.oracle.revoke_proof("proof-of-another")
            self.assertLess(len(checks), 5)
            return check(action)

        with patch.object(local.PendingAction, "_check_again", revoking):
            self.assertTrue(action.dispatch(self.target).dispatched)
        self.assertEqual(len(checks), 1)

    def test_a_proof_that_is_revoked_is_checked_only_once_more(self):
        """The second check names the reason. Nothing can make it valid again."""
        for name, revoke in (
            ("proof", lambda: self.oracle.revoke_proof("proof-proof")),
            ("key", self.oracle.revoke),
        ):
            with self.subTest(revoked=name):
                action = self.issue(name)
                check, checks = local.PendingAction._check_again, []

                def revoking(action):
                    result = check(action)
                    checks.append(result.reason)
                    if len(checks) == 1:
                        revoke()
                    return result

                with patch.object(local.PendingAction, "_check_again", revoking):
                    self.assertFalse(action.dispatch(self.target).dispatched)
                self.assertEqual(checks, ["NATIVE_PREREQUISITES_VALID", "RB_PROOF"])

    def test_a_check_that_overlooks_a_revocation_does_not_write(self):
        action = self.issue("first")
        check, checks = local.PendingAction._check_again, []

        def overlooking(action):
            checks.append(check(action))
            self.oracle.revoke_proof("proof-first")
            return checks[0]

        with patch.object(local.PendingAction, "_check_again", overlooking):
            outcome = action.dispatch(self.target)
        self.assertEqual((outcome.dispatched, outcome.reason), (False, "RB_PROOF"))
        self.assertEqual(self.written(), [])
        self.assertEqual(len(checks), 2)

    def test_a_source_may_date_its_evidence_on_another_thread(self):
        with ThreadPoolExecutor(1) as pool:

            def read():
                pool.submit(self.oracle.clock.read).result(2)
                return self.current

            with patch.object(self, "read", read):
                action = self.issue("first")
            self.assertTrue(action.dispatch(self.target).dispatched)

    def test_the_write_is_committed_while_the_keys_are_held(self):
        seen = []

        def written():
            with closing(sqlite3.connect(self.target, timeout=0)) as db:
                return db.execute("SELECT request_id FROM report").fetchall()

        @contextmanager
        def watched():
            yield
            seen.append(written())

        action = replace(self.issue("first"), _keys_held=watched())
        self.assertTrue(action.dispatch(self.target).dispatched)
        self.assertEqual(seen, [[("first",)]])

    def test_revocation_does_not_wait_for_a_locked_database(self):
        action = self.issue("first")
        self.issue("other").dispatch(self.target)
        with (
            ThreadPoolExecutor(1) as pool,
            closing(sqlite3.connect(self.target, isolation_level=None)) as lock,
            self.arrival_at_the_target() as arrived,
        ):
            # A reader delays the write, and nothing before it.
            lock.execute("BEGIN")
            lock.execute("SELECT * FROM report").fetchall()
            waiting = pool.submit(action.dispatch, self.target)
            self.assertTrue(arrived.wait(30))
            sleep(0.2)
            self.assertFalse(waiting.done())
            started = monotonic()
            self.oracle.revoke()
            self.assertLess(monotonic() - started, 1)
            lock.execute("ROLLBACK")
            outcome = waiting.result(10)
        self.assertEqual(
            (outcome.dispatched, outcome.proof_reason), (False, "TP_KEY_REVOKED")
        )

    def test_revocation_needs_a_key_that_exists(self):
        action = self.issue("first")
        for kid in ("", "local-9"):
            with self.subTest(kid=kid), self.assertRaisesRegex(ValueError, "no key"):
                self.oracle.revoke(kid)
        self.assertTrue(action.dispatch(self.target).dispatched)

    def test_late_rotation_says_that_the_overlap_is_short(self):
        """A key never outlives its year, so a late rotation cannot overlap longer."""
        self.clock.advance(358 * DAY)
        with self.assertNoLogs("kinetic_trust_service.v3", "WARNING"):
            self.assertEqual(self.oracle.rotate(), 1000 + 365 * DAY)
        self.clock.advance(364 * DAY)
        with self.assertLogs("kinetic_trust_service.v3", "WARNING") as logged:
            ends = self.oracle.rotate()
        self.assertEqual(ends, 1000 + (358 + 365) * DAY)
        self.assertIn("overlap", logged.output[0])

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
        verifier, _, _ = self.oracle.install(self.profile["operation"], "sha256", {})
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
