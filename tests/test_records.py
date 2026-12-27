"""Records name who acted, on what score, and what a denial owes to others."""

import json
import sqlite3
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
from unittest import main
from unittest.mock import patch

import rfc8785
from kinetic_trust_library import ValidationError

from kinetic_trust_service.v3 import local
from tests.test_local_v3 import LocalCase, history

AGENT = "agent:guarantor:7gen:optimized:a1b2c3d4"
ACTION = "urn:ktp:operation:append"
ROUTES = [{"class": "customer", "review_route": "urn:review:customer"}]


class DispatchRecordTests(LocalCase):
    def record(self, action, **expected):
        """Dispatch, then compare the newest record with what must be in it."""
        outcome = action.dispatch(self.target)
        record = self.recover()[-1]
        self.assertEqual(record["reason"], outcome.reason)
        self.assertEqual(record["proof_reason"], outcome.proof_reason)
        self.assertEqual(
            {name: record[name] for name in ("agent", "action", *expected)},
            {"agent": AGENT, "action": ACTION, **expected},
        )
        return record

    def test_permitted_action(self):
        record = self.record(
            self.action(), outcome="appended", review_routes=[], soul_constraints=[]
        )
        self.assertGreater(record["e_trust"], record["action_risk"])
        self.assertEqual(record["live_e_trust"], record["e_trust"])

    def test_expired_proof_keeps_its_authentic_score(self):
        action = self.action()
        self.clock.advance(8)
        record = self.record(
            action,
            outcome="denied",
            reason="RB_PROOF",
            proof_reason="TP_TIME",
            review_routes=ROUTES,
            live_e_trust=None,
        )
        self.assertGreater(record["e_trust"], 0)

    def test_expired_proof_that_was_not_issued_for_this_action_gives_no_score(self):
        oracle = local.LocalOracle(clock=self.clock)
        action = self.action(oracle=oracle)
        self.profile["proof_id"] = "another-proof"
        another = self.action(oracle=oracle)
        self.clock.advance(8)
        self.record(
            replace(action, invocation=another.invocation),
            reason="RB_PROOF",
            proof_reason="TP_TIME",
            review_routes=ROUTES,
            e_trust=None,
            live_e_trust=None,
        )

    def test_revoked_key_gives_no_score(self):
        oracle = local.LocalOracle(clock=self.clock)
        action = self.action(oracle=oracle)
        oracle.revoke()
        self.record(
            action,
            reason="RB_PROOF",
            proof_reason="TP_KEY_REVOKED",
            review_routes=ROUTES,
            e_trust=None,
            live_e_trust=None,
        )

    def test_request_refused_before_its_proof_was_checked_gives_no_score(self):
        action = self.action()
        altered = replace(
            action, invocation=replace(action.invocation, association_bytes=b"{}")
        )
        self.record(
            altered,
            reason="RB_VERSION",
            proof_reason=None,
            review_routes=ROUTES,
            e_trust=None,
            live_e_trust=None,
        )

    def test_worse_conditions_show_both_scores(self):
        action = self.action()
        self.current = replace(history(), stress=0.1)
        record = self.record(
            action, reason="SOFTWARE_SUPERVISION_RAISED", review_routes=ROUTES
        )
        self.assertLess(record["live_e_trust"], record["e_trust"])

    def test_lost_capacity_is_recorded_with_the_numbers_that_library_compared(self):
        action = self.action()
        self.current = replace(history(), stress=0.5)
        record = self.record(
            action, reason="TRUST_INSUFFICIENT", live_e_trust=15, action_risk=24
        )
        reading = json.loads(record["live_reading"])
        self.assertEqual(
            {name: reading["capacity"][name] for name in ("A", "E", "relation")},
            {"A": 24, "E": 15, "relation": "over"},
        )

    def test_source_outage_gives_no_live_score(self):
        action = self.action()
        self.current = None
        with self.assertLogs("kinetic_trust_library.v3", "WARNING"):
            record = self.record(
                action,
                reason="REPAIR_UNAVAILABLE",
                live_e_trust=None,
                review_routes=ROUTES,
            )
        self.assertGreater(record["e_trust"], 0)

    def test_veto_names_its_source(self):
        action = self.action()
        self.current = replace(history(), veto=True)
        self.record(
            action,
            reason="SOVEREIGNTY_CONSTRAINT",
            live_e_trust=None,
            review_routes=ROUTES,
            soul_constraints=[
                {
                    "framework": "example-sovereignty-registry",
                    "state": "veto",
                    "constraint_type": "ocap",
                    "constraint_id": None,
                    "authority": "urn:ktp:authority:fixture",
                }
            ],
        )

    def test_evaluation_error_still_names_the_agent(self):
        def defect(*args, **options):
            raise LookupError

        action = self.action()
        with (
            patch.object(local, "evaluate_invocation", defect),
            self.assertLogs("kinetic_trust_service.v3", "ERROR"),
        ):
            self.record(
                action,
                reason="EVALUATION_ERROR",
                e_trust=None,
                checks_not_installed=None,
                review_routes=ROUTES,
            )

    def test_late_write_keeps_the_evaluated_facts(self):
        class Late(local.SimulatedClock):
            """Move on after the receiver has read the time once."""

            def read(self):
                reading = super().read()
                self.time += self.step
                return reading

        self.clock = Late(1000)
        self.clock.step = 0
        action = self.action()
        self.clock.step = 100
        record = self.record(
            action,
            outcome="denied",
            reason="NATIVE_EVALUATION_EXPIRED",
            review_routes=ROUTES,
        )
        self.assertEqual(record["live_e_trust"], record["e_trust"])
        self.assertEqual(self.written(), [])


class IssuanceRecordTests(LocalCase):
    def recover_issuances(self):
        return local.recover_issuances(self.ledger)

    def refused(self, reason, error=local.IssuanceFailure, options={}, **expected):
        with self.assertRaises(error):
            self.action(**options)
        record = self.recover_issuances()[-1]
        expected = dict(
            expected, outcome="refused", reason=reason, review_routes=ROUTES
        )
        self.assertEqual(
            {name: record[name] for name in ("agent", "action", *expected)},
            {"agent": AGENT, "action": ACTION, **expected},
        )
        self.assertEqual(record["request_id"], "operation-1")
        self.assertFalse(self.target.exists())
        return record

    def test_issued_proof_is_recorded_before_it_is_used(self):
        action = self.action()
        (record,) = self.recover_issuances()
        proof = action.invocation.compact_proof
        self.assertEqual(
            {name: record[name] for name in ("outcome", "reason", "recorded_at")},
            {"outcome": "issued", "reason": "TP_CLEAR", "recorded_at": 1000},
        )
        self.assertEqual((record["agent"], record["action"]), (AGENT, ACTION))
        self.assertEqual(record["expires_at"], 1008)
        self.assertGreater(record["e_trust"], record["action_risk"])
        self.assertTrue(action.dispatch(self.target).dispatched)
        # The same digest links the action's own record to this one.
        self.assertEqual(self.recover()[0]["proof_digest"], record["proof_digest"])
        self.assertTrue(proof)

    def test_veto(self):
        self.current = replace(history(), veto=True)
        record = self.refused("TP_VETO")
        (source,) = record["soul_constraints"]
        self.assertEqual(source["framework"], "example-sovereignty-registry")

    def test_source_outage(self):
        self.current = None
        with self.assertLogs("kinetic_trust_service.v3", "WARNING"):
            record = self.refused("SOFTWARE_SOURCE_UNAVAILABLE", e_trust=None)
        self.assertNotIn("private", json.dumps(record))

    def test_unhealthy_clock(self):
        self.clock.healthy = False
        self.refused("CLOCK_UNTRUSTED", clock_healthy=False, e_trust=None)

    def test_proof_id_names_one_issued_proof(self):
        """KTP request binding, section 4: one ID, one complete proof."""
        first = self.action("one")
        self.profile["operation"]["request_id"] = "operation-1"
        record = self.refused("PROOF_ID_REUSED")
        self.assertEqual(record["proof_id"], "proof-one")
        self.assertTrue(first.dispatch(self.target).dispatched)

    def test_proof_id_that_was_refused_can_still_be_used(self):
        self.current = replace(history(), veto=True)
        self.refused("TP_VETO")
        self.current = history()
        self.assertTrue(self.action().dispatch(self.target).dispatched)

    def test_mistakes_in_the_profile(self):
        def audience(profile):
            profile["operation"]["audience"] = ""

        def enclosure(profile):
            profile["deployment"]["enclosure"] = {
                "reach": 0.9,
                "attenuation_per_class_step": 0.5,
            }

        for change, error, reason in (
            (audience, ValidationError, "EVIDENCE_INVALID"),
            (enclosure, local.UnsupportedDeployment, "UNSUPPORTED_DEPLOYMENT"),
            (lambda p: p.pop("human_profile"), KeyError, "ISSUANCE_ERROR"),
        ):
            with self.subTest(reason=reason):
                original = deepcopy(self.profile)
                change(self.profile)
                self.refused(reason, error=error, proof_digest=None, e_trust=None)
                self.profile = original
        self.assertEqual(len(self.recover_issuances()), 3)

    def test_missing_threshold_tools(self):
        options = dict(oracle=local.LocalOracle(3, clock=self.clock))
        self.refused(
            "UNSUPPORTED_DEPLOYMENT", local.UnsupportedDeployment, options=options
        )

    def test_error_after_issuance_does_not_deny_that_a_proof_exists(self):
        def defect(*args, **options):
            raise LookupError

        with (
            patch.object(local, "InstalledGeometryVerifier", defect),
            self.assertRaises(LookupError),
        ):
            self.action()
        (record,) = self.recover_issuances()
        self.assertEqual(record["outcome"], "issued")
        self.assertTrue(record["proof_digest"])

    def test_evidence_that_library_refuses(self):
        self.profile["operation"]["resource"] = "urn:ktp:resource:other"
        self.refused("EVIDENCE_INVALID", e_trust=None)

    def test_signer_failure(self):
        def offline(*args, **options):
            raise OSError("private key store")

        with patch.object(local.LocalOracle, "sign", offline):
            record = self.refused("ISSUANCE_ERROR", error=OSError, proof_digest=None)
        self.assertNotIn("private", json.dumps(record))

    def test_altered_journal_is_detected_and_stops_issuance(self):
        self.action("one")
        self.action("two")
        with closing(sqlite3.connect(self.ledger)) as db, db:
            ((raw,),) = db.execute(
                "SELECT record_bytes FROM issuance_record WHERE sequence=1"
            )
            altered = rfc8785.dumps({**json.loads(raw), "agent": "agent:other"})
            db.execute(
                "UPDATE issuance_record SET record_bytes=? WHERE sequence=1", (altered,)
            )
        with self.assertRaisesRegex(RuntimeError, "integrity"):
            self.recover_issuances()
        with self.assertRaisesRegex(RuntimeError, "integrity"):
            self.action("three")

    def test_no_proof_is_released_without_its_record(self):
        self.ledger.write_bytes(b"not a database" * 100)
        with self.assertRaises(sqlite3.DatabaseError):
            self.action()

    def test_ledger_without_a_journal_has_no_issuances(self):
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("CREATE TABLE other (x)")
        self.assertEqual(self.recover_issuances(), [])


if __name__ == "__main__":
    main()
