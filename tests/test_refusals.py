"""Every refusal has a reason and a record, however the action went wrong."""

import sqlite3
from contextlib import closing
from dataclasses import replace
from unittest import main
from unittest.mock import patch

from kinetic_trust_service import evaluate_invocation
from kinetic_trust_service.v3 import local
from tests.test_local_v3 import LocalCase


class SubstitutionTests(LocalCase):
    """Someone alters an action between its issuance and its receiver."""

    def substitutes(self, action):
        """Yield each altered artifact with the reason that the RFC gives it."""
        original = action.invocation
        other = self.action("other").invocation
        yield (
            "request",
            dict(
                request_bytes=original.request_bytes.replace(b'"issued"', b'"changed"')
            ),
            "RB_CONTEXT",
        )
        yield (
            "spelling",
            dict(request_bytes=original.request_bytes + b" "),
            "RB_CONTEXT",
        )
        yield "encoding", dict(request_bytes=b"{"), "RB_ENCODING"
        yield (
            "whole request",
            dict(
                request_bytes=other.request_bytes,
                association_bytes=other.association_bytes,
                compact_proof=other.compact_proof,
            ),
            "RB_CONTEXT",
        )
        yield (
            "association",
            dict(association_bytes=other.association_bytes),
            "RB_DIGEST",
        )
        yield "proof", dict(compact_proof=other.compact_proof), "RB_DIGEST"
        yield "text", dict(compact_proof="\N{SNOWMAN}"), "RB_DIGEST"
        yield (
            "decision",
            dict(decision_bytes=other.decision_bytes),
            "READINESS_DECISION_INVALID",
        )
        yield (
            "attestation",
            dict(attestation_bytes=other.attestation_bytes),
            "READINESS_INVALID",
        )
        yield (
            "geometry",
            dict(geometry_body_bytes=other.geometry_body_bytes),
            "DG_CONTEXT",
        )

    def reservations(self):
        with closing(sqlite3.connect(self.ledger)) as db:
            return [row[0] for row in db.execute("SELECT request_id FROM reservations")]

    def check(self, **options):
        self.action("first").dispatch(self.target)
        action = self.action("issued")
        cases = list(self.substitutes(action))
        for name, changes, reason in cases:
            with self.subTest(substituted=name, **options):
                altered = replace(
                    action, invocation=replace(action.invocation, **changes)
                )
                outcome = altered.dispatch(self.target, **options)
                self.assertEqual(
                    (outcome.dispatched, outcome.reason, outcome.supervision),
                    (False, reason, "silent_veto"),
                )
                record = self.recover()[-1]
                self.assertEqual(
                    (record["request_id"], record["outcome"], record["reason"]),
                    ("issued", "denied", reason),
                )
        self.assertEqual(len(self.recover()), 1 + len(cases))
        # The refusals must not use up the identifiers of the real request.
        self.assertEqual(self.reservations(), ["first"])
        self.assertTrue(action.dispatch(self.target, **options).dispatched)

    def test_substitution_is_refused_and_recorded(self):
        self.check()

    def test_substitution_over_transport_gets_a_reply_and_a_record(self):
        self.check(transport=True)

    def test_substituted_invocation_evidence_is_refused_and_recorded(self):
        """The receiver supplies this evidence itself, so no caller can send it."""
        action = self.action()
        altered = replace(
            action, invocation=replace(action.invocation, invocation_evidence=b"other")
        )
        self.assertEqual(altered.dispatch(self.target).reason, "RB_CONTEXT")
        self.assertEqual(self.recover()[-1]["reason"], "RB_CONTEXT")
        self.assertTrue(action.dispatch(self.target).dispatched)

    def test_cross_zone_substitution_is_refused_and_recorded(self):
        action = self.action("issued", cross_zone=True)
        other = self.action("other", cross_zone=True)
        changed = replace(
            action.invocation, compact_proof=other.invocation.compact_proof
        )
        for name, altered, reason in (
            ("carrier", replace(action, _carrier=other._carrier), "RB_CARRIER"),
            ("proof", replace(action, invocation=changed), "RB_DIGEST"),
        ):
            with self.subTest(substituted=name):
                self.assertEqual(altered.dispatch(self.target).reason, reason)
                record = self.recover()[-1]
                self.assertEqual(
                    (record["request_id"], record["reason"]), ("issued", reason)
                )
        self.assertTrue(action.dispatch(self.target).dispatched)


class EvaluationErrorTests(LocalCase):
    def test_error_in_the_receiver_is_refused_recorded_and_logged(self):
        def defect(*args, **options):
            raise LookupError("private evidence")

        for options in ({}, {"transport": True}):
            with self.subTest(**options):
                action = self.action(f"defect-{len(options)}")
                with (
                    patch.object(local, "evaluate_invocation", defect),
                    self.assertLogs("kinetic_trust_service.v3", "ERROR") as logged,
                ):
                    outcome = action.dispatch(self.target, **options)
                self.assertEqual(
                    (outcome.dispatched, outcome.reason, outcome.supervision),
                    (False, "EVALUATION_ERROR", "silent_veto"),
                )
                self.assertEqual(self.recover()[-1]["reason"], "EVALUATION_ERROR")
                ((line,),) = [logged.output]
                self.assertIn("LookupError", line)
                self.assertIn("test_refusals.py", line)
                self.assertNotIn("private", line)
                self.assertEqual(self.written(), [])

    def test_action_is_refused_unless_the_carrier_check_is_seen_to_work(self):
        """Transport first sends a carrier that verification must refuse."""
        calls = []

        def unproven(*args, **options):
            calls.append(args)
            if len(calls) == 1:
                raise LookupError("private evidence")
            return evaluate_invocation(*args, **options)

        with (
            patch.object(local, "evaluate_invocation", unproven),
            self.assertLogs("kinetic_trust_service.v3", "ERROR"),
        ):
            outcome = self.action(cross_zone=True).dispatch(self.target)
        self.assertEqual((outcome.dispatched, outcome.reason), (False, "RB_CARRIER"))
        self.assertEqual(self.recover()[-1]["reason"], "RB_CARRIER")


if __name__ == "__main__":
    main()
