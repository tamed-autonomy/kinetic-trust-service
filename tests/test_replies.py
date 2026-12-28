"""What a caller sees over HTTP when its action is refused."""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from unittest import main
from unittest.mock import patch

import rfc8785

from kinetic_trust_service.v3 import local, transport
from tests.test_local_v3 import LocalCase, history

ACTION = "urn:ktp:operation:append"
HAND_BACK = {
    "default_endpoint": "urn:ktp:endpoint:default",
    "recipients": [
        {"recipient": "urn:ktp:person:one", "capacity_binding": "urn:ktp:binding:one"}
    ],
    "classes": dict.fromkeys(
        ("logistics", "coordination", "relational"),
        {
            "reissue_min_seconds": 1,
            "escalation_cap": 1,
            "window_seconds": 1,
            "ack_sla_seconds": 1,
        },
    ),
    "decision_review": {
        "sampling_rate": 1,
        "triggers": ["complaint"],
        "uniform_approval_threshold": 10,
    },
    "ledger": {"owner": "urn:ktp:owner:one", "retention_days": 1},
}


class ReplyTests(LocalCase):
    def setUp(self):
        super().setUp()
        replies = self.replies = []

        class Observed(transport.HTTPSConnection):
            def getresponse(self):
                reply = super().getresponse()
                read = reply.read

                def keep(*args):
                    body = read(*args)
                    replies.append((reply.status, reply.headers, body))
                    return body

                reply.read = keep
                return reply

        observing = patch.object(transport, "HTTPSConnection", Observed)
        observing.start()
        self.addCleanup(observing.stop)

    def send(self, action):
        outcome = action.dispatch(self.target, transport=True)
        status, headers, body = self.replies[-1]
        return outcome, status, headers, body

    def refused(self, pending, status, code, **details):
        outcome, *seen, headers, raw = self.send(pending)
        self.assertEqual(seen, [status])
        self.assertFalse(outcome.dispatched)
        self.assertEqual(headers["X-KTP-Veto"], "true")
        self.assertEqual(headers["Content-Type"], "application/json")
        body = json.loads(raw)
        self.assertEqual(body["error"], code)
        self.assertTrue(body["message"])
        self.assertTrue(body["details"]["remediation"])
        self.assertEqual(body["request_id"], self.profile["operation"]["request_id"])
        self.assertIsNone(body["retry_after"])
        self.assertEqual(
            {name: body["details"].get(name, "missing") for name in details}, details
        )
        # Any other reason belongs in the record, not in the reply.
        if outcome.reason != code:
            self.assertNotIn(outcome.reason, raw.decode())
        return headers, body

    def test_permitted_action_is_no_veto(self):
        outcome, status, headers, body = self.send(self.action())
        self.assertTrue(outcome.dispatched)
        self.assertEqual((status, headers["X-KTP-Veto"]), (200, None))
        self.assertEqual(json.loads(body)["supervision"], "stable")

    def test_invalid_proof(self):
        oracle = local.LocalOracle(clock=self.clock)
        action = self.action("revoked", oracle=oracle)
        oracle.revoke()
        nothing_verified = dict(
            action=ACTION,
            action_risk=24,
            e_trust=None,
            tier=None,
            de_dt=None,
            soul_clear=None,
        )
        self.refused(action, 401, "INVALID_TRUST_PROOF", **nothing_verified)
        oracle = local.LocalOracle(clock=self.clock)
        action = self.action("one-revoked", oracle=oracle)
        oracle.revoke_proof("proof-one-revoked")
        self.refused(action, 401, "INVALID_TRUST_PROOF", **nothing_verified)
        action = self.action("expired")
        self.clock.advance(8)
        self.refused(action, 401, "INVALID_TRUST_PROOF", **nothing_verified)

    def test_missing_proof(self):
        action = self.action()
        invocation = replace(action.invocation, compact_proof="")
        without = replace(action, invocation=invocation)
        self.refused(without, 401, "MISSING_TRUST_PROOF", e_trust=None, tier=None)

    def test_invalid_proof_that_was_refused_before_it_was_checked(self):
        """Library compares digests first, but the caller needs a new proof."""
        action = self.action("issued")
        other = self.action("other").invocation.compact_proof
        self.profile["operation"]["request_id"] = "issued"
        head, payload, signature = action.invocation.compact_proof.split(".")
        for name, proof in (
            ("not compact", "\N{SNOWMAN}"),
            ("another issuer's key", other),
            ("altered", f"{head}.{payload}.{'A' * len(signature)}"),
        ):
            with self.subTest(proof=name):
                changed = replace(action.invocation, compact_proof=proof)
                self.refused(
                    replace(action, invocation=changed),
                    401,
                    "INVALID_TRUST_PROOF",
                    e_trust=None,
                    tier=None,
                )
                self.assertEqual(self.recover()[-1]["reason"], "RB_DIGEST")

    def test_valid_proof_with_another_digest_is_no_invalid_proof(self):
        action = self.action()
        association = json.loads(action.invocation.association_bytes)
        association["proof_digest"] = "sha256:" + "0" * 64
        changed = replace(
            action.invocation, association_bytes=rfc8785.dumps(association)
        )
        self.refused(
            replace(action, invocation=changed), 403, "POLICY_VIOLATION", e_trust=None
        )
        self.assertEqual(self.recover()[-1]["reason"], "RB_DIGEST")

    def test_reply_names_the_request_that_was_sent(self):
        """The record names the real operation. The caller asked for another."""
        action = self.action("issued")
        other = json.loads(action.invocation.request_bytes)
        # Nobody classified the risk of the same action on another resource.
        moved = {**other, "resource": "urn:ktp:resource:other"}
        other |= {"request_id": "sent", "operation": "urn:ktp:operation:delete"}
        for name, raw, seen in (
            ("another", json.dumps(other), ("sent", "urn:ktp:operation:delete", None)),
            ("same action", json.dumps(moved), ("issued", ACTION, None)),
            ("surrogate", '{"request_id":"\\ud800"}', (None, None, None)),
            ("unnamed", '{"request_id":1,"operation":null}', (None, None, None)),
            ("not an object", "[]", (None, None, None)),
            ("unreadable", "{", (None, None, None)),
            ("too deep", "[" * 100_000, (None, None, None)),
        ):
            with self.subTest(sent=name):
                changed = replace(action.invocation, request_bytes=raw.encode())
                _, status, _, body = self.send(replace(action, invocation=changed))
                body = json.loads(body)
                details = body["details"]
                self.assertEqual(
                    (body["request_id"], details["action"], details["action_risk"]),
                    seen,
                )
                self.assertEqual((status, body["error"]), (403, "POLICY_VIOLATION"))
                self.assertEqual(self.recover()[-1]["request_id"], "issued")

    def test_supervision_that_this_deployment_cannot_provide(self):
        self.current = replace(history(), stress=0.1)
        _, body = self.refused(
            self.action(), 403, "POLICY_VIOLATION", e_trust=27, soul_clear=True
        )
        self.assertIn("supervision", body["message"])

    def test_sovereignty_names_its_source(self):
        action = self.action()
        self.current = replace(history(), veto=True)
        headers, body = self.refused(
            action,
            403,
            "SOVEREIGNTY_CONSTRAINT",
            action_risk=24,
            e_trust=30,
            tier="observer",
            de_dt=None,
            soul_clear=False,
        )
        self.assertEqual(headers["X-KTP-Veto-Type"], "sovereignty")
        (source,) = body["details"]["constraints"]
        self.assertEqual(source["authority"], "urn:ktp:authority:fixture")
        self.assertEqual(source["constraint_type"], "ocap")

    def test_trust_that_fell_shows_the_current_score(self):
        for stress, score, tier, code in (
            # Within capacity, but the action now needs closer supervision.
            (0.1, 27, "observer", "POLICY_VIOLATION"),
            (0.25, 22.5, "observer", "TRUST_INSUFFICIENT"),
            (0.5, 15, "hibernation", "TRUST_INSUFFICIENT"),
        ):
            with self.subTest(stress=stress):
                self.current = history()
                action = self.action(f"stress-{score}")
                self.current = replace(history(), stress=stress)
                headers, _ = self.refused(
                    action,
                    403,
                    code,
                    action_risk=24,
                    e_trust=score,
                    tier=tier,
                    de_dt=None,
                    soul_clear=True,
                )
                self.assertIsNone(headers["X-KTP-Veto-Type"])

    def test_a_refusal_tells_how_fast_trust_changes(self):
        action = self.action()
        self.clock.advance(5)
        self.current = replace(history(), stress=0.25)
        self.refused(action, 403, "TRUST_INSUFFICIENT", e_trust=22.5, de_dt=-1.5)

    def test_a_refusal_without_a_score_tells_no_velocity(self):
        self.action("first")
        self.clock.advance(5)
        self.current = replace(history(), stress=0.1)
        action = self.action("second")
        self.current = replace(history(), stress=None)
        self.refused(action, 403, "TRUST_INSUFFICIENT", e_trust=None, de_dt=None)

    def test_an_agent_that_hibernates_is_told_to_recover(self):
        action = self.action("fall")
        self.current = replace(history(), stress=0.5)
        self.refused(action, 403, "TRUST_INSUFFICIENT", tier="hibernation")
        self.current = history()
        # The score is good again, but it has to stay so for a minute.
        _, body = self.refused(
            self.action("again"),
            403,
            "TIER_RESTRICTION",
            e_trust=30,
            tier="hibernation",
            soul_clear=True,
        )
        self.assertIn("hibernates", body["message"])
        self.assertIn("minute", body["details"]["remediation"])

    def test_an_agent_that_hibernates_never_hears_of_another_tier(self):
        """Whatever refuses its action first."""
        action = self.action("fall")
        self.current = replace(history(), stress=0.5)
        self.refused(action, 403, "TRUST_INSUFFICIENT", tier="hibernation")
        self.current = history()
        late = self.action("late")
        self.clock.advance(6)
        details = dict(e_trust=30, tier="hibernation")
        self.refused(late, 403, "POLICY_VIOLATION", **details)
        self.profile["software_requesters"] = []
        person = self.action("person")
        self.refused(person, 403, "POLICY_VIOLATION", **details)

    def test_an_agent_that_nobody_remembers_is_told_of_missing_evidence(self):
        action = self.action()
        with closing(sqlite3.connect(self.ledger)) as db, db:
            db.execute("DELETE FROM agent_dormancy")
        # Its score is known, but not whether it hibernates.
        known = dict(e_trust=30, tier=None)
        _, body = self.refused(action, 403, "POLICY_VIOLATION", **known)
        self.assertIn("unavailable", body["message"])

    def test_trust_that_rose_shows_the_score_that_still_bounds_the_action(self):
        self.profile["action_class"] = "Write (modify)"
        self.current = replace(history(), stress=0.1)
        action = self.action()
        self.current = history()
        self.refused(action, 403, "TIER_RESTRICTION", e_trust=27, tier="observer")
        self.assertEqual(self.recover()[-1]["live_e_trust"], 30)

    def test_a_tier_that_does_not_permit_the_action(self):
        self.profile["action_class"] = "Write (modify)"
        self.refused(
            self.action(), 403, "TIER_RESTRICTION", action_risk=24, tier="observer"
        )

    def test_an_open_breach_names_the_way_back(self):
        action = self.action()
        self.current = replace(history(), open_breach=True)
        _, body = self.refused(action, 403, "POLICY_VIOLATION")
        self.assertIn("breach", body["message"])
        self.assertIn("Reconcile", body["details"]["remediation"])

    def test_other_refusals(self):
        action = self.action("changed")
        altered = replace(
            action, invocation=replace(action.invocation, association_bytes=b"{}")
        )
        self.refused(altered, 403, "POLICY_VIOLATION", e_trust=None, soul_clear=None)
        action = self.action("outage")
        self.current = None
        with self.assertLogs("kinetic_trust_library.v3", "WARNING"):
            _, body = self.refused(
                action, 403, "POLICY_VIOLATION", e_trust=None, soul_clear=None
            )
        self.assertIn("unavailable", body["message"])

    def test_unknown_current_trust_is_not_the_score_in_the_proof(self):
        for name, observed, code in (
            ("silent", replace(history(), stress=None), "TRUST_INSUFFICIENT"),
            ("outage", None, "POLICY_VIOLATION"),
        ):
            with self.subTest(source=name):
                self.current = history()
                action = self.action(name)
                self.current = observed
                expected = dict(action_risk=24, e_trust=None, tier=None)
                if observed is None:
                    with self.assertLogs("kinetic_trust_library.v3", "WARNING"):
                        self.refused(action, 403, code, **expected)
                else:
                    self.refused(action, 403, code, **expected)
                record = self.recover()[-1]
                self.assertEqual(
                    (record["e_trust"], record["live_e_trust"]), (30, None)
                )

    def test_error_in_the_receiver(self):
        def defect(*args, **options):
            raise LookupError("private evidence")

        action = self.action()
        with (
            patch.object(local, "evaluate_invocation", defect),
            self.assertLogs("kinetic_trust_service.v3", "ERROR"),
        ):
            _, body = self.refused(action, 403, "POLICY_VIOLATION", e_trust=None)
        self.assertNotIn("private", json.dumps(body))

    def test_hand_back_withholds_the_numbers(self):
        self.profile["deployment"]["hand_back"] = HAND_BACK
        action = self.action()
        self.current = replace(history(), stress=0.25)
        self.refused(
            action,
            403,
            "TRUST_INSUFFICIENT",
            action=ACTION,
            soul_clear=True,
            action_risk="missing",
            e_trust="missing",
            de_dt="missing",
        )
        self.assertEqual(self.recover()[-1]["live_e_trust"], 22.5)

    def test_cross_zone_refusals(self):
        self.assertTrue(self.action(cross_zone=True).dispatch(self.target).dispatched)
        (_, _, wrong_carrier), (status, _, receipt) = self.replies[-2:]
        self.assertEqual(self.replies[-2][0], 403)
        self.assertEqual(json.loads(wrong_carrier)["error"], "POLICY_VIOLATION")
        self.assertEqual((status, json.loads(receipt)), (200, {"received": True}))
        action = self.action("late", cross_zone=True)
        self.clock.advance(8)
        self.refused(action, 401, "INVALID_TRUST_PROOF", e_trust=None)


if __name__ == "__main__":
    main()
