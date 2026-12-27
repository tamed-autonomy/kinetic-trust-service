"""Native v3 requests through the real Library, evaluators and SQLite targets."""

import json
import sqlite3
import traceback
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import patch

from kinetic_trust_service import evaluate_invocation, revalidate_invocation
from kinetic_trust_service.v3 import local, transport
from kinetic_trust_service.v3.storage import ReportTarget

PROFILE = Path(__file__).with_name("local_profile.json")


def history(count=100, risk=0.999):
    return local.Observation(
        tuple(
            dict(
                attestation_id=f"act-{index}",
                friction=0.9,
                friction_category="CRISIS",
                action_risk=risk,
                outcome="success",
            )
            for index in range(count)
        )
    )


class LocalCase(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.ledger = self.root / "ledger.sqlite"
        self.target = self.root / "target.sqlite"
        self.profile = json.loads(PROFILE.read_text(encoding="utf-8"))
        self.current = history()
        self.clock = local.SimulatedClock(1000)

    def read(self):
        if self.current is None:
            raise ConnectionError("private source address")
        return self.current

    def action(self, request_id=None, **options):
        if request_id is not None:
            self.profile["operation"]["request_id"] = request_id
            self.profile["proof_id"] = "proof-" + request_id
        if "oracle" not in options:
            options["clock"] = self.clock
        return local.prepare_action(
            self.profile, read=self.read, ledger=self.ledger, **options
        )

    def recover(self, target=None):
        return local.recover_reports(target or self.target, ledger=self.ledger)

    def written(self, target=None):
        with closing(sqlite3.connect(target or self.target)) as db:
            return [row[0] for row in db.execute("SELECT request_id FROM report")]


class LocalEvaluationTests(LocalCase):
    def denied(self, action, reason, **options):
        outcome = action.dispatch(self.target, **options)
        self.assertEqual((outcome.dispatched, outcome.reason), (False, reason))
        self.assertEqual(self.written(), [])
        self.assertEqual(self.recover()[-1]["reason"], reason)

    def test_permitted_request_writes_once_across_targets(self):
        action = self.action()
        first = action.dispatch(self.target)
        self.assertEqual(
            (first.dispatched, first.reason, first.supervision),
            (True, "NATIVE_PREREQUISITES_VALID", "stable"),
        )
        other = self.root / "other.sqlite"
        self.assertEqual(action.dispatch(other).reason, "RB_REPLAY")
        self.assertEqual((self.written(), self.written(other)), (["operation-1"], []))

    def test_record_names_the_checks_that_were_not_installed(self):
        self.action().dispatch(self.target)
        (record,) = self.recover()
        self.assertEqual(
            record["checks_not_installed"],
            [
                "adjudication",
                "ambient",
                "federation",
                "normative_demand",
                "readiness_threshold",
                "repair",
            ],
        )

    def test_history_that_needs_rounding_still_gets_a_proof(self):
        self.current = history(400, 1)
        action = self.action()
        self.assertTrue(action.dispatch(self.target).dispatched)
        self.assertEqual(self.recover()[0]["outcome"], "appended")

    def test_conditions_after_issuance_are_reported_by_cause(self):
        for reason, change in (
            ("SOVEREIGNTY_CONSTRAINT", lambda old: replace(old, veto=True)),
            ("SOFTWARE_SUPERVISION_RAISED", lambda old: replace(old, stress=0.1)),
        ):
            with self.subTest(reason=reason):
                self.current = history()
                action = self.action(request_id=reason)
                self.current = change(self.current)
                self.denied(action, reason)

    def test_source_outage_after_issuance_is_recorded(self):
        action = self.action()
        self.current = None
        with self.assertLogs("kinetic_trust_library.v3", "WARNING") as logged:
            self.denied(action, "SOFTWARE_SOURCE_UNAVAILABLE")
        self.assertNotIn("private", logged.output[0])

    def test_valid_result_below_stable_supervision_does_not_write(self):
        self.current = replace(history(), stress=0.1)
        action = self.action()
        self.denied(action, "NATIVE_PREREQUISITES_VALID")
        self.assertEqual(self.recover()[-1]["supervision"], "metacognitive")

    def test_target_refuses_a_result_at_its_expiry(self):
        request, seen = b"{}", dict(
            reason="NATIVE_PREREQUISITES_VALID",
            supervision="stable",
            association=SimpleNamespace(canonical_request_bytes=b"{}"),
            tightened_constraints_bytes=json.dumps(
                {
                    "profile": "urn:ktp:profile:geometry-v1-draft",
                    "ceilings": [{"magnitude": "max_calls", "max": 8}],
                }
            ).encode(),
        )
        target = ReportTarget(self.target, request)
        for expires_at, permitted in ((1001, True), (1000, False), (None, False)):
            result = SimpleNamespace(**seen, checked_at=1000, expires_at=expires_at)
            self.assertIs(target._permits(result, 1000), permitted)

    def test_source_failure_at_issuance_hides_its_message(self):
        for failure in (ConnectionError, RuntimeError, sqlite3.OperationalError, KeyError):
            def read():
                raise failure("private source address")

            with (
                self.subTest(failure=failure),
                patch.object(self, "read", read),
                self.assertLogs("kinetic_trust_service.v3", "WARNING") as logged,
                self.assertRaisesRegex(
                    local.IssuanceFailure, "source unavailable"
                ) as failed,
            ):
                self.action()
            shown = "".join(traceback.format_exception(failed.exception))
            self.assertNotIn("private", shown + logged.output[0])
            self.assertIsNone(failed.exception.__context__)
            self.assertIn(failure.__name__, logged.output[0])

    def test_configuration_mistake_is_not_reported_as_a_source_outage(self):
        del self.profile["deployment"]["external_root"]["hop_bound"]
        with self.assertRaisesRegex(KeyError, "hop_bound"):
            self.action()

    def test_signing_failure_is_not_reported_as_a_source_outage(self):
        oracle = local.LocalOracle(clock=self.clock)
        install = oracle.install

        class Signer:
            def sign(self, message, **scope):
                raise OSError("key store offline")

        def broken(operation, algorithm):
            verifier, _, kid = install(operation, algorithm)
            return verifier, Signer(), kid

        with patch.object(oracle, "install", broken):
            with self.assertRaisesRegex(OSError, "key store offline"):
                self.action(oracle=oracle)

    def test_no_proof_through_a_veto(self):
        self.current = replace(history(), veto=True)
        with self.assertRaisesRegex(local.IssuanceFailure, "TP_VETO"):
            self.action()

    def test_unsupported_declarations_stop_setup(self):
        deployment = self.profile["deployment"]
        for name, value in (
            ("enclosure", {"reach": 0.9, "attenuation_per_class_step": 0.5}),
            ("peer_share", 0.1),
        ):
            with self.subTest(name=name), patch.dict(deployment, {name: value}):
                with self.assertRaises(local.UnsupportedDeployment):
                    self.action()

    def test_signed_carrier_and_authenticated_transport(self):
        action = self.action(cross_zone=True)
        self.assertTrue(action.dispatch(self.target).dispatched)
        self.assertTrue(self.recover()[0]["carrier"])

    def test_anonymous_peer_may_be_refused_with_a_broken_pipe(self):
        """The server can close the socket while the refused client still writes."""
        connections = []

        class Refused(transport.HTTPSConnection):
            def request(self, *args, **options):
                connections.append(self)
                if len(connections) == 1:
                    raise BrokenPipeError
                super().request(*args, **options)

        with patch.object(transport, "HTTPSConnection", Refused):
            outcome = self.action().dispatch(self.target, transport=True)
        self.assertTrue(outcome.dispatched)

    def test_existing_reservation_is_rechecked_under_current_state(self):
        import rfc8785
        from kinetic_trust_library.v3 import existing_association as existing

        seen = []

        def capture(verifier, invocation, **options):
            seen.append((verifier, evaluate_invocation(verifier, invocation, **options)))
            return seen[-1][1]

        with patch.object(local, "evaluate_invocation", capture):
            self.assertTrue(self.action().dispatch(self.target).dispatched)
        ((verifier, accepted),) = seen
        request = json.loads(accepted.association.canonical_request_bytes)
        association = json.loads(accepted.association.canonical_association_bytes)
        profile = rfc8785.dumps(
            dict(
                id="reservation:test",
                version=1,
                zone="zone:alpha",
                formula="reserved-invocation-current-use-v1",
                registry="registry:test",
                maximum_recheck_seconds=2,
            )
        )
        state = dict(
            profile_digest="sha256:" + sha256(profile).hexdigest(),
            registry="registry:test",
            registry_epoch=1,
            state_revision=1,
            replay_domain=request["replay_domain"],
            request_id=request["request_id"],
            request_digest=association["request_digest"],
            proof_digest=association["proof_digest"],
            issuer=local.LocalOracle.issuer,
            proof_jti=association["proof_jti"],
            reservation_anchor="ledger:row-1",
            accepted_at=1000,
            checked_at=1000,
            expires_at=1002,
            status="active",
        )

        class Reservations:
            def resolve(self, **scope):
                return existing.AuthenticatedExistingAssociation(
                    rfc8785.dumps(state), b"fixture reservation row"
                )

        policy = existing.InstalledExistingAssociationVerifier(
            verifier.association_verifier, profile, Reservations()
        )

        def again():
            return revalidate_invocation(
                verifier,
                accepted,
                reservation_verifier=policy,
                invocation_evidence=b"fixture-actual-invocation",
                now=1000,
                clock_healthy=True,
            )

        self.assertEqual(
            (again().reason, again().association.reason),
            ("NATIVE_PREREQUISITES_VALID", "RB_CURRENT"),
        )
        self.current = replace(self.current, veto=True)
        self.assertEqual(again().reason, "SOVEREIGNTY_CONSTRAINT")
        self.current = history()
        state["status"] = "revoked"
        self.assertEqual(again().reason, "RB_RESERVATION_UNAVAILABLE")


if __name__ == "__main__":
    main()
