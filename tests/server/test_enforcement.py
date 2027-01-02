"""The enforcement point: one write for each permitted request, and no other."""

import asyncio
import base64
import hashlib
import json
import sqlite3
import subprocess
import sys
import threading
import unittest
import unittest.mock
from pathlib import Path
from dataclasses import replace
from types import SimpleNamespace

import rfc8785
from kinetic_trust_library.v3.api import InstalledGeometryCarrierVerifier

from kinetic_trust_service.server.common.certificates import KINDS
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.clock import _STEADY
from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.enforcement import case as cases
from kinetic_trust_service.server.enforcement import gate
from kinetic_trust_service.server.enforcement.attempt import read_attempt
from kinetic_trust_service.server.enforcement.case import Case
from kinetic_trust_service.server.enforcement.signature import sign_geometry

from .crashing import ENDED, MOMENTS
from .enforcing import (
    EVIDENCE,
    FACTS,
    GEOMETRY,
    TEXT,
    EnforcingCase,
    caller_of,
    geometry_of,
    silent,
)
from .oracle import OPERATOR, OTHER, digest
from .test_oracle_measuring import CRISIS
from .test_rules import changed
from .zone import AGENT, REPORT, ranged_rules, zone_rules

INVALID = 401, "INVALID_TRUST_PROOF"
_CALLER = "kind", "ktp_id", "key_id"
POLICY = 403, "POLICY_VIOLATION"
SILENT = 503, "ORACLE_UNAVAILABLE"
MALFORMED = "REQUEST_MALFORMED", 400, "BAD_REQUEST"


def claimed(proof):
    """Return what a proof says about its agent."""
    body = proof["jws"].split(".")[1]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    return json.loads(raw)["ktp"]


def ending_sooner(seconds):
    """Let every decision end so long before its proof."""
    real = Case.decide

    def decide(case, *arguments, **more):
        decision = real(case, *arguments, **more)
        return replace(decision, expires_at=decision.expires_at - seconds)

    return unittest.mock.patch.object(Case, "decide", decide)


# What the operator permits, as decisions have it.
CEILINGS = [
    {"magnitude": "affectedObjects", "max": 1},
    {"magnitude": "effectBytes", "max": 1000},
    {"magnitude": "fanoutTargets", "max": 1},
]


class Permitting(EnforcingCase):
    def test_it_writes_once_and_says_so(self):
        answer = self.send()
        (record,) = self.decisions()
        text = '{"text":"All programs are running."}'
        digest = hashlib.sha256(text.encode()).hexdigest()
        self.assertEqual(answer.status, 200)
        self.assertEqual(
            answer.found,
            {
                "request_id": "request-1",
                "decision_id": record["record_id"],
                "outcome": "written",
                "operation": REPORT,
                "parameters_digest": f"sha256:{digest}",
                "replay_domain": self.rules.replay_domain,
            },
        )
        rows = self.select("SELECT * FROM reports")
        self.assertEqual(
            rows,
            [
                (
                    1,
                    self.rules.replay_domain,
                    "request-1",
                    AGENT,
                    REPORT,
                    "urn:ktp:resource:reports",
                    text,
                    self.now // 1000,
                    record["record_id"],
                )
            ],
        )

    def test_the_record_says_what_the_decision_rests_on(self):
        self.pass_time(1, anomaly=33)
        self.send()
        (record,) = self.decisions()
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(record["action"], REPORT)
        self.assertEqual(record["resource"], "urn:ktp:resource:reports")
        self.assertEqual(record["reason"], "NATIVE_PREREQUISITES_VALID")
        self.assertEqual(record["supervision"], "stable")
        self.assertEqual(record["timestamp"], self.at())
        content = record["content"]
        self.assertEqual(content["outcome"], "written")
        self.assertEqual(content["request_id"], "request-1")
        self.assertEqual(content["replay_domain"], self.rules.replay_domain)
        self.assertEqual(content["proof_id"], self.proof["proof_id"])
        self.assertIsNone(content["proof_reason"])
        self.assertEqual(content["action_risk"], 20)
        self.assertEqual(content["e_trust"], claimed(self.proof)["e_trust"])
        self.assertLess(content["live_e_trust"], content["e_trust"])
        self.assertIs(content["hibernating"], False)
        self.assertEqual(content["facts_taken_at"], self.at())
        reading = content["evidence"]["readings"]["anomaly"]
        self.assertEqual(reading["world.security.anomaly_score"]["raw"], 33)
        geometry = geometry_of(record)
        self.assertEqual(geometry["decision_id"], record["record_id"])
        self.assertEqual(geometry["result"]["supervision"], "stable")
        self.assertEqual(content["constraints"]["ceilings"], CEILINGS)
        # KTP-AUDIT wants the whole decision about readiness, and what it rests on.
        self.assertEqual(
            set(content["readiness"]), {"request", "state", "attestation", "decision"}
        )

    def test_the_record_names_what_was_shown_and_what_was_not_checked(self):
        self.send()
        (record,) = self.decisions()
        content = record["content"]
        proof = hashlib.sha256(self.proof["jws"].encode()).hexdigest()
        self.assertEqual(content["proof_digest"], f"sha256:{proof}")
        said = content["readiness"]["decision"]
        self.assertEqual(said["proof_digest"], content["proof_digest"])
        self.assertEqual(content["request_digest"], self.digest_of_request())
        self.assertEqual(content["expires_at"], self.proof["expires_at"][:19] + ".000Z")
        reading = content["live_reading"]["capacity"]
        self.assertEqual((reading["A"], reading["E"]), (20, content["live_e_trust"]))
        self.assertEqual(content["settings_missing"], [])
        self.assertIn("supervision", content["checks_not_installed"])
        # Only somebody whom a refusal affects needs to know whom to ask.
        self.assertEqual(content["review_routes"], [])

    def test_the_record_has_the_history_of_the_agent(self):
        """It is one total, so everybody can calculate the standing again."""
        self.send()
        (record,) = self.decisions()
        proof = self.proofs.behind(self.proof["proof_id"])
        known = proof["basis"]["evidence"]["agent"]
        self.assertEqual(known["resilience_total"]["acts"], 500)
        self.assertEqual(record["content"]["evidence"]["agent"], known)

    def test_a_history_that_changed_counts(self):
        proof = self.proofs.behind(self.proof["proof_id"])
        nothing = {"acts": 0, "score": "0", "maximum_friction": "0"}
        changed = {**proof["basis"]["evidence"]["agent"], "resilience_total": nothing}

        def change(what, answer):
            if what == FACTS:
                answer["evidence"]["agent"] = changed
            return answer

        self.oracle.change = change
        self.denied("TRUST_INSUFFICIENT", 403, "TRUST_INSUFFICIENT")
        (record,) = self.decisions()
        content = record["content"]
        self.assertEqual(content["evidence"]["agent"], changed)
        self.assertLess(content["live_e_trust"], content["e_trust"])

    def test_an_answer_that_does_not_mention_the_history(self):
        def change(what, answer):
            if what == FACTS:
                del answer["evidence"]["agent"]
            return answer

        self.oracle.change = change
        with self.assertLogs(level="ERROR"):
            self.denied("EVALUATION_ERROR", *POLICY)

    def test_a_request_uses_its_name_up(self):
        self.send()
        self.assertEqual(self.reserved(), ["request-1"])

    def test_a_proof_serves_several_requests(self):
        for number in range(3):
            answer = self.send(request_id=f"request-{number}")
            self.assertEqual(answer.status, 200)
        self.assertEqual(len(self.written()), 3)
        # What a proof rests on does not change. The facts do.
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS, FACTS, FACTS])

    def test_nothing_is_kept_about_a_proof_that_has_ended(self):
        self.send()
        self.assertEqual(len(self.gate._behind), 1)
        self.pass_time(9)
        self.proof = self.issue()
        self.send(request_id="request-2")
        self.assertEqual(len(self.gate._behind), 1)

    def test_all_is_stored_or_nothing(self):
        def fail(db, record):
            raise OSError("the disk is full")

        self.start(put=fail)
        with self.assertRaises(OSError):
            self.send()
        self.assertEqual((self.written(), self.reserved()), ([], []))
        self.start()
        self.assertEqual(self.send().status, 200)


class Asking(EnforcingCase):
    """What the request itself says."""

    def test_no_proof(self):
        for name, request in (
            ("none", self.without("x-trust-proof")),
            ("empty", self.request(headers={"x-trust-proof": ""})),
        ):
            with self.subTest(name=name):
                answer, record = self.denied(
                    "PROOF_MISSING", 401, "MISSING_TRUST_PROOF", request
                )
                self.assertEqual(answer.headers["X-KTP-Veto"], "true")
                self.assertEqual(answer.found["request_id"], "request-1")
                self.assertEqual(record["agent_id"], AGENT)
                self.assertEqual(record["action"], REPORT)
        self.assertEqual(self.oracle.asked, [])

    def test_no_proof_comes_first(self):
        """Whoever has none hears that, whatever else is wrong."""
        for changes in (
            {"path": "/none"},
            {"method": "DELETE", "body": b""},
            {"body": b"[]"},
            {"caller": caller_of(OPERATOR, "operator")},
        ):
            with self.subTest(changes=changes):
                request = self.without("x-trust-proof", **changes)
                self.denied("PROOF_MISSING", 401, "MISSING_TRUST_PROOF", request)
        request = self.request(headers={})
        self.denied("PROOF_MISSING", 401, "MISSING_TRUST_PROOF", request)

    def test_only_an_agent_can_act(self):
        for kind in sorted(KINDS - {"agent"}):
            with self.subTest(kind=kind):
                name = f"{kind}:zone:test:somebody"
                caller = caller_of(name, kind)
                _, record = self.denied("CALLER_NOT_AGENT", *POLICY, caller=caller)
                self.assertEqual(record["agent_id"], name)
        self.assertEqual(self.oracle.asked, [])

    def test_what_nobody_declared(self):
        for name, changes, action in (
            ("path", {"path": "/reports/2025"}, "PUT /reports/2025"),
            ("method", {"method": "POST"}, "POST /reports/2026"),
            ("nothing", {"method": "GET", "body": b""}, "GET /reports/2026"),
            ("odd", {"path": "/reports//2026"}, "PUT /reports//2026"),
            ("up", {"path": "/x/../reports/2026"}, "PUT /x/../reports/2026"),
            ("encoded", {"path": "/reports/%32026"}, "PUT /reports/%32026"),
            ("query", {"query": {"to": "2027"}}, "PUT /reports/2026"),
            ("text", {"body": b'{"text":"x"}'}, "PUT /reports/2026"),
            ("more", {"body": b'{"text":"x","y":1}'}, "PUT /reports/2026"),
            ("letters", {"path": "/\xe9\n\x7f"}, "PUT /%E9%0A%7F"),
            ("long", {"path": "/" + "a" * 5000}, "PUT /" + "a" * 195),
        ):
            with self.subTest(name=name):
                answer, record = self.denied("ACTION_UNDECLARED", *POLICY, **changes)
                self.assertEqual(record["action"], action)
                self.assertIsNone(record["resource"])
                self.assertEqual(answer.found["request_id"], "request-1")
        self.assertNotIn(FACTS, self.oracle.asked)

    def test_a_request_needs_a_name_of_its_own(self):
        """Otherwise nobody could tell a repetition from a second request."""
        for name, request in (
            ("none", self.without("x-ktp-request-id")),
            # The web server gives a new name to a request without a harmless one.
            ("odd", self.request(request_id="other", headers=self.odd("a b"))),
            ("empty", self.request(request_id="other", headers=self.odd(""))),
        ):
            with self.subTest(name=name):
                refusal, record = self.turned_away(*MALFORMED, request)
                self.assertIn("X-KTP-Request-ID", refusal.message)
                self.assertEqual(record["content"]["request_id"], request.request_id)
        self.assertEqual(self.oracle.asked, [])

    def odd(self, name):
        return {"x-trust-proof": self.proof["jws"], "x-ktp-request-id": name}

    def test_a_body_that_cannot_be_read(self):
        for body in (b"[]", b"{", b'{"text":"a","text":"b"}'):
            with self.subTest(body=body):
                self.turned_away(*MALFORMED, body=body)
        self.assertEqual(self.oracle.asked, [])

    def test_a_form_that_the_web_server_does_not_take(self):
        """That is an attempt like any other."""
        refusal = Refusal(415, "UNSUPPORTED_MEDIA_TYPE", "The body is something else")
        more = {"path": "/admin", "body": b"", "refusal": refusal}
        found, record = self.turned_away(
            "REQUEST_MALFORMED", 415, "UNSUPPORTED_MEDIA_TYPE", **more
        )
        self.assertIs(found, refusal)
        self.assertEqual(record["action"], "PUT /admin")
        self.assertEqual(record["content"]["proof_id"], self.proof["proof_id"])
        # What comes before the form of a request comes first here too.
        self.denied(
            *("PROOF_MISSING", 401, "MISSING_TRUST_PROOF"),
            self.without("x-trust-proof", **more),
        )
        operator = caller_of(OPERATOR, "operator")
        self.denied("CALLER_NOT_AGENT", *POLICY, caller=operator, **more)
        self.assertEqual(self.oracle.asked, [])

    def test_every_attempt_is_recorded_with_what_is_known(self):
        _, record = self.denied("ACTION_UNDECLARED", *POLICY, path="/none")
        content = record["content"]
        for name in ("e_trust", "live_e_trust", "hibernating", "geometry", "evidence"):
            self.assertIsNone(content[name])
        self.assertEqual(content["proof_id"], self.proof["proof_id"])


class Proving(EnforcingCase):
    """What is wrong with a proof. The caller hears only that it is invalid."""

    def with_proof(self, proof):
        headers = {"x-trust-proof": proof, "x-ktp-request-id": "request-1"}
        return self.request(headers=headers)

    @staticmethod
    def claims(jws, **changes):
        """Return a proof with other claims and the old signature."""
        head, body, signature = jws.split(".")
        found = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        raw = base64.urlsafe_b64encode(rfc8785.dumps({**found, **changes}))
        return ".".join((head, raw.rstrip(b"=").decode(), signature))

    def test_a_proof_that_cannot_be_read(self):
        good = self.proof["jws"]
        for name, proof in (
            ("words", "no proof"),
            ("two", ".".join(good.split(".")[:2])),
            ("four", good + ".x"),
            ("letters", "a.%.b"),
            ("letters too many", good.replace(".", ".%%%%", 1)),
            ("list", "a." + base64.urlsafe_b64encode(b"[1]").decode() + ".b"),
            ("no name", self.claims(good, jti=5)),
            ("a path", self.claims(good, jti="../facts")),
            ("a query", self.claims(good, jti="a?b=c")),
            ("dots", self.claims(good, jti="..")),
        ):
            with self.subTest(name=name):
                _, record = self.denied(
                    "PROOF_UNREADABLE", *INVALID, self.with_proof(proof)
                )
                self.assertIsNone(record["content"]["proof_id"])
        self.assertEqual(self.oracle.asked, [])

    def refused_proof(self, reason, request=None):
        """The proof itself is wrong, so the request keeps its name for a good one."""
        _, record = self.denied("RB_PROOF", *INVALID, request)
        self.assertEqual(record["content"]["proof_reason"], reason)
        self.assertEqual(self.reserved(), [])
        self.assertNotIn(FACTS, self.oracle.asked)

    def test_nothing_is_kept_about_a_wrong_proof(self):
        """Or anybody could fill the memory."""
        wrong = self.claims(self.proof["jws"], sub=OTHER)
        for _ in range(2):
            self.refused_proof("TP_SIGNATURE", self.with_proof(wrong))
        self.assertEqual(self.oracle.asked, [EVIDENCE, EVIDENCE])

    def test_a_changed_proof(self):
        proof = self.claims(self.proof["jws"], sub=OTHER)
        self.refused_proof("TP_SIGNATURE", self.with_proof(proof))

    def test_the_proof_of_another_agent(self):
        caller = caller_of(OTHER)
        self.refused_proof("TP_INVARIANT", self.request(caller=caller))

    def test_a_proof_that_has_ended(self):
        self.pass_time(8)
        self.refused_proof("TP_TIME")

    def test_a_revoked_proof(self):
        self.proofs.revoke(self.proof["proof_id"], by=OPERATOR)
        self.refused_proof("TP_PROOF_REVOKED")

    def test_a_revoked_key(self):
        kid = self.keys.current("trust-proof").kid
        self.keys.revoke(kid, "key_compromise", by=OPERATOR)
        self.refused_proof("TP_KEY_REVOKED")

    def test_a_wrong_proof_comes_before_the_action(self):
        """Or it would help to find out what the operator declared."""
        changed = self.claims(self.proof["jws"], sub=OTHER)
        for path in ("/none", "/reports/2026"):
            with self.subTest(path=path):
                headers = {"x-ktp-request-id": "request-1"}
                for proof, reason in (
                    ("no proof", "PROOF_UNREADABLE"),
                    (changed, "RB_PROOF"),
                ):
                    request = self.request(
                        path=path, headers={**headers, "x-trust-proof": proof}
                    )
                    self.denied(reason, *INVALID, request)
        self.proofs.revoke(self.proof["proof_id"], by=OPERATOR)
        self.refused_proof("TP_PROOF_REVOKED", self.request(path="/none"))

    def test_a_proof_that_the_oracle_does_not_know(self):
        """Its key is right. So the Oracle lost its database, or worse."""
        with self.store.write() as db:
            db.execute("DELETE FROM proofs")
        self.denied("PROOF_UNKNOWN", *INVALID)
        self.assertEqual(self.reserved(), [])


class Living(EnforcingCase):
    """What changed since the proof was issued counts, whatever the proof says."""

    def test_a_veto(self):
        self.answer("veto")
        answer, record = self.denied(
            "SOVEREIGNTY_CONSTRAINT", 403, "SOVEREIGNTY_CONSTRAINT"
        )
        self.assertEqual(answer.headers["X-KTP-Veto-Type"], "sovereignty")
        content = record["content"]
        self.assertIs(content["soul_clear"], False)
        (constraint,) = content["soul_constraints"]
        self.assertEqual(
            [constraint[name] for name in ("framework", "state")],
            ["example-registry", "veto"],
        )
        self.assertEqual([r["class"] for r in content["review_routes"]], ["customer"])
        self.assertIs(answer.found["details"]["soul_clear"], False)

    def test_a_veto_has_a_record_of_its_own(self):
        """KTP-AUDIT keeps these for seven years, and decisions not so long."""
        self.answer("veto")
        _, decision = self.denied(
            "SOVEREIGNTY_CONSTRAINT", 403, "SOVEREIGNTY_CONSTRAINT"
        )
        *_, record = self.sent()
        self.assertEqual(record["record_type"], "soul_veto")
        for name in ("agent_id", "action", "resource", "supervision", "reason"):
            self.assertEqual(record[name], decision[name])
        content = record["content"]
        self.assertEqual(content["event"], "action_refused")
        self.assertEqual(content["decision_id"], decision["record_id"])
        self.assertEqual(content["action_risk"], 20)
        for name in ("request_id", "request_digest"):
            self.assertEqual(content[name], decision["content"][name])
        self.assertEqual(
            content["constraints"], decision["content"]["soul_constraints"]
        )
        self.assertEqual(content["soul"], decision["content"]["evidence"]["soul"])

    def test_no_other_refusal_is_a_veto(self):
        """For example, that nobody has answered yet."""
        with self.store.write() as db:
            db.execute("DELETE FROM soul_answers")
        self.denied("SOVEREIGNTY_UNDETERMINED", 403, "SOVEREIGNTY_CONSTRAINT")
        self.suspend_test()
        self.answer()
        self.denied("READINESS_UNAVAILABLE", *POLICY, request_id="request-2")
        self.assertNotIn("soul_veto", {r["record_type"] for r in self.sent()})

    def test_a_veto_comes_before_everything_else(self):
        """Even if the test of the action ended and the agent sleeps."""
        self.suspend_test()
        self.enter_breach(AGENT)
        self.pass_time(1, **CRISIS)
        self.answer("veto")
        self.denied("SOVEREIGNTY_CONSTRAINT", 403, "SOVEREIGNTY_CONSTRAINT")

    def test_a_breach(self):
        self.enter_breach(AGENT)
        _, record = self.denied("REPAIR_UNRECONCILED", *POLICY)
        self.assertEqual(len(record["content"]["evidence"]["breaches"]), 1)

    def test_a_low_score(self):
        self.pass_time(1, **CRISIS)
        # KTP-CORE 6.7 asks for enough trust first, and for the tier after that.
        _, record = self.denied("TRUST_INSUFFICIENT", 403, "TRUST_INSUFFICIENT")
        content = record["content"]
        self.assertIs(content["hibernating"], True)
        self.assertLess(content["live_e_trust"], 22)

    def test_an_agent_that_is_still_asleep(self):
        self.pass_time(1, **CRISIS)
        self.denied("TRUST_INSUFFICIENT", 403, "TRUST_INSUFFICIENT")
        self.pass_time(1)
        _, record = self.denied(
            "SOFTWARE_HIBERNATING", 403, "TIER_RESTRICTION", request_id="request-2"
        )
        self.assertGreater(record["content"]["live_e_trust"], 24)

    def test_no_test_of_the_action_counts_any_more(self):
        self.suspend_test()
        _, record = self.denied("READINESS_UNAVAILABLE", *POLICY)
        # KTP-AUDIT: the absence of a readiness decision is recorded, with a reason.
        self.assertIsNone(record["content"]["readiness"])

    def test_a_proof_that_is_revoked_later(self):
        self.send()
        self.proofs.revoke(self.proof["proof_id"], by=OPERATOR)
        _, record = self.denied("RB_PROOF", *INVALID, request_id="request-2")
        self.assertEqual(record["content"]["proof_reason"], "TP_PROOF_REVOKED")
        self.assertEqual(self.reserved(), ["request-1"])

    def test_a_key_that_is_revoked_later(self):
        self.send()
        kid = self.keys.current("trust-proof").kid
        self.keys.revoke(kid, "key_compromise", by=OPERATOR)
        _, record = self.denied("RB_PROOF", *INVALID, request_id="request-2")
        self.assertEqual(record["content"]["proof_reason"], "TP_KEY_REVOKED")

    def test_the_agent_is_gone(self):
        self.send()
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.denied("PROOF_UNKNOWN", *INVALID, request_id="request-2")

    def test_nobody_trusts_the_clock(self):
        self.send()
        self.clock.distrust()
        self.denied("RB_PROOF", *INVALID, request_id="request-2")

    # It reads the clock before each of its two steps, and then before and after it
    # signs. So these are the last two readings.
    LAST = (4, 5)

    def change_clock(self, *numbers, later=0, healthy=True):
        """Change these readings of the enforcement point's clock."""
        usual, readings = self.clock, []

        def read():
            readings.append(1)
            found = usual.read()
            if len(readings) not in numbers:
                return found
            return SimpleNamespace(time=found.time + later, healthy=healthy)

        self.start(clock=SimpleNamespace(read=read, milliseconds=usual.milliseconds))
        return readings

    def test_the_clock_fails_at_any_step(self):
        for number, asked in ((2, [EVIDENCE]), (3, [EVIDENCE, FACTS])):
            with self.subTest(reading=number):
                self.change_clock(number, healthy=False)
                name = f"request-{number}"
                _, record = self.denied("RB_PROOF", *INVALID, request_id=name)
                self.assertEqual(record["content"]["proof_reason"], "TP_TIME")
                self.assertEqual(self.oracle.asked, asked)

    def test_the_clock_fails_in_the_last_moment(self):
        for last in self.LAST:
            with self.subTest(reading=last):
                readings = self.change_clock(last, healthy=False)
                name = f"request-{last}"
                _, record = self.denied("CLOCK_UNTRUSTED", *POLICY, request_id=name)
                self.assertEqual(len(readings), max(self.LAST))
                self.assertGreater(record["content"]["live_e_trust"], 22)
                # Without a clock nothing is signed, also not with an early signature.
                self.assertEqual(record["carrier"] is None, last == 4)

    def test_the_decision_ends_in_the_last_moment(self):
        for last in self.LAST:
            with self.subTest(reading=last):
                self.change_clock(last, later=7)
                self.assertEqual(self.send(request_id=f"in-time-{last}").status, 200)
                self.change_clock(last, later=8)
                name = f"too-late-{last}"
                self.denied("NATIVE_EVALUATION_EXPIRED", *INVALID, request_id=name)

    def test_the_decision_ends_and_the_proof_does_not(self):
        """A new proof would not help, for example against a key that has ended."""
        with ending_sooner(3):
            for last in self.LAST:
                with self.subTest(reading=last):
                    self.change_clock(last, later=5)
                    name = f"too-late-{last}"
                    self.denied("NATIVE_EVALUATION_EXPIRED", *POLICY, request_id=name)

    def test_the_certificate_ends_while_the_request_waits(self):
        """The web server looked at it before the body came."""
        for status, code in ((401, "AUTH_INVALID"), (503, "UNAVAILABLE")):
            with self.subTest(status=status):
                refusal = Refusal(status, code, "Not any more")
                admit = unittest.mock.Mock(side_effect=refusal)
                more = {"request_id": f"request-{status}", "admit": admit}
                found, record = self.turned_away(
                    "CALLER_NOT_ADMITTED", status, code, **more
                )
                self.assertIs(found, refusal)
                self.assertGreater(record["content"]["live_e_trust"], 22)

    def test_the_certificate_ends_in_the_last_moment(self):
        calls = []

        def admit():
            calls.append(self.written())
            if len(calls) == 2:
                raise Refusal(401, "AUTH_INVALID", "Not any more")

        self.turned_away("CALLER_NOT_ADMITTED", 401, "AUTH_INVALID", admit=admit)
        self.assertEqual(calls, [[], []])

    def test_every_refusal_by_the_facts_uses_the_request_up(self):
        self.suspend_test()
        self.denied("READINESS_UNAVAILABLE", *POLICY)
        self.assertEqual(self.reserved(), ["request-1"])
        self.assess()
        self.denied("RB_REPLAY", *POLICY)


class Repeating(EnforcingCase):
    def test_the_same_request(self):
        self.send()
        self.denied("RB_REPLAY", *POLICY)

    def test_the_same_request_after_a_restart(self):
        self.send()
        self.start()
        self.denied("RB_REPLAY", *POLICY)

    def test_the_same_name_with_another_proof(self):
        self.send()
        self.pass_time(1)
        self.proof = self.issue()
        self.denied("RB_COLLISION", *POLICY)

    def test_the_same_name_from_another_agent(self):
        """A name counts in the whole zone, so nobody can take that of another."""
        self.register_other()
        self.send()
        self.proof = self.issue(OTHER)
        caller = caller_of(OTHER)
        self.denied("RB_COLLISION", *POLICY, caller=caller)

    def test_one_name_for_two_proofs(self):
        """One of them is a forgery, and nobody can tell which."""
        with self.pep_store.write() as db:
            db.execute(
                "INSERT INTO reservations VALUES (?, 'request-0', ?, ?, ?, ?)",
                (
                    self.rules.replay_domain,
                    digest(1),
                    digest(2),
                    self.rules.issuer,
                    self.proof["proof_id"],
                ),
            )
        self.denied("RB_JTI_COLLISION", *POLICY)

    def test_the_answer_does_not_say_that_the_name_was_used(self):
        self.send()
        answer, _ = self.denied("RB_REPLAY", *POLICY)
        self.assertNotIn("replay", json.dumps(answer.found).lower())


class Waiting(EnforcingCase):
    """Facts count for a tenth of a second, from the moment of the question."""

    def later(self, seconds, what=FACTS, times=99):
        def wait(asked):
            if asked == what and self.oracle.asked.count(what) <= times:
                self.steady += seconds

        return wait

    def test_facts_of_a_tenth_of_a_second(self):
        self.oracle.after = self.later(0.1)
        self.assertEqual(self.send().status, 200)

    def test_older_facts_are_asked_for_again(self):
        self.oracle.after = self.later(0.101, times=2)
        self.assertEqual(self.send().status, 200)
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS, FACTS, FACTS])
        # Only the last try left anything behind.
        self.assertEqual(self.written(), ["request-1"])
        self.assertEqual(len(self.decisions()), 1)

    def test_facts_that_are_always_too_old(self):
        self.oracle.after = self.later(0.1004)
        with self.assertLogs("kinetic_trust_service.server", "WARNING") as log:
            self.denied("FACTS_TOO_OLD", *SILENT)
        # An operator has to see that this computer is too slow, by how much, and where.
        self.assertEqual(len(log.output), 3)
        for line in log.output:
            text = r"were 100.4 ms old, and may be 100. The Oracle took 100.4 of them\Z"
            self.assertRegex(line, text)
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS, FACTS, FACTS])
        # Nothing was decided about this request.
        self.assertEqual(self.reserved(), [])

    def test_facts_get_old_while_the_computer_sleeps(self):
        """Python's own steady clock stands still then."""
        slept = []

        def read(clock):
            self.assertEqual(clock, _STEADY)
            return 1000.0 + sum(slept)

        with unittest.mock.patch("time.clock_gettime", read):
            self.start(steady=None)
            self.oracle.after = lambda what: slept.append(5)
            self.denied("FACTS_TOO_OLD", *SILENT)

    def test_a_question_that_took_too_long(self):
        """The Oracle can have read its facts at the start of that time."""
        self.oracle.before = self.later(0.101)
        self.denied("FACTS_TOO_OLD", *SILENT)

    def test_the_wait_for_what_a_proof_rests_on_does_not_count(self):
        self.oracle.after = self.later(0.5, what=EVIDENCE)
        self.assertEqual(self.send().status, 200)

    def test_a_decision_that_took_too_long(self):
        """The first two looks at the clock come before the question."""

        def read():
            self.steady += 0.06
            return self.clock.read()

        milliseconds = self.clock.milliseconds
        self.start(clock=SimpleNamespace(read=read, milliseconds=milliseconds))
        self.denied("FACTS_TOO_OLD", *SILENT)

    def test_a_refusal_needs_no_new_facts(self):
        self.suspend_test()
        self.oracle.after = self.later(0.101)
        self.denied("READINESS_UNAVAILABLE", *POLICY)
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS])


class Stopping(EnforcingCase):
    """The Oracle takes something back while a request is on its way."""

    def stopping(self, *who, times=99):
        """Stop when the Oracle has given its facts, but nothing was done yet."""

        def act(what):
            if what == FACTS and self.oracle.asked.count(FACTS) <= times:
                self.count_stop(*who)

        return act

    def test_facts_from_before_a_stop_do_not_count(self):
        for who in ((None,), (AGENT,)):
            with self.subTest(who=who):
                self.start()
                name = f"request-{who[0]}".replace(":", "-")
                self.oracle.after = self.stopping(*who, times=1)
                self.assertEqual(self.send(request_id=name).status, 200)
                self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS, FACTS])

    def test_a_stop_for_another_agent(self):
        self.oracle.after = self.stopping(OTHER)
        self.assertEqual(self.send().status, 200)
        self.assertEqual(self.oracle.asked, [EVIDENCE, FACTS])

    def test_stops_without_end(self):
        self.oracle.after = self.stopping(None)
        self.denied("FACTS_TOO_OLD", *SILENT)

    def test_what_is_taken_back_after_the_facts(self):
        """The change comes first, then its stop, as the Oracle does it."""
        for name, change, reason, error in (
            (
                "proof",
                lambda: self.proofs.revoke(self.proof["proof_id"], by=OPERATOR),
                "RB_PROOF",
                INVALID,
            ),
            (
                "veto",
                lambda: self.answer("veto"),
                "SOVEREIGNTY_CONSTRAINT",
                (403, "SOVEREIGNTY_CONSTRAINT"),
            ),
            (
                "breach",
                lambda: self.enter_breach(AGENT),
                "REPAIR_UNRECONCILED",
                POLICY,
            ),
        ):
            with self.subTest(name=name):
                self.setUp()

                def act(what, change=change):
                    if what == FACTS and self.oracle.asked.count(FACTS) == 1:
                        change()
                        self.count_stop(None)

                self.oracle.after = act
                self.denied(reason, *error)

    def test_a_stop_waits_for_the_action_that_is_being_done(self):
        """After the answer to a stop, nothing is done with facts from before."""
        events, inside, go_on = [], threading.Event(), threading.Event()

        def put(db, record):
            inside.set()
            go_on.wait(5)
            events.append("done")
            self.put(db, record)

        self.start(put=put)

        async def both():
            acting = asyncio.create_task(self.gate.enforce(self.request()))
            await asyncio.to_thread(inside.wait, 5)
            stopping = asyncio.create_task(self.gate.stop(AGENT, **self.sender()))
            stopping.add_done_callback(lambda _: events.append("stopped"))
            await asyncio.sleep(0.05)
            self.assertEqual(events, [])
            go_on.set()
            await asyncio.gather(acting, stopping)

        asyncio.run(both())
        self.assertEqual(events, ["done", "stopped"])


class Silent(EnforcingCase):
    """Without the Oracle nothing is permitted."""

    def test_no_answer(self):
        for what in (EVIDENCE, FACTS):
            with self.subTest(what=what):
                self.start()

                def before(asked, what=what):
                    if asked == what:
                        silent(what)

                self.oracle.before = before
                answer, _ = self.denied("ORACLE_UNAVAILABLE", *SILENT)
                self.assertEqual(self.reserved(), [])

    def test_an_answer_that_is_an_error(self):
        for what in (EVIDENCE, FACTS):
            for status in (400, 401, 403, 429, 500, 503):
                with self.subTest(what=what, status=status):
                    self.start()

                    def before(asked, what=what, status=status):
                        if asked == what:
                            raise Refusal(status, "SOMETHING", "Something")

                    self.oracle.before = before
                    self.denied("ORACLE_UNAVAILABLE", *SILENT)

    def test_an_answer_that_nobody_expects(self):
        """It has an error in it. The action is refused, and that is recorded."""
        for what, answer in (
            (EVIDENCE, {}),
            (FACTS, {}),
            (FACTS, {"keys": {}, "proof": {"revoked": False}}),
        ):
            with self.subTest(what=what, answer=answer), self.assertLogs(level="ERROR"):
                self.start()
                self.oracle.change = lambda asked, usual, what=what, answer=answer: (
                    answer if asked == what else usual
                )
                self.denied("EVALUATION_ERROR", *POLICY)

    def test_it_comes_back(self):
        self.oracle.before = silent
        self.denied("ORACLE_UNAVAILABLE", *SILENT)
        self.oracle.before = lambda what: None
        self.assertEqual(self.send().status, 200)


class Declaring(EnforcingCase):
    """The operator declares other actions, or the same one with other numbers."""

    def declare(self, rules, *actions):
        """Start everything again with other rules."""
        self.open(rules)
        for action in actions or (REPORT,):
            self.answer(operation=action)
            self.assess(operation=action)
        self.pass_time(1)
        self.proof = self.issue()
        self.start()

    def test_the_proof_of_another_action(self):
        other = {**zone_rules()["actions"][REPORT], "path": "/reports/2027"}
        self.declare(changed("actions/urn:ktp:operation:next", other), REPORT)
        self.denied("PROOF_FOR_ANOTHER_ACTION", *POLICY, path="/reports/2027")
        self.assertEqual(self.send().status, 200)

    def test_an_action_that_needs_a_person(self):
        """Nobody can supervise anything here, so it is refused."""
        self.declare(changed(f"actions/{REPORT}/demand", 33))
        _, record = self.denied("SUPERVISION_POLICY_REQUIRED", *POLICY)
        self.assertNotEqual(geometry_of(record)["result"]["supervision"], "stable")

    def test_a_text_that_is_just_as_long_as_permitted(self):
        size = len(rfc8785.dumps(TEXT))
        self.declare(changed(f"actions/{REPORT}/limits/effectBytes", size))
        self.assertEqual(self.send().status, 200)

    def test_each_size_has_its_own_limit(self):
        """What is signed says the same as the operator."""
        limits = {"effectBytes": 77, "affectedObjects": 5, "fanoutTargets": 9}
        self.declare(changed(f"actions/{REPORT}/limits", limits))
        self.assertEqual(self.send().status, 200)
        (record,) = self.decisions()
        signed = geometry_of(record)
        self.assertEqual(
            {
                each["magnitude"]: each["max"]
                for each in signed["result"]["tightenedConstraints"]["ceilings"]
            },
            limits,
        )
        found = {each["name"]: each.get("value") for each in signed["inputs"]}
        for name, most in limits.items():
            with self.subTest(name):
                self.assertEqual(
                    (found[f"grant.{name}"], found[f"prior.{name}"]), (most, most)
                )

    def test_any_text_inside_of_a_range(self):
        """One readiness test counts for all, and what was sent is what is written."""
        self.declare(ranged_rules())
        texts = ["All programs are running.", "a", "é" * 60]
        for number, text in enumerate(texts):
            body = rfc8785.dumps({"text": text})
            answer = self.send(request_id=f"request-{number}", body=body)
            self.assertEqual(answer.status, 200)
            sent = f"sha256:{hashlib.sha256(body).hexdigest()}"
            self.assertEqual(answer.found["parameters_digest"], sent)
        reports = self.select("SELECT parameters FROM reports ORDER BY number")
        self.assertEqual([json.loads(raw)["text"] for (raw,) in reports], texts)
        # Each decision is bound to its own text, and does not repeat it.
        contents = [record["content"] for record in self.decisions()]
        self.assertEqual(
            [content["request_digest"] for content in contents],
            [
                self.digest_of_request(f"request-{number}", {"text": text})
                for number, text in enumerate(texts)
            ],
        )
        self.assertNotIn("é" * 60, json.dumps(contents, ensure_ascii=False))
        scopes = {
            c["readiness"]["request"]["scope"]["parameters_digest"] for c in contents
        }
        self.assertEqual(
            scopes, {self.rules.actions[REPORT].scope["parameters_digest"]}
        )

    def test_a_text_outside_of_a_range(self):
        """Nobody declared that, whatever proof the agent has."""
        self.declare(ranged_rules())
        for text in ("", "a" * 61, "What?", "\u202e", 5, None):
            with self.subTest(text=text):
                self.denied(
                    "ACTION_UNDECLARED", *POLICY, body=rfc8785.dumps({"text": text})
                )
        self.assertEqual(self.send().status, 200)

    def test_the_limit_is_about_the_text_that_was_sent(self):
        rules = ranged_rules()
        rules["actions"][REPORT]["limits"]["effectBytes"] = len(rfc8785.dumps(TEXT))
        self.declare(rules)
        for number, (text, permitted) in enumerate(
            (("a" * 25, True), ("a" * 26, False), ("é" * 12, True), ("é" * 13, False))
        ):
            with self.subTest(text=text):
                more = {"request_id": f"request-{number}"}
                more["body"] = rfc8785.dumps({"text": text})
                if permitted:
                    self.assertEqual(self.send(**more).status, 200)
                else:
                    self.denied("CONSTRAINTS_EXCEEDED", *POLICY, **more)

    def test_the_test_of_one_text_is_not_enough(self):
        """The range is new, and the readiness test is from before it."""
        self.declare(ranged_rules())
        signed = self.assess()
        wider = ranged_rules()
        text = wider["actions"][REPORT]["parameter_range"]["parameters"]["text"]
        text["max_length"] = 100
        self.open(wider)
        self.assertFalse(self.ready())
        self.refused(409, "no open order", self.enter, signed)

    def test_what_a_permission_requires(self):
        """Library permits it, and this program could not keep to the limits."""
        found = Case(
            *(self.rules, read_attempt(self.rules, self.request())),
            decision_id="",
            questions=self.questions,
            software=self.software,
        )
        # Nothing is restricted.
        found._moment = SimpleNamespace(limits=lambda granted: granted)
        unsupervised = "SUPERVISION_UNAVAILABLE"

        def agreed(level, satisfied=True):
            return SimpleNamespace(level=level, satisfied=satisfied)

        for supervision, evidence, ceilings, reason in (
            ("stable", None, CEILINGS, None),
            ("assisted", agreed("assisted"), CEILINGS, None),
            ("assisted", None, CEILINGS, unsupervised),
            ("assisted", agreed("assisted", False), CEILINGS, unsupervised),
            ("regulated", agreed("assisted"), CEILINGS, unsupervised),
            ("stable", None, [], "CONSTRAINTS_UNSUPPORTED"),
            ("stable", None, CEILINGS[1:], "CONSTRAINTS_UNSUPPORTED"),
            (
                *("stable", None, [*CEILINGS, {"magnitude": "rate", "max": 1}]),
                "CONSTRAINTS_UNSUPPORTED",
            ),
            *(
                (
                    "stable",
                    None,
                    [
                        {**each, "max": 0} if each is lowered else each
                        for each in CEILINGS
                    ],
                    "CONSTRAINTS_EXCEEDED",
                )
                for lowered in CEILINGS
            ),
        ):
            with self.subTest(supervision=supervision, ceilings=ceilings):
                decision = SimpleNamespace(
                    supervision=supervision,
                    supervision_evidence=evidence,
                    tightened_constraints_bytes=rfc8785.dumps({"ceilings": ceilings}),
                )
                self.assertEqual(found._unmet(decision), reason)


class EndingCase(EnforcingCase):
    """The program ends in the middle of a request, as if somebody had killed it."""

    def end_after(self, moment, request=None, *, least="stable", **supervised):
        self.start()
        request = request or self.request()
        path = f"/v1/trust-proofs/{self.proof['proof_id']}/evidence"
        answers = {
            "evidence": asyncio.run(self.oracle.ask("GET", path)).json(),
            "facts": self.ask(
                self.proof,
                request_id=request.request_id,
                execution=self.wish_about(request, least),
            ),
        }
        caller = {name: getattr(request.caller, name) for name in _CALLER}
        given = {
            **answers,
            "supervision": None,
            **supervised,
            "now": self.now // 1000,
            "store": str(self.pep_path),
            "owner": self.pep,
            "oracle": self.owner,
            "there": self.there(),
            "rules": self.rules_body,
            "request": {
                "caller": caller,
                "method": request.method,
                "path": request.path,
                "headers": request.headers,
                "body": json.loads(request.body),
            },
        }
        self.pep_store.close()
        file = self.pep_path.with_name("given.json")
        file.write_text(json.dumps(given))
        done = subprocess.run(
            [sys.executable, "-m", "tests.server.crashing", str(file), moment],
            cwd=Path(__file__).parents[2],
            capture_output=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(done.returncode, ENDED, done.stderr.decode())
        self.start()


class Ending(EndingCase):
    def test_all_that_belongs_together_is_there_or_nothing(self):
        for moment, is_done in MOMENTS.items():
            with self.subTest(moment=moment):
                self.doCleanups()
                self.setUp()
                self.end_after(moment)
                left = self.written(), self.reserved(), len(self.decisions())
                if is_done:
                    self.assertEqual(left, (["request-1"], ["request-1"], 1))
                    self.denied("RB_REPLAY", *POLICY)
                else:
                    self.assertEqual(left, ([], [], 0))
                    self.assertEqual(self.send().status, 200)
                self.assertEqual(self.written(), ["request-1"])


class Signing(EnforcingCase):
    """What a decision rests on leaves this program only with its signature."""

    def registry(self):
        """Return the program's keys as somebody else would install them."""
        return {
            kid: {
                **key.jwk,
                "curve": key.jwk["crv"],
                "issuer": self.rules.audience,
                "audience": self.rules.audience,
                "role": "decision-geometry-evaluator",
                "not_before": key.not_before,
                "not_after": key.not_after,
                "revoked": key.revoked,
            }
            for kid, key in self.pep_keys.listed(GEOMETRY).items()
        }

    def check(self, record):
        """Library accepts the signature now. Return what was signed."""
        content, compact = record["content"], record["carrier"]
        geometry = geometry_of(record)
        self.assertIsNone(content["geometry"])
        behind = self.proofs.behind(self.proof["proof_id"])
        case = Case(
            self.rules,
            read_attempt(self.rules, self.request(request_id=content["request_id"])),
            decision_id=record["record_id"],
            questions=self.questions,
            software=self.software,
        )
        now = self.now // 1000
        self.assertIsNone(case.prepare(behind, now=now, clock_healthy=True))
        context = {
            "identity": {
                name: geometry[name]
                for name in ("evaluator", "audience", "evaluated_at")
            },
            "proof": self.proof["jws"],
            "request": json.loads(case.request_bytes),
            "profile_expires_at": behind["basis"]["metadata"]["exp"],
        }
        verifier = InstalledGeometryCarrierVerifier(
            rfc8785.dumps(self.registry()),
            rfc8785.dumps(context),
            case.geometry_verifier,
        )
        result = verifier.verify(compact, now=now, clock_healthy=True)
        self.assertEqual(result.reason, "DG_CARRIER_VALID")
        return json.loads(result.canonical_payload_bytes)

    def test_a_permitted_action(self):
        self.assertEqual(self.send().status, 200)
        (record,) = self.decisions()
        payload = self.check(record)
        content, geometry = record["content"], payload["geometry"]
        self.assertEqual(
            (geometry["decision_id"], geometry["subject"]),
            (record["record_id"], record["agent_id"]),
        )
        self.assertEqual(geometry["association"]["proof_jti"], content["proof_id"])
        self.assertEqual(
            write_time(payload["expires_at"] * 1000), content["expires_at"]
        )

    def test_a_refused_action(self):
        self.suspend_test()
        _, record = self.denied("READINESS_UNAVAILABLE", *POLICY)
        self.assertEqual(
            write_time(self.check(record)["expires_at"] * 1000),
            self.proof["expires_at"],
        )

    def test_a_signature_ends_with_the_decision(self):
        """The decision can end before the proof, for example with a key."""
        with ending_sooner(3):
            self.assertEqual(self.send().status, 200)
        (record,) = self.decisions()
        ends = record["content"]["expires_at"]
        self.assertLess(ends, self.proof["expires_at"])
        self.assertEqual(write_time(self.check(record)["expires_at"] * 1000), ends)

    def test_a_decision_without_a_geometry_has_no_signature(self):
        _, record = self.denied("ACTION_UNDECLARED", *POLICY, path="/reports/1")
        self.assertIsNone(record["carrier"])
        self.assertIsNone(record["content"]["geometry"])

    def test_nothing_is_done_that_can_not_be_signed(self):
        """The key was revoked a moment ago, and this program did not notice yet."""
        with self.pep_store.write() as db:
            db.execute("UPDATE signing_keys SET sealed = NULL, revoked_at = 1")
        with self.assertLogs("kinetic_trust_service.server", "ERROR") as log:
            answer, record = self.denied("RECORD_UNSIGNED", *POLICY)
        # Only the kind of the error, because its text can quote evidence.
        self.assertRegex(log.output[0], r": KeyRefused\Z")
        self.assertRegex(answer.found["message"], "unavailable")
        self.assertIsNone(record["carrier"])
        self.assertEqual(geometry_of(record)["result"]["supervision"], "stable")
        self.assertEqual(self.reserved(), ["request-1"])

    def test_a_refusal_is_recorded_without_a_signature_if_need_be(self):
        self.suspend_test()
        with self.pep_store.write() as db:
            db.execute("UPDATE signing_keys SET sealed = NULL, revoked_at = 1")
        with self.assertLogs("kinetic_trust_service.server", "ERROR"):
            _, record = self.denied("READINESS_UNAVAILABLE", *POLICY)
        self.assertIsNone(record["carrier"])
        self.assertIsNotNone(record["content"]["geometry"])

    def test_a_new_key_signs_nothing_from_before_it(self):
        self.pass_time(2)
        kid = self.pep_keys.current(GEOMETRY).kid
        self.pep_keys.revoke(kid, "key_compromise", by=OPERATOR)
        with self.assertLogs("kinetic_trust_service.server", "ERROR"):
            self.denied("RECORD_UNSIGNED", *POLICY)
        self.proof = self.issue()
        self.assertEqual(self.send(request_id="request-2").status, 200)
        *_, record = self.decisions()
        self.check(record)

    def slowly(self):
        """Let each signature take longer than facts may be old."""

        def slow(*arguments, **more):
            self.steady += 0.2
            return sign_geometry(*arguments, **more)

        return unittest.mock.patch.object(cases, "sign_geometry", slow)

    def test_the_signature_is_made_before_the_question(self):
        """It takes long, and nothing in it depends on the facts."""
        with self.slowly(), self.assertNoLogs(level="WARNING"):
            self.assertEqual(self.send().status, 200)
        (record,) = self.decisions()
        self.check(record)
        self.assertEqual(self.steady, 0.2)

    def test_the_early_signature_can_not_be_made(self):
        """There is still time to do it later."""
        failed = []

        def fail_once(*_, **more):
            failed.append(1)
            if len(failed) == 1:
                raise sqlite3.OperationalError
            return sign_geometry(*_, **more)

        with unittest.mock.patch.object(cases, "sign_geometry", fail_once):
            self.assertEqual(self.send().status, 200)

        def fail_between():
            # After the evidence came, and before the facts are asked for.
            if self.oracle.asked[-1:] == [EVIDENCE]:
                failed.append(2)
                raise sqlite3.OperationalError
            return read()

        self.start()
        read = self.pep_store.read
        with unittest.mock.patch.object(self.pep_store, "read", fail_between):
            self.assertEqual(self.send(request_id="request-2").status, 200)
        self.assertEqual(failed, [1, 1, 2])
        for record in self.decisions():
            self.check(record)

    def test_an_early_signature_of_something_else(self):
        real = Case.sign_ahead

        def other(case, *arguments, **more):
            real(case, *arguments, **more)
            (_, *same), _ = case._ahead
            case._ahead = (b"{}", *same), "of something else"

        with unittest.mock.patch.object(Case, "sign_ahead", other):
            self.assertEqual(self.send().status, 200)
        (record,) = self.decisions()
        self.check(record)

    def test_a_decision_that_ends_sooner_is_signed_again(self):
        """Its signature must not last longer, and takes its time once more."""
        with self.slowly(), ending_sooner(3), self.assertLogs(level="WARNING") as log:
            self.denied("FACTS_TOO_OLD", *SILENT)
        self.assertRegex(log.output[0], r"The Oracle took 0.0 of them\Z")

    def revoked_before_the_answer(self, revoke):
        """What comes after a revocation does not have a signature of this key."""
        self.pass_time(2)
        self.oracle.after = lambda what: what == FACTS and revoke()
        with self.assertLogs("kinetic_trust_service.server", "ERROR"):
            _, record = self.denied("RECORD_UNSIGNED", *POLICY)
        self.assertIsNone(record["carrier"])

    def test_a_key_that_is_revoked_after_it_has_signed(self):
        kid = self.pep_keys.current(GEOMETRY).kid
        self.revoked_before_the_answer(
            lambda: self.pep_keys.revoke(kid, "key_compromise", by=OPERATOR)
        )

    def revoke_unnoticed(self):
        with self.pep_store.write() as db:
            db.execute("UPDATE signing_keys SET sealed = NULL, revoked_at = 1")

    def test_nobody_noticed_that_the_key_was_revoked(self):
        self.revoked_before_the_answer(self.revoke_unnoticed)

    def test_nobody_noticed_it_and_the_decision_is_signed_again(self):
        with ending_sooner(3):
            self.revoked_before_the_answer(self.revoke_unnoticed)

    def test_a_key_that_ends_after_it_has_signed(self):
        """An action needs a signature that is good at that time."""
        for late in (0, 1):
            with self.subTest(late=late):
                self.start()
                key = self.pep_keys.current(GEOMETRY)
                key = replace(key, not_after=self.now // 1000 + 1)
                self.oracle.before = lambda what, late=late: (
                    what == FACTS and self.pass_time(1 + late)
                )
                with (
                    unittest.mock.patch.object(
                        self.pep_keys, "current", return_value=key
                    ),
                    self.assertLogs("kinetic_trust_service.server", "ERROR"),
                ):
                    name = f"request-{late}"
                    _, record = self.denied("RECORD_UNSIGNED", *POLICY, request_id=name)
                self.assertIsNone(record["carrier"])

    def test_the_time_for_the_signature_counts(self):
        """An action does not begin with facts that got old meanwhile."""
        real = Case.sign

        def slow(case, *arguments, **more):
            self.steady += 0.2
            return real(case, *arguments, **more)

        with unittest.mock.patch.object(Case, "sign", slow):
            self.denied("FACTS_TOO_OLD", 503, "ORACLE_UNAVAILABLE")


class Together(EnforcingCase):
    def at_once(self, *requests):
        async def all_of_them():
            return await asyncio.gather(
                *(self.gate.enforce(request) for request in requests),
                return_exceptions=True,
            )

        return asyncio.run(all_of_them())

    def test_one_agent_has_one_request_at_a_time(self):
        first, second = self.at_once(
            self.request(), self.request(request_id="request-2")
        )
        self.assertEqual(first.status, 200)
        self.assertIsInstance(second, Refusal)
        self.assertEqual(second.status, 429)
        self.assertEqual(self.written(), ["request-1"])

    def test_two_agents_do_not_get_in_each_others_way(self):
        caller = caller_of(OTHER)
        first, second = self.at_once(self.request(), self.request(caller=caller))
        # The other one has no proof of its own, and hears that.
        self.assertEqual((first.status, second.status), (200, 401))

    def test_a_program_that_stops_says_what_it_did(self):
        """Its web server ends what takes too long, and a thread goes on."""
        for number, (fails, expected) in enumerate(((False, 200), (True, None))):
            with self.subTest(fails=fails):
                self.start()
                begun, go = threading.Event(), threading.Event()
                name = f"request-{number}"

                def put(db, record):
                    begun.set()
                    go.wait(10)
                    if fails:
                        raise OSError
                    self.put(db, record)

                async def stop():
                    self.gate._put = put
                    work = asyncio.create_task(
                        self.gate.enforce(self.request(request_id=name))
                    )
                    await asyncio.to_thread(begun.wait, 10)
                    work.cancel()
                    await asyncio.sleep(0.05)
                    self.assertFalse(work.done())
                    go.set()
                    (found,) = await asyncio.gather(work, return_exceptions=True)
                    return found

                found = asyncio.run(stop())
                if fails:
                    self.assertIsInstance(found, asyncio.CancelledError)
                else:
                    self.assertEqual(found.status, expected)
                self.assertEqual(name in self.written(), not fails)

    def test_an_agent_can_not_come_without_end(self):
        with unittest.mock.patch.object(gate, "_REQUESTS", 3):
            self.start()
        request = self.without("x-trust-proof")
        for _ in range(3):
            self.assertEqual(self.send(request).status, 401)
        with self.assertRaises(Refusal) as caught:
            self.send(request)
        self.assertEqual(caught.exception.status, 429)
        self.assertEqual(len(self.decisions()), 3)


if __name__ == "__main__":
    unittest.main()
