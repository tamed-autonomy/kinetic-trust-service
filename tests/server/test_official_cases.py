"""The official KTP v3.0.0 cases that the running server can meet.

Real programs answer over real connections. docs/official-cases.md names every case
of the six suites, and says why the others are not run.
"""

import asyncio
import base64
import json
import math
import re
import time
import unittest
from contextlib import contextmanager
from unittest.mock import patch

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256

from kinetic_trust_service.server.common.forms import DeclarationRefused
from kinetic_trust_service.server.common.keys import _ORDER
from kinetic_trust_service.server.common.rules import read_rules
from kinetic_trust_service.server.common.sources import digest_of
from kinetic_trust_service.server.enforcement.case import Case
from kinetic_trust_service.v3.clock import ClockReading

from . import oracle
from .enforcing import EnforcingCase, geometry_of
from .frames import Frames, connect
from .official import SUITES, cases_of, official
from .oracle import CALM, OTHER
from .test_enforcement_program import ActingCase, WatchedCase
from .test_oracle import AGENTS, BREACHES, SOUL
from .test_oracle_issuing import PROOFS
from .test_rules import body as declaration
from .vouching import ENTRIES, EXPOSURE, JUDGE, attested
from .zone import AGENT, REPORT, ZONE, zone_rules

TRANSPORT, REQUEST, OUTAGE, CAPACITY, LEVELS, *_, OBSERVED = SUITES
LISTING = "urn:ktp:operation:write-listing"
LARGE = "urn:ktp:operation:write-much"
# What the official request asks for. The zone of these tests declares exactly that.
OFFICIAL = SUITES[REQUEST].found["context"]["actual_request"]["parameters"]
ORDERED = {"label": "\u00e9", "order": ["a", "b"]}
REPORTS, LISTINGS, MUCH = "/reports/2026", "/reports/2027", "/reports/2028"
# What each sensor says when nothing at all is wrong, and what the agent of these tests
# is trusted with then. It is the same number every time.
QUIET = {
    "actions": 0,
    "stability": 1,
    "anomaly": 0,
    "drift": 0,
    "controller": "reachable",
    "store": 0,
}
WHOLE_TRUST = 36.533090129384
# An action that is not for an Observer.
APPEND = {"class": "Write (append)"}
# What each sensor says when everything is as wrong as can be.
ALARM = {
    "actions": 10,
    "stability": 0,
    "anomaly": 100,
    "drift": 1,
    "controller": "unreachable",
    "store": 100,
}
INVALID = 401, "INVALID_TRUST_PROOF"
POLICY = 403, "POLICY_VIOLATION"
SOVEREIGNTY = 403, "SOVEREIGNTY_CONSTRAINT"
TRUST = 403, "TRUST_INSUFFICIENT"
TIER = 403, "TIER_RESTRICTION"


def official_rules():
    """Return rules with the action of the official request, and two more."""
    rules = zone_rules()
    report = rules["actions"][REPORT]
    report["parameters"] = OFFICIAL
    rules["actions"][LISTING] = {**report, "path": LISTINGS, "parameters": ORDERED}
    capacity = SUITES[CAPACITY].cases["C01-over-capacity-valid-profile"]["given"]
    rules["actions"][LARGE] = {**report, "path": MUCH, "demand": capacity["A"]}
    return rules


def encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decoded(segment):
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def claims_in(jws):
    return json.loads(decoded(jws.split(".")[1]))


def sign_again(proof, keys, change=None):
    """Return a proof again, signed by the Oracle's own key.

    ``change`` gets the claims, and may return bytes that take their place. The
    signature has a random number in it, so the same claims make another proof.
    """
    head, body, _ = proof["jws"].split(".")
    claims = json.loads(decoded(body))
    raw = (change and change(claims)) or rfc8785.dumps(claims)
    signed = f"{head}.{encoded(raw)}"
    _, private = keys._usable("trust-proof")
    r, s = decode_dss_signature(private.sign(signed.encode(), ECDSA(SHA256())))
    signature = r.to_bytes(32, "big") + min(s, _ORDER - s).to_bytes(32, "big")
    return {**proof, "jws": f"{signed}.{encoded(signature)}"}


class OfficialCase(ActingCase):
    """A zone that declares the action of the official request."""

    def setUp(self):
        super().setUp()
        self.body = self.zone.declare(version=2, rules=official_rules())
        self.count = 0
        self.decided = []

    async def begin(self, *actions):
        await super().begin()
        for operation in actions:
            await self.answer(operation)
            await self.assess(operation)
        gate = self.enforcer.gate
        put = gate._put

        def keep(db, record):
            if record["record_type"] == "authorization_decision":
                record = self.change(record)
                self.decided.append(record)
            put(db, record)

        gate._put = keep

    def change(self, record):
        """Return a decision as the Flight Recorder shall get it."""
        return record

    @property
    def last(self):
        """The newest decision that the enforcement point recorded."""
        return self.decided[-1]

    def cases(self):
        return cases_of(self)

    def sign(self, proof, change=None):
        return sign_again(proof, self.oracle.program.keys, change)

    @contextmanager
    def at_time(self, seconds, *, healthy=True):
        """Let the enforcement point read this time."""
        clock = self.enforcer.program.clock
        reading = ClockReading(seconds, healthy)
        with patch.object(clock, "read", return_value=reading):
            yield

    async def send(self, proof, name=None, *, who=None, headers=None, **more):
        """Send the official request, or what ``more`` makes of it."""
        self.count += 1
        given = {
            "X-KTP-Request-ID": name or f"request-{self.count}",
            "X-Trust-Proof": proof["jws"],
            **(headers or {}),
        }
        if "content" in more:
            given.setdefault("Content-Type", "application/json")
        else:
            more.setdefault("json", OFFICIAL)
        method, path = more.pop("method", "PUT"), more.pop("path", REPORTS)
        return await self.client("agent", who).request(
            method, self.pep_url + path, headers=given, **more
        )

    async def done(self, *arguments, **more):
        written = self.written()
        reply = await self.send(*arguments, **more)
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(self.written(), written + 1)

    async def refused(self, expected, *arguments, **more):
        """Nothing is written, and the answer has this status and code."""
        written = self.written()
        reply = await self.send(*arguments, **more)
        error = reply.json()["error"]
        code = error if type(error) is str else error["code"]
        self.assertEqual((reply.status_code, code), expected, reply.text)
        self.assertEqual(self.written(), written)

    async def refused_proof(self, reason, *arguments, **more):
        await self.refused(INVALID, *arguments, **more)
        self.assertEqual(self.last["content"]["proof_reason"], reason)


class Transport(OfficialCase):
    """Only the native forms count, and none of them is a permission by itself."""

    @official(TRANSPORT, "base-proof-exact-bytes", "api-v1-with-native-selection")
    async def test_a_proof_counts_with_its_exact_bytes(self):
        await self.begin()
        proof = await self.issue()
        await self.done(proof)
        raw = proof["jws"].encode()
        content = self.last["content"]
        self.assertEqual(content["proof_digest"], digest_of(raw, "sha256"))
        # The same good proof permits nothing else, and nothing against a veto.
        await self.refused(POLICY, proof, json={})
        await self.do("POST", SOUL, self.soul("veto"), status=201)
        await self.refused(SOVEREIGNTY, proof)

    @official(TRANSPORT, "base-boundary-carrier")
    async def test_a_signed_decision_is_accepted(self):
        await self.begin()
        await self.done(await self.issue())
        head = json.loads(decoded(self.last["carrier"].split(".")[0]))
        self.assertEqual(head["typ"], "ktp-decision-geometry-v1")
        found = await self.verify()
        self.assertEqual((found["signatures_valid"], found["problem"]), (True, None))

    async def verify(self):
        """Return what the Flight Recorder says about the only decision."""
        (record,) = await self.recorded(1)
        port = self.body["programs"]["recorder"]["port"]
        ends = dict.fromkeys(("start_record_id", "end_record_id"), record["record_id"])
        reply = await self.client("auditor").post(
            f"https://localhost:{port}/v1/flight-recorder/verify", json=ends
        )
        return reply.json()

    @official(TRANSPORT, "unsigned-boundary-geometry")
    async def test_a_permission_that_comes_without_its_signature(self):
        """The Flight Recorder keeps it as what it is, and calls it wrong."""

        def bare(record):
            content = {**record["content"], "geometry": geometry_of(record)}
            return {**record, "carrier": None, "content": content}

        self.change = bare
        await self.begin()
        await self.done(await self.issue())
        found = await self.verify()
        self.assertIs(found["signatures_valid"], False)
        self.assertRegex(found["problem"], "signature of record .* is missing")

    @official(REQUEST, "unavailable-carrier")
    async def test_nothing_is_done_without_a_signature(self):
        await self.begin()
        proof = await self.issue()
        with patch.object(Case, "sign", return_value=None):
            await self.refused(POLICY, proof)
        self.assertEqual(self.last["reason"], "RECORD_UNSIGNED")

    @official(TRANSPORT, "retired-factor-object", "conflicting-artifact-version")
    async def test_claims_of_an_older_contract(self):
        """The Oracle's own key signed them, so only their form is wrong."""
        await self.begin()
        for case in self.cases():
            given = case["given"]

            def change(claims, given=given):
                if "legacy_payload" in given:
                    claims["ktp"]["context"] = given["legacy_payload"]
                else:
                    now = given["selected_artifact_contract"]
                    self.assertEqual(claims["ktp"]["version"], now)
                    claims["ktp"]["version"] = given["candidate_artifact_contract"]

            with self.subTest(case=case["id"]):
                proof = self.sign(await self.issue(), change)
                await self.refused_proof("TP_SCHEMA", proof)

    @official(
        TRANSPORT,
        "enum-only-authorization",
        "denied-enum-is-not-geometry",
        "renamed-protobuf-not-migration",
    )
    async def test_an_answer_that_only_says_allowed(self):
        """Even from the Oracle, a word in place of the evidence permits nothing."""
        await self.begin()
        for case in self.cases():
            answer = case["given"].get("response", case["given"])
            proof = await self.issue()
            with (
                self.subTest(case=case["id"]),
                patch.object(self.oracle.facts, "about", return_value=answer),
            ):
                await self.refused(POLICY, proof)
                self.assertEqual(self.last["reason"], "EVALUATION_ERROR")

    @official(
        TRANSPORT,
        "flat-proof-disagrees-with-jws",
        "flat-proof-even-with-matching-summary",
    )
    async def test_an_envelope_around_a_proof(self):
        await self.begin()
        proof = await self.issue()
        for case, reason in zip(self.cases(), ("RB_PROOF", "PROOF_UNREADABLE")):
            fields = case["given"]["flat_fields"]
            if type(fields) is not dict:
                fields = claims_in(proof["jws"])
            envelope = json.dumps({**fields, "proof": proof["jws"]})
            with self.subTest(case=case["id"]):
                await self.refused(INVALID, {"jws": envelope})
                self.assertEqual(self.last["reason"], reason)

    @official(
        TRANSPORT,
        "reserialized-proof-is-not-signed-bytes",
        "failed-native-cannot-activate-legacy",
    )
    @official(REQUEST, "invalid-proof")
    async def test_a_proof_with_another_text_or_signature(self):
        await self.begin()
        proof = await self.issue()
        head, _, signature = proof["jws"].split(".")
        again = encoded(json.dumps(claims_in(proof["jws"]), indent=2).encode())
        # There is no older form of a request that it could fall back to.
        legacy = {"X-KTP-Version": "v2.1.0", "X-KTP-E-Trust": "77"}
        for reason, wrong in (
            ("TP_FORMAT", f"{head}.{again}.{signature}"),
            ("TP_SIGNATURE", f"{proof['jws'][:-8]}AAAAAAAA"),
        ):
            with self.subTest(reason=reason):
                await self.refused_proof(reason, {"jws": wrong}, headers=legacy)
        await self.done(proof)

    @official(TRANSPORT, "api-route-does-not-select-semantics")
    async def test_a_known_path_selects_nothing(self):
        await self.begin()
        (case,) = self.cases()
        given = case["given"]["selection"]
        headers = {"Content-Type": given["content_type"]}
        more = {"method": "POST", "path": given["path"], "headers": headers}
        await self.refused(POLICY, await self.issue(), **more)
        self.assertEqual(self.last["reason"], "ACTION_UNDECLARED")

    @official(TRANSPORT, "missing-authenticated-api-mapping")
    async def test_a_request_that_describes_itself(self):
        """Who asks for what comes from the connection, never from such a text."""
        await self.begin()
        (case,) = self.cases()
        valid = SUITES[REQUEST].cases[case["given"]["artifact"]["id"]]["steps"][0]
        text = valid["request_json"].encode()
        await self.refused(POLICY, await self.issue(), content=text)
        self.assertEqual(self.last["reason"], "ACTION_UNDECLARED")

    @official(
        TRANSPORT, "unsupported-protobuf-request", "unsupported-protobuf-response-only"
    )
    async def test_another_media_type(self):
        await self.begin()
        proof = await self.issue()
        codes = {415: "UNSUPPORTED_MEDIA_TYPE", 406: "NOT_ACCEPTABLE"}
        for case in self.cases():
            given, status = case["given"], case["expect"]["httpStatus"]
            if "accept" in given:
                headers = {"Accept": ", ".join(given["accept"])}
            else:
                headers = {"Content-Type": given["request_media_type"]}
            with self.subTest(case=case["id"]):
                await self.refused((status, codes[status]), proof, headers=headers)

    @official(TRANSPORT, "legacy-websocket-subprotocol")
    async def test_a_web_socket_is_not_opened(self):
        await self.begin()
        (case,) = self.cases()
        protocol = case["given"]["selection"]["subprotocol"].encode()
        agent = self.zone.issue("agent", "agent-2")
        port = self.body["programs"]["pep"]["port"]
        # The older way, over a connection that the server has accepted.
        reader, writer = await connect(port, agent)
        self.assertEqual(
            writer.get_extra_info("ssl_object").selected_alpn_protocol(), "h2"
        )
        writer.write(
            b"GET /reports/2026 HTTP/1.1\r\nHost: localhost\r\n"
            b"Connection: Upgrade\r\nUpgrade: websocket\r\n"
            b"Sec-WebSocket-Version: 13\r\n"
            b"Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
            b"Sec-WebSocket-Protocol: " + protocol + b"\r\n\r\n"
        )
        answer = await asyncio.wait_for(reader.read(), 30)
        writer.close()
        self.assertNotIn(b"HTTP/1.1", answer)
        self.assertNotIn(protocol, answer)
        # The way of HTTP/2, which begins as any other request.
        frames = await Frames.open(port, agent)
        self.addCleanup(frames.writer.close)
        more = (
            (":protocol", "websocket"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-protocol", protocol.decode()),
        )
        await frames.ask(1, "CONNECT", REPORTS, *more, end=False)
        for _ in range(100):
            await frames.receive(0.1)
            if frames.closed or frames.reset(1) or frames.status(1):
                break
        self.assertEqual(frames.status(1), "401")


class Requesting(OfficialCase):
    """The agent's certificate, the method, the path and the body are the request."""

    @official(REQUEST, "valid", "reordered-parameters", "whitespace")
    async def test_other_spellings_of_the_same_request(self):
        await self.begin()
        proof = await self.issue()
        for case in self.cases():
            request = json.loads(case["steps"][0]["request_json"])
            spelled = {
                "valid": json.dumps(OFFICIAL),
                "reordered-parameters": json.dumps(dict(sorted(OFFICIAL.items()))),
                "whitespace": f"\n{json.dumps(OFFICIAL, indent=3)}\t ",
            }[case["id"]]
            with self.subTest(case=case["id"]):
                self.assertEqual(json.loads(spelled), request["parameters"])
                await self.done(proof, content=spelled.encode())

    @official(
        REQUEST,
        "omitted-default",
        "changed-parameter",
        "unicode-distinct",
        "array-order-is-significant",
        "unicode-valid",
    )
    async def test_other_parameters(self):
        await self.begin(LISTING)
        proof = await self.issue()
        *others, valid = self.cases()
        for case in others:
            sent = json.loads(case["steps"][0]["request_json"])["parameters"]
            with self.subTest(case=case["id"]):
                await self.refused(POLICY, proof, json=sent)
                self.assertEqual(self.last["reason"], "ACTION_UNDECLARED")
        # The last ones need an action that has such a text and such a list.
        label = json.loads(valid["steps"][0]["request_json"])["parameters"]["label"]
        self.assertEqual(label, ORDERED["label"])
        proof = await self.issue(action=LISTING)
        await self.done(proof, path=LISTINGS, json=ORDERED)
        for change in ({"label": "e\u0301"}, {"order": ["b", "a"]}):
            with self.subTest(change=change):
                more = {"path": LISTINGS, "json": {**ORDERED, **change}}
                await self.refused(POLICY, proof, **more)

    @official(REQUEST, "resource-substitution", "operation-substitution")
    async def test_another_resource_or_operation(self):
        await self.begin(LISTING)
        proof = await self.issue()
        for more, reason in (
            ({"path": "/secrets/2026"}, "ACTION_UNDECLARED"),
            ({"method": "DELETE", "json": None}, "ACTION_UNDECLARED"),
            ({"path": LISTINGS, "json": ORDERED}, "PROOF_FOR_ANOTHER_ACTION"),
        ):
            with self.subTest(more=more):
                await self.refused(POLICY, proof, **more)
                self.assertEqual(self.last["reason"], reason)

    @official(REQUEST, "actor-substitution", "proof-must-identify-executor")
    async def test_another_agent_with_this_proof(self):
        await self.begin()
        self.client("agent", "agent-2", identifier=OTHER)
        await self.refused_proof("TP_INVARIANT", await self.issue(), who="agent-2")

    @official(REQUEST, "wrong-proof-issuer", "wrong-proof-audience")
    async def test_a_proof_for_somebody_else(self):
        await self.begin()
        for case in self.cases():
            step = case["steps"][0]
            wrong = claims_in(step["proof"])
            name = {"TP_ISSUER": "iss", "TP_AUDIENCE": "aud"}[
                step["expected"]["proof_reason"]
            ]

            def change(claims, name=name, wrong=wrong):
                claims[name] = wrong[name]

            with self.subTest(case=case["id"]):
                proof = self.sign(await self.issue(), change)
                await self.refused_proof(step["expected"]["proof_reason"], proof)

    @official(REQUEST, "replay", "same-id-changed-proof")
    async def test_a_name_counts_once(self):
        await self.begin()
        for case in self.cases():
            name, expected = case["id"], case["steps"][1]["expected"]["reason"]
            proof = await self.issue()
            with self.subTest(case=name):
                await self.done(proof, name)
                if name == "same-id-changed-proof":
                    proof = await self.issue()
                await self.refused(POLICY, proof, name)
                self.assertEqual(self.last["reason"], expected)

    @official(REQUEST, "jti-collision")
    async def test_two_proofs_with_one_name(self):
        """One proof can serve several requests, so its name alone is no reason."""
        await self.begin()
        proof = await self.issue()
        await self.done(proof)
        await self.done(proof)
        await self.refused(POLICY, self.sign(proof))
        self.assertEqual(self.last["reason"], "RB_JTI_COLLISION")

    @official(REQUEST, "duplicate-parameter", "lone-surrogate", "invalid-utf8")
    async def test_a_body_that_is_no_exact_json(self):
        await self.begin()
        proof = await self.issue()
        for case in self.cases():
            step = case["steps"][0]
            if "request_base64" in step:
                sent = decoded(step["request_base64"])
            else:
                found = re.search(r'"parameters": (\{.*?\})', step["request_json"])
                sent = found[1].encode()
            with self.subTest(case=case["id"]):
                await self.refused((400, "BAD_REQUEST"), proof, content=sent)

    @official(REQUEST, "oversized-request", "oversized-id")
    async def test_what_is_too_long(self):
        await self.begin()
        proof = await self.issue()
        long, named = (case["steps"][0]["request_json"] for case in self.cases())
        reply = await self.send(proof, content=long.encode())
        self.assertEqual(reply.status_code, 413, reply.text)
        name = json.loads(named)["request_id"]
        await self.refused((400, "BAD_REQUEST"), proof, name)
        self.assertEqual(self.written(), 0)

    @official(REQUEST, "unavailable-state")
    async def test_the_used_names_cannot_be_read(self):
        await self.begin()
        proof = await self.issue()
        with self.enforcer.program.store.write() as db:
            db.execute("ALTER TABLE reservations RENAME TO lost")
        await self.refused(POLICY, proof)
        self.assertEqual(self.last["reason"], "RB_REPLAY_STATE")


class Ranged(OfficialCase):
    """The rules let the path in the official request be one of two."""

    def setUp(self):
        super().setUp()
        rules = official_rules()
        paths = {"kind": "choice", "values": ["/reports/2026", "/reports/2027"]}
        rules["actions"][REPORT]["parameter_range"] = {
            "version": "parameter-range-v1",
            "parameters": {
                "path": paths,
                "overwrite": {"kind": "fixed", "value": False},
                "format": {"kind": "fixed", "value": "json"},
            },
        }
        self.body = self.zone.declare(version=3, rules=rules)

    @official(REQUEST, "proof-jti-reused-new-request", "same-id-changed-content")
    async def test_other_content_with_the_same_proof(self):
        await self.begin()
        proof = await self.issue()
        for case in self.cases():
            first, second = case["steps"]
            for step in (first, second):
                asked = json.loads(step["request_json"])
                name = f"{case['id']}-{asked['request_id']}"
                reason = step["expected"]["reason"]
                with self.subTest(case=case["id"], reason=reason):
                    more = {"json": asked["parameters"]}
                    if reason == "RB_BOUND":
                        await self.done(proof, name, **more)
                    else:
                        await self.refused(POLICY, proof, name, **more)
                        self.assertEqual(self.last["reason"], reason)
        self.assertEqual(self.written(), 3)


class Failing(OfficialCase):
    """Something that a decision needs has ended, is missing or cannot be trusted."""

    @official(OUTAGE, "O01-expiration-equality", "O02-expired-existing-session")
    @official(OUTAGE, "O13-reforwarded-expired-proof")
    @official(LEVELS, "proof-at-expiry")
    @official(REQUEST, "expired-proof")
    async def test_a_proof_ends_at_its_time(self):
        """It worked on this connection, and everything else goes on as before."""
        await self.begin()
        proof = await self.issue()
        await self.done(proof)
        end = claims_in(proof["jws"])["exp"]
        await self.report()
        for late in (0, 1):
            with self.subTest(late=late), self.at_time(end + late):
                await self.refused_proof("TP_TIME", proof)
        head, _, signature = proof["jws"].split(".")
        later = encoded(rfc8785.dumps({**claims_in(proof["jws"]), "exp": end + 5}))
        with self.at_time(end + 1):
            forwarded = {"jws": f"{head}.{later}.{signature}"}
            await self.refused_proof("TP_SIGNATURE", forwarded)

    @official(OUTAGE, "O03-long-operation-crosses-expiration")
    async def test_a_proof_ends_while_its_request_is_decided(self):
        await self.begin()
        proof = await self.issue()
        clock, about = self.enforcer.program.clock, self.oracle.facts.about
        ends = ClockReading(claims_in(proof["jws"])["exp"], True)
        with patch.object(clock, "read", wraps=clock.read) as read:

            def late(question):
                found = about(question)
                read.side_effect = lambda: ends
                return found

            with patch.object(self.oracle.facts, "about", side_effect=late):
                await self.refused_proof("TP_TIME", proof)

    @official(OUTAGE, "O04-unusable-proof-expiration")
    async def test_a_proof_without_a_usable_end(self):
        await self.begin()
        (case,) = self.cases()

        def nonfinite(claims):
            text = rfc8785.dumps({**claims, "exp": 0})
            return text.replace(b'"exp":0', b'"exp":NaN')

        changes = {
            "missing": lambda claims: claims.pop("exp") and None,
            "malformed": lambda claims: claims.update(exp="soon"),
            "nonfinite": nonfinite,
        }
        for name in case["given"]["expirationCases"]:
            with self.subTest(name=name):
                # Signed again without a change, it is refused for another reason.
                proof = self.sign(await self.issue(), changes[name])
                await self.refused(INVALID, proof)
                unreadable = name == "nonfinite"
                self.assertEqual(
                    (self.last["reason"], self.last["content"]["proof_reason"]),
                    ("PROOF_UNREADABLE", None)
                    if unreadable
                    else ("RB_PROOF", "TP_TIME"),
                )

    @official(OUTAGE, "O27-future-issued-ordinary-proof")
    @official(OUTAGE, "O29-ordinary-proof-lifetime-over-ten-seconds")
    @official(LEVELS, "proof-over-lifetime")
    async def test_a_proof_for_a_time_that_nobody_may_give(self):
        await self.begin()
        future, long, over = (case["given"] for case in self.cases())
        begins = future["ordinaryProofIssuedAt"]
        lives = [end - 100 for end in long["ordinaryProofExpirationCases"]]
        for late, life in (
            (begins - future["trustedNow"], future["ordinaryProofExpiresAt"] - begins),
            *((0, life) for life in (*lives, over["exp_minus_iat"])),
        ):
            with self.subTest(late=late, life=life):
                now = int(time.time())

                def change(claims, late=late, life=life, now=now):
                    claims["iat"] = now + late
                    claims["exp"] = now + late + life

                proof = self.sign(await self.issue(), change)
                with self.at_time(now):
                    await self.refused_proof("TP_TIME", proof)

    @official(OUTAGE, "O05-trusted-time-unavailable")
    async def test_nobody_trusts_the_clock(self):
        await self.begin()
        proof = await self.issue()
        with self.at_time(int(time.time()), healthy=False):
            await self.refused((503, "UNAVAILABLE"), proof)

    @official(OUTAGE, "O06-risk-calculation-fails")
    @official(LEVELS, "missing-factor", "C09-missing-capacity")
    @official(CAPACITY, "C09-missing-capacity")
    async def test_a_silent_sensor(self):
        """Nobody knows the capacity without one of the five factors. It counts as the
        highest stress. Somebody has to supervise the action then, and nobody does that
        here. Without any factor there is no trust left at all."""
        await self.begin()
        for silent, refusal, reason in (
            (["drift"], POLICY, "SUPERVISION_POLICY_REQUIRED"),
            ([*CALM], TRUST, "TRUST_INSUFFICIENT"),
        ):
            proof = await self.issue()
            with self.subTest(silent=silent):
                await self.wait_for_silence(silent)
                await self.refused(refusal, proof)
                content = self.last["content"]
                self.assertEqual(self.last["reason"], reason)
                self.assertIsNone(content["live_e_trust"])
                reading = content["live_reading"]
                self.assertIs(reading["capacity"]["capacityKnown"], False)
                lost = [e for e in reading["undefined_inputs"] if e["layer"] == "term"]
                # No factor counts how busy the store is.
                self.assertEqual(len(lost), len({*silent} - {"store"}))
                reply = await self.ask("POST", PROOFS, self.wish(), kind="agent")
                self.assertNotEqual(reply.status_code, 201)

    async def wait_for_silence(self, silent):
        """Let only the other sensors report, until the Oracle misses one."""
        for _ in range(80):
            for feed in CALM.keys() - silent:
                body = {"timestamp": self.at(), "value": CALM[feed]}
                path = f"/v1/sensors/{feed}/readings"
                await self.do("POST", path, body, kind="sensor", status=202)
            await asyncio.sleep(0.1)
            listed = self.oracle.knowledge.readings.listed()
            if {feed["feed"] for feed in listed if feed["silent"]} == set(silent):
                return
        self.fail("the Oracle does not miss anything")

    @official(OUTAGE, "O07-standing-unknown")
    async def test_nobody_knows_the_standing(self):
        await self.begin()
        proof = await self.issue()
        await self.do("DELETE", f"{AGENTS}/{AGENT}", status=204)
        await self.refused(INVALID, proof)
        await self.do("POST", PROOFS, self.wish(), kind="agent", status=404)

    @official(OUTAGE, "O08-emergency-label-without-policy")
    async def test_an_emergency_opens_nothing(self):
        await self.begin()
        proof = await self.issue()
        stop, task = self.stopping
        stop.set()
        await task
        (case,) = self.cases()
        headers = {"X-KTP-Emergency-Mode": json.dumps(case["given"])}
        sent = {**OFFICIAL, "emergencyMode": case["given"]["emergencyMode"]}
        for body in (OFFICIAL, sent):
            more = {"headers": headers, "json": body}
            with self.subTest(body=body):
                await self.refused((503, "ORACLE_UNAVAILABLE"), proof, **more)


class Limiting(OfficialCase):
    """What an action demands, against what the agent's trust bears."""

    @official(CAPACITY, "C03-below-equality-default")
    @official(LEVELS, "C03-below-equality-default")
    async def test_enough_capacity(self):
        await self.begin()
        await self.done(await self.issue())
        found = geometry_of(self.last)
        self.assertLess(found["capacity"]["A"], found["capacity"]["E"])
        self.assertEqual(found["result"]["supervision"], "stable")

    @official(CAPACITY, "C01-over-capacity-valid-profile", "C05-above-equality-default")
    @official(LEVELS, "C01-over-capacity-valid-profile", "C05-above-equality-default")
    async def test_too_little_capacity(self):
        await self.begin(LARGE)
        proof = await self.issue(action=LARGE)
        await self.refused(TRUST, proof, path=MUCH)
        found = geometry_of(self.last)
        self.assertGreater(found["capacity"]["A"], found["capacity"]["E"])
        self.assertEqual(self.last["supervision"], "silent_veto")

    @official(CAPACITY, "C06-zero-capacity-positive-demand")
    @official(LEVELS, "C06-zero-capacity-positive-demand", "tier-0")
    async def test_no_capacity_at_all(self):
        await self.begin()
        proof = await self.issue()
        await self.report(**ALARM)
        reply = await self.send(proof)
        details = reply.json()["details"]
        self.assertEqual((details["e_trust"], details["tier"]), (0, "hibernation"))
        self.assertEqual(self.last["supervision"], "silent_veto")
        self.assertEqual(self.written(), 0)

    @official(LEVELS, "soul-veto", "soul-unknown")
    async def test_the_soul_gate_comes_first(self):
        await self.begin()
        proof = await self.issue()
        with self.oracle.program.store.write() as db:
            db.execute("DELETE FROM soul_answers")
        await self.refused(SOVEREIGNTY, proof)
        self.assertEqual(self.last["reason"], "SOVEREIGNTY_UNDETERMINED")
        await self.do("POST", SOUL, self.soul("veto"), status=201)
        await self.refused(SOVEREIGNTY, proof)
        self.assertEqual(self.last["reason"], "SOVEREIGNTY_CONSTRAINT")
        # Nobody compared any demand with any capacity.
        self.assertIsNone(geometry_of(self.last))


class Exact(OfficialCase):
    """Nothing at all is wrong, so the trust is the same number every time."""

    async def report(self, **changes):
        await super().report(**{**QUIET, **changes})

    def redeclare(self, change, **more):
        rules = official_rules()
        change(rules)
        self.body = self.zone.declare(version=3, rules=rules, **more)

    @official(CAPACITY, "C04-at-equality-default")
    @official(LEVELS, "C04-at-equality-default")
    async def test_exactly_enough_capacity(self):
        self.redeclare(lambda r: r["actions"][LARGE].update(demand=WHOLE_TRUST))
        await self.begin(LARGE)
        await self.refused(TRUST, await self.issue(action=LARGE), path=MUCH)
        found = geometry_of(self.last)
        self.assertEqual(found["capacity"]["A"], WHOLE_TRUST)
        self.assertEqual(found["capacity"]["E"], WHOLE_TRUST)
        self.assertEqual(found["margin"], 0)
        self.assertEqual(self.last["supervision"], "silent_veto")

    def limit(self, standing, **action):
        """Let nobody in the zone be trusted with more than this."""

        def change(rules):
            rules["external_root"]["adjudicator"] = JUDGE
            rules["mass_ceiling"] = standing
            rules["actions"][REPORT] |= {"demand": 10, **action}

        self.redeclare(change, people=ENTRIES)

    async def stand_behind(self):
        """Let a person outside add as much to the trust of the agent as KTP allows."""
        path, now = "/v1/attestations", int(time.time())
        draft = await self.do("POST", f"{path}/draft", {"agent_id": AGENT})
        signed = attested(
            draft,
            at=now,
            end_time=now + 1000,
            exposure={**EXPOSURE, "amount": EXPOSURE["capacity"]},
        )
        await self.do("POST", path, signed, status=201)

    @official(LEVELS, "tier-58")
    async def test_the_lowest_trust_of_an_analyst(self):
        """An Analyst may append something, and an Observer may not."""
        (case,) = self.cases()
        self.limit(case["given"]["effective_standing"], **APPEND)
        await self.begin()
        await self.refused(TIER, await self.issue())
        await self.stand_behind()
        await self.done(await self.issue())

    @official(LEVELS, "tier-57.999")
    async def test_just_too_little_for_an_analyst(self):
        (case,) = self.cases()
        standing = case["given"]["effective_standing"]
        self.limit(standing, **APPEND)
        await self.begin()
        await self.stand_behind()
        reply = await self.send(await self.issue())
        self.assertEqual((reply.status_code, reply.json()["error"]), TIER)
        found = reply.json()["details"]
        tier = case["expect_by_level"]["Basic"]["tier"].lower()
        self.assertEqual((found["e_trust"], found["tier"]), (standing, tier))
        self.assertEqual(self.written(), 0)

    @official(LEVELS, "tier-22")
    async def test_the_lowest_trust_of_an_observer(self):
        (case,) = self.cases()
        self.limit(case["given"]["effective_standing"])
        await self.begin(LARGE)
        await self.done(await self.issue())
        reply = await self.send(await self.issue(action=LARGE), path=MUCH)
        found = reply.json()["details"]
        tier = case["expect_by_level"]["Basic"]["tier"].lower()
        self.assertEqual((found["e_trust"], found["tier"]), (22, tier))

    @official(LEVELS, "tier-21.999")
    async def test_just_too_little_for_an_observer(self):
        (case,) = self.cases()
        standing = case["given"]["effective_standing"]
        self.limit(standing)
        await self.begin()
        reply = await self.ask("POST", PROOFS, self.wish(), kind="agent")
        error = reply.json()["error"]
        self.assertEqual((reply.status_code, error["code"]), (403, "AGENT_HIBERNATING"))
        self.assertEqual(error["details"]["e_trust"], standing)


class Restarting(EnforcingCase):
    """The operator changed the declaration, so every program started again.

    Here its parts stand side by side without a connection.
    """

    def restart(self, rules=None, **changes):
        with patch.object(oracle, "body", lambda _: declaration(rules, **changes)):
            self.open()
        self.start()
        self.pass_time(60)
        self.answer()
        self.assess()
        self.proof = self.issue()

    def profile(self):
        return self.rules.policy.classifier

    @official(REQUEST, "domain-separation")
    def test_a_used_name_in_a_new_replay_domain(self):
        self.assertEqual(self.send(request_id="request-1").status, 200)
        self.restart(replay_domain=2)
        self.assertEqual(self.send(request_id="request-1").status, 200)
        self.assertEqual(self.written(), ["request-1"] * 2)

    @official(REQUEST, "same-id-new-profile")
    def test_a_used_name_under_new_rules(self):
        self.assertEqual(self.send(request_id="request-1").status, 200)
        before, rules = self.profile(), zone_rules()
        rules["version"] = 2
        self.restart(rules)
        self.assertNotEqual(self.profile(), before)
        answer = self.send(request_id="request-1")
        self.assertEqual((answer.status, answer.found["error"]), POLICY)
        self.assertEqual(self.decisions()[-1]["reason"], "RB_COLLISION")
        self.assertEqual(self.written(), ["request-1"])


class Observed(WatchedCase):
    """What the protected data shows after a decision."""

    @official(OBSERVED, "EO02-denial-with-no-observation-is-unverified-not-did-not-run")
    @official(OBSERVED, "EO01-denial-with-dispatch-observed-is-a-bypass")
    async def test_after_a_refusal(self):
        silent, shown = cases_of(self)
        await self.begin()
        await self.act(await self.issue())
        await self.act(await self.issue(), "request-1")
        (refused,) = [
            record
            for record in await self.recorded(2)
            if record["supervision"] == silent["given"]["decision"]["supervision"]
        ]
        # Only the other decision has an observation. The record of this one says what
        # was decided, and nothing says that the action was not done.
        await self.recorded_event("execution_observed")
        states = {
            each["content"]["decision_id"]: each["content"]["evidence_state"]
            for each in await self.events("execution_observed")
        }
        self.assertEqual(len(states), 1)
        state = states.get(refused["record_id"], "unknown")
        self.assertEqual(state, silent["expect"]["evidenceState"])
        self.assertFalse(silent["expect"]["reportableAsNotExecuted"])
        self.assertEqual(refused["content"]["outcome"], "denied")

        self.add_report(refused["record_id"])
        (closed,) = await self.recorded_event("bypass_closed")
        (found,) = await self.events("bypass_found")
        content, expected = found["content"], shown["expect"]
        self.assertEqual(content["decision_id"], refused["record_id"])
        self.assertEqual(content["evidence_state"], expected["evidenceState"])
        effect = content["evidence_state"] == "effect_confirmed"
        self.assertEqual(effect, expected["effectClaimed"])
        self.assertEqual(content["bypass"], expected["bypassOfEnforcementBoundary"])
        self.assertEqual(
            content["conformance_failure"], expected["conformanceFailureRecorded"]
        )
        (breach,) = (await self.do("GET", BREACHES))["breaches"]
        self.assertEqual(breach["breach_id"], closed["content"]["breach_id"])


class Declared(unittest.TestCase):
    """What nobody can declare, so that no program starts with it."""

    def refused(self, place, change):
        rules = zone_rules()
        read_rules(rules, ZONE)
        change(rules)
        with self.assertRaisesRegex(DeclarationRefused, place):
            read_rules(rules, ZONE)

    @official(CAPACITY, "C07-zero-capacity-zero-demand", "C08-missing-demand")
    @official(CAPACITY, "C10-negative-demand", "C12-nonfinite-demand")
    @official(LEVELS, "C07-zero-capacity-zero-demand", "C08-missing-demand")
    @official(LEVELS, "C10-negative-demand", "C12-nonfinite-demand")
    def test_an_action_without_a_real_demand(self):
        def drop(rules):
            del rules["actions"][REPORT]["demand"]

        self.refused("demand", drop)
        for value in (0, -1, math.nan, math.inf, -math.inf):
            with self.subTest(value=value):
                self.refused(
                    "demand", lambda r, v=value: r["actions"][REPORT].update(demand=v)
                )

    @official(CAPACITY, "C02-negative-profile-counterexample")
    @official(LEVELS, "C02-negative-profile-counterexample")
    def test_margins_below_zero(self):
        given = SUITES[CAPACITY].cases["C02-negative-profile-counterexample"]["given"]
        found = given["envelope_thresholds"]
        for name in ("veto", "allow"):
            with self.subTest(name=name):
                self.refused(
                    f"rules.margins.{name}",
                    lambda r, n=name: r["margins"].update({n: found[f"m_{n}"]}),
                )

    @official(LEVELS, "soul-not-weighted", "legacy-identity", "renamed-legacy")
    def test_another_model_of_trust(self):
        weighted = {"signals": ["soul"], "weight": 0.1, "aggregation": {}}
        self.refused(
            "rules.risk_factors", lambda r: r["risk_factors"].update(soul=weighted)
        )
        _, legacy, renamed = cases_of(self)
        for case in (legacy, renamed):
            with self.subTest(case=case["id"]):
                self.refused("rules", lambda r, c=case: r.update(c["given"]))
        self.refused("rules.risk_factors", lambda r: r["risk_factors"].popitem())
        self.refused("rules.soul_veto", lambda r: r["soul_veto"].update(frameworks=[]))


if __name__ == "__main__":
    unittest.main()
