"""An Oracle at work: agents ask for proofs, and the enforcement point for facts.

The Flight Recorder is real, because without one the Oracle signs nothing. The
enforcement point only takes stops.
"""

import asyncio
import base64
import json
import threading
import time
import unittest
from unittest.mock import patch

from kinetic_trust_service.server.common.client import CallFailed
from kinetic_trust_service.server.common.program import Program
from kinetic_trust_service.server.common.restored import RESTORED_TABLES
from kinetic_trust_service.server.common.web import Refusal, Response, Route
from kinetic_trust_service.server.common.witness import WITNESS_TABLES
from kinetic_trust_service.server.oracle.assessor import sign_order
from kinetic_trust_service.server.recorder.app import Recorder
from kinetic_trust_service.server.recorder.chain import CHAIN_TABLES

from .issuing import wish_for
from .oracle import CALM, OTHER, crisis, digest, registration
from .test_admin_oracle import AskingTheOracle
from .test_oracle import AGENTS, ASSESSMENTS, BREACHES, KINDS, SOUL, OracleCase
from .test_program import MODULE, ProgramCase
from .zone import AGENT, ASSESSOR, REPORT

PROOFS = "/v1/trust-proofs"
FACTS = "/v1/facts"
STOP = "x-ktp-stop"
# This one only takes stops.
PEP_TABLES = (WITNESS_TABLES, RESTORED_TABLES)


class WorkingCase(OracleCase):
    """The Oracle has all that it needs to give the agent a proof."""

    def setUp(self):
        super().setUp()
        self.others = {
            kind: self.zone.program(kind, upgrades=upgrades)
            for kind, upgrades in (("recorder", (CHAIN_TABLES,)), ("pep", PEP_TABLES))
        }
        looking = patch(f"{MODULE}._LOOK_EVERY", 0.05)
        looking.start()
        self.addCleanup(looking.stop)
        self.stops, self.probes = [], []
        self.stop_answer = 204
        self.on_stop = None

    async def _take_stop(self, request):
        stop = request.json()
        state = stop.pop("state")
        self.assertEqual(set(state), {"run", "epoch", "revision", "former"})
        if stop["event"] == "probe":
            self.probes.append(stop)
        else:
            self.stops.append(stop)
        if self.on_stop is not None and stop["event"] != "probe":
            await self.on_stop()
        if self.stop_answer != 204:
            raise Refusal(self.stop_answer, "UNAVAILABLE", "Not now")
        return Response(204)

    async def start_recorder(self):
        recorder = Recorder(self.others["recorder"], self.zone.directory, ask=self.fail)
        self.addCleanup(recorder.program.close)
        started = await ProgramCase.start(self, recorder.program, recorder.routes)
        self.recorder = recorder.program, *started

    @staticmethod
    async def end(started):
        """End one of these programs, so that another one can open its files."""
        program, stop, task = started
        stop.set()
        await task
        program.close()

    async def start_pep(self):
        program = Program(
            self.others["pep"],
            self.zone.directory,
            kind="pep",
            upgrades=PEP_TABLES,
            ask=self.fail,
        )
        self.addCleanup(program.close)
        oracle = frozenset({"oracle"})
        route = Route("POST", "/v1/stops", self._take_stop, callers=oracle)
        return program, *await ProgramCase.start(self, program, (route,))

    async def begin(self, *, recorder=True, pep=True):
        if recorder:
            await self.start_recorder()
        if pep:
            self.pep = await self.start_pep()
        await super().begin()
        if recorder:
            await self.until(lambda: not self.oracle.program.problems())

    async def prepare_agent(self):
        """Register it with the operator, and let everybody say that all is well."""
        history = [crisis(number) for number in range(500)]
        await self.do(
            "POST", AGENTS, registration(resilience_history=history), status=201
        )
        await self.answer()
        await self.report()
        await self.assess()

    async def report(self, **changes):
        for feed, value in {**CALM, **changes}.items():
            body = {"timestamp": self.at(), "value": value}
            path = f"/v1/sensors/{feed}/readings"
            await self.do("POST", path, body, kind="sensor", status=202)

    def soul(self, state="clear", operation=REPORT):
        veto = {"constraint_type": "ocap", "authority": "https://example.com/ocap"}
        return {
            "framework": "example-registry",
            "operation": operation,
            "state": state,
            "until": self.at(-1_000_000),
            "reason": "Asked on the phone",
            "constraint": veto if state == "veto" else None,
        }

    @staticmethod
    def restriction(supervision=None, **limits):
        return {
            "agent_id": None,
            "operation": None,
            "supervision": supervision,
            "limits": limits,
            "reason": "The store is being moved",
        }

    async def answer(self, operation=REPORT):
        await self.do("POST", SOUL, self.soul(operation=operation), status=201)

    async def assess(self, operation=REPORT):
        body = {"agent_id": AGENT, "operation": operation, "assessor": "assessor-1"}
        order = await self.do("POST", ASSESSMENTS, body, status=201)
        now = int(time.time())
        checks = {name: (now, digest(1)) for name in order["required_checks"]}
        signed = sign_order(order, checks, key=ASSESSOR, kid="assessor-key-1", now=now)
        await self.do("POST", f"{ASSESSMENTS}/enter", signed)

    @staticmethod
    def wish(**changes):
        return {"agent_id": AGENT, "action": REPORT, **changes}

    async def issue(self, **changes):
        await self.report()
        wish = self.wish(**changes)
        return await self.do("POST", PROOFS, wish, kind="agent", status=201)

    def question(self, proof, **changes):
        return {
            "agent_id": AGENT,
            "operation": REPORT,
            "request_id": "request-1",
            "proof_id": proof["proof_id"],
            "execution": wish_for(),
            "known_run": None,
            **changes,
        }


class Allowing(WorkingCase):
    async def test_each_page_is_for_its_own_callers(self):
        await self.begin(recorder=False, pep=False)
        pages = {
            ("POST", PROOFS): ("agent",),
            ("POST", f"{PROOFS}/proof-1/refresh"): ("agent",),
            ("DELETE", f"{PROOFS}/proof-1"): ("agent", "operator"),
            ("GET", f"{PROOFS}/proof-1/evidence"): ("pep",),
            ("POST", FACTS): ("pep",),
            ("GET", "/.well-known/ktp-zone"): KINDS,
        }
        for (method, path), allowed in pages.items():
            for kind in KINDS:
                with self.subTest(method=method, path=path, kind=kind):
                    body = {} if method == "POST" else None
                    reply = await self.ask(method, path, body, kind=kind)
                    self.assertEqual(reply.status_code == 403, kind not in allowed)

    async def test_the_dates_are_in_order_before_anything_counts(self):
        """With time servers, a program that starts trusts its clock only later. Whoever
        asks can be faster than its next look."""
        await self.begin()
        for path, body, kind in (
            (AGENTS, registration(), "operator"),
            (PROOFS, self.wish(), "agent"),
        ):
            with (
                self.subTest(path=path),
                patch.object(self.oracle.knowledge, "settle") as settle,
            ):
                await self.ask("POST", path, body, kind=kind)
                settle.assert_called()

    async def test_nothing_is_signed_without_the_flight_recorder(self):
        await self.begin(recorder=False, pep=False)
        await self.prepare_agent()
        await self.refused(
            503, "UNAVAILABLE", "POST", PROOFS, self.wish(), kind="agent"
        )
        for method, path, body in (
            ("POST", FACTS, self.question({"proof_id": "proof-1"})),
            ("GET", f"{PROOFS}/proof-1/evidence", None),
        ):
            await self.refused(503, "UNAVAILABLE", method, path, body, kind="pep")


class Issuing(WorkingCase):
    async def begin(self):
        await super().begin()
        await self.prepare_agent()

    async def test_from_a_proof_to_its_end(self):
        await self.begin()
        proof = await self.issue()
        claims = json.loads(base64.urlsafe_b64decode(proof["jws"].split(".")[1] + "=="))
        self.assertEqual(claims["sub"], AGENT)
        self.assertEqual(claims["jti"], proof["proof_id"])
        found = await self.do("POST", FACTS, self.question(proof), kind="pep")
        self.assertFalse(found["proof"]["revoked"])
        self.assertIsNotNone(found["readiness"])
        page = f"{PROOFS}/{proof['proof_id']}"
        behind = await self.do("GET", f"{page}/evidence", kind="pep")
        self.assertEqual(behind["basis"]["metadata"]["jti"], proof["proof_id"])
        newer = await self.do("POST", f"{page}/refresh", {}, kind="agent", status=201)
        self.assertNotEqual(newer["proof_id"], proof["proof_id"])
        await self.do("DELETE", page, kind="agent", status=204)
        found = await self.do("POST", FACTS, self.question(proof), kind="pep")
        self.assertTrue(found["proof"]["revoked"])
        await self.refused(
            400, "TRUST_PROOF_REVOKED", "POST", f"{page}/refresh", {}, kind="agent"
        )

    async def test_an_agent_asks_only_for_itself(self):
        """The answer does not say whether the other agent exists."""
        await self.begin()
        proof = await self.issue()
        self.client("agent", "other", identifier=OTHER)
        wish = self.wish(agent_id=OTHER)
        # A certificate alone is no registration.
        await self.refused(
            404, "TRUST_AGENT_UNKNOWN", "POST", PROOFS, wish, kind="agent", name="other"
        )
        await self.do("POST", AGENTS, registration(agent_id=OTHER), status=201)
        answers = [
            await self.refused(
                404, "TRUST_AGENT_UNKNOWN", "POST", PROOFS, body, kind="agent"
            )
            for body in (
                self.wish(agent_id=OTHER),
                self.wish(agent_id="agent:guarantor:7gen:optimized:00000000"),
            )
        ]
        self.assertEqual(len(set(answers)), 1)
        page = f"{PROOFS}/{proof['proof_id']}"
        for method, path, body in (
            ("POST", f"{page}/refresh", {}),
            ("DELETE", page, None),
        ):
            await self.refused(
                404, "NOT_FOUND", method, path, body, kind="agent", name="other"
            )

    async def test_the_form_of_the_wish(self):
        await self.begin()
        await self.report()
        for changes, text in (
            ({"validity_seconds": 0}, "validity_seconds"),
            ({"validity_seconds": 11}, "validity_seconds"),
            ({"validity_seconds": "8"}, "validity_seconds"),
            ({"include_context": "yes"}, "include_context"),
            ({"action": 5}, "action"),
            ({"more": 1}, "more"),
        ):
            with self.subTest(changes=changes):
                message = await self.refused(
                    400,
                    "BAD_REQUEST",
                    "POST",
                    PROOFS,
                    self.wish(**changes),
                    kind="agent",
                )
                self.assertIn(text, message)
        proof = await self.do(
            "POST",
            PROOFS,
            self.wish(validity_seconds=3, include_context=False),
            kind="agent",
            status=201,
        )
        self.assertEqual(proof["valid_for_seconds"], 3)
        page = f"{PROOFS}/{proof['proof_id']}/refresh"
        newer = await self.do(
            "POST", page, {"validity_seconds": 2}, kind="agent", status=201
        )
        self.assertEqual(newer["valid_for_seconds"], 2)
        await self.refused(
            400, "BAD_REQUEST", "POST", page, {"action": REPORT}, kind="agent"
        )

    async def test_what_an_agent_hears_when_it_sleeps(self):
        await self.begin()
        await self.report(actions=100, stability=0, anomaly=100, drift=1)
        reply = await self.ask("POST", PROOFS, self.wish(), kind="agent")
        self.assertEqual(reply.status_code, 403)
        error = reply.json()["error"]
        self.assertEqual(error["code"], "AGENT_HIBERNATING")
        self.assertEqual(error["details"]["required_tier"], "observer")

    async def test_old_proofs_are_forgotten(self):
        await self.begin()
        await self.issue()
        store = self.oracle.program.store
        with store.write() as db:
            db.execute("UPDATE proofs SET expires_at = 1")

        def count():
            with store.read() as db:
                return db.execute("SELECT count(*) FROM proofs").fetchone()[0]

        await self.until(lambda: count() == 0)


class Stopping(WorkingCase):
    async def begin(self, **more):
        await super().begin(**more)
        await self.prepare_agent()

    async def change(self, method, path, body=None, **more):
        """Do it. Return what the Oracle says about the stop, or None."""
        reply = await self.ask(method, path, body, **more)
        self.assertIn(reply.status_code, (200, 201, 204), reply.text)
        return reply.headers.get(STOP)

    def breach(self):
        return {
            "agent_id": AGENT,
            "entry_class": "misattestation",
            "breached_at": self.at(),
            "affected": ["zone:test"],
            "reason": "It said that it had asked",
        }

    def bypass(self):
        return {
            "bypass_id": "bypass-1",
            "decision_id": "decision-1",
            "agent_id": AGENT,
            "decided_at": self.at(),
        }

    async def test_whatever_restricts_is_told_at_once(self):
        await self.begin()
        proof = await self.issue()
        self.assertEqual(self.stops, [])
        kid = self.oracle.program.keys.current("trust-proof").kid
        suspension = {"agent_id": AGENT, "operation": REPORT, "reason": "It failed"}
        page = f"{AGENTS}/{AGENT}"
        for event, agent, *change in (
            ("proof_revoked", AGENT, "DELETE", f"{PROOFS}/{proof['proof_id']}"),
            ("soul_vetoed", None, "POST", SOUL, self.soul("veto")),
            ("breach_entered", None, "POST", BREACHES, self.breach()),
            ("breach_entered", None, "POST", "/v1/bypasses", self.bypass(), "pep"),
            ("test_suspended", AGENT, "POST", f"{ASSESSMENTS}/suspend", suspension),
            ("agent_changed", AGENT, "PATCH", page, {"assurance_level": 2}),
            ("agent_removed", AGENT, "DELETE", page),
            ("key_revoked", None, "POST", "/v1/keys/revoke")
            + ({"key_id": kid, "reason": "key_compromise"},),
        ):
            with self.subTest(event=event):
                self.stops.clear()
                *change, kind = change if change[-1] == "pep" else (*change, "operator")
                self.assertEqual(await self.change(*change, kind=kind), "complete")
                self.assertEqual(self.stops, [{"event": event, "agent_id": agent}])

    async def test_what_restricts_nobody_is_not_told(self):
        await self.begin()
        self.assertIsNone(await self.change("POST", SOUL, self.soul()))
        found = await self.do("POST", BREACHES, self.breach(), status=201)
        self.stops.clear()
        self.assertIsNone(
            await self.change(
                "POST",
                f"{BREACHES}/withdraw",
                {"breach_id": found["breach_id"], "reason": "The log was wrong"},
            )
        )
        rotate = {"purpose": "trust-proof"}
        self.assertIsNone(await self.change("POST", "/v1/keys/rotate", rotate))
        self.assertEqual(self.stops, [])

    async def test_the_change_is_stored_before_anybody_is_told(self):
        await self.begin()
        found = []

        async def look():
            found.append(await self.do("GET", BREACHES))

        self.on_stop = look
        await self.do("POST", BREACHES, self.breach(), status=201)
        self.assertEqual(len(found[0]["breaches"]), 1)

    async def test_a_stop_without_an_answer_is_said_and_recorded(self):
        await self.begin(pep=False)
        proof = await self.issue()
        page = f"{PROOFS}/{proof['proof_id']}"
        self.assertEqual(await self.change("DELETE", page), "unconfirmed")
        # The change itself counts all the same.
        found = await self.do("POST", FACTS, self.question(proof), kind="pep")
        self.assertTrue(found["proof"]["revoked"])
        (content,) = [
            content
            for content in await self.recorded("system_event")
            if content["event"] == "stop_unconfirmed"
        ]
        self.assertEqual(content["stop"], "proof_revoked")

    async def recorded(self, kind):
        """Return what the Flight Recorder has of one kind, when it has everything."""

        def waiting():
            with self.oracle.program.store.read() as db:
                return db.execute("SELECT count(*) FROM outbox").fetchone()[0]

        await self.until(lambda: not waiting())
        port = self.body["programs"]["recorder"]["port"]
        reply = await self.client("auditor").get(
            f"https://localhost:{port}/v1/flight-recorder/records",
            params={"record_type": kind, "limit": 100},
        )
        self.assertEqual(reply.status_code, 200, reply.text)
        return [found["record"]["content"] for found in reply.json()["records"]]

    async def test_an_agent_cannot_repeat_a_stop(self):
        """Or it could keep the zone busy with one proof that is revoked already."""
        await self.begin()
        proof = await self.issue()
        page = f"{PROOFS}/{proof['proof_id']}"
        self.assertEqual(await self.change("DELETE", page, kind="agent"), "complete")
        self.assertIsNone(await self.change("DELETE", page, kind="agent"))
        self.assertEqual(len(self.stops), 1)
        # An operator repeats one that was not confirmed.
        self.assertEqual(await self.change("DELETE", page), "complete")
        self.assertEqual(len(self.stops), 2)

    async def test_an_agent_cannot_ask_for_proofs_all_the_time(self):
        await self.begin()
        # Each request counts. One like this is quick, and needs no fresh readings, so
        # a slow computer does not change the result.
        wish = self.wish(action="urn:ktp:operation:unknown")
        found = []
        for _ in range(40):
            reply = await self.ask("POST", PROOFS, wish, kind="agent")
            found.append(reply.status_code)
            if reply.status_code == 429:
                break
        self.assertEqual(reply.json()["error"]["code"], "RATE_LIMITED")
        self.assertEqual(set(found[:-1]), {400})
        self.assertGreater(len(found), 10)
        proof = await self.ask("POST", f"{PROOFS}/any/refresh", {}, kind="agent")
        self.assertEqual(proof.status_code, 429)
        # Everybody else goes on.
        await self.do("GET", BREACHES)

    async def test_one_measurement_for_a_proof_at_a_time(self):
        """The enforcement point waits for its facts meanwhile."""
        await self.begin()
        await self.report()
        issue, measuring = self.oracle.proofs.issue, []
        others_have_answers = threading.Event()

        def watch(*arguments, **more):
            measuring.append(1)
            others_have_answers.wait(10)
            return issue(*arguments, **more)

        self.oracle.proofs.issue = watch
        asked = [
            asyncio.create_task(self.ask("POST", PROOFS, self.wish(), kind="agent"))
            for _ in range(4)
        ]
        await self.until(lambda: measuring and sum(task.done() for task in asked) == 3)
        self.assertEqual(measuring, [1])
        others_have_answers.set()
        found = [reply.status_code for reply in await asyncio.gather(*asked)]
        self.assertEqual(sorted(found), [201, 429, 429, 429])

    async def test_all_stops_use_one_connection(self):
        """The enforcement point allows each program only a few."""
        await self.begin()
        # It knows already how long a stop takes.
        await self.until(lambda: self.probes)
        client = self.oracle.pep._client
        vetoes = (self.change("POST", SOUL, self.soul("veto")) for _ in range(20))
        self.assertEqual(set(await asyncio.gather(*vetoes)), {"complete"})
        self.assertIs(self.oracle.pep._client, client)
        self.assertEqual(len(client._lines), 1)

    async def test_a_stop_reaches_an_enforcement_point_that_was_restarted(self):
        """The Oracle still has the former connection, and does not know its end."""
        await self.begin()
        self.assertEqual(await self.change("POST", SOUL, self.soul("veto")), "complete")
        for _ in range(3):
            program, stop, task = self.pep
            stop.set()
            await task
            program.close()
            oracle, self.pep = self.url, await self.start_pep()
            self.url = oracle
            told = await self.change("POST", SOUL, self.soul("veto"))
            self.assertEqual(told, "complete")

    async def test_the_connection_ends_with_the_oracle(self):
        await self.begin()
        await self.change("POST", SOUL, self.soul("veto"))
        client = self.oracle.pep._client
        stop, task = self.stopping
        stop.set()
        await task
        with self.assertRaisesRegex(CallFailed, "closed"):
            await client.ask("GET", "/v1/health")

    async def test_what_has_ended_is_forgotten_all_the_time(self):
        """An answer from a wrong future would count again when its time comes."""
        await self.begin()
        proof = await self.issue()
        program = self.oracle.program
        with program.store.write() as db:
            db.execute("UPDATE proofs SET issued_at = issued_at + 1000")
            db.execute("UPDATE soul_answers SET answered_at = answered_at + 1000000")

        def left():
            with program.store.read() as db:
                query = """SELECT (SELECT count(*) FROM proofs)
                                + (SELECT count(*) FROM soul_answers)"""
                return db.execute(query).fetchone()[0]

        self.assertIsNotNone(proof)
        await self.until(lambda: left() == 0)

    async def test_whatever_goes_wrong_is_said(self):
        """The change is stored, so the operator has to hear that nobody was told."""
        await self.begin()

        def fail(*_, **__):
            raise OSError("tls.pem cannot be read")

        self.oracle.pep._connect = fail
        await self.oracle.pep.close()
        self.oracle.pep._client = None
        with self.assertLogs("kinetic_trust_service.server"):
            told = await self.change("POST", SOUL, self.soul("veto"))
        self.assertEqual(told, "unconfirmed")

    async def test_a_stop_that_cannot_be_recorded_is_said_all_the_same(self):
        await self.begin()
        self.stop_answer = 503

        def fail(*_):
            raise OSError("the disk is full")

        self.oracle.stops._put = fail
        with self.assertLogs("kinetic_trust_service.server"):
            told = await self.change("POST", SOUL, self.soul("veto"))
        self.assertEqual(told, "unconfirmed")

    async def test_the_stop_does_not_wait_for_the_answer_to_the_operator(self):
        await self.begin()
        page = f"{AGENTS}/{AGENT}"
        shown = self.oracle.knowledge.shown
        self.oracle.knowledge.shown = lambda agent: None
        reply = await self.ask("PATCH", page, {"assurance_level": 2})
        self.assertEqual(reply.status_code, 404)
        self.assertEqual(self.stops, [{"event": "agent_changed", "agent_id": AGENT}])
        self.oracle.knowledge.shown = shown

    async def test_a_revoked_key_is_told_even_if_no_new_one_can_be_made(self):
        await self.begin()
        keys = self.oracle.program.keys
        make, keys.make_missing = keys.make_missing, self.break_down
        body = {
            "key_id": keys.current("trust-proof").kid,
            "reason": "key_compromise",
        }
        with self.assertLogs("kinetic_trust_service.server"):
            told = await self.change("POST", "/v1/keys/revoke", body)
        self.assertEqual(told, "complete")
        keys.make_missing = make

    @staticmethod
    def break_down():
        raise OSError("the disk is full")

    async def test_a_refused_stop_is_not_confirmed(self):
        await self.begin()
        proof = await self.issue()
        self.stop_answer = 503
        page = f"{PROOFS}/{proof['proof_id']}"
        self.assertEqual(await self.change("DELETE", page), "unconfirmed")


class Discovering(WorkingCase):
    async def test_the_page_about_the_zone(self):
        await self.begin(recorder=False, pep=False)
        await self.until(lambda: self.oracle.program.keys.problem() is None)
        found = await self.do("GET", "/.well-known/ktp-zone", kind="agent")
        key = found["trust_oracle"].pop("public_key")
        self.assertTrue(key.startswith("-----BEGIN PUBLIC KEY-----"))
        port = self.body["programs"]["oracle"]["port"]
        self.assertEqual(
            found,
            {
                "zone_id": "zone:test",
                "ktp_release": "v3.0.0",
                "transport_profiles": ["ktp-json-jws-v1"],
                "trust_oracle": {
                    "url": f"https://localhost:{port}",
                    "quorum": "1-of-1",
                },
                "requirements": {"soul_enforcement": True},
                "federation": {"mode": "closed", "trusted_zones": []},
            },
        )


class Telling(AskingTheOracle):
    async def test_the_operator_hears_that_a_stop_is_not_confirmed(self):
        await self.register()
        said = await self.command(self.do, "agent", "remove", AGENT)
        self.assertIn("the enforcement point has not confirmed it", said)


if __name__ == "__main__":
    unittest.main()
