"""The Oracle as a program: who may tell it what, and who may look."""

import asyncio
import json
import time
import unittest
from unittest.mock import patch

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.turns import Turns
from kinetic_trust_service.server.oracle.app import UPGRADES, Oracle
from kinetic_trust_service.server.oracle.assessor import sign_order
from kinetic_trust_service.server.oracle.stops import STOP_HEADER
from kinetic_trust_service.server.recorder.app import UPGRADES as RECORDER_UPGRADES
from kinetic_trust_service.server.recorder.app import Recorder
from kinetic_trust_service.server.repair.review import LARGEST_STATEMENT

from .oracle import crisis, digest, registration
from .repairing import (
    CUSTOMER,
    CUSTOMER_ENTRY,
    OWNER,
    PEOPLE,
    VERIFIER,
    said,
    verified,
)
from .test_program import ProgramCase
from .test_web import client_for
from .vouching import ATTESTOR, DAY, DRAFT, ENTRIES, JUDGED, attested, stated
from .vouching import found as decided
from .zone import AGENT, ASSESSOR, REPORT

AGENTS = "/v1/agents"
SOUL = "/v1/soul"
BREACHES = "/v1/breaches"
CONTESTS = "/v1/contests"
RESTRICTIONS = "/v1/restrictions"
ASSESSMENTS = "/v1/assessments"
ATTESTATIONS = "/v1/attestations"
FEED = "/v1/sensors/anomaly"
OTHER = "agent:guarantor:7gen:optimized:e5f6a7b8"
KINDS = ("agent", "attestor", "auditor", "operator", "pep", "recorder", "sensor")


class OracleCase(ProgramCase):
    def setUp(self):
        super().setUp()
        self.home = self.zone.program("oracle", upgrades=UPGRADES)
        self.clients = {}

    async def begin(self):
        await self.begin_oracle()

    async def begin_oracle(self):
        self.oracle = Oracle(self.home, self.zone.directory, ask=self.fail)
        self.addCleanup(self.oracle.program.close)
        self.stopping = await self.start(self.oracle.program, self.oracle.routes)
        self.url = f"https://localhost:{self.body['programs']['oracle']['port']}"

    def client(self, kind, name=None, **more):
        name = name or ("monitor" if kind == "sensor" else f"{kind}-1")
        if name not in self.clients:
            identity = self.zone.issue(kind, name, **more)
            client = client_for(identity)
            client.identity = identity
            client.headers["X-KTP-Declaration"] = self.oracle.program.declaration.tag
            self.addAsyncCleanup(client.aclose)
            self.clients[name] = client
        return self.clients[name]

    async def ask(self, method, path, body=None, *, kind="operator", name=None):
        more = {} if body is None else {"json": body}
        client = self.client(kind, name)
        return await client.request(method, self.url + path, **more)

    async def do(self, method, path, body=None, *, status=200, **more):
        reply = await self.ask(method, path, body, **more)
        self.assertEqual(reply.status_code, status, reply.text)
        return reply.json() if reply.content else None

    async def refused(self, status, code, method, path, body=None, **more):
        reply = await self.ask(method, path, body, **more)
        found = reply.status_code, reply.json()["error"]["code"]
        self.assertEqual(found, (status, code))
        return reply.json()["error"]["message"]

    @staticmethod
    def at(late=0):
        return write_time(int(time.time() * 1000) - late)

    def waiting(self):
        """Return what the Flight Recorder would get, by its event."""
        with self.oracle.program.store.read() as db:
            rows = db.execute("SELECT raw FROM outbox ORDER BY number").fetchall()
        return {
            record["content"]["event"]: record
            for record in (json.loads(raw) for (raw,) in rows)
        }


def reading(at, value=10, **more):
    return {"timestamp": at, "value": value, **more}


class Allowing(OracleCase):
    async def test_each_page_is_for_its_own_callers(self):
        await self.begin()
        readers = ("operator", "auditor")
        pages = {
            ("GET", AGENTS): readers,
            ("GET", f"{AGENTS}/{AGENT}"): (*readers, "agent"),
            ("GET", f"{AGENTS}/{AGENT}/acts"): (*readers, "agent"),
            ("GET", SOUL): readers,
            ("GET", BREACHES): readers,
            ("GET", ASSESSMENTS): readers,
            ("GET", ATTESTATIONS): readers,
            ("GET", "/v1/sensors"): readers,
            ("GET", CONTESTS): readers,
            ("GET", f"{AGENTS}/{AGENT}/contests"): (*readers, "agent"),
            ("GET", RESTRICTIONS): readers,
            ("POST", RESTRICTIONS): ("operator",),
            ("POST", f"{RESTRICTIONS}/lift"): ("operator",),
            ("POST", CONTESTS): ("agent",),
            ("POST", f"{CONTESTS}/answer"): ("operator",),
            ("POST", AGENTS): ("operator",),
            ("PATCH", f"{AGENTS}/{AGENT}"): ("operator",),
            ("DELETE", f"{AGENTS}/{AGENT}"): ("operator",),
            ("POST", SOUL): ("operator",),
            ("POST", BREACHES): ("operator",),
            ("POST", f"{BREACHES}/withdraw"): ("operator",),
            ("POST", f"{BREACHES}/key"): ("operator",),
            ("POST", f"{BREACHES}/order"): ("operator",),
            ("POST", f"{BREACHES}/statement"): ("operator",),
            ("POST", f"{BREACHES}/review"): ("operator",),
            ("POST", ASSESSMENTS): ("operator",),
            ("POST", f"{ASSESSMENTS}/enter"): ("operator",),
            ("POST", f"{ASSESSMENTS}/suspend"): ("operator",),
            ("POST", ATTESTATIONS): ("operator",),
            ("POST", f"{ATTESTATIONS}/draft"): ("operator",),
            ("POST", f"{ATTESTATIONS}/case"): ("operator",),
            ("POST", f"{ATTESTATIONS}/statement"): ("operator", "attestor"),
            ("POST", "/v1/date"): ("operator",),
            ("POST", "/v1/bypasses"): ("pep",),
            ("POST", "/v1/acts"): ("pep",),
            ("POST", "/v1/acts/correct"): ("operator",),
            ("POST", f"{FEED}/readings"): ("sensor",),
            ("POST", f"{FEED}/readings/batch"): ("sensor",),
        }
        for (method, path), allowed in pages.items():
            for kind in KINDS:
                with self.subTest(method=method, path=path, kind=kind):
                    body = {} if method in ("POST", "PATCH") else None
                    reply = await self.ask(method, path, body, kind=kind)
                    self.assertEqual(reply.status_code == 403, kind not in allowed)
        # Another test has the pages about proofs.
        proofs = ("/.well-known", "/v1/trust-proofs", "/v1/facts")
        own = {
            route.path
            for route in self.oracle.routes
            if not route.path.startswith(proofs)
        }
        self.assertEqual(len(own), len({path for _, path in pages}))

    async def test_nothing_is_taken_while_the_clock_is_not_trusted(self):
        """Every entry has a time, and it would be wrong for good."""
        await self.begin()
        self.oracle.program.clock.latest = int(time.time()) + 1000
        at = reading(self.at())
        for path, body, kind in (
            (AGENTS, registration(), "operator"),
            (f"{FEED}/readings", at, "sensor"),
            (f"{FEED}/readings/batch", {"readings": [at]}, "sensor"),
        ):
            with self.subTest(path=path):
                await self.refused(503, "UNAVAILABLE", "POST", path, body, kind=kind)
        self.assertEqual(await self.do("GET", AGENTS), {"agents": []})


class RegisteringAgents(OracleCase):
    async def test_from_registration_to_removal(self):
        await self.begin()
        page = f"{AGENTS}/{AGENT}"
        made = await self.do("POST", AGENTS, registration(), status=201)
        standing = made.pop("initial_e_base")
        self.assertEqual(made, {"agent_id": AGENT})
        self.assertGreater(standing, 0)
        found = await self.do("GET", page)
        self.assertEqual(found.pop("current_e_base"), standing)
        short = {name: found[name] for name in found if name != "resilience_history"}
        self.assertEqual((await self.do("GET", AGENTS))["agents"], [short])
        del found["registered_at"]
        self.assertEqual(found, registration())
        found = await self.do("PATCH", page, {"metadata": {"purpose": "Reads"}})
        self.assertEqual(found["metadata"]["purpose"], "Reads")
        self.assertIsNone(await self.do("DELETE", page, status=204))
        await self.refused(404, "TRUST_AGENT_UNKNOWN", "GET", page)
        await self.refused(404, "TRUST_AGENT_UNKNOWN", "DELETE", page)
        self.assertEqual(
            self.waiting()["agent_registered"]["content"]["by"],
            "operator:zone:test:operator-1",
        )

    async def test_a_long_history_fits(self):
        await self.begin()
        history = [crisis(f"{number:0100}") for number in range(500)]
        body = registration(resilience_history=history)
        await self.do("POST", AGENTS, body, status=201)

    async def test_an_agent_sees_only_itself(self):
        """The answer about another one does not say whether there is one."""
        await self.begin()
        await self.do("POST", AGENTS, registration(), status=201)
        body = registration(agent_id=OTHER, lineage_id="lineage-2")
        await self.do("POST", AGENTS, body, status=201)
        found = await self.do("GET", f"{AGENTS}/{AGENT}", kind="agent")
        self.assertEqual(found["agent_id"], AGENT)
        found = await self.do("GET", f"{AGENTS}/{AGENT}/acts", kind="agent")
        self.assertEqual(found["agent_id"], AGENT)
        nobody = "agent:guarantor:7gen:optimized:00000000"
        messages = {
            await self.refused(
                404, "TRUST_AGENT_UNKNOWN", "GET", f"{AGENTS}/{name}", kind="agent"
            )
            for name in (OTHER, nobody, f"{OTHER}/acts", f"{nobody}/acts")
        }
        self.assertEqual(len(messages), 1)


class Reporting(OracleCase):
    async def test_a_sensor_reports_its_own_feed(self):
        await self.begin()
        path = f"{FEED}/readings"
        found = await self.do(
            "POST", path, reading(self.at(50)), kind="sensor", status=202
        )
        self.assertTrue(found["accepted"])
        self.assertRegex(found["reading_id"], r"\Areading-")
        batch = {"readings": [reading(self.at(40)), reading(self.at(9999))]}
        found = await self.do("POST", f"{path}/batch", batch, kind="sensor", status=202)
        self.assertEqual(found, {"accepted_count": 1, "rejected_count": 1})
        for sent in (path, f"{path}/batch"):
            with self.subTest(path=sent):
                await self.refused(
                    404, "NOT_FOUND", "POST", sent, batch, kind="sensor", name="other"
                )

    async def test_the_operator_sees_which_sensors_are_silent(self):
        await self.begin()
        at = self.at()
        await self.do(
            "POST", f"{FEED}/readings", reading(at), kind="sensor", status=202
        )
        feeds = {
            feed.pop("feed"): feed
            for feed in (await self.do("GET", "/v1/sensors"))["feeds"]
        }
        self.assertEqual(
            feeds["anomaly"],
            {
                "signal": "world.security.anomaly_score",
                "sensor": "sensor:zone:test:monitor",
                "observed_at": at,
                "silent": False,
                "counts_now": "anomaly",
            },
        )
        self.assertEqual(len(feeds), 6)
        self.assertEqual(feeds["drift"]["observed_at"], None)
        self.assertEqual(feeds["drift"]["counts_now"], None)
        self.assertTrue(feeds["drift"]["silent"])
        warnings = (await self.do("GET", "/v1/status"))["warnings"]
        self.assertIn(
            "no current reading: actions, controller, drift, stability, store",
            warnings,
        )


class Entering(OracleCase):
    async def begin(self):
        await super().begin()
        await self.do("POST", AGENTS, registration(), status=201)

    async def test_an_answer_of_a_framework(self):
        await self.begin()
        missing = f"no answer of example-registry about {REPORT}"
        self.assertIn(missing, (await self.do("GET", "/v1/status"))["warnings"])
        question = {"framework": "example-registry", "operation": REPORT}
        question["request"] = {
            "method": "PUT",
            "path": "/reports/2026",
            "parameters": {"text": "All programs are running."},
            "parameter_range": None,
            "parts": None,
        }
        found = await self.do("GET", SOUL)
        self.assertEqual(found, {"answers": [], "missing": [question]})
        body = {
            "framework": "example-registry",
            "operation": REPORT,
            "state": "clear",
            "until": self.at(-1_000_000),
            "reason": "Asked on the phone",
            "constraint": None,
        }
        self.assertEqual(await self.do("POST", SOUL, body, status=201), body)
        found = await self.do("GET", SOUL)
        self.assertEqual(found, {"answers": [body], "missing": []})
        self.assertNotIn(missing, (await self.do("GET", "/v1/status"))["warnings"])

    async def test_a_breach(self):
        await self.begin()
        body = {
            "agent_id": AGENT,
            "entry_class": "misattestation",
            "breached_at": self.at(),
            "affected": ["zone:test"],
            "reason": "It said that it had asked",
        }
        found = await self.do("POST", BREACHES, body, status=201)
        name = found["breach_id"]
        (breach,) = (await self.do("GET", BREACHES))["breaches"]
        self.assertEqual({key: breach[key] for key in body}, body)
        warnings = (await self.do("GET", "/v1/status"))["warnings"]
        self.assertIn("an open breach stops the whole zone", warnings)
        agent = await self.do("GET", f"{AGENTS}/{AGENT}")
        self.assertIsNone(agent["current_e_base"])
        body = {"breach_id": name, "reason": "The log was wrong"}
        self.assertEqual(
            await self.do("POST", f"{BREACHES}/withdraw", body),
            {"breach_id": name, "status": "withdrawn"},
        )
        found = await self.do("GET", BREACHES)
        self.assertEqual(found["breaches"], [])
        self.assertEqual(found["account"]["open"], 0)

    async def test_a_readiness_test(self):
        await self.begin()
        body = {"agent_id": AGENT, "operation": REPORT, "assessor": "assessor-1"}
        order = await self.do("POST", ASSESSMENTS, body, status=201)
        now = int(time.time())
        checks = {name: (now, digest(1)) for name in order["required_checks"]}
        signed = sign_order(order, checks, key=ASSESSOR, kid="assessor-key-1", now=now)
        found = await self.do("POST", f"{ASSESSMENTS}/enter", signed)
        self.assertEqual(found["readiness_epoch"], 1)
        (found,) = (await self.do("GET", ASSESSMENTS))["assessments"]
        self.assertTrue(found["counts"])
        body = {"agent_id": AGENT, "operation": REPORT, "reason": "It failed"}
        self.assertEqual(
            await self.do("POST", f"{ASSESSMENTS}/suspend", body),
            {"agent_id": AGENT, "operation": REPORT, "status": "suspended"},
        )
        self.assertEqual(await self.do("GET", ASSESSMENTS), {"assessments": []})

    async def test_the_oracle_has_no_key_of_an_assessor(self):
        """KTP wants somebody else to judge an agent than the one who relies on it."""
        await self.begin()
        await self.until(lambda: self.oracle.program.keys.problem() is None)
        keys = (await self.do("GET", "/v1/keys"))["keys"]
        self.assertEqual(
            {key["key_id"].rsplit("-", 1)[0] for key in keys},
            {
                *("trust-proof", "readiness-decision", "execution-decision"),
                "act-attestation",
            },
        )


class Vouching(OracleCase):
    """People outside the zone stand behind an agent."""

    declared = {"people": ENTRIES, "rules": JUDGED}

    async def begin(self):
        await super().begin()
        metadata = {name: DRAFT["agent"][name] for name in ("name", "purpose", "owner")}
        await self.do("POST", AGENTS, registration(metadata=metadata), status=201)
        self.begun = int(time.time())

    async def enter(self, name="attestation-1", **more):
        draft = await self.do("POST", f"{ATTESTATIONS}/draft", {"agent_id": AGENT})
        end = self.begun + 100 * DAY
        signed = attested(draft, at=self.begun, name=name, end_time=end, **more)
        await self.do("POST", ATTESTATIONS, signed, status=201)
        return signed

    async def say(self, signed, *, kind="operator"):
        page = f"{ATTESTATIONS}/statement"
        return await self.do("POST", page, signed, status=201, kind=kind)

    def cause(self, signed):
        now = int(time.time())
        return stated(signed, "withdraw-for-cause", at=now, happened_at=now)

    async def test_from_the_draft_to_what_the_judge_decides(self):
        await self.begin()
        page = f"{ATTESTATIONS}/draft"
        self.assertEqual(await self.do("POST", page, {"agent_id": AGENT}), DRAFT)
        self.assertEqual(await self.do("GET", ATTESTATIONS), {"attestations": []})
        signed = await self.enter()
        (found,) = (await self.do("GET", ATTESTATIONS))["attestations"]
        self.assertEqual((found["person"], found["state"]), (ATTESTOR, "current"))
        claim = self.cause(signed)
        entered = await self.say(claim)
        (breach,) = (await self.do("GET", BREACHES))["breaches"]
        self.assertEqual(
            entered,
            {
                "attestation_id": "attestation-1",
                "kind": "withdraw-for-cause",
                "person": ATTESTOR,
                "breach_id": breach["breach_id"],
            },
        )
        body = {"attestation_id": "attestation-1"}
        case = await self.do("POST", f"{ATTESTATIONS}/case", body)
        self.assertEqual(case["statements"], [claim])
        now = int(time.time())
        entered = await self.say(decided(signed, "rejected", claim, at=now))
        self.assertIsNone(entered["breach_id"])
        self.assertEqual((await self.do("GET", BREACHES))["breaches"], [])

    async def test_who_signed_can_hand_it_in_without_the_operator(self):
        """KTP-CORE: they can withdraw. Nobody in the zone can keep that back."""
        await self.begin()
        signed = await self.enter()
        now = int(time.time())
        statement = stated(signed, "withdraw-without-cause", at=now)
        await self.say(statement, kind="attestor")
        record = self.waiting()["attestation_statement_entered"]
        self.assertEqual(record["content"]["by"], "attestor:zone:test:attestor-1")
        (found,) = (await self.do("GET", ATTESTATIONS))["attestations"]
        self.assertEqual(found["state"], "non_renewable")

    async def test_the_enforcement_point_hears_of_every_change(self):
        await self.begin()
        told = []

        async def tell(event, agent=None):
            told.append((event, agent))
            return {STOP_HEADER: "complete"}

        with patch.object(self.oracle.stops, "tell", tell):
            signed = await self.enter()
            await self.say(stated(signed, "withdraw-without-cause", at=self.begun))
            await self.say(self.cause(signed), kind="attestor")
        self.assertEqual(
            told,
            [
                ("attestation_changed", AGENT),
                ("attestation_changed", AGENT),
                # It stops every agent.
                ("breach_entered", None),
            ],
        )

    async def test_who_is_outside_has_a_limit(self):
        """Each of these takes the checks of several signatures."""
        await self.begin()
        self.oracle._turns = Turns(1, seconds=60)
        page, wrong = f"{ATTESTATIONS}/statement", {"attestation_id": "x"}
        for status in (404, 429):
            reply = await self.ask("POST", page, wrong, kind="attestor")
            self.assertEqual(reply.status_code, status, reply.text)

    async def test_what_nobody_can_read_is_no_error_of_the_oracle(self):
        await self.begin()
        await self.enter()
        for more in ({"claim_digest": []}, {"person": {}}, {"kind": []}):
            body = {"attestation_id": "attestation-1", **more}
            page = f"{ATTESTATIONS}/statement"
            reply = await self.ask("POST", page, body, kind="attestor")
            self.assertEqual(reply.status_code, 400, reply.text)

    async def test_the_operator_is_warned_before_the_end(self):
        await self.begin()
        draft = {**DRAFT}
        end = self.begun + 5 * DAY
        signed = attested(draft, at=self.begun, end_time=end)
        await self.do("POST", ATTESTATIONS, signed, status=201)
        warnings = (await self.do("GET", "/v1/status"))["warnings"]
        self.assertIn(f"{ATTESTOR} stands behind {AGENT} until", "".join(warnings))


class RepairingCase(OracleCase):
    """An Oracle with a Flight Recorder, because a repair needs a confirmed breach."""

    declared = {"people": PEOPLE}

    async def begin(self):
        home = self.zone.program("recorder", upgrades=RECORDER_UPGRADES)
        self.recorder = Recorder(home, self.zone.directory, ask=self.fail)
        self.addCleanup(self.recorder.program.close)
        await self.start(self.recorder.program, self.recorder.routes)
        await super().begin()

    def anchor(self):
        (breach,) = self.oracle.knowledge.breaches.listed()
        return breach["anchor"]


class Repairing(RepairingCase):
    async def test_what_a_verifier_signs_can_be_long(self):
        """It has the names of all who took part."""
        await self.begin()
        page = f"{BREACHES}/statement"
        for size, status in ((LARGEST_STATEMENT - 100, 409), (LARGEST_STATEMENT, 413)):
            with self.subTest(size=size):
                body = {"order_id": "repair-1", "independent_of": ["x" * size]}
                reply = await self.ask("POST", page, body)
                self.assertEqual(reply.status_code, status, reply.text)

    async def test_from_the_breach_to_what_everybody_says(self):
        await self.begin()
        await self.do("POST", AGENTS, registration(), status=201)
        body = {
            "agent_id": AGENT,
            "entry_class": "misattestation",
            "breached_at": self.at(),
            "affected": [CUSTOMER],
            "reason": "It said that it had asked",
        }
        name = (await self.do("POST", BREACHES, body, status=201))["breach_id"]
        await self.until(self.anchor)
        key = {"breach_id": name, "key": {"key-9": CUSTOMER_ENTRY}}
        self.assertEqual(
            await self.do("POST", f"{BREACHES}/key", key, status=201),
            {"breach_id": name, "party": CUSTOMER},
        )
        body = {"breach_id": name, "verifier": VERIFIER, "replace": False}
        order = await self.do("POST", f"{BREACHES}/order", body, status=201)
        self.assertEqual(order["breach"]["anchor"], self.anchor())
        for kind, person in (
            ("seek", OWNER),
            ("acknowledge", OWNER),
            ("decline", CUSTOMER),
        ):
            now = int(time.time())
            more = {"attend_until": now + 60} if kind == "seek" else {}
            signed = said(order, kind, person, at=now, **more)
            self.assertEqual(
                await self.do("POST", f"{BREACHES}/statement", signed, status=201),
                {
                    "breach_id": name,
                    "kind": kind,
                    "person": person,
                    "new_breaches": [],
                },
            )
        found = await self.do("GET", BREACHES)
        (breach,) = found["breaches"]
        self.assertEqual(breach["repair"]["answers"], {CUSTOMER: "decline"})
        self.assertEqual(breach["without_key"], [])
        self.assertIs(found["account"]["stopped"], True)
        review = await self.do("POST", f"{BREACHES}/review", {"breach_id": name})
        self.assertEqual(review["order"], order)
        signed = verified(review, at=int(time.time()), route_followed=True)
        await self.do("POST", f"{BREACHES}/statement", signed, status=201)
        await self.until(lambda: self.oracle.knowledge.repairs.listed()[0]["closed"])
        found = await self.do("GET", BREACHES)
        self.assertIs(found["account"]["stopped"], False)
        standing = (await self.do("GET", f"{AGENTS}/{AGENT}"))["current_e_base"]
        self.assertEqual(standing, found["breaches"][0]["closed"]["ceiling"])
        # KTP-REPAIR: the anchor is the hash of the record in the audit chain.
        with self.recorder.program.store.read() as db:
            query = """SELECT record_hash, raw FROM chain
                       JOIN contents USING (position)"""
            rows = db.execute(query).fetchall()
        for wanted, name in (
            (b'"event":"breach_entered"', breach["anchor"]),
            (b'"event":"breach_reconciled"', found["breaches"][0]["closed"]["anchor"]),
        ):
            (anchor,) = (each for each, raw in rows if wanted in raw)
            self.assertEqual(anchor, name)
        await self.say_more(order)
        await self.forget()

    async def say_more(self, order):
        """An affected party comes later, and the enforcement point has to know."""
        page = f"{BREACHES}/statement"
        for unrepaired, told in ((False, None), (True, "unconfirmed")):
            await asyncio.sleep(1)
            now, more = int(time.time()), {"unrepaired": unrepaired}
            reply = await self.ask(
                "POST", page, said(order, "harm", CUSTOMER, at=now, **more)
            )
            self.assertEqual(reply.status_code, 201, reply.text)
            self.assertEqual(reply.headers.get(STOP_HEADER), told)

    async def forget(self):
        """The declaration says for how long names are kept."""
        program = self.oracle.program
        days = program.declaration.body["records"]["kept"]["reconciliation"]["days"]
        for later, name in ((days - 1, OWNER), (days + 1, None)):
            now = program.clock.milliseconds() + later * 86_400_000
            with patch.object(self.oracle.knowledge.closings, "_now", lambda: now):
                for job in program.jobs:
                    job()
            (breach,) = (await self.do("GET", BREACHES))["breaches"]
            self.assertEqual(breach["terminator"], name)
            self.assertTrue(breach["closed"])


if __name__ == "__main__":
    unittest.main()
