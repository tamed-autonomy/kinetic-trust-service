"""The enforcement point as a program, with a real Oracle and Flight Recorder."""

import asyncio
import sqlite3
import time
import unittest
from contextlib import closing
from unittest.mock import patch

from kinetic_trust_service.server.common.client import CallFailed
from kinetic_trust_service.server.enforcement import acts, gate
from kinetic_trust_service.server.enforcement.app import UPGRADES, Enforcer

from .enforcing import TEXT
from .test_oracle import BREACHES, KINDS, SOUL
from .test_oracle_issuing import STOP, WorkingCase
from .test_program import ProgramCase
from .test_rules import changed
from .zone import AGENT, REPORT

STOPS = "/v1/stops"
REPORTS = "/reports/2026"


class ActingCase(WorkingCase):
    """Every program of a zone runs, and the agent can get a proof."""

    def setUp(self):
        super().setUp()
        self.others["pep"] = self.zone.program("pep", upgrades=UPGRADES)
        # A slow computer needs more time, and other tests are about this.
        waiting = patch.object(gate, "_FRESH_SECONDS", 5)
        waiting.start()
        self.addCleanup(waiting.stop)

    async def start_pep(self):
        self.enforcer = Enforcer(self.others["pep"], self.zone.directory, ask=self.fail)
        program = self.enforcer.program
        self.addCleanup(program.close)
        started = await ProgramCase.start(self, program, self.enforcer.routes)
        port = self.body["programs"]["pep"]["port"]
        self.pep_url = f"https://localhost:{port}"
        return program, *started

    async def begin(self, **more):
        await super().begin(**more)
        await self.prepare_agent()
        await self.until(lambda: not self.enforcer.program.problems())
        # Nothing is permitted before somebody knows how long a stop takes.
        await self.until(
            lambda: (self.oracle.stops.last or {}).get("took_ms") is not None
        )

    async def act(self, proof, name="request-1", *, method="PUT", path=REPORTS, **more):
        headers = {"X-KTP-Request-ID": name, "X-Trust-Proof": proof["jws"]}
        return await self.client("agent").request(
            method, self.pep_url + path, **{"headers": headers, "json": TEXT, **more}
        )

    def written(self):
        with self.enforcer.program.store.read() as db:
            return db.execute("SELECT count(*) FROM reports").fetchone()[0]

    async def recorded(self, count):
        """Return the decisions that the Flight Recorder has, when there are enough."""
        port = self.body["programs"]["recorder"]["port"]
        found = []

        async def look():
            reply = await self.client("auditor").get(
                f"https://localhost:{port}/v1/flight-recorder/records",
                params={"record_type": "authorization_decision", "limit": 100},
            )
            self.assertEqual(reply.status_code, 200, reply.text)
            return [entry["record"] for entry in reply.json()["records"]]

        for _ in range(200):
            found = await look()
            if len(found) >= count:
                break
            await asyncio.sleep(0.05)
        self.assertEqual(len(found), count)
        return found


class DailyLimit(ActingCase):
    """Both programs use what the operator has declared."""

    declared = {"limits": {"connections": 8, "requests": 100, "daily_requests": 2}}

    async def warned(self):
        found = []
        for url in (self.url, self.pep_url):
            status = await self.client("operator").get(f"{url}/v1/status")
            found.append([w for w in status.json()["warnings"] if AGENT in w])
        return found

    async def test_from_the_declaration_to_the_records_of_the_next_day(self):
        await self.begin()
        proofs = [await self.issue() for _ in range(2)]
        reply = await self.ask("POST", "/v1/trust-proofs", self.wish(), kind="agent")
        self.assertEqual(reply.status_code, 429, reply.text)
        for number, proof in enumerate(proofs):
            reply = await self.act(proof, f"request-{number}")
            self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual((await self.warned())[1], [])
        reply = await self.act(proofs[1], "request-2")
        self.assertEqual(reply.status_code, 429, reply.text)
        for warnings in await self.warned():
            self.assertEqual(len(warnings), 1)
            self.assertIn("had its 2 requests for today", warnings[0])
        # Now it is tomorrow.
        for program in (self.oracle.program, self.enforcer.program):
            with program.store.write() as db:
                db.execute("UPDATE daily SET day = day - 1")
        senders = set()

        async def look():
            reply = await self.client("auditor").get(
                f"https://localhost:{self.body['programs']['recorder']['port']}"
                "/v1/flight-recorder/records",
                params={"record_type": "system_event", "limit": 100},
            )
            for entry in reply.json()["records"]:
                content = entry["record"]["content"]
                if content.get("event") == "requests_not_recorded":
                    self.assertEqual((content["limit"], content["refused"]), (2, 1))
                    senders.add(entry["sender"])
            return senders

        for _ in range(200):
            if len(await look()) == 2:
                break
            await asyncio.sleep(0.05)
        self.assertEqual(
            senders, {self.oracle.program.ktp_id, self.enforcer.program.ktp_id}
        )


class Acting(ActingCase):
    async def test_from_a_proof_to_a_report_and_its_record(self):
        await self.begin()
        reply = await self.act(await self.issue())
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(reply.headers["x-ktp-request-id"], "request-1")
        found = reply.json()
        self.assertEqual(self.written(), 1)
        (record,) = await self.recorded(1)
        self.assertEqual(record["record_id"], found["decision_id"])
        self.assertEqual(record["action"], REPORT)
        self.assertEqual(record["content"]["outcome"], "written")

    async def test_the_recorder_checks_the_signatures(self):
        await self.begin()
        await self.act(await self.issue())
        await self.act(await self.issue(), "request-2", json={"text": "Another"})
        await self.act(await self.issue(), "request-3")
        done, _, last = await self.recorded(3)
        port = self.body["programs"]["recorder"]["port"]
        reply = await self.client("auditor").post(
            f"https://localhost:{port}/v1/flight-recorder/verify",
            json={
                "start_record_id": done["record_id"],
                "end_record_id": last["record_id"],
            },
        )
        found = reply.json()
        self.assertEqual(
            [found[name] for name in ("verified", "signatures_valid", "problem")],
            [True, True, None],
        )
        # One was refused before there was anything to sign.
        self.assertEqual(found["signatures_checked"], 2)
        self.assertEqual(found["decisions_unsigned"], 1)

    async def test_a_refusal_leaves_the_connection_open(self):
        await self.begin()
        proof = await self.issue()
        no_proof = {"X-KTP-Request-ID": "request-1"}
        reply = await self.act(proof, headers=no_proof)
        self.assertEqual(reply.status_code, 401)
        self.assertEqual(reply.json()["error"], "MISSING_TRUST_PROOF")
        self.assertEqual(reply.headers["x-ktp-veto"], "true")
        reply = await self.act(proof)
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(len(self.client("agent")._transport._pool.connections), 1)
        await self.recorded(2)

    async def test_no_path_goes_around_the_gate(self):
        """Whatever is not exactly the declared action is refused and recorded."""
        await self.begin()
        proof = await self.issue()
        paths = (
            "/reports/2026/",
            "/reports//2026",
            "/reports/%32026",
            "/reports/2026?x=1",
            "/Reports/2026",
            "/v1/reports",
        )
        for number, path in enumerate(paths):
            with self.subTest(path=path):
                reply = await self.act(proof, f"request-{number}", path=path)
                self.assertEqual(reply.status_code, 403, reply.text)
        for method in ("POST", "PATCH", "GET", "DELETE"):
            with self.subTest(method=method):
                more = {"json": TEXT if method in ("POST", "PATCH") else None}
                reply = await self.act(proof, f"r-{method}", method=method, **more)
                self.assertEqual(reply.status_code, 403, reply.text)
        self.assertEqual(self.written(), 0)
        found = await self.recorded(len(paths) + 4)
        self.assertEqual({r["reason"] for r in found}, {"ACTION_UNDECLARED"})

    async def test_an_attempt_that_makes_no_sense_is_recorded(self):
        await self.begin()
        proof = await self.issue()
        text = {"Content-Type": "text/plain"}
        for number, (status, more) in enumerate(
            (
                (415, {"json": None, "content": b"x", "headers": text}),
                (406, {"headers": {"Accept": "text/html"}}),
                (413, {"json": {"text": "x" * 2**16}}),
                (400, {"json": None, "content": b"{"}),
                (400, {"path": "/admin?a=1&a=2"}),
            )
        ):
            with self.subTest(number=number):
                headers = {
                    "X-Trust-Proof": proof["jws"],
                    "X-KTP-Request-ID": f"request-{number}",
                    "Content-Type": "application/json",
                    **more.pop("headers", {}),
                }
                reply = await self.act(proof, headers=headers, **more)
                self.assertEqual(reply.status_code, status, reply.text)
        found = await self.recorded(5)
        self.assertEqual({r["reason"] for r in found}, {"REQUEST_MALFORMED"})
        self.assertEqual(self.written(), 0)

    async def test_a_certificate_that_is_revoked_before_the_action_is_done(self):
        await self.begin()
        proof = await self.issue()
        about = self.oracle.facts.about

        def late(question):
            self.zone.revoke(self.client("agent").identity)
            return about(question)

        with patch.object(self.oracle.facts, "about", late):
            reply = await self.act(proof)
        self.assertEqual(reply.status_code, 401, reply.text)
        self.assertEqual(reply.json()["error"]["code"], "AUTH_INVALID")
        self.assertEqual(self.written(), 0)
        (record,) = await self.recorded(1)
        self.assertEqual(record["reason"], "CALLER_NOT_ADMITTED")

    async def test_an_oracle_that_takes_too_long(self):
        await self.begin()
        proof = await self.issue()
        about = self.oracle.facts.about

        def slow(question):
            time.sleep(1)
            return about(question)

        with (
            patch.object(self.oracle.facts, "about", slow),
            patch.object(gate, "_LONGEST_WAIT", 0.1),
        ):
            reply = await self.act(proof)
        self.assertEqual(reply.status_code, 503)
        self.assertEqual(self.written(), 0)
        (record,) = await self.recorded(1)
        self.assertEqual(record["reason"], "ORACLE_UNAVAILABLE")

    async def test_every_program_has_to_work(self):
        """A program that cannot record anything does nothing."""
        await self.begin()
        proof = await self.issue()
        self.enforcer.program.checks.append(lambda: "something is wrong")
        reply = await self.act(proof)
        self.assertEqual(reply.status_code, 503)
        self.assertEqual(reply.json()["error"]["code"], "UNAVAILABLE")
        self.assertEqual(self.written(), 0)

    async def test_without_the_oracle_nothing_is_done(self):
        await self.begin()
        proof = await self.issue()
        stop, task = self.stopping
        stop.set()
        await task
        reply = await self.act(proof)
        self.assertEqual(reply.status_code, 503)
        self.assertEqual(reply.json()["error"], "ORACLE_UNAVAILABLE")
        self.assertEqual(self.written(), 0)

    async def test_the_connection_to_the_oracle_ends_with_the_program(self):
        await self.begin()
        await self.act(await self.issue())
        (link,) = self.enforcer.oracle._links.values()
        client = link._client
        _, stop, task = self.pep
        stop.set()
        await task
        with self.assertRaisesRegex(CallFailed, "closed"):
            await client.ask("GET", "/v1/health")


class WatchedCase(ActingCase):
    """Somebody else can write to the file with the protected data."""

    BYPASSES = "/v1/bypasses"

    def change_data(self, statement, *values):
        file = self.others["pep"] / "state.db"
        with closing(sqlite3.connect(file)) as db, db:
            self.assertEqual(db.execute(statement, values).rowcount, 1)

    async def events(self, event, kind="system_event"):
        port = self.body["programs"]["recorder"]["port"]
        reply = await self.client("auditor").get(
            f"https://localhost:{port}/v1/flight-recorder/records",
            params={"record_type": kind, "limit": 100},
        )
        entries = reply.json()["records"]
        self.hashes = {e["record"]["record_id"]: e["record_hash"] for e in entries}
        found = [entry["record"] for entry in entries]
        return [each for each in found if each["content"]["event"] == event]

    async def recorded_event(self, event):
        for _ in range(200):
            if found := await self.events(event):
                return found
            await asyncio.sleep(0.05)
        self.fail(event)

    async def bypasses(self, kind="operator"):
        reply = await self.client(kind).get(self.pep_url + self.BYPASSES)
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()["bypasses"]

    def add_report(self, decision_id):
        """Do again what was done, and say that this decision permitted it."""
        self.change_data(
            """INSERT INTO reports (replay_domain, request_id, agent_id, operation,
                   resource, parameters, written_at, decision_id)
               SELECT replay_domain, 'request-2', agent_id, operation, resource,
                      parameters, written_at, ? FROM reports""",
            decision_id,
        )


class Observing(WatchedCase):
    async def test_the_effect_of_an_action_is_recorded(self):
        await self.begin()
        done = (await self.act(await self.issue())).json()
        (record,) = await self.recorded_event("execution_observed")
        content = record["content"]
        self.assertEqual(content["decision_id"], done["decision_id"])
        self.assertEqual(content["evidence_state"], "effect_confirmed")

    async def test_what_was_done_under_stress_earns_trust(self):
        # So much stress leaves less trust. A larger action would need supervision.
        rules = changed(f"actions/{REPORT}/demand", 18)
        self.body = self.zone.declare(version=2, rules=rules)
        await self.begin()
        proof = await self.issue()
        await self.report(actions=100)
        with patch.object(acts, "_PAUSE", 0.05):
            reply = await self.act(proof)
            self.assertEqual(reply.status_code, 200, reply.text)
            await self.until(lambda: self.done_until_now().total.acts)
        done = reply.json()
        self.assertEqual(self.done_until_now().transactions, 1)
        (seen,) = await self.events("execution_observed")
        reference = self.hashes[seen["record_id"]]
        (record,) = await self.events("act_attested", "attestation")
        content = record["content"]
        self.assertEqual(content["decision_id"], done["decision_id"])
        self.assertEqual(content["attestation"]["friction"], 0.3134)
        self.assertEqual(content["attestation"]["transaction_ref"], reference)

    async def test_the_operator_hears_that_nothing_counts(self):
        """That stops nobody, but the agents get nothing for what they do."""
        await self.begin()
        elsewhere = patch.object(acts, "_PAGE", "/v1/elsewhere")
        with elsewhere, patch.object(acts, "_PAUSE", 0.05):
            with self.assertLogs("kinetic_trust_service.server", "WARNING"):
                reply = await self.act(await self.issue())
                self.assertEqual(reply.status_code, 200, reply.text)
                await self.until(
                    lambda: any("counted" in text for text in self.warned())
                )
            shown = await self.client("operator").get(self.pep_url + "/v1/status")
        self.assertRegex(" ".join(shown.json()["warnings"]), "not counted 1 acts")

    def warned(self):
        return [text for hint in self.enforcer.program.advice for text in hint()]

    def done_until_now(self):
        knowledge = self.oracle.knowledge
        with self.oracle.program.store.read() as db:
            return knowledge.acts.now(db, AGENT)

    async def test_something_that_was_done_after_a_refusal(self):
        await self.begin()
        await self.act(await self.issue())
        reply = await self.act(await self.issue(), "request-1")
        self.assertEqual(reply.status_code, 403)
        (refused,) = [
            each
            for each in await self.recorded(2)
            if each["supervision"] == "silent_veto"
        ]
        self.add_report(refused["record_id"])
        (closed,) = await self.recorded_event("bypass_closed")
        (found,) = await self.events("bypass_found")
        self.assertEqual(found["content"]["kind"], "refused")
        self.assertEqual(await self.bypasses(), [])
        (breach,) = (await self.do("GET", BREACHES))["breaches"]
        self.assertEqual(breach["breach_id"], closed["content"]["breach_id"])
        self.assertEqual(breach["agent_id"], AGENT)

    async def test_nothing_is_permitted_until_somebody_knows_what_it_was(self):
        await self.begin()
        await self.act(await self.issue())
        self.change_data("UPDATE reports SET parameters = '{}'")
        await self.until(self.enforcer.program.problems)
        reply = await self.act(await self.issue(), "request-2")
        self.assertEqual(reply.status_code, 403)
        self.assertEqual((await self.recorded(2))[-1]["reason"], "BYPASS_OPEN")
        (case,) = await self.bypasses("auditor")
        body = {"number": case["number"], "reason": "I have changed it for a test"}
        page = f"{self.pep_url}{self.BYPASSES}/close"
        for kind in (*KINDS, "oracle"):
            if kind not in ("pep", "operator"):
                with self.subTest(kind=kind):
                    reply = await self.client(kind).post(page, json=body)
                    self.assertEqual(reply.status_code, 403, reply.text)
                    reply = await self.client(kind).get(self.pep_url + self.BYPASSES)
                    allowed = kind == "auditor"
                    self.assertEqual(reply.status_code, 200 if allowed else 403)
        operator = self.client("operator")
        reply = await operator.post(page, json=body)
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(reply.json(), {"number": 1, "status": "closed"})
        (closed,) = await self.recorded_event("bypass_closed")
        self.assertRegex(closed["content"]["by"], "^operator:")
        reply = await self.act(await self.issue(), "request-3")
        self.assertEqual(reply.status_code, 200, reply.text)

    async def test_a_table_that_is_not_as_it_was(self):
        """The records of attempts could be wrong as well then."""
        await self.begin()
        proof = await self.issue()
        with closing(sqlite3.connect(self.others["pep"] / "state.db")) as db, db:
            db.execute("ALTER TABLE decisions RENAME TO others")
        reply = await self.act(proof)
        self.assertEqual(reply.status_code, 503)
        (problem,) = self.enforcer.program.problems()
        self.assertIn("form of the tables", problem)
        await self.recorded_event("protected_tables_altered")
        reply = await self.client("auditor").get(self.pep_url + self.BYPASSES)
        self.assertEqual(reply.status_code, 503)
        # It works again as soon as the tables are right.
        with closing(sqlite3.connect(self.others["pep"] / "state.db")) as db, db:
            db.execute("ALTER TABLE others RENAME TO decisions")
        reply = await self.act(await self.issue(), "request-2")
        self.assertEqual(reply.status_code, 200, reply.text)

    async def test_refusals_are_forgotten_with_their_records(self):
        records = self.body["records"]
        records["kept"]["authorization_decision"]["days"] = 400
        self.body = self.zone.declare(version=2, records=records)
        await self.begin()
        self.assertIn(self.enforcer.bypasses.forget, self.enforcer.program.jobs)
        self.assertIn(self.enforcer.questions.tidy, self.enforcer.program.jobs)
        self.assertEqual(self.enforcer.bypasses.kept_days, 400)


class SetBack(WatchedCase):
    """The Oracle knows nothing of a breach any more that came after the copy."""

    async def set_back(self, *, recorder):
        """Put an old copy in the place of the database. Return a proof from before, and
        how far the Oracle was. Without the ``recorder``, that one misses the breach."""
        await self.begin()
        proof = await self.issue()
        self.file, copy = self.home / "state.db", self.home / "copy"
        with (
            closing(sqlite3.connect(self.file)) as now,
            closing(sqlite3.connect(copy)) as db,
        ):
            now.backup(db)
        copy.chmod(0o600)
        if not recorder:
            await self.end(self.recorder)
        breach = {
            "agent_id": AGENT,
            "entry_class": "misattestation",
            "breached_at": self.at(),
            "affected": ["zone:test"],
            "reason": "It said that it had asked",
        }
        reply = await self.ask("POST", BREACHES, breach)
        self.assertEqual(reply.headers[STOP], "complete")
        known = self.oracle._progress.now()
        if recorder:
            await self.until(self.all_is_sent)
        await self.end((self.oracle.program, *self.stopping))
        self.right = self.home / "right"
        self.file.replace(self.right)
        copy.replace(self.file)
        if not recorder:
            await self.start_recorder()
        return proof, known

    def all_is_sent(self):
        with self.oracle.program.store.read() as db:
            return db.execute("SELECT count(*) FROM outbox").fetchone() == (0,)

    async def begin_again(self):
        """Start the Oracle, and wait until the enforcement point has heard of it."""
        # Nobody has a connection to the new one yet.
        self.clients.clear()
        await self.begin_oracle()
        await self.until(lambda: (self.oracle.stops.last or {}).get("took_ms"))

    async def test_only_the_enforcement_point_can_know(self):
        _, known = await self.set_back(recorder=False)
        # After the second start, its numbers are higher than those that were lost.
        for _ in range(2):
            await self.begin_again()
            # It finds nothing wrong with itself.
            await self.until(lambda: not self.oracle.program.problems())
            status = await self.client("operator").get(f"{self.pep_url}/v1/status")
            self.assertIn("is an old copy. Put the right one back", status.text)
            # The enforcement point decides nothing.
            reply = await self.act(await self.issue(), "request-2")
            self.assertEqual(reply.status_code, 503, reply.text)
            self.assertEqual(reply.json()["error"]["code"], "UNAVAILABLE")
            await self.end((self.oracle.program, *self.stopping))
        self.assertEqual(self.written(), 0)
        (event,) = await self.recorded_event("oracle_set_back")
        found = event["content"]
        self.assertEqual(found["oracle"], self.oracle.program.store.owner)
        had = {"run": known["run"], "revision": known["revision"]}
        self.assertEqual(found["had"], had)
        self.assertLess(found["has"]["former"]["revision"], known["revision"])
        # Only the operator can take it as it is.
        await self.begin_again()
        give = {"oracle": "oracle-1", "reason": "The disk is gone", "loses": True}
        reply = await self.client("operator").post(
            f"{self.pep_url}/v1/charge/give", json=give
        )
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(self.enforcer.program.problems(), [])
        # It hears that when it asks the next time.
        await self.until(lambda: not self.oracle.program.problems())
        reply = await self.act(await self.issue(), "request-3")
        self.assertEqual(reply.status_code, 200, reply.text)

    async def test_the_right_one_is_back(self):
        """The Flight Recorder has refused the copy, so there is nothing of it."""
        proof, _ = await self.set_back(recorder=True)
        await self.begin_again()
        problems = self.oracle.program.problems
        await self.until(lambda: "SENDER_IS_BEHIND" in " ".join(problems()))
        self.assertIn("is an old copy", " ".join(self.enforcer.program.problems()))
        self.assertEqual((await self.act(proof)).status_code, 503)
        await self.end((self.oracle.program, *self.stopping))
        self.right.replace(self.file)
        await self.begin_again()
        await self.until(lambda: not self.oracle.program.problems())
        self.assertEqual(self.enforcer.program.problems(), [])
        # It knows of the breach.
        with self.assertRaisesRegex(AssertionError, "403 != 201.*is not reconciled"):
            await self.issue()
        await self.recorded_event("oracle_has_all_again")


class Stopping(ActingCase):
    def state(self, **changes):
        """Say how far the Oracle is now, as it does with each stop."""
        return {**self.oracle._progress.now(), **changes}

    async def test_only_the_oracle_sends_stops(self):
        await self.begin()
        body = {"event": "proof_revoked", "agent_id": AGENT, "state": self.state()}
        for kind in (*KINDS, "oracle"):
            if kind == "pep":
                continue
            with self.subTest(kind=kind):
                reply = await self.client(kind).post(self.pep_url + STOPS, json=body)
                expected = 204 if kind == "oracle" else 403
                self.assertEqual(reply.status_code, expected, reply.text)

    async def test_the_form_of_a_stop(self):
        await self.begin()
        right = {"event": "proof_revoked", "agent_id": None, "state": self.state()}
        for body in (
            {},
            *({k: v for k, v in right.items() if k != name} for name in right),
            {**right, "event": 5},
            {**right, "agent_id": 5},
            {**right, "more": 1},
            {**right, "state": None},
            {**right, "state": {"run": "x"}},
            {**right, "state": self.state(epoch=0)},
            {**right, "state": self.state(revision="1")},
            {**right, "state": self.state(more=1)},
            {**right, "state": self.state(former={"run": "x"})},
            {**right, "state": self.state(former={"run": None, "revision": 1})},
            {**right, "state": self.state(former={"run": "x", "revision": "1"})},
        ):
            with self.subTest(body=body):
                reply = await self.client("oracle").post(
                    self.pep_url + STOPS, json=body
                )
                self.assertEqual(reply.status_code, 400, reply.text)

    async def test_the_oracle_hears_that_it_was_confirmed(self):
        await self.begin()
        before = self.enforcer.gate._stops_for(AGENT)
        reply = await self.ask("POST", SOUL, self.soul("veto"))
        self.assertEqual(reply.headers[STOP], "complete")
        self.assertNotEqual(self.enforcer.gate._stops_for(AGENT), before)

    async def test_what_the_operator_takes_away_ends_at_once(self):
        await self.begin()
        proof = await self.issue()
        self.assertEqual((await self.act(proof)).status_code, 200)
        breach = {
            "agent_id": AGENT,
            "entry_class": "misattestation",
            "breached_at": self.at(),
            "affected": ["zone:test"],
            "reason": "It said that it had asked",
        }
        reply = await self.ask("POST", BREACHES, breach)
        self.assertEqual(reply.headers[STOP], "complete")
        reply = await self.act(proof, "request-2")
        self.assertEqual(reply.status_code, 403, reply.text)
        self.assertEqual(self.written(), 1)
        reasons = [r["reason"] for r in await self.recorded(2)]
        self.assertIn("REPAIR_UNRECONCILED", reasons)


if __name__ == "__main__":
    unittest.main()
