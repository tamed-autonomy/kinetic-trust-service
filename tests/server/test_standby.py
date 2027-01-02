"""Two Oracles in one zone. One is in charge, and the other one can take over."""

import asyncio
import io
import json
import shutil
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from kinetic_trust_service.server.agent import Agent
from kinetic_trust_service.server.common import leading
from kinetic_trust_service.server.common.asking import ask_status
from kinetic_trust_service.server.common.client import CallFailed
from kinetic_trust_service.server.common.declaration import (
    load_declaration,
    read_operator_key,
)
from kinetic_trust_service.server.common.files import write_public
from kinetic_trust_service.server.common.mirror import (
    UP_TO_DATE,
    Rows,
    note_up_to_date,
)
from kinetic_trust_service.server.common.program import ProgramRefused
from kinetic_trust_service.server.common.publication import PublicationRefused
from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.restored import add_copy
from kinetic_trust_service.server.common.start import serve
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.enforcement import charge
from kinetic_trust_service.server.oracle import app, publishing, standby
from kinetic_trust_service.server.oracle.app import UPGRADES, Oracle, open_oracle
from kinetic_trust_service.server.oracle.standby import OWN, Standby
from kinetic_trust_service.server.published import look
from kinetic_trust_service.server.recorder.app import main as recorder
from kinetic_trust_service.server.sense import Sensor

from .oracle import OTHER, registration
from .test_agent import WRITE
from .test_enforcement_program import ActingCase
from .test_oracle import BREACHES, RESTRICTIONS
from .test_oracle_issuing import STOP
from .test_restored import RestoredCase
from .zone import AGENT, PASSPHRASE, Zone, another_port

ONE, TWO = "oracle-1", "oracle-2"
AGENTS = "/v1/agents"
# Everything goes faster here.
SILENCE = 4


def ktp_id(name):
    return f"oracle:zone:test:{name}"


# What says of a database only how far that is.
ITS_OWN = {"mirror", "filling", "up_to_date", "waiting"}


class Tables(unittest.TestCase):
    def test_every_table_belongs_to_one_or_to_both(self):
        """Whoever adds a table has to decide that. A table that both have, but only one
        of them fills, would be empty after somebody else takes over."""
        both = {
            *("absences", "acts", "agent_dormancy", "agent_reading", "agent_score"),
            *("agents", "ambient_profiles", "assessments", "attestation_statements"),
            *("attestations", "breach_changes", "breaches", "bypassed", "contests"),
            *("daily", "definitions", "former_agents", "former_mirrors"),
            *(
                "harm_raised",
                "histories",
                "last_look",
                "led_to",
                "measurements",
                "noted_scores",
                "outbox",
            ),
            *("party_keys", "reconciled", "repairs", "seen_tier", "silent_feeds"),
            *("restrictions", "soul_answers", "statements"),
            # Whoever has the data of a restored program has its gap as well.
            "restored",
        }
        one = {
            *("owner", "floors", "signing_keys", "receipts", "witness", "unnamed"),
            *("proofs", "runs"),
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.db"
            Store.create(path, owner=ktp_id(ONE), upgrades=UPGRADES)
            with Store.look(path) as db:
                query = "SELECT name FROM sqlite_master WHERE type = 'table'"
                names = db.execute(query).fetchall()
            found = {name for (name,) in names} - {"sqlite_sequence"}
        self.assertEqual(found, both | one | ITS_OWN)
        self.assertEqual(OWN, one)


class Making(unittest.TestCase):
    def test_the_command_makes_each_of_them(self):
        zone = Zone(self)
        body = zone.declare()
        create = "create", "--zone", str(zone.directory)

        def make(name, *more):
            place = str(zone.home / name)
            with (
                redirect_stdout(io.StringIO()) as out,
                redirect_stderr(io.StringIO()) as error,
            ):
                code = app.main([*create, place, *more])
            self.assertEqual(
                "Create" in out.getvalue() or "Give" in out.getvalue(), not code
            )
            return code or Path(place), error.getvalue()

        code, said = make("too early", "--standby")
        self.assertEqual(code, 1)
        self.assertIn("ktp-oracle: the zone declares no standby\n", said)
        body["programs"]["oracle"]["standby"] = {
            **body["programs"]["oracle"],
            **{"name": TWO, "port": another_port(body["programs"])},
        }
        zone.declare(version=2, programs=body["programs"])
        for name, more in ((ONE, ()), (TWO, ("--standby",))):
            place, _ = make(name, *more)
            with Store.look(place / "state.db") as db:
                (owner,) = db.execute("SELECT ktp_id FROM owner").fetchone()
            self.assertEqual(owner, ktp_id(name))

    def test_only_an_oracle_has_a_standby(self):
        with redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit):
            recorder(["create", "x", "--zone", "y", "--standby"])
        self.assertIn("unrecognized arguments: --standby", error.getvalue())


class PairCase(ActingCase):
    """Both Oracles run, as the command would run them."""

    def setUp(self):
        super().setUp()
        self.declare_standby()
        self.homes = {ONE: self.home, TWO: self.make(TWO)}
        self.made, self.ends = {}, {}
        for module, name, value in (
            (charge, "_SILENCE", SILENCE),
            (leading, "_REPORT_EVERY", 1),
            (leading, "_LEASE", SILENCE - 1),
            # A busy computer is no slow standby.
            (leading, "_SLOW", 60),
            (standby, "_PAUSE", 0.1),
            (app, "_PAUSE", 0.1),
        ):
            self.enterContext(patch.object(module, name, value))

    def declare_standby(self):
        there = {**self.body["programs"]["oracle"], "name": TWO}
        there["port"] = another_port(self.body["programs"])
        self.body["programs"]["oracle"]["standby"] = there
        self.declare(version=2)

    def declare(self, **changes):
        self.body |= changes
        self.zone.declare(**{k: v for k, v in self.body.items() if k != "zone"})

    def make(self, name):
        return self.zone.program("oracle", name=name, upgrades=UPGRADES)

    async def begin(self, **more):
        await super().begin(**more)
        await self.until(self.is_complete)

    async def begin_oracle(self):
        """This takes the place of the one Oracle of other tests."""
        for name in self.homes:
            await self.run_oracle(name)
        await self.until(lambda: self.leader() is not None)
        self.turn_to(self.leader())

    async def run_oracle(self, name):
        stop = asyncio.Event()
        arguments = self.homes[name], self.zone.directory
        made = await asyncio.to_thread(open_oracle, *arguments, ask=self.fail)

        def note(found):
            self.made[name] = found

        note(made)
        task = asyncio.create_task(serve(made, stop, note=note))
        self.ends[name] = stop, task
        self.addAsyncCleanup(self.stop, name)
        await self.until(lambda: made.program.port is not None or task.done())

    async def stop(self, name):
        stop, task = self.ends[name]
        stop.set()
        await asyncio.gather(task, return_exceptions=True)

    def leader(self):
        """Return the name of the one that knows that it is in charge."""
        for name, made in self.made.items():
            if isinstance(made, Oracle) and made.program.port is not None:
                return name
        return None

    def turn_to(self, name):
        """Ask this one from now on."""
        self.oracle = self.made[name]
        self.url = self.oracle.program.url

    def shown(self):
        return self.enforcer.charge.shown()

    def is_complete(self):
        found = self.shown()
        return {found["in_charge"], found["complete"]} == {ktp_id(ONE), ktp_id(TWO)}

    async def lose(self, name):
        """End one of them, and wait until the other one is in charge."""
        await self.stop(name)
        (other,) = {ONE, TWO} - {name}
        await self.until(lambda: self.leader() == other)
        self.turn_to(other)
        await self.until(lambda: not self.oracle.program.problems())

    async def until(self, condition):
        """Two programs that begin and end take their time."""
        for _ in range(4000):
            if condition():
                return
            await asyncio.sleep(0.01)
        self.fail("this has not happened within 40 seconds")

    def rows(self, name):
        """Return everything that both have, as one of them has it."""
        found = {}
        with self.made[name].program.store.read() as db:
            place = db.execute("SELECT place FROM mirror").fetchone()[0]
            query = "SELECT name FROM sqlite_master WHERE type = 'table'"
            for (table,) in db.execute(query).fetchall():
                if table in OWN or table in ITS_OWN:
                    continue
                there = table
                if table == "outbox" and place == "second":
                    there = "waiting"
                if table != "sqlite_sequence":
                    rows = db.execute(f"SELECT * FROM {there}").fetchall()
                    found[table] = sorted(rows, key=repr)
        return found


class Beginning(PairCase):
    async def test_from_two_new_programs_to_one_in_charge(self):
        await self.begin()
        self.assertEqual(self.leader(), ONE)
        self.assertIsInstance(self.made[TWO], Standby)
        reply = await self.act(await self.issue())
        self.assertEqual(reply.status_code, 200, reply.text)
        # Whatever the one in charge has, the other one has it as well.
        await self.until(lambda: self.rows(ONE) == self.rows(TWO))
        self.assertTrue(self.rows(TWO)["agents"])
        self.assertTrue(self.rows(TWO)["measurements"])

    async def test_what_everybody_can_see(self):
        await self.begin()
        operator = self.client("operator")
        urls = [self.made[name].program.url for name in (ONE, TWO)]
        shown = [(await operator.get(f"{url}/v1/status")).json() for url in urls]
        self.assertEqual(
            [each["charge"] for each in shown],
            [
                {"in_charge": True, "standby": ktp_id(TWO), "complete": True},
                {"in_charge": False, "follows": ktp_id(ONE), "complete": True},
            ],
        )
        self.assertEqual([each["problems"] for each in shown], [[], []])
        self.assertEqual([each["warnings"] for each in shown], [[], []])
        for url in urls:
            self.assertEqual((await operator.get(f"{url}/v1/health")).status_code, 200)
        found = (await operator.get(f"{urls[0]}/.well-known/ktp-zone")).json()
        self.assertEqual(found["trust_oracle"]["url"], urls[0])

    async def test_each_of_them_says_what_is_wrong(self):
        await self.begin()
        with patch.object(self.oracle.leading, "_confirmed", -1000):
            problems = self.oracle.program.problems()
        self.assertRegex(problems[0], "in charge was not confirmed")
        with patch.object(self.made[TWO].side, "_why", "nobody has said so"):
            self.assertEqual(self.made[TWO].program.problems(), ["nobody has said so"])
        with patch.object(self.oracle.leading, "_unheard", "it is away"):
            warnings = (await self.do("GET", "/v1/status"))["warnings"]
        self.assertIn("nobody knows whether oracle-2 could take over", str(warnings))

    async def test_nothing_goes_on_after_the_end(self):
        def asking():
            return [each.name for each in threading.enumerate()].count("ktp-waiting")

        before = asking()
        await self.begin()
        self.assertEqual(asking(), before + 2)
        for name in (ONE, TWO):
            await self.stop(name)
        self.assertEqual(asking(), before)

    async def test_the_standby_does_no_work(self):
        await self.begin()
        there = self.made[TWO].program.url
        for method, path, kind in (
            ("GET", AGENTS, "operator"),
            ("POST", "/v1/trust-proofs", "agent"),
            ("GET", "/.well-known/ktp-zone", "agent"),
            ("POST", "/v1/sensors/x/readings", "sensor"),
            ("DELETE", "/nothing", "auditor"),
        ):
            with self.subTest(path=path):
                reply = await self.client(kind).request(method, there + path)
                self.assertEqual(reply.status_code, 503)
                self.assertEqual(reply.json()["error"]["code"], "NOT_IN_CHARGE")

    async def test_the_standby_changes_nothing_that_both_have(self):
        """Not even in a job of its own. The next change would not fit any more."""
        await self.begin()
        store, seen = self.made[TWO].program.store, []

        class Follower:
            def attach(self, db):
                self.rows = Rows(db, OWN - {"receipts"})

            def begin(self):
                self.rows.forget()

            def end(self, db, *, wait):
                seen.extend(table for table, *_ in self.rows.take())

        store.share(Follower())
        before = self.rows(ONE)
        program = self.made[TWO].program
        # These are all that it has to do by itself.
        for job in program.jobs:
            await asyncio.to_thread(job)
        with program.store.write() as db:
            program.record(db, {"event": "anything"})
        await self.until(lambda: "receipts" in seen)
        self.assertEqual(set(seen) - {"outbox", "sqlite_sequence", "receipts"}, set())
        self.assertEqual(before.keys(), self.rows(TWO).keys())

    async def test_nobody_waits_for_a_program_on_the_event_loop(self):
        """Otherwise one that does not answer would hold up everybody."""
        await self.begin()
        seen = []
        given = self.oracle.leading._standby.take

        def look(change):
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                seen.append("thread")
            else:
                seen.append("loop")
            return given(change)

        with patch.object(self.oracle.leading._standby, "take", look):
            await self.act(await self.issue())
            await self.report()
            await self.until(lambda: len(seen) > 5)
        self.assertEqual(set(seen), {"thread"})

    async def test_a_zone_that_declares_a_standby_later(self):
        """What the Oracle has so far goes to the new one."""
        first = self.body["programs"]["oracle"]
        second = first.pop("standby")
        self.declare(version=3)
        del self.homes[TWO]
        # A zone with one Oracle needs nobody that says who is in charge.
        with patch.object(PairCase, "is_complete", lambda case: True):
            await self.begin()
        self.assertIsNone(self.oracle.program.charge)
        agents = await self.do("GET", AGENTS)
        await self.stop(ONE)
        await self.end(self.pep)
        await self.end(self.recorder)
        first["standby"] = second
        self.declare(version=4)
        self.homes[TWO] = self.make(TWO)
        self.clients.clear()
        await self.start_recorder()
        self.pep = await self.start_pep()
        await self.begin_oracle()
        await self.until(self.is_complete)
        self.assertEqual(self.leader(), ONE)
        self.assertEqual(await self.do("GET", AGENTS), agents)
        self.assertEqual(self.rows(ONE)["agents"], self.rows(TWO)["agents"])


class TakingOver(PairCase):
    async def test_the_one_in_charge_is_lost(self):
        await self.begin()
        proof = await self.issue()
        for name in ("request-1", "request-2"):
            reply = await self.act(proof, name)
        before = self.rows(ONE)
        agents = await self.do("GET", AGENTS)
        breach = {
            "agent_id": OTHER,
            "entry_class": "act-outside-decision",
            "breached_at": self.at(),
            "affected": ["zone:test"],
            "reason": "It wrote another report",
        }
        await self.do("POST", AGENTS, registration(agent_id=OTHER), status=201)
        await self.lose(ONE)
        self.assertEqual(self.shown()["in_charge"], ktp_id(TWO))
        self.assertIsNone(self.shown()["complete"])
        found = await self.do("GET", AGENTS)
        self.assertEqual(len(found["agents"]), 2)
        self.assertIn(agents["agents"][0]["agent_id"], str(found))
        self.assertEqual(self.rows(TWO)["definitions"], before["definitions"])
        # Nobody here knows this proof, and it would have ended soon in any case.
        reply = await self.act(proof, "request-3")
        self.assertEqual(reply.status_code, 401, reply.text)
        reply = await self.act(await self.issue(), "request-4")
        self.assertEqual(reply.status_code, 200, reply.text)
        await self.do("POST", "/v1/breaches", breach, status=201)
        reply = await self.ask("POST", "/v1/trust-proofs", self.wish(), kind="agent")
        self.assertEqual(reply.status_code, 403, reply.text)

    async def test_what_is_stopped_stays_stopped(self):
        await self.begin()
        for body in (
            self.restriction(effectBytes=900),
            self.restriction("silent_veto"),
        ):
            await self.do("POST", RESTRICTIONS, body, status=201)
        lifted = {"number": 1, "reason": "It has been moved"}
        await self.do("POST", f"{RESTRICTIONS}/lift", lifted)
        await self.lose(ONE)
        (found,) = (await self.do("GET", RESTRICTIONS))["restrictions"]
        self.assertEqual((found["number"], found["supervision"]), (2, "silent_veto"))
        reply = await self.act(await self.issue())
        self.assertEqual(reply.status_code, 403, reply.text)
        self.assertIn("operator has stopped", reply.text)
        await self.do("POST", f"{RESTRICTIONS}/lift", {**lifted, "number": 2})
        reply = await self.act(await self.issue(), "request-2")
        self.assertEqual(reply.status_code, 200, reply.text)
        # No number is used twice, whoever gives them.
        body = self.restriction(effectBytes=900)
        found = await self.do("POST", RESTRICTIONS, body, status=201)
        self.assertEqual(found["number"], 3)

    async def test_it_comes_back_and_follows(self):
        await self.begin()
        await self.lose(ONE)
        await self.do("POST", AGENTS, registration(agent_id=OTHER), status=201)
        await self.run_oracle(ONE)
        await self.until(self.is_complete)
        self.assertEqual(self.leader(), TWO)
        self.assertEqual(self.rows(ONE)["agents"], self.rows(TWO)["agents"])
        # And then the other way round.
        await self.lose(TWO)
        self.assertEqual(len((await self.do("GET", AGENTS))["agents"]), 2)
        reply = await self.act(await self.issue())
        self.assertEqual(reply.status_code, 200, reply.text)

    async def test_no_record_is_lost(self):
        """What the Flight Recorder had not confirmed yet comes from the other one."""
        await self.begin()
        await self.end(self.recorder)
        await self.do("POST", AGENTS, registration(agent_id=OTHER), status=201)
        (waiting,) = [
            record
            for record in self.waiting_records(ONE)
            if record["content"].get("event") == "agent_registered"
            and record["agent_id"] == OTHER
        ]
        with patch.object(charge, "_SILENCE", 1000):
            await self.stop(ONE)
            await self.start_recorder()
        await self.until(lambda: self.leader() == TWO)
        self.turn_to(TWO)
        await self.until(lambda: not self.waiting_records(TWO))
        page = "/v1/flight-recorder/records"
        reply = await self.client("auditor").get(
            f"https://localhost:{self.body['programs']['recorder']['port']}{page}",
            params={"record_id": waiting["record_id"]},
        )
        (entry,) = reply.json()["records"]
        self.assertEqual(entry["sender"], ktp_id(TWO))
        self.assertEqual(entry["record"], waiting)

    async def test_somebody_hears_that_a_record_has_arrived(self):
        """The one in charge starts again, and nobody says for a while that it is. If it
        sent its records just then, nobody would note what follows from their receipts."""
        await self.begin()
        await self.end(self.recorder)
        body = {
            "agent_id": AGENT,
            "entry_class": "misattestation",
            "breached_at": self.at(),
            "affected": ["customer 12"],
            "reason": "It said that it had asked",
        }
        await self.do("POST", "/v1/breaches", body, status=201)
        self.assertEqual(self.confirmed(ONE), [None])
        with patch.object(charge, "_SILENCE", 1000):
            await self.stop(ONE)
            await self.start_recorder()
            away = Refusal(503, "UNAVAILABLE", "It is just starting")
            with patch.object(self.enforcer.charge, "ask", side_effect=away) as ask:
                await self.run_oracle(ONE)
                await self.until(lambda: ask.call_count >= 20)
                self.assertTrue(self.waiting_records(ONE))
            await self.until(lambda: self.leader() == ONE)
            self.turn_to(ONE)
            # Until then, the other one could take over.
            await self.until(lambda: not self.oracle.program.problems())
        await self.until(lambda: not self.waiting_records(ONE))
        self.assertIsNotNone(*self.confirmed(ONE))

    def confirmed(self, name):
        with self.made[name].program.store.read() as db:
            found = db.execute("SELECT confirmed_at FROM breaches").fetchall()
        return [at for (at,) in found]

    def waiting_records(self, name):
        with self.made[name].program.store.read() as db:
            rows = db.execute("SELECT raw FROM outbox ORDER BY number")
            return [json.loads(raw) for (raw,) in rows]

    async def test_the_records_say_who_was_in_charge(self):
        await self.begin()
        await self.lose(ONE)
        events = await self.events()
        self.assertEqual(
            [
                (event["event"], event["in_charge"])
                for event in events
                if event["event"] in ("oracle_in_charge", "standby_complete")
            ],
            [
                ("oracle_in_charge", ktp_id(ONE)),
                ("standby_complete", ktp_id(ONE)),
                ("oracle_in_charge", ktp_id(TWO)),
            ],
        )
        started = [
            event["in_charge"]
            for event in events
            if event["event"] == "program_started" and "in_charge" in event
        ]
        self.assertEqual(sorted(started), [False, False, True, True])

    async def events(self):
        page = "/v1/flight-recorder/records?record_type=system_event&limit=100"
        port = self.body["programs"]["recorder"]["port"]
        reply = await self.client("auditor").get(f"https://localhost:{port}{page}")
        return [entry["record"]["content"] for entry in reply.json()["records"]]

    async def test_the_operator_gives_it_to_the_other_one(self):
        """Both go on, each with the other part."""
        await self.begin()
        port = self.body["programs"]["pep"]["port"]
        body = {
            "oracle": TWO,
            "reason": "The first one gets a new disk",
            "loses": False,
        }
        reply = await self.client("operator").post(
            f"https://localhost:{port}/v1/charge/give", json=body
        )
        self.assertEqual(reply.status_code, 200, reply.text)
        await self.until(lambda: self.leader() == TWO)
        await self.until(self.is_complete)
        self.assertIsInstance(self.made[ONE], Standby)
        self.turn_to(TWO)
        await self.until(lambda: not self.oracle.program.problems())
        reply = await self.act(await self.issue())
        self.assertEqual(reply.status_code, 200, reply.text)
        await self.until(lambda: self.rows(ONE) == self.rows(TWO))

    async def test_the_public_files_come_from_the_one_in_charge(self):
        place = self.zone.home / "public"
        place.mkdir(mode=0o755)
        for name in ("_PAUSE", "_AGAIN"):
            self.enterContext(patch.object(publishing, name, 0.1))
        self.declare(version=3, published=str(place))
        await self.begin()
        await self.until((place / "revoked.pem").exists)

        def told(name):
            """Tell whether everything there is from this one, and right."""
            try:
                pages = look(place, self.body["authority"]).pages
            except PublicationRefused:
                # One file is replaced after the other, so they need not fit just now.
                return False
            program = self.made[name].program
            return (
                pages["ktp-zone"]["trust_oracle"]["url"] == program.url
                and pages["keys.json"] == program.keys.public_list()
            )

        await self.until(lambda: told(ONE))
        await self.lose(ONE)
        await self.until(lambda: told(TWO))


class Following(PairCase, RestoredCase):
    """Agents, sensors and people find the one in charge by themselves."""

    def declaration(self):
        directory = self.zone.directory
        raw = (directory / "declaration.json").read_bytes()
        return load_declaration(raw, read_operator_key(directory)[0])

    def join(self, kind, name, member):
        found = member(self.zone.issue(kind, name), self.declaration())
        self.addAsyncCleanup(found.close)
        return found

    async def test_an_agent_goes_on(self):
        await self.begin()
        await self.report()
        agent = self.join("agent", "somebody", Agent)
        await agent.act(*WRITE)
        await self.lose(ONE)
        await self.report()
        # The proof of the former one is of no use any more.
        agent._proofs.clear()
        done = await agent.act(*WRITE)
        self.assertEqual(done.outcome, "written")
        self.assertEqual((await agent.contests())["contests"], [])

    async def test_a_proof_of_the_former_one(self):
        """The enforcement point does not know it, so the agent asks for another one."""
        await self.begin()
        await self.report()
        agent = self.join("agent", "somebody", Agent)
        await agent.act(*WRITE)
        await self.lose(ONE)
        await self.report()
        ((operation, (proof, ends)),) = agent._proofs.items()
        agent._proofs[operation] = proof, ends + 1000
        done = await agent.act(*WRITE)
        self.assertEqual(done.outcome, "written")

    async def test_a_sensor_goes_on(self):
        await self.begin()
        sensor = self.join("sensor", "monitor", Sensor)
        await sensor.report("anomaly", 11)
        await self.lose(ONE)
        # It was connected to the former one, and nobody knows what arrived there.
        with self.assertRaises(CallFailed):
            await sensor.report("anomaly", 12)
        self.assertEqual(await self.heard("anomaly"), None)
        await sensor.report("anomaly", 13)
        self.assertIsNotNone(await self.heard("anomaly"))

    async def heard(self, name):
        """Return the time of the reading that the Oracle has."""
        feeds = (await self.do("GET", "/v1/sensors"))["feeds"]
        (found,) = [each for each in feeds if each["feed"] == name]
        return found["observed_at"]

    async def test_a_command_finds_it(self):
        await self.begin()
        self.assertIn(AGENT, await self.command("agent", "list"))
        await self.lose(ONE)
        self.assertIn(AGENT, await self.command("agent", "list"))
        await self.stop(TWO)
        text = (
            "ktp-admin: nobody in charge answers (oracle:zone:test:oracle-1: "
            "ConnectError; oracle:zone:test:oracle-2: ConnectError)",
        )
        await self.command("agent", "list", check=self.terminal.refused, text=text)

    async def test_the_state_of_each_of_them(self):
        await self.begin()
        printed = await self.command("program", "status", "oracle")
        self.assertEqual(
            printed,
            f"{ktp_id(ONE)} is healthy.\n"
            f"  It is in charge, and {ktp_id(TWO)} can take over.\n"
            f"{ktp_id(TWO)} is healthy.\n"
            f"  It follows {ktp_id(ONE)}, and can take over.\n",
        )
        await self.lose(ONE)
        printed = await self.command(
            *("program", "status", "oracle"),
            check=self.terminal.refused,
            text=(f"ktp-admin: {ktp_id(ONE)}: ConnectError\n",),
        )
        self.assertIn(f"{ktp_id(TWO)} is healthy.\n", printed)
        self.assertIn(
            f"  It is in charge, and {ktp_id(ONE)} cannot take over now.\n", printed
        )
        self.assertIn(
            f"  look at: {ONE} ", await self.command("program", "status", "pep")
        )

    async def test_the_keys_of_each_of_them(self):
        """Each signs with keys of its own. So a key can only be changed where it is,
        also if that one is not in charge now."""
        await self.begin()
        await self.lose(ONE)
        await self.run_oracle(ONE)
        await self.until(self.is_complete)
        keys = {name: self.made[name].program.keys for name in (ONE, TWO)}

        def current(name):
            return keys[name].current("trust-proof").kid

        first = {name: current(name) for name in keys}
        printed = await self.command("key", "list", "oracle")
        one, two = printed.split(f"{TWO}:\n")
        self.assertTrue(one.startswith(f"{ONE}:\n"))
        self.assertIn(f"  {first[ONE]}  until", one)
        self.assertIn(f"  {first[TWO]}  until", two)

        words = "key", "rotate", "oracle", "trust-proof"
        refused = {"check": self.terminal.refused}
        text = (f"each has keys of its own. Say which one with --at: {ONE} or {TWO}",)
        await self.command(*words, **refused, text=text)
        await self.command(*words, "--at", "oracle-3", **refused, text=text)
        self.assertEqual({name: current(name) for name in keys}, first)
        for name in (TWO, ONE):
            printed = await self.command(*words, "--at", name)
            self.assertIn(f"{current(name)} signs now", printed)
            self.assertNotEqual(current(name), first[name])

        words = "key", "revoke", "oracle"
        why = "--reason", "key_compromise"
        for name in (TWO, ONE):
            kid = current(name)
            await self.command(*words, kid, *why)
            self.assertTrue(keys[name].listed("trust-proof")[kid].revoked)
            self.assertNotEqual(current(name), kid)
        await self.command(*words, kid, *why, **refused, text=("no program lists",))

        # The operator has to know that there could be more.
        kid = current(TWO)
        await self.stop(ONE)
        lost = f"{ktp_id(ONE)}: ConnectError"
        printed = await self.command("key", "list", "oracle", **refused, text=(lost,))
        self.assertIn(current(TWO), printed)
        await self.command(*words, "x", *why, **refused, text=(lost,))
        await self.command(*words, kid, *why)
        self.assertNotEqual(current(TWO), kid)

    async def test_the_operator_says_who_is_in_charge(self):
        await self.begin()
        printed = await self.command("oracle", "show")
        self.assertIn(f"{ONE} is in charge.\n", printed)
        self.assertIn(f"{TWO} has everything, and can take over.\n", printed)
        words = "oracle", "give", TWO, "--reason", "A new disk"
        self.assertIn(f"{TWO} is in charge now.", await self.command(*words))
        await self.until(lambda: self.leader() == TWO)
        await self.until(self.is_complete)
        self.assertIn(f"{TWO} is in charge.\n", await self.command("oracle", "show"))
        await self.command(*words, check=self.terminal.refused, text=("already",))

    async def test_the_state_of_the_one_in_charge(self):
        """The command that ends the wait of a restored one asks what else is wrong."""
        await self.begin()
        await self.lose(ONE)
        await self.run_oracle(ONE)
        await self.until(self.is_complete)
        program = self.made[TWO].program
        options = SimpleNamespace(
            directory=self.zone.directory,
            identity=self.robin,
            passphrase_file=None,
            program="oracle",
        )
        with patch.object(program, "problems", lambda **_: ["something else"]):
            found = await asyncio.to_thread(ask_status, options)
        self.assertEqual(found["component_id"], ktp_id(TWO))
        self.assertEqual(found["problems"], ["something else"])


class Restoring(PairCase, RestoredCase):
    def note_restore(self):
        """Let the one in charge be from a copy, and nobody has said more about it."""
        program = self.oracle.program
        with program.store.write() as db:
            add_copy(
                db,
                **{
                    "was": ktp_id("oracle-0"),
                    "copied_at": program.clock.milliseconds(),
                },
                **{"newest": 1, "digest": "sha256:a", "replay_domain": 1},
                **{"receipts": [], "waiting": [], "missing": []},
                **{"lost": None, "at_most": False, "forgotten": False},
            )
        program.restored.read()

    async def test_nobody_forgets_that_something_is_missing(self):
        """The standby has the same data, so it has to wait for the operator as well."""
        await self.begin()
        await asyncio.to_thread(self.note_restore)
        self.assertRegex(" ".join(self.oracle.program.problems()), "from a copy")
        standby = self.made[TWO].program
        await self.until(lambda: "from a copy" in " ".join(standby.problems()))
        await self.until(self.is_complete)
        await self.stop(ONE)
        # It does not take over by itself.
        await asyncio.sleep(SILENCE + 1)
        self.assertEqual(self.shown()["in_charge"], ktp_id(ONE))
        await self.command("oracle", "give", TWO, "--reason", "The other one burned")
        await self.until(lambda: self.leader() == TWO)
        self.turn_to(TWO)
        await self.until(lambda: len(self.oracle.program.problems()) == 1)
        self.assertRegex(" ".join(self.oracle.program.problems()), "from a copy")
        reply = await self.ask("POST", "/v1/trust-proofs", self.wish(), kind="agent")
        self.assertEqual(reply.status_code, 503, reply.text)
        words = "restored", "confirm", "oracle", "--reason", "Looked at all"
        self.assertIn("The program works again", await self.command(*words))
        self.assertEqual((await self.act(await self.issue())).status_code, 200)

    async def test_the_standby_hears_that_it_is_confirmed(self):
        await self.begin()
        await asyncio.to_thread(self.note_restore)
        standby = self.made[TWO].program
        await self.until(lambda: "from a copy" in " ".join(standby.problems()))
        words = "restored", "confirm", "oracle", "--reason", "Looked at all"
        await self.command(*words)
        await self.until(lambda: not standby.problems())
        self.assertIsNone(standby.start_event()["restored"])
        await self.lose(ONE)
        self.assertIsNone(self.oracle.program.restored.problem())

    async def test_only_the_one_in_charge_says_what_is_missing(self):
        await self.begin()
        await asyncio.to_thread(self.note_restore)
        operator, there = self.client("operator"), self.made[TWO].program.url
        standby = self.made[TWO].program
        await self.until(lambda: "from a copy" in " ".join(standby.problems()))
        self.assertIsNone(standby.start_event()["restored"])
        for method, path in (
            ("GET", "/v1/restored"),
            ("POST", "/v1/restored/confirm"),
        ):
            body = {"reason": "Looked at all"} if method == "POST" else None
            reply = await operator.request(method, there + path, json=body)
            with self.subTest(path=path):
                self.assertEqual(reply.status_code, 503)
                self.assertEqual(reply.json()["error"]["code"], "NOT_IN_CHARGE")
        # The main one is the standby now, and the command goes to the other one.
        await self.lose_and_return()
        printed = await self.command("restored", "show", "oracle")
        self.assertIn(f"This was {ktp_id('oracle-0')} until", printed)

    async def lose_and_return(self):
        await self.stop(ONE)
        await self.command("oracle", "give", TWO, "--reason", "The other one burned")
        await self.until(lambda: self.leader() == TWO)
        await self.run_oracle(ONE)
        await self.until(self.is_complete)

    def restore(self, copy, name, *more, check=None):
        """Make a new Oracle from a copy, and certify it."""
        home = self.desk / name
        words = (
            *("backup", "restore", copy, "--zone", self.zone.directory),
            *("--key", self.recovery[0], "--to", home, "--name", name, *more),
        )
        if check is not None:
            return self.terminal.refused(check, *words, answers=(PASSPHRASE,))
        printed = self.terminal.do(*words, answers=(PASSPHRASE,))
        self.certify(home, name)
        return printed

    def certify(self, home, name):
        raw = self.zone.authority.issue(
            (home / "tls.csr").read_bytes(),
            **{"kind": "oracle", "name": name, "hosts": ("localhost",)},
        )
        write_public(home / "tls.pem", raw)
        self.homes[name] = home

    async def start_again(self):
        await self.start_recorder()
        self.pep = await self.start_pep()
        for name in self.homes:
            await self.run_oracle(name)

    async def stop_everything(self):
        for name in list(self.homes):
            await self.stop(name)
        await self.stop_recorder()
        await self.end(self.pep)
        self.clients.clear()
        self.made.clear()

    async def test_both_were_lost(self):
        await self.begin()
        await self.do("POST", AGENTS, registration(agent_id=OTHER), status=201)
        await self.until(lambda: self.rows(ONE) == self.rows(TWO))
        words = "--zone", self.zone.directory, "--key", self.recovery[1]
        await asyncio.to_thread(
            self.terminal.do,
            *("backup", "make", self.homes[TWO], *words, "--to", self.copies),
        )
        (copy,) = self.copies.glob("oracle.*")
        change = {"metadata": {"purpose": "Something new"}}
        await self.do("PATCH", f"{AGENTS}/{OTHER}", change)
        await self.until(lambda: self.has_delivered(self.oracle.program))
        await self.stop_everything()
        for name in (ONE, TWO):
            shutil.rmtree(self.homes.pop(name))

        # Its own witness knows nothing of what the other one did.
        witness = "--witness", self.copies
        self.restore(copy, "oracle-3", *witness, check="Leave --witness out")
        printed = self.restore(copy, "oracle-3")
        self.assertIn("the zone declares two Oracles", printed)
        for name in (ONE, TWO):
            self.restore(copy, name, check=name)
        oracle = self.body["programs"]["oracle"]
        oracle["name"], oracle["standby"]["name"] = "oracle-3", "oracle-4"
        self.declare_again()
        words = "create", str(self.desk / "oracle-4"), "--standby"
        with redirect_stdout(io.StringIO()):
            code = app.main([*words, "--zone", str(self.zone.directory)])
        self.assertEqual(code, 0)
        self.certify(self.desk / "oracle-4", "oracle-4")
        await self.start_again()

        # The enforcement point waits for one that is not there any more.
        printed = await self.command("oracle", "show")
        self.assertIn(
            "oracle-1 is in charge, and the zone does not declare it", printed
        )
        words = "oracle", "give", "oracle-3", "--reason", "Both burned"
        await self.command(
            *words, check=self.terminal.refused, text=("--lose-changes",)
        )
        await self.command(*words, "--lose-changes")
        await self.until(lambda: self.leader() == "oracle-3")
        self.turn_to("oracle-3")
        printed = await self.command("restored", "show", "oracle")
        # What came after the copy is on the list, and nothing from long before it.
        self.assertIn(f"This was {ktp_id(TWO)} until", printed)
        self.assertIn("Something new", printed)

        # What the operator enters now is there, whoever of the two is asked then.
        change = {"metadata": {"purpose": "Entered again"}}
        await self.do("PATCH", f"{AGENTS}/{OTHER}", change)
        await self.until(lambda: self.has_delivered(self.oracle.program))
        await self.until(lambda: self.shown()["complete"] == ktp_id("oracle-4"))
        words = "restored", "confirm", "oracle", "--reason", "Entered it again"
        await self.command(*words)
        for name in ("oracle-4", "oracle-3"):
            await self.command("oracle", "give", name, "--reason", "Both have it")
            await self.until(lambda name=name: self.leader() == name)
            await self.until(lambda: self.shown()["complete"] is not None)
            self.turn_to(name)
            purpose = {"purpose": f"Changed at {name}"}
            await self.do("PATCH", f"{AGENTS}/{OTHER}", {"metadata": purpose})
            await self.until(lambda: self.has_delivered(self.oracle.program))
            printed = await self.command("restored", "show", "oracle")
            self.assertIn("Something new", printed)
            self.assertNotIn("Entered again", printed)
            self.assertNotIn("Changed at", printed)
        self.assertEqual(len((await self.do("GET", AGENTS))["agents"]), 2)
        await self.until(lambda: self.shown()["complete"] == ktp_id("oracle-4"))
        self.assertEqual(
            self.rows("oracle-3")["agents"], self.rows("oracle-4")["agents"]
        )

    async def test_one_was_lost_for_good(self):
        """A new empty one takes its place, and gets everything from the other one."""
        await self.begin()
        await self.lose(ONE)
        agents = await self.do("GET", AGENTS)
        await self.stop_everything()
        shutil.rmtree(self.homes.pop(ONE))
        # The one that is left is the main one now.
        oracle = self.body["programs"]["oracle"]
        second = oracle.pop("standby")
        self.body["programs"]["oracle"] = {
            **second,
            "standby": {**oracle, "name": "oracle-3"},
        }
        self.declare_again()
        self.homes["oracle-3"] = self.make("oracle-3")
        await self.start_again()
        await self.until(lambda: self.leader() == TWO)
        self.turn_to(TWO)
        await self.until(lambda: self.shown()["complete"] == ktp_id("oracle-3"))
        self.assertEqual(await self.do("GET", AGENTS), agents)
        self.assertEqual(self.rows(TWO)["agents"], self.rows("oracle-3")["agents"])


class Refusing(PairCase):
    async def test_only_the_other_one_brings_changes(self):
        await self.begin()
        there = self.made[TWO].program.url
        stranger = self.client("oracle", "oracle-3")
        for client in (stranger, self.client("operator"), self.client("pep", "pep-9")):
            for method, path in (
                ("GET", "/v1/standby"),
                ("POST", "/v1/standby/changes"),
                ("POST", "/v1/standby/filling"),
                ("POST", "/v1/standby/filled"),
            ):
                body = {} if method == "POST" else None
                reply = await client.request(method, there + path, json=body)
                with self.subTest(path=path):
                    self.assertEqual(reply.status_code, 403, reply.text)

    async def test_what_no_oracle_would_say(self):
        await self.begin()
        ask = partial(self.oracle.leading._standby._ask, seconds=5)
        good = {
            "/changes": {
                "history": "a",
                "number": 1,
                "before": "b",
                "wait": True,
                "changes": "[]",
            },
            "/filling": {"part": 0, "changes": "[]"},
            "/filled": {
                "content": "sha256:a",
                "instead_of": "b",
                "former": [["a", 1]],
                "history": "a",
                "number": 1,
                "sure": 1,
                "digest": "b",
            },
        }
        before = await asyncio.to_thread(self.made[TWO].side.following.state)
        number = self.shown()["number"]
        for path, body in good.items():
            for name in body:
                for wrong in (None, 1.5, [1], {}):
                    with self.subTest(path=path, name=name, wrong=wrong):
                        reply = await asyncio.to_thread(
                            ask, "POST", f"/v1/standby{path}", {**body, name: wrong}
                        )
                        self.assertEqual(reply.status, 400, reply.body)
        reply = await asyncio.to_thread(
            ask, "POST", "/v1/standby/changes", {**good["/changes"], "changes": "x"}
        )
        self.assertEqual(reply.status, 400)
        # It still follows, and never missed anything.
        await self.report()
        after = await asyncio.to_thread(self.made[TWO].side.following.state)
        self.assertEqual(before["history"], after["history"])
        self.assertGreater(after["number"], before["number"])
        self.assertTrue(self.is_complete())
        self.assertEqual(self.shown()["number"], number)

    async def test_what_no_oracle_would_ask(self):
        """The enforcement point stores nothing of that."""
        await self.begin()
        url, before = self.enforcer.program.url, self.shown()["number"]
        good = {
            "wish": "alone",
            "number": before,
            "place": "first",
            "filled": False,
            "well": True,
            "history": "h",
            "changes": 1,
            "former": [["g", 1]],
        }
        oracle, operator = self.client("oracle"), self.client("operator")

        async def ask(status, client=oracle, page="", **more):
            body = {**good, **more} if client is oracle else more
            reply = await client.post(f"{url}/v1/charge{page}", json=body)
            with self.subTest(**more):
                self.assertEqual(reply.status_code, status, reply.text)

        # That is a question, and the answer is that its database is an old one.
        await ask(409)
        await ask(409, history="", former=[])
        for name, others in (
            ("wish", ("wait", None)),
            ("number", (-1, 2**53 + 1, "1", True)),
            ("place", ("third", 1)),
            ("filled", (1, None)),
            ("well", ("yes", 1)),
            ("history", (None, 1, "a\nb", "x" * 2000)),
            ("changes", (-1, 1.5)),
            ("former", (None, {}, [1], [["a"]], [[1, "a"]], [["a", 1, 1]])),
            ("more", (1,)),
        ):
            for wrong in others:
                await ask(400, **{name: wrong})
        give = {"oracle": TWO, "reason": "why", "loses": False}
        for name, wrong in (("reason", "a\nb"), ("reason", ""), ("loses", 1)):
            await ask(400, operator, "/give", **{**give, name: wrong})
        # Everything that changes has a record, and that has a time.
        reading = self.enforcer.program.clock.read()
        with patch.object(
            self.enforcer.program.clock, "read", lambda: replace(reading, healthy=False)
        ):
            await ask(503)
            await ask(503, operator, "/give", **give)
        self.assertEqual(self.shown()["number"], before)

    async def test_the_standby_and_the_enforcement_point_are_away(self):
        """Then nothing can be stored, and everybody is told so."""
        await self.begin()
        # The other way round, it could still say that the standby misses something.
        await self.end(self.pep)
        await self.stop(TWO)
        reply = await self.ask("POST", AGENTS, registration(agent_id=OTHER))
        self.assertEqual(reply.status_code, 503, reply.text)
        self.assertEqual(len((await self.do("GET", AGENTS))["agents"]), 1)
        self.assertFalse(self.ends[ONE][1].done())


class Opening(PairCase):
    """Which part of an Oracle a start begins with."""

    def open(self, name=ONE):
        found = open_oracle(self.homes[name], self.zone.directory, ask=self.fail)
        found.program.close()
        return type(found)

    def place(self, name, place):
        with Store.alone(self.homes[name] / "state.db") as db:
            db.execute("UPDATE mirror SET place = ?", (place,))

    def store(self, name):
        path = self.homes[name] / "state.db"
        return Store(path, owner=ktp_id(name), upgrades=UPGRADES)

    def until_when(self, name):
        with Store.look(self.homes[name] / "state.db") as db:
            return db.execute(UP_TO_DATE).fetchone()[0]

    async def test_as_the_zone_declares(self):
        self.assertEqual([self.open(ONE), self.open(TWO)], [Standby, Standby])
        # Nobody has said yet that it is this one.
        with self.assertRaisesRegex(ProgramRefused, "in charge"):
            Oracle(self.homes[ONE], self.zone.directory, ask=self.fail)
        self.body["programs"]["oracle"].pop("standby")
        self.declare(version=3)
        with closing(self.store(ONE)) as store:
            note_up_to_date(store, 0)
        self.assertEqual(self.until_when(ONE), 0)
        self.assertIs(self.open(ONE), Oracle)
        alone = Oracle(self.homes[ONE], self.zone.directory, ask=self.fail)
        alone.program.close()
        self.assertIsNone(alone.follow_up())
        # From now on, it has everything that there is.
        self.assertIsNone(self.until_when(ONE))
        # Somebody else could be in charge.
        for place in ("first", "second"):
            self.place(ONE, place)
            self.assertIs(self.open(ONE), Standby)
            with self.assertRaisesRegex(ProgramRefused, "in charge"):
                Oracle(self.homes[ONE], self.zone.directory, ask=self.fail)

    async def test_the_passphrase_is_asked_once(self):
        """The program begins again when it gets another job."""
        self.body["programs"]["oracle"].pop("standby")
        self.declare(version=3)
        asked, passphrase = [], "a passphrase of this program"

        def ask():
            asked.append(1)
            return passphrase

        self.homes[ONE] = self.zone.program(
            "oracle", name=ONE, upgrades=UPGRADES, passphrase=passphrase
        )
        self.place(ONE, "first")
        found = open_oracle(self.homes[ONE], self.zone.directory, ask=ask)
        found.program.close()
        found.reply = {
            "number": 1,
            "in_charge": ktp_id(ONE),
            "complete": None,
            "history": "h",
            "asked": 0,
        }
        again = found.follow_up()
        again.program.close()
        self.assertIsInstance(again, Oracle)
        self.assertEqual(asked, [1])
        self.assertIsNone(again.follow_up())
        again.leading.lost = True
        last = again.follow_up()
        last.program.close()
        self.assertIsInstance(last, Standby)
        self.assertIsNone(last.follow_up())
        self.assertEqual(asked, [1])

    async def test_the_enforcement_point_is_away_just_then(self):
        """Nothing can be stored without it, so this one has to ask again."""
        found = open_oracle(self.homes[ONE], self.zone.directory, ask=self.fail)
        found.program.close()
        found.reply = {
            "number": 1,
            "in_charge": ktp_id(ONE),
            "complete": None,
            "history": "h",
            "asked": 0,
        }
        again = found.follow_up()
        again.program.close()
        self.assertIsInstance(again, Standby)
        self.assertIsNone(again.reply)


class Failing(PairCase):
    def test_the_next_one_can_open_the_database(self):
        """Also in the same process, and while somebody still has the first error."""
        full = sqlite3.OperationalError("database or disk is full")
        with (
            patch.object(standby, "Progress", side_effect=full),
            self.assertRaises(sqlite3.OperationalError) as caught,
        ):
            open_oracle(self.homes[TWO], self.zone.directory, ask=self.fail)
        self.assertIs(caught.exception, full)
        found = open_oracle(self.homes[TWO], self.zone.directory, ask=self.fail)
        self.assertIsInstance(found, Standby)
        found.program.close()


class OldCopy(PairCase):
    """One that had a standby starts as one. It has records before it is in charge, and
    they are not those that the copy has lost."""

    async def begin_alone(self):
        """Begin with two, and take the second one out of the declaration."""
        await self.begin()
        for name in (ONE, TWO):
            await self.stop(name)
        await self.end(self.pep)
        await self.end(self.recorder)
        del self.homes[TWO], self.made[TWO]
        del self.body["programs"]["oracle"]["standby"]
        self.declare(version=3)
        self.clients.clear()
        await self.start_recorder()
        self.pep = await self.start_pep()
        await self.begin_again()

    async def begin_again(self):
        self.clients.clear()
        await self.begin_oracle()
        await self.until(lambda: (self.oracle.stops.last or {}).get("took_ms"))
        await self.until(lambda: not self.oracle.program.problems())

    def test_a_program_that_cannot_start(self):
        """Somebody tries it again and again. The next one must not forget the last one
        that has worked."""
        for name, kind in ((TWO, Standby), (ONE, Oracle)):
            home = self.homes[name]
            for _ in range(3):
                made = open_oracle(home, self.zone.directory, ask=self.fail)
                self.assertIsInstance(made, kind)
                made.program.close()
            with Store.look(home / "state.db") as db:
                found = db.execute("SELECT silent FROM runs").fetchall()
            self.assertEqual(found, [(1,)])
            self.body["programs"]["oracle"].pop("standby", None)
            self.declare(version=3)

    async def test_it_has_forgotten_a_breach(self):
        await self.begin_alone()
        file, copy = self.home / "state.db", self.home / "copy"
        with (
            closing(sqlite3.connect(file)) as now,
            closing(sqlite3.connect(copy)) as db,
        ):
            now.backup(db)
        copy.chmod(0o600)
        # If it got the record of that, it would notice the old copy as well.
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
        await self.stop(ONE)
        copy.replace(file)
        await self.start_recorder()
        for _ in range(2):
            await self.begin_again()
            self.assertIn("is an old copy", " ".join(self.enforcer.program.problems()))
            reply = await self.act(await self.issue())
            self.assertEqual(reply.status_code, 503, reply.text)
            await self.stop(ONE)


if __name__ == "__main__":
    unittest.main()
