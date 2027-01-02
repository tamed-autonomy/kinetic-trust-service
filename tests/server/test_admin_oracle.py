"""The operator's commands for what the Oracle knows, and those of an assessor."""

import asyncio
import base64
import json
import re
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kinetic_trust_service.server.common.files import write_private
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.sealed import seal
from kinetic_trust_service.server.common.signing_key import open_signing_key
from kinetic_trust_service.server.repair.command import main as repair

from .oracle import OTHER, registration
from .repairing import AUTHORITY, CUSTOMER, OWNER, VERIFIER
from .test_admin import Commands
from .test_oracle import OracleCase, RepairingCase
from .zone import (
    AGENT,
    PASSPHRASE,
    REPORT,
    SECRET,
    parted_rules,
    ranged_rules,
    with_backup,
    zone_rules,
)

FRAMEWORK = "example-registry"


class AskingTheOracle(Commands, OracleCase):
    async def asyncSetUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.desk = Path(directory.name)
        self.prepare()
        await self.begin()
        self.robin = self.zone.issue("operator", "robin").certificate.parent
        write_private(self.robin / "secret", SECRET)

    def prepare(self):
        """Do what has to be done before the Oracle starts."""

    async def command(self, check, subject, command, *others, text=()):
        words = (subject, command, self.zone.directory, "--as", self.robin, *others)
        return await asyncio.to_thread(check, *text, *words)

    def write(self, name, body):
        path = self.desk / name
        path.write_text(json.dumps(body))
        return path

    async def register(self):
        file = self.write("agent.json", registration())
        return await self.command(self.do, "agent", "register", file)

    @staticmethod
    def day(days):
        return (datetime.now(UTC) + timedelta(days=days)).date().isoformat()


class TellingAboutAgents(AskingTheOracle):
    async def test_from_a_draft_to_the_removal(self):
        draft = json.loads(self.do("agent", "draft", AGENT))
        self.assertEqual(set(draft), set(registration()))
        self.assertEqual(draft["agent_id"], AGENT)
        self.assertEqual(draft["lineage"], {"type": "guarantor", "generation": 7})
        file = self.write("draft.json", draft)
        await self.command(
            self.refused, "agent", "register", file, text=("lineage_id",)
        )
        printed = await self.command(self.do, "agent", "list")
        self.assertEqual(printed, "There is no agent.\n")
        printed = await self.register()
        self.assertRegex(printed, rf"{AGENT} .* standing of \d+")
        printed = await self.command(self.do, "agent", "list")
        self.assertIn(AGENT, printed)
        self.assertIn("team-reports", printed)
        name = "\x1b[2J\r\u202eа"
        change = self.write("change.json", {"metadata": {"name": name, "owner": name}})
        await self.command(self.do, "agent", "change", AGENT, change)
        printed = await self.command(self.do, "agent", "list")
        self.assertEqual(printed.count("\n"), 1)
        self.assertEqual(printed.count("u001b[2J"), 2)
        self.assertNotRegex(printed, "[\x1b\r\u202eа]")
        change = self.write("change.json", {"transaction_count": 20002})
        await self.command(self.do, "agent", "change", AGENT, change)
        found = json.loads(await self.command(self.do, "agent", "show", AGENT))
        self.assertEqual(found["transaction_count"], 20002)
        await self.command(self.do, "agent", "remove", AGENT)
        await self.command(
            self.refused, "agent", "show", AGENT, text=("no such agent",)
        )

    def done(self, number, act=None):
        """Let the Oracle hear that the agent has done something."""
        oracle, at = self.oracle, self.oracle.program.clock.milliseconds()
        if act is not None:
            with oracle.program.store.write() as db:
                acts = oracle.knowledge.acts
                acts.remember(db, AGENT, f"request-{number}", at, act)
        body = {
            "decision_id": f"decision-{number}",
            "agent_id": AGENT,
            "request_id": f"request-{number}",
            "decided_at": write_time(at),
            "facts_taken_at": write_time(at),
            "record_hash": "sha256:" + "7" * 64,
        }
        oracle.knowledge.acts.enter({"acts": [body]}, keys=oracle.program.keys)

    async def test_what_an_agent_has_done(self):
        await self.register()
        await self.until(lambda: self.oracle.program.keys.problem() is None)
        printed = await self.command(self.do, "agent", "acts", AGENT)
        self.assertIn("20000 actions, as the operator said", printed)
        self.assertIn("0 actions here", printed)
        act = {
            **{"friction": 0.6, "friction_category": "HIGH"},
            **{"action_risk": 0.5, "outcome": "success"},
        }
        for number, earned in ((1, act), (2, None), (3, act)):
            await asyncio.to_thread(self.done, number, earned)
        printed = await self.command(self.do, "agent", "acts", AGENT)
        self.assertEqual(printed.count("risk 0.5. Waits for the Flight Recorder"), 2)
        self.confirm()
        why = ("--reason", "It was a test")
        printed = await self.command(self.do, "agent", "correct", "decision-3", *why)
        self.assertIn(
            f"Took back decision-3 of {AGENT}. The records of it stay.\n", printed
        )
        # Its proofs end, and nobody could tell the enforcement point.
        self.assertIn("Warning: this counts, but the enforcement point", printed)
        printed = await self.command(self.do, "agent", "acts", AGENT)
        self.assertIn("2 actions here", printed)
        for line in (
            "decision-1  under HIGH stress (R 0.6), risk 0.5\n",
            "decision-2  without stress",
            "decision-3  under HIGH stress (R 0.6), risk 0.5. Taken back on 20",
        ):
            self.assertIn(line, printed)
        self.assertLess(printed.index("decision-3"), printed.index("decision-1"))
        await self.command(
            *(self.refused, "agent", "correct", "decision-3", *why),
            text=("taken back already",),
        )

    def confirm(self):
        """Give the Oracle the receipt for each attestation."""
        with self.oracle.program.store.write() as db:
            rows = db.execute("SELECT record_id FROM acts WHERE act IS NOT NULL")
            for (name,) in rows.fetchall():
                self.oracle.knowledge.acts.confirmed(db, name, "sha256:" + "8" * 64)

    def test_a_draft_needs_a_whole_name(self):
        self.refused("agent", "agent", "draft", "agent:nobody")

    async def test_a_file_that_is_no_json_is_one_plain_line(self):
        file = self.desk / "agent.json"
        file.write_text("agent_id: x")
        await self.command(
            self.refused, "agent", "register", file, text=("agent.json",)
        )


class TellingTheDate(AskingTheOracle):
    async def test_the_oracle_deletes_again_after_a_long_pause(self):
        words = ("clock", "confirm")
        which = ("--program", "oracle")
        printed = await self.command(self.do, *words, self.day(0), *which)
        self.assertIn("deletes again", printed)
        self.assertGreater(self.oracle.program.store.floor("retention")[0], 0)
        await self.command(
            self.refused, *words, "2020-01-01", *which, text=("here it is",)
        )


class TellingWhatOthersSay(AskingTheOracle):
    async def test_an_answer_and_a_veto(self):
        printed = await self.command(self.do, "soul", "list")
        self.assertIn(f"{FRAMEWORK} has not answered about {REPORT}", printed)
        self.assertIn("request: PUT /reports/2026", printed)
        self.assertIn('parameters: {"text": "All programs are running."}', printed)
        words = ("soul", "answer", FRAMEWORK, REPORT)
        when = ("--until", self.day(5), "--reason", "Asked on the phone")
        await self.command(self.do, *words, "clear", *when)
        printed = await self.command(self.do, "soul", "list")
        self.assertNotIn("has not answered", printed)
        for text in (FRAMEWORK, REPORT, "clear", "Asked on the phone"):
            self.assertIn(text, printed)
        # The last day is a whole one.
        self.assertIn(f"{self.day(5)}T23:59:59.999Z", printed)
        others = (*when[:2], "--reason", "\x1b[2JFine\r\u202e")
        await self.command(self.do, *words, "clear", *others)
        printed = await self.command(self.do, "soul", "list")
        self.assertNotRegex(printed, "[\x1b\r\u202e]")
        self.assertIn("u001b[2JFine", printed)
        await self.command(
            self.refused, *words, "veto", *when, text=("authority is missing",)
        )
        await self.command(
            self.do, *words, "veto", *when,
            "--type", "ocap", "--authority", "https://example.com/ocap",
        )  # fmt: skip
        (answer,) = self.oracle.knowledge.soul.listed()
        self.assertEqual(answer["state"], "veto")
        self.assertEqual(answer["constraint"]["constraint_type"], "ocap")

    async def test_enter_and_withdraw_a_breach(self):
        await self.register()
        printed = await self.command(self.do, "breach", "list")
        self.assertIn("There is no open breach.\n", printed)
        self.assertIn("Its capacity: 4.", printed)
        self.assertIn("this tier of KTP-REPAIR: normal.", printed)
        self.assertIn("breach index 0, excess 0, pressure on every agent 0,", printed)
        printed = await self.command(
            self.do, "breach", "enter", AGENT, "misattestation",
            "--at", f"{self.day(-1)}T08:00:00Z",
            "--affected", "zone:test", "--affected", "customer 12",
            "--reason", "It said that it had asked",
        )  # fmt: skip
        (breach,) = self.oracle.knowledge.breaches.listed()
        self.assertEqual(breach["affected"], ["zone:test", "customer 12"])
        self.assertEqual(breach["breached_at"], f"{self.day(-1)}T08:00:00.000Z")
        self.assertIn(breach["breach_id"], printed)
        self.assertIn("the whole zone", printed)
        printed = await self.command(self.do, "breach", "list")
        self.assertIn(breach["breach_id"], printed)
        file = self.write(
            "other.json",
            registration(agent_id="agent:guarantor:7gen:optimized:e5f6a7b8"),
        )
        printed = await self.command(self.do, "agent", "register", file)
        self.assertIn("no standing, because a breach", printed)
        await self.command(
            self.do, "breach", "withdraw", breach["breach_id"], "--reason", "Wrong log"
        )
        self.assertEqual(self.oracle.knowledge.breaches.listed(), [])

    async def test_an_account_that_library_refuses(self):
        with patch.object(self.oracle.knowledge, "account", return_value=None):
            printed = await self.command(self.do, "breach", "list")
        self.assertIn("Library refuses the account", printed)

    async def test_list_the_sensors(self):
        printed = await self.command(self.do, "sensor", "list")
        self.assertRegex(printed, r"anomaly .*monitor .*silent")


class LookingAtSensors(AskingTheOracle):
    def prepare(self):
        rules = with_backup("world.security.anomaly_score")
        for feed in rules["sensors"]["world.security.anomaly_score"]["feeds"]:
            feed["interval_ms"] = 60_000
        self.body = self.zone.declare(rules=rules)

    async def test_which_one_counts(self):
        body = {"timestamp": self.at(), "value": 5}
        path = "/v1/sensors/second/readings"
        reply = await self.ask("POST", path, body, kind="sensor", name="second")
        self.assertEqual(reply.status_code, 202)
        printed = await self.command(self.do, "sensor", "list")
        found = {line.split()[0]: line for line in printed.splitlines()}
        first, second = "sensor:zone:test:monitor", "sensor:zone:test:second"
        self.assertEqual(
            found["anomaly"], f"anomaly  {first}  is silent, last never  second counts"
        )
        self.assertEqual(
            found["second"], f"second  {second}  reports, last {body['timestamp']}"
        )
        self.assertEqual(found["drift"], f"drift  {first}  is silent, last never")


class RepairingABreach(AskingTheOracle, RepairingCase):
    """Everybody uses the commands, and each on a computer of their own."""

    def prepare(self):
        """Those whom the operator knows make their keys before."""
        people = {}
        for person in (OWNER, VERIFIER, AUTHORITY):
            people |= json.loads(self.make_key(person).read_text())
        for entry in people.values():
            entry["verifies"] = entry["person"] == VERIFIER
        self.body = self.zone.declare(people=people)

    def repair(self, check, *words, text=()):
        with patch.object(self, "main", repair):
            return check(*text, *words)

    def make_key(self, person):
        name = person.replace(" ", "-")
        public = self.desk / f"{name}.json"
        words = (self.desk / f"{name}.key", "--person", person, "--out", public)
        self.repair(self.do, "key", *words)
        return public

    async def order(self, *, check=None, text=(), more=()):
        self.placed = self.desk / f"order-{len(list(self.desk.iterdir()))}.json"
        return await self.command(
            check or self.do, "breach", "order", self.name,
            "--verifier", VERIFIER, "--out", self.placed, *more, text=text,
        )  # fmt: skip

    async def say(self, person, kind, *more):
        """Sign as this person, and hand it in as the operator."""
        out = self.desk / f"{kind}-{len(list(self.desk.iterdir()))}.json"
        key = self.desk / f"{person.replace(' ', '-')}.key"
        words = (kind, self.placed, "--key", key, "--out", out, *more)
        await asyncio.to_thread(self.repair, self.do, *words)
        return await self.command(self.do, "breach", "statement", out)

    async def listed(self):
        return await self.command(self.do, "breach", "list")

    async def break_a_rule(self, affected=CUSTOMER):
        await self.register()
        await self.enter(affected)
        (breach,) = self.oracle.knowledge.breaches.listed()
        self.name = breach["breach_id"]
        await self.until(self.anchor)

    async def enter(self, affected):
        await self.command(
            self.do, "breach", "enter", AGENT, "misattestation",
            "--at", f"{self.day(-1)}T08:00:00Z", "--affected", affected,
            "--reason", "It said that it had asked",
        )  # fmt: skip

    async def test_from_the_breach_to_what_everybody_says(self):
        await self.break_a_rule()
        printed = await self.listed()
        self.assertIn(f"{self.name}  {AGENT}\n", printed)
        self.assertIn(f"no key counts now for: {CUSTOMER}", printed)
        self.assertIn("no repair is ordered", printed)
        public = self.make_key(CUSTOMER)
        printed = await self.command(self.do, "breach", "key", self.name, public)
        self.assertIn(CUSTOMER, printed)
        self.assertNotIn("no key counts", await self.listed())
        printed = await self.order()
        self.assertIn(str(self.placed), printed)
        for person in (OWNER, CUSTOMER):
            self.assertIn(person, printed)
        self.assertIn(f"{OWNER} has not asked for it", await self.listed())
        printed = await self.say(OWNER, "seek", "--until", self.day(3))
        self.assertIn(OWNER, printed)
        printed = await self.listed()
        self.assertIn(f"{OWNER} will take part until {self.day(3)}T23:59:59", printed)
        self.assertIn(f"{CUSTOMER} has not answered", printed)
        await self.say(OWNER, "acknowledge")
        printed = await self.listed()
        self.assertIn(f"{OWNER} took part", printed)
        await self.say(CUSTOMER, "harm", "--remains", "One report is lost")
        self.assertIn(f"{CUSTOMER} said which harm remains", await self.listed())
        await self.verify()
        await self.until(self.closed)
        printed = await self.listed()
        self.assertIn("There is no open breach.", printed)
        self.assertNotIn(self.name, printed)
        printed = await self.command(self.do, "breach", "list", "--all")
        self.assertIn(self.name, printed)
        self.assertRegex(printed, "closed at .*: the standing is at most [0-9.]+")
        self.assertIn("readiness test", printed)
        self.assertIn("It said that it had asked", printed)
        with self.oracle.program.store.write() as db:
            db.execute("UPDATE breaches SET body = json_set(body, '$.reason', null)")
        printed = await self.command(self.do, "breach", "list", "--all")
        self.assertIn("misattestation, ", printed)
        self.assertRegex(printed, r"Z: forgotten\n")

    def closed(self):
        return self.oracle.knowledge.repairs.listed()[0]["closed"]

    async def verify(self, *more, name="review"):
        """Send the review to the verifier, and hand in what they sign."""
        review = self.desk / f"{name}.json"
        printed = await self.command(
            self.do, "breach", "review", self.name, "--out", review
        )
        self.assertIn(f"Send it to: {VERIFIER}", printed)
        out, key = self.desk / f"{name}-verified.json", self.desk / "Verifier-Ltd.key"
        words = ("verify", review, "--key", key, "--out", out, *more)
        await asyncio.to_thread(self.repair, self.do, *words)
        printed = await self.command(self.do, "breach", "statement", out)
        self.assertIn("The breach closes when the Flight Recorder has this", printed)
        return printed

    async def test_not_to_take_part_for_an_agent_is_shown_as_a_breach(self):
        others = {"name": "x", "purpose": "x", "owner": "team-others"}
        body = registration(agent_id=OTHER, lineage_id="lineage-2", metadata=others)
        await self.command(self.do, "agent", "register", self.write("other.json", body))
        await self.break_a_rule(affected=OTHER)
        await self.order()
        await self.say(OWNER, "seek", "--until", self.day(3))
        await self.say(OWNER, "acknowledge")
        printed = await self.verify("--route-followed")
        await self.until(self.closed)
        _, new = self.oracle.knowledge.repairs.listed()
        self.assertIn(
            f"Not to take part is another breach: {new['breach_id']}", printed
        )
        self.assertIn(new["breach_id"], await self.listed())

    def broken(self):
        """Return the breach of the rules as soon as the chain has it."""
        found = [
            each for each in self.oracle.knowledge.repairs.listed() if each["rule"]
        ]
        return found and found[0]["anchor"] and found[0]

    async def test_rules_under_which_breaches_recur_are_repaired_by_others(self):
        await self.break_a_rule(affected=AUTHORITY)
        await self.order()
        await self.say(OWNER, "seek", "--until", self.day(3))
        await self.say(OWNER, "acknowledge")
        await self.say(AUTHORITY, "harm", "--remains", "One report is lost")
        await self.verify()
        await self.until(self.closed)
        for _ in range(2):
            await self.enter(AUTHORITY)
        await self.until(self.broken)
        self.name = self.broken()["breach_id"]
        printed = await self.listed()
        self.assertIn(f"{self.name}  the rules of {AUTHORITY}\n", printed)
        self.assertIn("3 breaches of the class misattestation", printed)
        await self.order(check=self.refused, text=("amendment: says what has changed",))
        text = "An agent has to show whom it asked"
        words = {"more": ("--amendment", text)}
        await self.order(check=self.refused, text=("the same rules",), **words)
        # A start with another declaration does this.
        self.oracle.knowledge.broken._rules.definition = "sha256:" + "f" * 64
        printed = await self.order(**words)
        self.assertIn(f"Send it to: {AUTHORITY}, {OWNER}, {VERIFIER}", printed)
        await self.say(AUTHORITY, "seek", "--until", self.day(3))
        await self.say(AUTHORITY, "acknowledge")
        await self.say(OWNER, "harm", "--remains", "None")
        await self.verify(name="other")
        await self.until(lambda: self.broken()["closed"])
        self.assertNotIn(self.name, await self.listed())
        printed = await self.command(self.do, "breach", "list", "--all")
        self.assertRegex(printed, "closed at .*, by other rules\n")

    async def test_a_review_replaces_no_file(self):
        await self.break_a_rule()
        file = self.write("review.json", {})
        words = ("breach", "review", self.name, "--out", file)
        await self.command(self.refused, *words, text=("exists already",))

    async def test_a_file_that_cannot_be_written_ends_no_repair(self):
        await self.break_a_rule()
        await self.order()
        await self.say(OWNER, "seek", "--until", self.day(3))
        first = self.placed
        words = ("breach", "order", self.name, "--verifier", VERIFIER, "--replace")
        for out, text in (
            (first, "exists already"),
            (self.desk / "missing" / "order.json", "No such file"),
        ):
            with self.subTest(text):
                await self.command(self.refused, *words, "--out", out, text=(text,))
        self.assertIn("will take part until", await self.listed())
        # The same order again, for a file that got lost.
        await self.order()
        self.assertEqual(self.placed.read_bytes(), first.read_bytes())
        new = self.desk / "new.json"
        await self.command(self.do, *words, "--out", new)
        self.assertNotEqual(new.read_bytes(), first.read_bytes())
        self.assertIn(f"{OWNER} has not asked for it", await self.listed())

    async def test_a_refusal_is_one_plain_line(self):
        self.name = "breach-1"
        await self.order(check=self.refused, text=("no such breach",))
        self.assertFalse(self.placed.exists())
        file = self.write("statement.json", {"order_id": "repair-1"})
        words = ("breach", "statement", file)
        await self.command(self.refused, *words, text=("no open order",))

    async def test_who_did_not_come_is_shown(self):
        found = {
            "breach_id": "breach-1", "agent_id": AGENT, "anchor": None,
            "entry_class": "misattestation", "breached_at": "x", "reason": "y",
            "terminator": OWNER, "without_key": [], "closed": None, "rule": None,
            "repair": {
                "order_id": "repair-1", "verifier": VERIFIER, "issued_at": "z",
                "seek": "yesterday", "acknowledged": False, "absent": True,
                "verified": False,
                "answers": {CUSTOMER: "decline", "team-others": "decline"},
                "declined_for": {"team-others": [OTHER]},
            },
        }  # fmt: skip
        with patch.object(self.oracle.knowledge.repairs, "listed", lambda: [found]):
            printed = await self.listed()
            found["repair"]["verified"] = True
            verified = await self.listed()
        self.assertIn("  verified, and closed when the Flight Recorder has", verified)
        self.assertNotIn("did not take part", verified)
        self.assertIn("not confirmed it yet", printed)
        self.assertIn(f"{OWNER} did not take part until yesterday", printed)
        self.assertIn(f"{CUSTOMER} does not take part\n", printed)
        self.assertIn(
            f"team-others does not take part. For {OTHER} that is another breach, if "
            "the route was followed",
            printed,
        )


class WithAnAssessor(AskingTheOracle):
    rules = staticmethod(zone_rules)

    def prepare(self):
        """The assessor makes a key, and the operator adds it to the declaration."""
        self.key = self.desk / "assessor.key"
        printed = self.do("assessment", "key", self.key, "--assessor", "assessor-1")
        self.assertNotIn(PASSPHRASE, printed)
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)
        self.added = json.loads(printed[printed.index("{") : printed.rindex("}") + 1])
        rules = self.rules()
        rules["assessors"] = self.added
        self.body = self.zone.declare(rules=rules)

    async def order(self):
        await self.register()
        await self.command(
            self.do, "assessment", "order", AGENT, REPORT,
            "--assessor", "assessor-1", "--out", self.desk / "order.json",
        )  # fmt: skip

    async def sign(self, check, *text, **more):
        await asyncio.sleep(1)  # The order can be from the same second.
        evidence = self.write("log.json", {})
        when = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        words = (
            "assessment", "sign", self.desk / "order.json",
            "--key", self.key, "--out", self.desk / "signed.json",
            "--check", "rollback", when, evidence,
            "--check", "permissions", when, evidence,
        )  # fmt: skip
        return await asyncio.to_thread(partial(check, *text, *words, **more))


class TestingARange(WithAnAssessor):
    @staticmethod
    def rules():
        rules = ranged_rules()
        text = rules["actions"][REPORT]["parameter_range"]["parameters"]["text"]
        text["characters"].append(" -.")
        return rules

    def look(self, printed):
        """Check that this shows the whole range, and nothing in its place."""
        (text,) = re.findall(r"any parameters inside of: (.*)", printed)
        self.assertEqual(
            json.loads(text),
            self.rules()["actions"][REPORT]["parameter_range"],
        )
        self.assertNotIn(" parameters: ", printed)
        self.assertIn("request: PUT /reports/2026", printed)
        self.assertIn(r'"\u00e9"', text)  # and no letter that only looks like it
        # This looks like three characters.
        self.assertIn('" -." means 15 characters, U+0020 to U+002E', printed)
        self.assertIn('"A-Z" means 26 characters, U+0041 to U+005A', printed)
        self.assertNotIn('"." means', printed)

    async def test_the_assessor_sees_the_whole_range(self):
        await self.order()
        self.assertTrue((self.desk / "order.json").read_bytes().isascii())
        self.look(await self.sign(self.do))

    async def test_the_assessor_sees_it_before_the_signature(self):
        """Whoever does not give the passphrase then has signed nothing."""
        await self.order()
        printed = await self.sign(self.printed_until_asked)
        self.look(printed)
        self.assertIn(AGENT, printed)
        self.assertNotIn("Signed", printed)
        self.assertFalse((self.desk / "signed.json").exists())

    def printed_until_asked(self, *words):
        code, printed = self.run_command(*words, answers=("a wrong one",))
        self.assertEqual(code, 1)
        return printed

    async def test_a_framework_is_asked_about_the_whole_range(self):
        self.look(await self.command(self.do, "soul", "list"))


class TestingParts(WithAnAssessor):
    @staticmethod
    def rules():
        return parted_rules()

    def look(self, printed):
        self.assertRegex(printed, "up to 4 parts, .* up to 60 seconds between two")

    async def test_the_assessor_sees_that_it_comes_in_parts(self):
        await self.order()
        self.look(await self.sign(self.do))

    async def test_a_framework_sees_it_too(self):
        self.look(await self.command(self.do, "soul", "list"))


class TestingAnotherAlphabet(WithAnAssessor):
    @staticmethod
    def rules():
        rules = zone_rules()
        rules["actions"][REPORT]["parameters"] = {"text": "\u0430"}
        return rules

    async def test_a_letter_that_looks_like_another_is_a_number(self):
        await self.order()
        self.assertTrue((self.desk / "order.json").read_bytes().isascii())
        self.assertIn(r'parameters: {"text": "\u0430"}', await self.sign(self.do))

    async def test_an_order_cannot_change_what_the_screen_shows(self):
        await self.order()
        path = self.desk / "order.json"
        order = json.loads(path.read_bytes())
        order["operation_id"] = "\x1b[2Ka good one"
        order["subject"]["\x1b[1A"] = "\u0430"
        path.write_text(json.dumps(order))
        printed = await self.sign(self.do)
        self.assertTrue(printed.isascii())
        self.assertNotIn("\x1b", printed)
        self.assertIn(r"\u001b[2Ka good one", printed)


class TestingAnAgent(WithAnAssessor):
    async def test_from_the_order_to_the_suspension(self):
        await self.order()
        evidence = self.desk / "log.txt"
        evidence.write_text("It went well")
        when = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.999Z")
        # The order can be from the same second.
        await asyncio.sleep(1)
        words = (
            "assessment", "sign", self.desk / "order.json", "--key", self.key,
            "--check", "rollback", when, evidence,
        )  # fmt: skip
        out = ("--out", self.desk / "signed.json")
        await asyncio.to_thread(self.refused, "permissions is missing", *words, *out)
        self.assertFalse((self.desk / "signed.json").exists())
        await asyncio.to_thread(
            self.refused,
            "rollback: ",
            *words[:-3], "rollback", "yesterday", evidence, *out,
        )  # fmt: skip
        await asyncio.to_thread(
            self.refused,
            "rollback is there twice",
            *words, "--check", "rollback", when, evidence, *out,
        )  # fmt: skip
        words += ("--check", "permissions", when, evidence, *out)
        printed = await asyncio.to_thread(self.do, *words)
        for text in (
            AGENT,
            REPORT,
            registration()["software"]["model_digest"],
            "request: PUT /reports/2026",
            'parameters: {"text": "All programs are running."}',
            "irreversibility: 0.1 (0 is easy to undo, 1 cannot be undone)",
        ):
            self.assertIn(text, printed)
        await self.command(self.do, "assessment", "enter", self.desk / "signed.json")
        printed = await self.command(self.do, "assessment", "list")
        self.assertRegex(printed, rf"{AGENT} {REPORT} .*counts until")
        words = ("assessment", "suspend", AGENT, REPORT, "--reason", "It failed")
        await self.command(self.do, *words)
        printed = await self.command(self.do, "assessment", "list")
        self.assertEqual(printed, "There is no test and no order.\n")
        await self.command(self.refused, *words, text=("no such assessment",))

    def test_an_assessor_key_is_for_a_limited_time(self):
        ((name, entry),) = self.added.items()
        self.assertRegex(name, r"\Aassessor-1-[0-9a-f]{16}\Z")
        self.assertEqual(entry["assessor"], "assessor-1")
        self.assertEqual(entry["not_after"][:10], self.day(365))
        self.assertEqual(entry["not_before"][:10], self.day(0))

    def test_a_key_from_before_still_opens(self):
        """It did not say whose it was."""
        key = Ed25519PrivateKey.generate()
        body = {
            "kid": "assessor-1-old",
            "key": base64.b64encode(key.private_bytes_raw()).decode(),
        }
        path = self.desk / "old.key"
        raw = json.dumps(body).encode()
        write_private(path, seal(raw, PASSPHRASE, purpose="assessor-key"))
        found, *names = open_signing_key(path, PASSPHRASE, purpose="assessor-key")
        self.assertEqual(found.private_bytes_raw(), key.private_bytes_raw())
        self.assertEqual(names, ["assessor-1-old", None])

    def test_only_an_order_is_signed(self):
        file = self.write("order.json", {"required_checks": []})
        words = ("assessment", "sign", file, "--key", self.key)
        now = f"{self.day(0)}T00:00:00Z"
        self.refused(
            "no order", *words,
            "--check", "rollback", now, file, "--out", self.desk / "x",
        )  # fmt: skip


if __name__ == "__main__":
    unittest.main()
