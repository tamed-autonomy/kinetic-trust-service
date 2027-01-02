"""What the Oracle knows, in a store of its own and with a clock that the test sets."""

import json
import tempfile
import unittest
from pathlib import Path

from kinetic_trust_service.server.common.outbox import OUTBOX_TABLES
from kinetic_trust_service.server.common.people import read_people
from kinetic_trust_service.server.common.profiles import ZoneRules
from kinetic_trust_service.server.common.records import pack_record, write_time
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.common.web import Refusal
from kinetic_trust_service.server.oracle.acts import ACT_TABLES
from kinetic_trust_service.server.oracle.bypassed import BYPASSED_TABLES
from kinetic_trust_service.server.oracle.contests import CONTEST_TABLES
from kinetic_trust_service.server.oracle.silence import SILENCE_TABLES
from kinetic_trust_service.server.oracle.evidence import (
    AMENDING_TABLES,
    KNOWLEDGE_TABLES,
    RECONCILING_TABLES,
    VOUCHER_TABLES,
    Knowledge,
)
from kinetic_trust_service.server.oracle.progress import RUN_TABLES
from kinetic_trust_service.server.oracle.repairs import REPAIR_TABLES
from kinetic_trust_service.server.oracle.restrictions import RESTRICTION_TABLES
from kinetic_trust_service.v3.clock import ClockReading

from .test_rules import body
from .zone import AGENT, REPORT

NOW = 1_800_000_000
OPERATOR = "operator:zone:test:operator-1"
SENSOR = "sensor:zone:test:monitor"
OTHER = "agent:guarantor:7gen:optimized:e5f6a7b8"

CALM = {
    "actions": 1,
    "stability": 0.95,
    "anomaly": 5,
    "drift": 0.02,
    "controller": "reachable",
    "store": 0,
}
DAY = 86_400_000


def digest(digit):
    return "sha256:" + str(digit) * 64


def crisis(number, **changes):
    return {
        "attestation_id": f"act-{number}",
        "friction": 0.95,
        "friction_category": "CRISIS",
        "action_risk": 0.9,
        "outcome": "success",
        **changes,
    }


def registration(**changes):
    """Return what an operator says about an agent."""
    return {
        "agent_id": AGENT,
        "lineage": {"type": "guarantor", "generation": 7},
        "lineage_id": "lineage-1",
        "metadata": {
            "name": "Reporter",
            "purpose": "Writes reports",
            "owner": "team-reports",
        },
        "assurance_level": 3,
        "software": {
            "software_digest": digest(1),
            "model_digest": digest(2),
            "configuration_digest": digest(3),
            "toolchain_digest": digest(4),
            "permissions_digest": digest(5),
        },
        "transaction_count": 20000,
        "resilience_history": [crisis(1), crisis(2)],
        **changes,
    }


class Clock:
    """A clock that shows the time of the test, and is trusted as long as it says so."""

    def __init__(self, test):
        self._test = test
        self._last = None
        # Whether time servers confirm it.
        self.sure = True

    def distrust(self, last=None):
        self._last = self._test.now if last is None else last

    def trust(self):
        self._last = None
        # A program does this before anything else.
        self._test.knowledge.settle()

    @property
    def healthy(self):
        return self._last is None

    @property
    def latest(self):
        return self._test.now // 1000

    def read(self):
        return ClockReading(self.latest, self.healthy)

    def milliseconds(self):
        return self._test.now

    def known(self):
        return self._test.now if self.healthy else self._last

    def confirmed(self):
        return self.sure and self.healthy


class KnowledgeCase(unittest.TestCase):
    UPGRADES = (
        *(OUTBOX_TABLES, KNOWLEDGE_TABLES, REPAIR_TABLES, RECONCILING_TABLES),
        *(AMENDING_TABLES, VOUCHER_TABLES, BYPASSED_TABLES, ACT_TABLES),
        *(SILENCE_TABLES, CONTEST_TABLES, RUN_TABLES, RESTRICTION_TABLES),
    )
    people = read_people({})
    # What this zone declares otherwise: the entries of these people, and its rules.
    entries = None
    usual_rules = None
    kept_days = 365
    contest_days = 730
    # What this zone has declared about them.
    contests = None

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "state.db"
        self.owner = "oracle:zone:test:oracle-1"
        Store.create(self.path, owner=self.owner, upgrades=self.UPGRADES)
        self.now = NOW * 1000
        self.clock = Clock(self)
        self.store = None
        self.open()

    # Another one than usual, if the operator has declared that.
    replay_domain = None
    # The name of a second Oracle.
    standby = None

    def open(self, rules=None):
        """Start again, with other rules if there are any."""
        if self.store is not None:
            self.store.close()
        self.store = Store(self.path, owner=self.owner, upgrades=self.UPGRADES)
        self.addCleanup(self.store.close)
        self.rules_body = body(rules or self.usual_rules)
        if self.replay_domain is not None:
            self.rules_body["replay_domain"] = self.replay_domain
        if self.standby is not None:
            oracle = self.rules_body["programs"]["oracle"]
            oracle["standby"] = {**oracle, "name": self.standby}
        if self.entries is not None:
            self.rules_body["people"] = self.entries
            self.people = read_people(self.entries)
        self.rules = ZoneRules(self.rules_body)
        self.knowledge = self.know(self.put)

    def know(self, put):
        return Knowledge(
            self.rules,
            self.store,
            put=put,
            clock=self.clock,
            people=self.people,
            kept_days=self.kept_days,
            contests=self.contests,
            contest_days=self.contest_days,
        )

    @staticmethod
    def put(db, record):
        _, raw = pack_record(record)
        db.execute("INSERT INTO outbox (at, raw) VALUES (0, ?)", (raw,))

    def records(self):
        """Return what the Flight Recorder would get, without names and times."""
        with self.store.read() as db:
            rows = db.execute("SELECT raw FROM outbox ORDER BY number").fetchall()
        return [json.loads(raw) for (raw,) in rows]

    def events(self):
        return [record["content"]["event"] for record in self.records()]

    def register(self, **changes):
        return self.knowledge.agents.register(registration(**changes), by=OPERATOR)

    def refused(self, status, text, function, *arguments, **more):
        """The change is refused, and nothing is recorded."""
        before = self.records()
        with self.assertRaisesRegex(Refusal, "") as caught:
            function(*arguments, **more)
        self.assertRegex(caught.exception.message, text)
        self.assertEqual(caught.exception.status, status)
        self.assertEqual(self.records(), before)

    def fail_to_record(self):
        """Let the next change end between its two halves, as a crash would."""

        def fail(db, record):
            raise OSError("the disk is gone")

        return self.know(fail)


class Voices:
    """What the sensors and the operator tell the Oracle about the usual agent."""

    def report(self, **changes):
        """Let every sensor report now, except one whose value is None."""
        for feed, value in {**CALM, **changes}.items():
            if value is not None:
                body = {"timestamp": write_time(self.now), "value": value}
                self.knowledge.readings.add(feed, body, by=SENSOR)

    def answer(self, state="clear", operation=REPORT):
        veto = {"constraint_type": "ocap", "authority": "https://example.com/ocap"}
        self.knowledge.soul.answer(
            {
                "framework": "example-registry",
                "operation": operation,
                "state": state,
                "until": write_time(self.now + DAY),
                "reason": "Asked on the phone",
                "constraint": veto if state == "veto" else None,
            },
            by=OPERATOR,
        )

    def enter_breach(self, agent):
        return self.knowledge.breaches.enter(
            {
                "agent_id": agent,
                "entry_class": "act-outside-decision",
                "breached_at": write_time(self.now),
                "affected": ["zone:test"],
                "reason": "It acted without asking",
            },
            by=OPERATOR,
        )
