"""An enforcement point with the parts of an Oracle beside it, and no network."""

import asyncio
import hashlib
import json
from base64 import urlsafe_b64decode
from types import SimpleNamespace

import rfc8785

from kinetic_trust_service.server.common.client import CallFailed, Reply
from kinetic_trust_service.server.common.daily import Daily
from kinetic_trust_service.server.common.geometry import GEOMETRY
from kinetic_trust_service.server.common.keys import Keys
from kinetic_trust_service.server.common.records import pack_record
from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.common.web import Request
from kinetic_trust_service.server.enforcement.acts import Acts
from kinetic_trust_service.server.enforcement.app import UPGRADES
from kinetic_trust_service.server.enforcement.attempt import read_attempt
from kinetic_trust_service.server.enforcement.bypasses import Bypasses
from kinetic_trust_service.server.enforcement.drafts import Drafts
from kinetic_trust_service.server.enforcement.gate import Gate
from kinetic_trust_service.server.enforcement.observing import Observing
from kinetic_trust_service.server.enforcement.questions import Questions
from kinetic_trust_service.server.enforcement.reached import Reached
from kinetic_trust_service.server.enforcement.software import about, wish_of

from .issuing import IssuingCase
from .oracle import OPERATOR, OTHER, crisis, registration
from .zone import AGENT, REPORT, SECRET

TEXT = {"text": "All programs are running."}
EVIDENCE, FACTS = "evidence", "facts"


class Direct:
    """Answers for the Oracle. ``before`` and ``after`` run around an answer."""

    def __init__(self, test):
        self._test = test
        self.asked = []
        self.before = self.after = lambda what: None
        self.change = lambda what, answer: answer

    async def ask(self, method, path, value=None, **more):
        # As over a network, nothing but JSON arrives.
        value = None if value is None else json.loads(rfc8785.dumps(value))
        what = FACTS if path == "/v1/facts" else EVIDENCE
        self.asked.append(what)
        try:
            self.before(what)
            if what == FACTS:
                self._test.assertEqual(method, "POST")
                answer = self._test.facts.about(value)
            else:
                self._test.assertEqual(method, "GET")
                _, _, _, name, last = path.split("/")
                self._test.assertEqual(last, "evidence")
                answer = self._test.proofs.behind(name)
            reply = Reply(200, {}, rfc8785.dumps(self.change(what, answer)))
        except Refusal as refusal:
            error = {"error": {"code": refusal.code}}
            reply = Reply(refusal.status, {}, rfc8785.dumps(error))
        self.after(what)
        return reply


def caller_of(name, kind="agent"):
    """Return who is at the other end of a connection."""
    return SimpleNamespace(kind=kind, ktp_id=name, key_id=f"the key of {name}")


class EnforcingCase(IssuingCase):
    """The agent has a proof, and the enforcement point is ready for a request."""

    # So many actions of one agent are recorded in a day.
    daily_actions = 1000

    def setUp(self):
        super().setUp()
        self.pep_path = self.path.with_name("pep.db")
        self.pep = "pep:zone:test:pep-1"
        Store.create(self.pep_path, owner=self.pep, upgrades=UPGRADES)
        self.pep_store = None
        self.steady = 0.0
        self.start()
        self.proof = self.issue()

    def start(self, **changes):
        """Start the enforcement point, or start it again.

        A change to None takes what the program itself uses.
        """
        if self.pep_store is not None:
            self.pep_store.close()
        self.pep_store = Store(self.pep_path, owner=self.pep, upgrades=UPGRADES)
        self.addCleanup(self.pep_store.close)
        self.oracle = Direct(self)
        self.pep_keys = Keys(
            self.pep_store,
            SECRET,
            zone=self.rules.zone,
            owner=self.pep,
            purposes=(GEOMETRY,),
            clock=self.clock,
            record=self.put,
        )
        self.pep_keys.make_missing()
        shared = {"put": self.put, "clock": self.clock}
        self.to_tell = Acts(self.pep_store)
        self.observing = Observing(
            *(self.rules, self.pep_store),
            boundary=self.pep,
            acts=self.to_tell,
            **shared,
        )
        self.bypasses = Bypasses(
            self.rules, self.pep_store, boundary=self.pep, kept_days=30, **shared
        )
        self.drafts = Drafts(self.rules, self.pep_store, **shared)
        self.questions = self.make_questions(**shared)
        self.reached = Reached(
            self.pep_store,
            leader=lambda: self.owner,
            put=self.put,
            now=lambda: self.now,
        )
        parts = {
            **shared,
            "questions": self.questions,
            "daily": Daily(
                self.pep_store, self.daily_actions, put=self.put, clock=self.clock
            ),
            "observing": self.observing,
            "drafts": self.drafts,
            "unexplained": self.bypasses.is_open,
            "keys": self.pep_keys,
            "oracle": self.oracle.ask,
            "software": self.software,
            "reached": self.reached,
            "there": self.there,
            "steady": lambda: self.steady,
            **changes,
        }
        parts = {name: part for name, part in parts.items() if part is not None}
        self.gate = Gate(self.rules, self.pep_store, **parts)

    def there(self):
        """Say since when somebody can be reached who would agree. Usually nobody."""
        return {"assisted": None, "regulated": None}

    def sender(self):
        """Return what each stop says about the Oracle."""
        return {"oracle": self.owner, "state": self.progress.now()}

    def count_stop(self, agent=None):
        self.gate._count_stop(agent, *self.sender().values())

    def make_questions(self, **shared):
        """Usually there are no supervisors."""
        return Questions(self.rules, self.pep_store, supervisors=None, **shared)

    def request(self, **changes):
        """Return the request that the proof is for, with other members if wanted."""
        headers = {
            "x-trust-proof": self.proof["jws"],
            "x-ktp-request-id": changes.get("request_id", "request-1"),
        }
        found = {
            "caller": caller_of(AGENT),
            "method": "PUT",
            "path": "/reports/2026",
            "parts": {},
            "query": {},
            "headers": headers,
            "body": rfc8785.dumps(TEXT),
            "request_id": "request-1",
            "received_at": 0,
            **changes,
        }
        return Request(**found)

    def wish_about(self, request, least="stable"):
        """Return what the enforcement point would say about it."""
        attempt = read_attempt(self.rules, request)
        operation = self.rules.operation(
            attempt.action.operation,
            agent=attempt.agent,
            request_id=attempt.request_id,
            parameters=attempt.parameters,
        )
        with self.pep_store.read() as db:
            part = self.drafts.part(db, attempt)
        subject = about(attempt, operation, before=0 if part is None else part.size)
        return wish_of(subject, least=least, there=self.there())

    def register_other(self):
        history = [crisis(number) for number in range(500)]
        self.knowledge.agents.register(
            registration(
                agent_id=OTHER, lineage_id="lineage-2", resilience_history=history
            ),
            by=OPERATOR,
        )
        self.assess(agent_id=OTHER)

    def without(self, name, **changes):
        """Return the usual request without one of its headers."""
        usual = self.request(**changes)
        headers = {k: v for k, v in usual.headers.items() if k != name}
        return self.request(**{**changes, "headers": headers})

    def send(self, request=None, **changes):
        """Return the answer, with its body as ``found``."""
        request = request or self.request(**changes)
        response = asyncio.run(self.gate.enforce(request))
        self.assertEqual(response.media_type, "application/json")
        return SimpleNamespace(
            status=response.status,
            headers=response.headers,
            found=json.loads(response.body),
        )

    def select(self, query):
        with self.pep_store.read() as db:
            return db.execute(query).fetchall()

    def written(self):
        """Return the request ID of each report that was written."""
        query = "SELECT request_id FROM reports ORDER BY number"
        return [name for (name,) in self.select(query)]

    def reserved(self):
        names = self.select("SELECT request_id FROM reservations ORDER BY request_id")
        return [name for (name,) in names]

    def sent(self):
        """Return what the Flight Recorder would get from the enforcement point."""
        rows = self.select("SELECT raw FROM outbox ORDER BY number")
        found = [json.loads(raw) for (raw,) in rows]
        for record in found:
            pack_record(record)
        return found

    def decisions(self):
        """Return the records of decisions, and not those about keys and vetoes."""
        decision, others = "authorization_decision", {"soul_veto", "system_event"}
        found = self.sent()
        self.assertLessEqual({r["record_type"] for r in found}, {decision, *others})
        return [r for r in found if r["record_type"] == decision]

    def digest_of_request(self, request_id="request-1", parameters=TEXT):
        """The guide says from where each member of a canonical request comes."""
        classifier = hashlib.sha256(self.rules.policy.classifier).hexdigest()
        asked = {
            "version": "request-binding-v1",
            "actor": AGENT,
            "subject": AGENT,
            "operation": REPORT,
            "resource": "urn:ktp:resource:reports",
            "demand": {"unit": "urn:ktp:unit:action-risk-points", "value": 20},
            "parameters": parameters,
            "request_id": request_id,
            "audience": self.rules.audience,
            "replay_domain": self.rules.replay_domain,
            "classification_profile": {
                "id": "urn:ktp:profile:zone:test:classifier",
                "digest": f"sha256:{classifier}",
            },
        }
        return f"sha256:{hashlib.sha256(rfc8785.dumps(asked)).hexdigest()}"

    def turned_away(self, reason, status, code, request=None, **changes):
        """The answer has the form of KTP-TRANSPORT, and it is recorded all the same."""
        reports, before = self.written(), len(self.decisions())
        with self.assertRaises(Refusal) as caught:
            self.send(request, **changes)
        refusal = caught.exception
        self.assertEqual((refusal.status, refusal.code), (status, code))
        self.assertEqual(self.written(), reports)
        *earlier, record = self.decisions()
        self.assertEqual(len(earlier), before)
        self.assertEqual(
            (record["reason"], record["supervision"], record["content"]["outcome"]),
            (reason, "silent_veto", "denied"),
        )
        return refusal, record

    def denied(self, reason, status, error, request=None, **changes):
        """The action is refused and nothing is written. Return answer and record."""
        reports, before = self.written(), len(self.decisions())
        answer = self.send(request, **changes)
        self.assertEqual((answer.status, answer.found["error"]), (status, error))
        self.assertEqual(self.written(), reports)
        *earlier, record = self.decisions()
        self.assertEqual(len(earlier), before)
        self.assertEqual(record["reason"], reason)
        self.assertEqual(record["supervision"], "silent_veto")
        self.assertEqual(record["content"]["outcome"], "denied")
        if reason != error:
            # The reason is for the audit only.
            self.assertNotIn(reason, json.dumps(answer.found))
        return answer, record


def geometry_of(record):
    """Return the geometry of a decision, from its signature or without one."""
    if record["carrier"] is None:
        return record["content"]["geometry"]
    _, payload, _ = record["carrier"].split(".")
    return json.loads(urlsafe_b64decode(payload + "=="))["geometry"]


def silent(what):
    raise CallFailed("oracle:zone:test:oracle-1: no answer in time")
