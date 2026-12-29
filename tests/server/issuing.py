"""An Oracle's parts that sign, with a clock that the test sets."""

from types import SimpleNamespace

from kinetic_trust_service.server.common.keys import KEY_TABLES, Keys
from kinetic_trust_service.server.common.outbox import OUTBOX_TABLES
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.oracle.evidence import KNOWLEDGE_TABLES
from kinetic_trust_service.server.oracle.facts import Facts
from kinetic_trust_service.server.oracle.measuring import MEASURING_TABLES, Measuring
from kinetic_trust_service.server.oracle.proofs import PROOF_TABLES, Proofs
from kinetic_trust_service.server.oracle.repairs import REPAIR_TABLES

from .oracle import AGENT, OPERATOR, Voices, crisis
from .test_oracle_assessments import AssessmentCase
from .zone import REPORT, SECRET

UPGRADES = (
    KEY_TABLES,
    OUTBOX_TABLES,
    KNOWLEDGE_TABLES,
    MEASURING_TABLES + PROOF_TABLES,
    REPAIR_TABLES,
)


class Clock:
    """A trusted clock that shows the time of the test."""

    def __init__(self, test):
        self._test = test
        self.healthy = True

    @property
    def latest(self):
        return self._test.now // 1000

    def read(self):
        return SimpleNamespace(time=self.latest, healthy=self.healthy)

    def milliseconds(self):
        return self._test.now


class IssuingCase(Voices, AssessmentCase):
    """A zone in which the agent can get a proof: it is measured, tested and clear."""

    UPGRADES = UPGRADES

    def register(self, **changes):
        """Register an agent that has seen enough to be more than asleep."""
        history = [crisis(number) for number in range(500)]
        return super().register(**{"resilience_history": history, **changes})

    def setUp(self):
        self.clock = Clock(self)
        super().setUp()
        self.report()
        self.answer()
        self.assess()

    def open(self, rules=None):
        super().open(rules)
        self.keys = Keys(
            self.store,
            SECRET,
            zone=self.rules.zone,
            owner=self.owner,
            purposes=("trust-proof", "readiness-decision"),
            clock=self.clock,
            record=self.put,
        )
        self.keys.make_missing()
        self.build()

    def build(self, put=None):
        put = put or self.put
        shared = {"put": put, "now": lambda: self.now}
        self.measuring = Measuring(self.rules, self.store, self.knowledge, **shared)
        self.proofs = Proofs(
            self.rules, self.store, self.measuring, keys=self.keys, **shared
        )
        self.facts = Facts(self.rules, self.measuring, self.proofs, keys=self.keys)

    def pass_time(self, seconds, **changes):
        """Let time go on while the sensors report."""
        self.now += round(seconds * 1000)
        self.report(**changes)

    def issue(self, agent=AGENT, action=REPORT, **more):
        return self.proofs.issue(agent, action, **more)

    def ask(self, proof, **changes):
        """Ask for the facts, as the enforcement point does."""
        body = {
            "agent_id": AGENT,
            "operation": REPORT,
            "request_id": "request-1",
            "proof_id": proof["proof_id"],
            **changes,
        }
        return self.facts.about(body)

    def last(self):
        return self.records()[-1]

    def suspend_test(self):
        body = {"agent_id": AGENT, "operation": REPORT, "reason": "It failed"}
        self.assessments.suspend(body, by=OPERATOR)

    def at(self, seconds=0):
        return write_time((self.now // 1000 + seconds) * 1000)
