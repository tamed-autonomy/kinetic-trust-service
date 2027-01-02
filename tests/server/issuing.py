"""An Oracle's parts that sign, with a clock that the test sets."""

from kinetic_trust_service.server.common.daily import Daily
from kinetic_trust_service.server.common.execution import SoftwareProfile
from kinetic_trust_service.server.common.keys import Keys
from kinetic_trust_service.server.common.proof_check import DECISION, EXECUTION, PROOF
from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.oracle.acts import ACT
from kinetic_trust_service.server.oracle.app import UPGRADES
from kinetic_trust_service.server.oracle.facts import Facts
from kinetic_trust_service.server.oracle.measuring import Measuring
from kinetic_trust_service.server.oracle.progress import Progress
from kinetic_trust_service.server.oracle.proofs import Proofs

from .oracle import AGENT, OPERATOR, Voices, crisis
from .test_oracle_assessments import AssessmentCase
from .zone import REPORT, SECRET


def wish_for(**changes):
    """Return what the enforcement point says about a request."""
    return {
        "parameters_digest": digest({"text": "A report"}),
        "session_digest": digest({"session": 1}),
        "sizes": {"effectBytes": 19, "affectedObjects": 1, "fanoutTargets": 1},
        "least": "stable",
        "there": {"assisted": None, "regulated": None},
        **changes,
    }


class IssuingCase(Voices, AssessmentCase):
    """A zone in which the agent can get a proof: it is measured, tested and clear."""

    UPGRADES = UPGRADES
    # So many proofs of one agent are recorded in a day.
    daily_requests = 1000
    # Who can agree to an action, if anybody.
    supervisors = None
    # How long the last stop took. Usually it was a moment ago, and quick.
    stop = ...

    def register(self, **changes):
        """Register an agent that has seen enough to be more than asleep."""
        history = [crisis(number) for number in range(500)]
        return super().register(**{"resilience_history": history, **changes})

    def setUp(self):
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
            purposes=(PROOF, DECISION, EXECUTION, ACT),
            clock=self.clock,
            record=self.put,
        )
        self.keys.make_missing()
        self.build()

    def build(self, put=None):
        put = put or self.put
        shared = {"put": put, "now": lambda: self.now}
        self.measuring = Measuring(self.rules, self.store, self.knowledge, **shared)
        self.daily = Daily(self.store, self.daily_requests, put=put, clock=self.clock)
        self.proofs = Proofs(
            *(self.rules, self.store, self.measuring),
            keys=self.keys,
            daily=self.daily,
            **shared,
        )
        self.software = SoftwareProfile(self.rules, self.supervisors)
        self.progress = Progress(self.store)
        self.facts = Facts(
            *(self.rules, self.measuring, self.proofs),
            keys=self.keys,
            profile=self.software,
            progress=self.progress,
            stop=self.last_stop,
        )

    def last_stop(self):
        if self.stop is ...:
            return {"took_ms": 0, "measured_at": self.now}
        return self.stop

    def pass_time(self, seconds, **changes):
        """Let time go on while the sensors report."""
        self.now += round(seconds * 1000)
        self.report(**changes)

    def issue(self, agent=AGENT, action=REPORT, **more):
        return self.proofs.issue(agent, action, **more)

    wish = staticmethod(wish_for)

    def ask(self, proof, **changes):
        """Ask for the facts, as the enforcement point does."""
        body = {
            "agent_id": AGENT,
            "operation": REPORT,
            "request_id": "request-1",
            "proof_id": proof["proof_id"],
            "execution": self.wish(),
            "known_run": None,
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
