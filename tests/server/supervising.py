"""An enforcement point that asks supervisors, and what they answer."""

import json
from datetime import UTC, datetime
from types import SimpleNamespace

from kinetic_trust_service.server.common.supervisors import (
    fill_in,
    read_supervisors,
    sign_statement,
)
from kinetic_trust_service.server.enforcement.questions import Questions

from .enforcing import EnforcingCase
from .test_rules import changed
from .test_supervisors import supervision
from .zone import AGENT, REPORT, ZONE, Zone, ranged_rules

METACOGNITIVE, ASSISTED, REGULATED = "metacognitive", "assisted", "regulated"
# The agent has an E of about 34.6. So much risk leaves the margin for each level.
DEMANDS = {METACOGNITIVE: 30, ASSISTED: 32, REGULATED: 33}


def demanding(level):
    return changed(f"actions/{REPORT}/demand", DEMANDS[level])


def ranged(level):
    """Return the same rules with free text for a report."""
    rules = demanding(level)
    rules["actions"][REPORT]["parameter_range"] = ranged_rules()["actions"][REPORT][
        "parameter_range"
    ]
    return rules


class SupervisedCase(EnforcingCase):
    """``level`` is the one that the action needs. Everybody can be reached."""

    level = ASSISTED
    declared = supervision()

    @property
    def usual_rules(self):
        return demanding(self.level)

    def setUp(self):
        self.supervisors = read_supervisors(self.declared, ZONE)
        self.revoked = set()
        # The certificates count at the time of the test.
        self.zone = Zone(self, now=datetime.fromtimestamp(1_800_000_000 - 60, UTC))
        self.people = {
            name: self.certify("supervisor", name)
            for name in ("checker-1", "checker-2", "approver", "somebody")
        }
        self.people["agent"] = self.certify("agent", "agent-1")
        super().setUp()

    def certify(self, kind, name, **more):
        now = datetime.fromtimestamp(1_800_000_000 - 30, UTC)
        return self.zone.issue(kind, name, now=now, **more)

    def there(self):
        return {"assisted": self.now, "regulated": self.now}

    def make_questions(self, **shared):
        return Questions(
            *(self.rules, self.pep_store),
            supervisors=self.supervisors,
            authority=self.people["agent"].authority,
            revoked=lambda serial, at: serial in self.revoked,
            **shared,
        )

    def request(self, **changes):
        caller = self.people["agent"].caller()
        return super().request(**{"caller": caller, **changes})

    def raise_need(self, level):
        """From now on the action needs this level."""
        self.level = level
        self.renew(demanding(level))

    def renew(self, rules):
        """Start again with other rules."""
        self.open(rules)
        self.answer()
        self.assess()
        self.pass_time(1)
        self.proof = self.issue()
        self.start()

    def ask_first(self, request=None, **changes):
        """Send the action for the first time. Return whom the refusal asks."""
        answer, self.record = self.denied(
            "SUPERVISION_REQUIRED", 403, "POLICY_VIOLATION", request, **changes
        )
        return SimpleNamespace(**answer.found["details"]["supervision"])

    def again(self, asked, **changes):
        """Return the action with the name that the refusal gave it."""
        return self.request(request_id=asked.request_id, **changes)

    def shown(self, asked, name="checker-1"):
        return self.questions.shown(self.people[name].caller(), asked.request_id)

    def statement(self, asked, name="checker-1", *, favorable=True, by=None, **changes):
        """Return what somebody signs. ``by`` has the key and the certificate."""
        terms = json.loads(json.dumps(self.shown(asked, "agent")["terms"]))
        participant = self.people[name].caller().ktp_id
        body = fill_in(terms, participant, favorable=favorable, now=self.now // 1000)
        return sign_statement({**body, **changes}, self.people[by or name])

    def say(self, asked, name="checker-1", **more):
        compact = self.statement(asked, name, **more)
        caller = self.people[name].caller()
        return self.questions.answer(caller, asked.request_id, compact)

    def agree(self, asked):
        """Let everybody agree who is asked."""
        names = {p.caller().ktp_id: name for name, p in self.people.items()}
        for participant in asked.asked:
            self.say(asked, names[participant])

    def change_reports(self, db, name, agent=AGENT):
        """Do something else with this name."""
        db.execute(
            """INSERT INTO reports (request_id, replay_domain, agent_id, operation,
                                    resource, parameters, written_at, decision_id)
               VALUES (?, ?, ?, ?, 'x', '{}', 0, 'x')""",
            (name, self.rules.replay_domain, agent, REPORT),
        )


__all__ = [
    "ASSISTED",
    "METACOGNITIVE",
    "REGULATED",
    "SupervisedCase",
    "demanding",
    "ranged",
]
