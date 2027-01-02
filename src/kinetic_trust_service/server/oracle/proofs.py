"""Trust Proofs: what the Oracle checks, signs, keeps and takes back.

A proof is for one agent and one declared action, because the sovereignty frameworks,
the demand and the readiness test are about an action. It says what Library measured
at that moment. The enforcement point decides about each request, with newer facts.
"""

import uuid
from dataclasses import asdict, dataclass

from kinetic_trust_library import ValidationError
from kinetic_trust_library.v3.api import (
    InstalledProofIssuer,
    SoulGateState,
)
from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.documents import read_object
from ..common.dormancy import is_behind
from ..common.entries import bad, unknown, unknown_agent
from ..common.keys import KeyRefused
from ..common.proof_check import PROOF, SIGNED_WITH
from ..common.records import new_record, write_time
from ..common.refusal import Refusal
from ..common.rules import ALGORITHM, digest
from ..common.sources import Roots, claims_of, digest_of, root_ends, root_outcomes
from .registry import Registry
from .tiers import required_tier

__all__ = ["LONGEST_PROOF", "PROOF_TABLES", "TRUST_COLUMN", "Proof", "Proofs"]

PROOF_TABLES = (
    # What a proof rests on is kept until the proof has ended.
    """CREATE TABLE proofs (
        proof_id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        key_id TEXT NOT NULL,
        digest TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL,
        basis TEXT NOT NULL
    ) WITHOUT ROWID""",
)
# The score in a proof. Nobody knows it of an older one, which ends in seconds anyway.
TRUST_COLUMN = (
    "DELETE FROM proofs",
    "ALTER TABLE proofs ADD COLUMN e_trust REAL NOT NULL DEFAULT 0",
)

# KTP allows 10 seconds. The answers behind a proof end then, so it ends before.
LONGEST_PROOF = 8
# An agent that comes a moment too late hears that its proof has ended.
_REMEMBERED_SECONDS = 60
# The agent has no request yet. A proof says nothing about one.
_NO_REQUEST = "none"

_SOUL_STOPS = {
    SoulGateState.VETO: "SOVEREIGNTY_CONSTRAINT",
    SoulGateState.UNDETERMINED: "SOVEREIGNTY_UNDETERMINED",
}
# Library names an open breach by this code. Its other texts are no reasons.
_UNRECONCILED = "REPAIR_UNRECONCILED"


def _rests_on(measured):
    """Return for a record what was known, and what became of each attestation."""
    evidence = measured.evidence.shortened(ALGORITHM)
    if measured.standing is None:
        # Library did not come that far.
        return {"evidence": evidence}
    outcomes = root_outcomes(measured.standing.roots)
    known = zip(evidence["roots"], measured.evidence.roots, outcomes, strict=True)
    return {
        "evidence": evidence,
        "attestations": [
            {
                "digest": whole,
                # Without the statements. Library decides between equal ones by this.
                "attestation_digest": digest(root["attestation"]),
                **outcome,
            }
            for whole, root, outcome in known
        ],
    }


@dataclass(frozen=True)
class Proof:
    """What the Oracle remembers of a proof. The proof itself is not kept."""

    name: str
    agent: str
    operation: str
    key: str
    digest: str
    issued_at: int
    expires_at: int
    revoked: bool
    basis: str
    e_trust: float


class Proofs:
    """``put`` stores a record with a change, and ``now`` gives the milliseconds.
    ``daily`` limits how many answers to one agent are recorded in a day."""

    def __init__(self, rules, store, measuring, *, keys, daily, put, now):
        self._rules = rules
        self._store = store
        self._measuring = measuring
        self._keys = keys
        self._registry = Registry(rules, keys)
        self._daily = daily
        self._put = put
        self._now = now
        measuring.knowledge.agents.changed.append(self._revoke_all)

    @staticmethod
    def find(db, name):
        """Return a proof by its name, or None."""
        query = "SELECT * FROM proofs WHERE proof_id = ?"
        row = db.execute(query, (name,)).fetchone()
        return row and Proof(*row[:7], bool(row[7]), *row[8:])

    def current(self, name):
        """Return a proof that has not ended. It can be revoked."""
        found = self._known(name)
        if found is None or self._now() // 1000 >= found.expires_at:
            raise unknown("proof")
        return found

    def _known(self, name):
        """Return a proof, or None. One from the future does not exist: the clock was
        wrong then, and the time for which it was meant has not come."""
        with self._store.read() as db:
            found = self.find(db, name)
        if found is not None and found.issued_at > self._now() // 1000:
            return None
        return found

    def behind(self, name):
        """Return what the enforcement point needs to check a proof by itself.

        With the keys, it can say what is wrong with any proof. The basis is all that
        a proof of this Oracle rests on, until the proof ends.
        """
        found = self._known(name)
        counts = found is not None and self._now() // 1000 < found.expires_at
        return {
            "keys": self._registry.proof_keys(),
            "revoked": found is not None and found.revoked,
            "basis": read_object(found.basis.encode()) if counts else None,
        }

    def issue(self, agent, action, *, seconds=LONGEST_PROOF):
        """Measure the agent now, and sign what was measured, or say why not."""
        knowledge, rules = self._measuring.knowledge, self._rules
        if knowledge.agents.shown(agent) is None:
            raise unknown_agent()
        if type(action) is not str or action not in rules.actions:
            raise bad("action: the rules have no such action")
        self._daily.admit(agent)
        measured = self._measuring.measure(agent, action, request_id=_NO_REQUEST)
        if measured is None:
            raise unknown_agent()
        # Whatever follows, this reading counts.
        state = self._measuring.keep(measured, start=True)
        self._stop(measured, state)
        ready = knowledge.assessments.check(measured.operation, at=measured.at)
        if not ready.valid:
            raise self._refused(
                measured,
                "READINESS_INVALID",
                *(403, "POLICY_VIOLATION"),
                "This action needs a readiness test that is valid now",
            )
        until = min(measured.at + min(seconds, LONGEST_PROOF), ready.expires_at)
        root = root_ends(measured.standing)
        return self._sign(measured, until if root is None else min(until, root))

    def _stop(self, measured, state):
        """Refuse if this measurement allows nobody to act. Soul comes first."""
        core = measured.core
        if core is not None and core.soul.state in _SOUL_STOPS:
            raise self._stopped_by_soul(measured, _SOUL_STOPS[core.soul.state])
        if measured.failure == _UNRECONCILED:
            raise self._refused(
                measured,
                _UNRECONCILED,
                *(403, "POLICY_VIOLATION"),
                "A breach of this agent is not reconciled",
            )
        if state is not None and is_behind(measured.at, state):
            raise self._unavailable(measured, "CLOCK_UNTRUSTED")
        needed = required_tier(self._action(measured).action_class)
        if state is not None and state.hibernating and needed != "hibernation":
            raise self._refused(
                measured,
                "SOFTWARE_HIBERNATING",
                *(403, "AGENT_HIBERNATING"),
                "Agent is in hibernation mode",
                e_trust=measured.trust,
                required_tier=needed,
            )
        if measured.trust is None:
            raise self._unavailable(measured, "TRUST_NOT_MEASURED")

    def _action(self, measured):
        return self._rules.actions[measured.operation["operation"]]

    def _stopped_by_soul(self, measured, reason):
        constraints = []
        for framework in self._rules.frameworks:
            answer = measured.evidence.soul.get(framework)
            if answer is None:
                constraints.append({"framework": framework, "state": "absent"})
            elif answer["constraint"] is not None:
                details = {**answer["constraint"]}
                del details["soul"]
                constraints.append({"framework": framework, "state": "veto", **details})
        return self._refused(
            measured,
            reason,
            *(403, "AUTHZ_SOUL_VETO"),
            "A sovereignty framework does not clear this action",
            kind="soul_veto" if reason == "SOVEREIGNTY_CONSTRAINT" else "system_event",
            constraints=constraints,
        )

    def _unavailable(self, measured, reason, why=None):
        text = "The trust of this agent cannot be measured now"
        return self._refused(measured, reason, 503, "UNAVAILABLE", text, why=why)

    def _refused(
        self,
        measured,
        reason,
        status,
        code,
        message,
        *,
        kind="system_event",
        why=None,
        **details,
    ):
        """Record why there is no proof, and return the answer for the agent.

        ``why`` is what Library says about it, and only the record has that.
        """
        why, unknown = why or measured.failure, measured.unknown
        content = {
            "event": "trust_proof_refused",
            "e_trust": measured.trust,
            **details,
            **({} if why is None else {"why": why}),
            **({"undefined_inputs": unknown} if unknown else {}),
            **_rests_on(measured),
        }
        with self._store.write() as db:
            self._record(db, measured, content, reason=reason, kind=kind)
        return Refusal(status, code, message, details)

    def _record(self, db, measured, content, *, reason=None, kind="system_event"):
        action = self._action(measured)
        record = new_record(
            kind,
            at=measured.evidence.taken_at,
            agent_id=measured.agent,
            action=action.operation,
            resource=action.resource,
            reason=reason,
            content=content,
        )
        self._put(db, record)
        self._daily.count(db, measured.agent)

    def _sign(self, measured, until):
        at, rules = measured.at, self._rules
        previous = self._measuring.last_score(measured.agent, at=at)
        basis = {
            "agent_id": measured.agent,
            "operation": measured.operation["operation"],
            "evaluated_at": at,
            "evidence": asdict(measured.evidence),
            "metadata": {
                "iss": rules.issuer,
                "aud": rules.audience,
                "jti": f"proof-{uuid.uuid4()}",
                "exp": until,
                "zone": rules.zone,
                "advancement_floor": 0,
            },
            "previous_measurement": previous
            and {
                "effective_trust": previous.effective_trust,
                "measured_at": previous.measured_at,
            },
        }
        computed = measured.core, measured.context, measured.standing
        roots = Roots.of(rules.policy, measured.agent, measured.evidence)
        key = self._keys.current(PROOF)
        if key is None:
            raise self._unavailable(measured, "SIGNING_KEY_UNAVAILABLE")
        try:
            issued = InstalledProofIssuer(
                claims_of(computed, basis["metadata"], basis["previous_measurement"]),
                self._keys.signer(PROOF),
                # Nobody can have revoked a proof that does not exist yet.
                self._registry.verifier(
                    measured.agent, revoked=lambda _: False, roots=lambda: roots
                ),
                SIGNED_WITH,
                key.kid,
            ).issue(now=at, clock_healthy=True)
        except KeyRefused:
            # The key changed just now, or nobody trusts the clock any more.
            raise self._unavailable(measured, "SIGNING_KEY_UNAVAILABLE") from None
        except ValidationError as error:
            why = str(error)
            raise self._unavailable(measured, "PROOF_INVALID", why) from None
        return self._keep(measured, issued, key.kid, basis)

    def _keep(self, measured, issued, kid, basis):
        """Store the proof with its record. Only then may anybody see it."""
        claims = read_object(issued.payload_bytes)
        name, until = claims["jti"], claims["exp"]
        # The readiness decision needs this one. A request is bound to another digest,
        # over the same bytes with a prefix.
        found = digest_of(issued.compact.encode("ascii"), ALGORITHM)
        with self._store.write() as db:
            db.execute(
                "INSERT INTO proofs VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
                (
                    name,
                    measured.agent,
                    basis["operation"],
                    kid,
                    found,
                    claims["iat"],
                    until,
                    canonical_json(basis).decode(),
                    claims["ktp"]["e_trust"],
                ),
            )
            self._measuring.keep_score(
                db, measured.agent, claims["ktp"]["e_trust"], at=measured.at
            )
            content = {
                "event": "trust_proof_issued",
                "proof_id": name,
                "proof_digest": found,
                "key_id": kid,
                "claims": claims,
                **_rests_on(measured),
            }
            self._record(db, measured, content)
        return {
            "proof_id": name,
            "jws": issued.compact,
            "expires_at": write_time(until * 1000),
            "valid_for_seconds": until - claims["iat"],
        }

    def refresh(self, agent, name, *, seconds=LONGEST_PROOF):
        """Issue a new proof for the action of one that still counts."""
        found = self._known(name)
        if found is None or found.agent != agent:
            raise unknown("proof")
        if found.revoked:
            raise Refusal(400, "TRUST_PROOF_REVOKED", "This proof was revoked")
        if self._now() // 1000 >= found.expires_at:
            raise Refusal(400, "TRUST_PROOF_EXPIRED", "This proof has expired")
        return self.issue(agent, found.operation, seconds=seconds)

    def revoke(self, name, *, by, agent=None):
        """Take back a proof. Return whose it was, and whether that changed anything.
        With ``agent``, it is only one of that agent."""
        with self._store.write() as db:
            found = self.find(db, name)
            if found is None or agent not in (None, found.agent):
                raise unknown("proof")
            if found.revoked:
                return found.agent, False
            db.execute("UPDATE proofs SET revoked = 1 WHERE proof_id = ?", (name,))
            record = new_record(
                "system_event",
                at=self._now(),
                agent_id=found.agent,
                action=found.operation,
                content={"event": "trust_proof_revoked", "proof_id": name, "by": by},
            )
            self._put(db, record)
        return found.agent, True

    def forget(self):
        """Remove every proof that ended a while ago. One from a wrong future goes
        too, or it would count when its time comes."""
        now = self._now() // 1000
        with self._store.write() as db:
            db.execute(
                "DELETE FROM proofs WHERE expires_at <= ? OR issued_at > ?",
                (now - _REMEMBERED_SECONDS, now),
            )

    @staticmethod
    def _revoke_all(db, agent):
        """Take back what was measured with another registration."""
        db.execute("UPDATE proofs SET revoked = 1 WHERE agent_id = ?", (agent,))
