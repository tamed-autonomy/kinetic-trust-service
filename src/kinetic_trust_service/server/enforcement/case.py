"""One request on its way to a decision.

Library decides. A ``Case`` gives it the request, the proof, and what the Oracle says.
What a proof rests on does not change, so the slow part comes first. The rest uses
facts that are only a moment old, inside of the transaction that does the action.
"""

import json
import logging
from types import SimpleNamespace

from kinetic_trust_library.v3.api import (
    AuthenticatedGeometryAuthority,
    AuthenticatedHibernationState,
    AuthenticatedReadinessContext,
    HibernationState,
    InstalledGeometryVerifier,
    InstalledNativeEvaluationVerifier,
    InstalledReadinessDecisionVerifier,
    InstalledRequestAssociationVerifier,
    NativeGeometrySource,
)
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.demand_operation import digest_demand_operation

from ...v3 import Invocation, evaluate_invocation
from ..common.account import Account, Accounts
from ..common.decision import VALID, decide, decide_error, refuse_early
from ..common.proof_check import DECISION, FULLY_VERIFIED, PROOF, proof_check
from ..common.reservations import is_used, reserve
from ..common.restricted import level_with, limits_with
from ..common.rules import ALGORITHM, SIZES, digest, size_of
from ..common.sources import (
    Evidence,
    LiveSources,
    Roots,
    Sources,
    claims_again,
    estimate,
)
from ..common.supervisors import is_stricter
from .questions import Bond
from .signature import sign_geometry
from .software import Moment, TooOld, about, wish_of

__all__ = ["Case"]

_LOG = logging.getLogger(__name__)
# Library compares this evidence with nothing. The request itself is at hand here.
_RECEIVED = b"received-by-this-program"
# The name of the request has counted before.
_USED_UP = "RB_REPLAY", "RB_COLLISION"


class Case:
    """``questions`` knows the supervisors, if there are any. ``software`` is what the
    zone has made of KTP's software profile."""

    def __init__(self, rules, attempt, *, decision_id, questions, software):
        self._rules = rules
        self._questions = questions
        self._software = software
        # What supervisors were asked before about this request, or None.
        self.question = None
        # What a refusal asks them now, and what they said about this request. Both
        # are as a record has them.
        self.asked = self.agreement = None
        self.attempt = attempt
        self.decision_id = decision_id
        # Which part of a report this is, or None if its action has none.
        self.part = None
        # What the Oracle was told of the request last, its answer, and to which question.
        self.wish = self.facts = self.answered = None
        # The supervision that somebody has asked for already.
        self._least = "stable"
        # What KTP's software profile makes of the answer, and how Library came to its
        # result without that.
        self._moment = self._evaluated = None
        # The answer to the caller, if it is not one about an action.
        self.refusal = attempt.refusal
        # What the Oracle said last about its keys, this proof, and who stands behind
        # the agent.
        self._said = None
        self._proofs = None
        self._geometry = None
        self._basis = None
        # The signature from before the facts: what, by which key, until when.
        self._ahead = None
        if attempt.action is None:
            self.operation = None
        else:
            self.operation = rules.operation(
                attempt.action.operation,
                agent=attempt.agent,
                request_id=attempt.request_id,
                parameters=attempt.parameters,
            )

    def _account(self, **known):
        """Say what is known about the action."""
        attempt = self.attempt
        if self.operation is None:
            return Account(attempt.request_id, attempt.agent, attempt.name, None)
        deployment = json.loads(self._rules.policy.deployment)
        outside = attempt.action.affected_outside
        accounts = Accounts(self.operation, deployment, outside)
        if self._geometry is not None:
            request = self._geometry.actual_request_bytes
            known["classified_request"] = request
            known["action_risk"] = json.loads(request)["demand"]["value"]
        return accounts.of(**known)

    def refuse(self, reason, **more):
        """Refuse the action before Library has evaluated it, or without that."""
        return refuse_early(self._account(), self.attempt.proof, reason, **more)

    @property
    def request_bytes(self):
        """Return what the caller asked for, as far as it can be said."""
        if self._geometry is not None:
            return self._geometry.actual_request_bytes
        name = self.attempt.name if self.operation is None else None
        asked = self.operation or {
            "request_id": self.attempt.request_id,
            "operation": name,
        }
        return canonical_json(asked)

    def prepare(self, behind, *, now, clock_healthy):
        """Check the proof, and calculate what it rests on. Return why not, or None."""
        try:
            return self._prepare(behind, now=now, clock_healthy=clock_healthy)
        except Exception as error:
            return self.fail(error)

    def _prepare(self, behind, *, now, clock_healthy):
        attempt, rules = self.attempt, self._rules
        self._basis = basis = behind["basis"]
        rested = basis and Evidence(**basis["evidence"])
        self._say(behind["keys"], behind["revoked"], rested)
        self._proofs = proof_check(
            rules,
            attempt.agent,
            keys=lambda: self._said.keys,
            revoked=lambda _: self._said.revoked,
            roots=lambda: self._said.roots,
        )
        checked = self._proofs.verify(
            attempt.proof, now=now, clock_healthy=clock_healthy
        )
        if checked.stage != FULLY_VERIFIED:
            return self.refuse(
                "RB_PROOF", proof_reason=checked.reason, proof_is_invalid=True
            )
        if basis is None:
            return self.refuse("PROOF_UNKNOWN", proof_is_invalid=True)
        if attempt.action is None:
            return self.refuse("ACTION_UNDECLARED")
        if basis["operation"] != attempt.action.operation:
            return self.refuse("PROOF_FOR_ANOTHER_ACTION")
        self._geometry = self._evaluate_geometry(basis)
        return None

    def look_for_question(self, db):
        """Look whether somebody was asked about this before, and for which level."""
        attempt = self.attempt
        found = self._questions.find(db, attempt.request_id, agent=attempt.agent)
        if found is not None:
            self._least = found.level

    def ask(self, there):
        """Return what the Oracle has to know of the request. ``there`` says for each
        level since when everybody can be reached whom it needs."""
        self.wish = wish_of(self._about(), least=self._least, there=there)
        return self.wish

    def _about(self):
        return about(self.attempt, self.operation, before=self._before)

    @property
    def _before(self):
        """Return the bytes of the earlier parts."""
        return 0 if self.part is None else self.part.size

    @property
    def software_ends(self):
        """Return until when the Oracle's decision about this moment counts, or None if
        nothing was permitted."""
        return self._moment and self._moment.ends

    @property
    def proof_ends(self):
        return self._basis["metadata"]["exp"]

    def fail(self, error):
        """Refuse the action because something went wrong with it."""
        proof, account = self.attempt.proof, self._account()
        return decide_error(proof, error, "EVALUATION_ERROR", account)

    def _say(self, keys, revoked, evidence):
        policy, agent = self._rules.policy, self.attempt.agent
        if evidence is None:
            roots = Roots(agent, policy.algorithm)
        else:
            roots = Roots.of(policy, agent, evidence)
        self._said = SimpleNamespace(keys=keys, revoked=revoked, roots=roots)

    def _evaluate_geometry(self, basis):
        claims = claims_again(self._rules.policy, self.operation, basis)
        source = NativeGeometrySource(
            claims,
            claims.core.classified_demand,
            self.attempt.proof,
            self._proofs,
            self._rules.geometry,
            _Operator(self.attempt.action),
            self.decision_id,
            True,
        )
        return source.reproduce(evaluated_at=basis["evaluated_at"])

    @property
    def geometry_verifier(self):
        """Return Library's check of what this case has calculated."""
        return InstalledGeometryVerifier(
            _Known(self._geometry), self._proofs, ALGORITHM
        )

    def sign_ahead(self, signer, *, now, clock_healthy):
        """Sign what the proof rests on, before the facts are asked for.

        This takes long, and facts count only for a moment. The signature is of use
        if the decision lasts as long as the proof.
        """
        raw, ends = self._geometry.body_bytes, self.proof_ends
        compact = self._sign(
            raw, signer, ends=ends, now=now, clock_healthy=clock_healthy
        )
        self._ahead = (raw, signer.key.kid, ends), compact

    def _sign(self, raw, signer, *, ends, now, clock_healthy):
        return sign_geometry(
            raw,
            signer,
            verifier=self.geometry_verifier,
            proof=self.attempt.proof,
            request=self._geometry.actual_request_bytes,
            ends=[ends],
            now=now,
            clock_healthy=clock_healthy,
        )

    def sign(self, decision, signer, *, now, clock_healthy):
        """Return what the decision rests on with a signature, or None without one."""
        raw = decision.canonical_geometry_bytes
        if raw is None:
            return None
        ends = self.proof_ends
        if decision.expires_at is not None:
            ends = min(ends, decision.expires_at)
        try:
            if self._ahead is not None and clock_healthy:
                signed, compact = self._ahead
                key = signer.key
                # Time has passed since then. What is over now is refused below.
                if signed == (raw, key.kid, ends) and now < min(ends, key.not_after):
                    signer.check()
                    return compact
            return self._sign(
                raw, signer, ends=ends, now=now, clock_healthy=clock_healthy
            )
        except Exception as error:
            # The message can quote private evidence.
            _LOG.error("a decision has no signature: %s", type(error).__name__)
            return None

    def decide(self, db, facts, *, now, clock_healthy):
        """Return the decision, and use the request up in the transaction of ``db``."""
        try:
            decision = self._decide(db, facts, now=now, clock_healthy=clock_healthy)
            reason = self._look_beyond(db, decision) or self._look_at_moment(
                decision, now=now
            )
        except TooOld:
            raise
        except Exception as error:
            return self.fail(error)
        return decision if reason is None else decision.refuse(reason)

    def _look_beyond(self, db, decision):
        """Name what Library cannot know and what stands against this, or None."""
        if decision.reason not in (VALID, "SUPERVISION_REQUIRED"):
            return None
        if self._questions.was_done(db, self.operation):
            return "REPORT_EXISTS"
        if self._moment.is_stopped:
            return "STOPPED_BY_OPERATOR"
        if decision.reason == VALID:
            return self._unmet(decision)
        if self._is_too_large(self.attempt.action.limits):
            # Nobody has to think about what cannot be done.
            return "CONSTRAINTS_EXCEEDED"
        if self.question is not None and self.question.forbids(self.operation):
            # Whoever is asked for a higher level would not hear of it.
            return "SUPERVISION_REFUSED"
        return None

    def _look_at_moment(self, decision, *, now):
        """Name what stands against the action in the state of the system, or None."""
        if decision.reason not in (VALID, "SUPERVISION_REQUIRED"):
            return None
        verifier, result, core = self._evaluated
        if self._moment.needs_more(result.supervision):
            self._least = result.supervision
            raise TooOld
        account = decision.account
        return self._moment.look(
            *(verifier, result),
            operation=self.operation,
            e_trust=account.e_trust,
            estimate=estimate(core, json.loads(self._rules.policy.deployment)),
            known=account.live_e_trust is not None,
            now=now,
        )

    def _decide(self, db, facts, *, now, clock_healthy):
        evidence = Evidence(**facts["evidence"])
        self._say(facts["keys"][PROOF], facts["proof"]["revoked"], evidence)
        self.facts, self.answered = facts, self.wish
        self._moment = Moment(
            *(self._rules, self._software, self._about()),
            wish=self.wish,
            facts=facts,
        )
        # The Oracle can ask for more than Library does. Then that is what counts here, or
        # nobody would be asked.
        least = self._moment.level
        if self.question is not None and is_stricter(self.question.level, least):
            least = self.question.level
        sources = Sources(self._rules.policy, self.operation, lambda _: evidence)
        live = LiveSources(sources)
        verifier = self._install(db, sources, live)
        result = evaluate_invocation(
            verifier,
            self._invocation(facts["readiness"]),
            now=now,
            clock_healthy=clock_healthy,
            minimum_supervision=least,
        )
        self._evaluated = verifier, result, live.core
        account = self._account(
            claims=self._claims(result.association),
            core=live.core,
            hibernating=(facts["dormancy"] or {}).get("hibernating"),
        )
        return decide(
            result, account, proof_is_invalid=result.association.reason == "RB_PROOF"
        )

    def _invocation(self, readiness):
        """Return what Library compares with the installed policy.

        Without a readiness test, there is no decision about one either. Library then
        asks for the facts, and hears that there are none.
        """
        body = json.loads(self._geometry.body_bytes)
        readiness = readiness or {"decision": {}, "attestation": {}}
        return Invocation(
            request_bytes=self._geometry.actual_request_bytes,
            association_bytes=canonical_json(body["association"]),
            compact_proof=self.attempt.proof,
            decision_bytes=canonical_json(readiness["decision"]),
            attestation_bytes=canonical_json(readiness["attestation"]),
            invocation_evidence=_RECEIVED,
            geometry_body_bytes=self._geometry.body_bytes,
            supervision_statements=(
                () if self.question is None else self.question.statements
            ),
        )

    @property
    def bond(self):
        """Return what the statements of supervisors are bound to here."""
        attempt = self.attempt
        grant = _Operator(attempt.action).digest
        return Bond(attempt.key_id, grant, self.proof_ends)

    def supervise(self, db, decision):
        """Use up what supervisors said about this request, and ask them if they still
        have to agree. This belongs to the transaction of the decision."""
        name, questions, asked = self.attempt.request_id, self._questions, None
        if self.question is not None and is_used(
            db, replay_domain=self._rules.replay_domain, request_id=name
        ):
            self.agreement = {
                **self.question.said(),
                # Of what was decided. Everybody who agreed has signed the same one.
                "operation_digest": digest_demand_operation(
                    self.operation, algorithm=ALGORITHM
                ),
            }
            questions.forget(db, name)
        if decision.reason == "SUPERVISION_PENDING":
            asked = self.question
        elif decision.reason == "SUPERVISION_REQUIRED":
            asked = questions.open(
                db,
                self.operation,
                level=decision.level,
                bond=self.bond,
                decision_id=self.decision_id,
                action_risk=decision.account.action_risk,
                e_trust=decision.account.live_e_trust,
            )
        elif decision.reason in _USED_UP:
            asked = questions.asked_before(
                db, self.operation, self.bond, decision_id=self.decision_id
            )
        self.asked = asked and asked.shown()

    def _install(self, db, sources, live):
        rules, facts, proofs = self._rules, self.facts, self._proofs
        keys = {**rules.assessors, **facts["keys"][DECISION]}
        readiness = _Readiness(facts["readiness"], keys)
        dormancy = _Dormancy(facts["dormancy"], self.attempt.agent, rules.zone)
        return InstalledNativeEvaluationVerifier(
            InstalledRequestAssociationVerifier(
                _Request(self._geometry.actual_request_bytes),
                proofs,
                _Reservations(db),
                ALGORITHM,
            ),
            InstalledReadinessDecisionVerifier(
                rules.readiness_verifier(readiness), proofs
            ),
            self.geometry_verifier,
            self._basis["evaluated_at"],
            self.proof_ends,
            boundary_verifier=sources.boundary,
            repair_verifier=sources.repair,
            ambient_verifier=sources.ambient,
            zone_mass=rules.policy.mass,
            hibernation_source=dormancy.state,
            software_source=live,
            supervision_verifier=self._questions.verifier(self.bond),
        )

    @staticmethod
    def _claims(association):
        """Return the claims of a proof that passed every check."""
        verified = association.proof_verification
        if verified is None or verified.stage != FULLY_VERIFIED:
            return None
        return json.loads(verified.authenticated_payload_bytes)["ktp"]

    def _unmet(self, decision):
        """Name what a permitted action still requires that this zone cannot do."""
        if decision.supervision != "stable":
            found = decision.supervision_evidence
            if found is None or (found.satisfied, found.level) != (
                *(True, decision.supervision),
            ):
                return "SUPERVISION_UNAVAILABLE"
        constraints = json.loads(decision.tightened_constraints_bytes)
        limits = {c["magnitude"]: c["max"] for c in constraints["ceilings"]}
        if limits.keys() != set(SIZES):
            return "CONSTRAINTS_UNSUPPORTED"
        if self._is_too_large(limits):
            return "CONSTRAINTS_EXCEEDED"
        return None

    def _is_too_large(self, granted):
        """Say so if a size is above what is ``granted``, or what the operator has
        made of that since."""
        return self._is_above(self._moment.limits(granted))

    def _is_above(self, limits):
        sizes = size_of(self.attempt.parameters, before=self._before)
        return any(size > limits[name] for name, size in sizes.items())

    def is_overtaken(self, restrictions):
        """Say whether the operator has restricted this so far that the answers to the
        open question cannot be enough any more."""
        level = self.question.level
        return level_with(restrictions, level) != level or self._is_above(
            limits_with(restrictions, self.attempt.action.limits)
        )


class _Operator:
    """The operator grants each declared action, within its limits and no further."""

    def __init__(self, action):
        limits = {"state": "observed", "ceilings": action.limits}
        self._grant = {"prior": {**limits, "supervision": "stable"}, "grant": limits}

    @property
    def digest(self):
        return digest(self._grant)

    def verify(self, **scope):
        return AuthenticatedGeometryAuthority(canonical_json(self._grant), b"declared")


class _Request:
    """The request that came in, which this program read by itself."""

    def __init__(self, raw):
        self._raw = raw

    def reconstruct(self, evidence, *, evaluated_at):
        return self._raw


class _Reservations:
    def __init__(self, db):
        self._db = db

    def reserve(self, **scope):
        return reserve(self._db, **scope)


class _Known:
    """A decision record that this program calculated a moment ago."""

    def __init__(self, geometry):
        self._geometry = geometry

    def reproduce(self, *, evaluated_at):
        return self._geometry


class _Readiness:
    """The Oracle's word on the readiness test, which it checked a moment ago."""

    def __init__(self, readiness, keys):
        self._readiness = readiness
        self._keys = keys

    def resolve(self, *, evaluated_at, **scope):
        if self._readiness is None:
            return None
        state = {**self._readiness["state"], "checked_at": evaluated_at}
        return AuthenticatedReadinessContext(
            canonical_json(self._readiness["request"]),
            canonical_json(state),
            canonical_json(self._keys),
        )


class _Dormancy:
    """Whether the agent hibernates, by all its readings up to the newest one."""

    def __init__(self, state, agent, zone):
        self._state = state
        self._about = agent, zone

    def state(self, *, actor, zone, evaluated_at):
        if self._state is None or (actor, zone) != self._about:
            return None
        state = HibernationState(**self._state)
        return AuthenticatedHibernationState(actor, zone, evaluated_at, state)
