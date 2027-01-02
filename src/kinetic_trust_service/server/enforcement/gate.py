"""The gate that every request for an action has to pass.

One request is decided after the other. The facts for it may be a moment old at most
when the action is done, so nothing waits between them. A stop that this program has
confirmed is known to every action that is done later.
"""

import asyncio
import logging
from contextlib import suppress
from dataclasses import dataclass

from ..common.client import CallFailed
from ..common.clock import steady
from ..common.decision import VALID
from ..common.documents import read_object
from ..common.execution import check_state
from ..common.geometry import GEOMETRY
from ..common.keys import KeyInside
from ..common.names import DECISION_HEADER
from ..common.records import new_name, new_record, read_time, write_time
from ..common.refusal import Refusal
from ..common.reply import refusal_reply
from ..common.reservations import RESERVATION_TABLES
from ..common.restricted import check_restrictions
from ..common.rules import ALGORITHM
from ..common.sources import Evidence, digest_of
from ..common.turns import Turns
from ..common.web import Response, json_response
from .attempt import read_attempt
from .case import Case
from .software import TooOld
from .target import REPORT_TABLES, is_taken, say_done, write_report

__all__ = ["ENFORCEMENT_TABLES", "Gate"]

ENFORCEMENT_TABLES = (*RESERVATION_TABLES, *REPORT_TABLES)

_LOG = logging.getLogger(__name__)
_DECISION = "authorization_decision"
# A framework said no. That nobody has answered yet has another reason.
_VETO = "SOVEREIGNTY_CONSTRAINT"
# KTP-ENFORCE: what a decision uses may be cached for so many seconds.
_FRESH_SECONDS = 0.1
_TRIES = 3
# Facts that come later are too old in any case. A new connection needs longer.
_LONGEST_WAIT = 1
# This package's choice: how many requests of one agent are decided in ten seconds.
_REQUESTS, _SECONDS = 200, 10


class _NoAnswer(Exception):
    """The Oracle does not say what this program has to know."""


@dataclass(frozen=True)
class _Question:
    """How it was when the Oracle was asked."""

    # How many stops there were, and how far the Oracle was.
    stops: tuple
    reached: tuple
    at: float
    # How long the answer took, in seconds.
    waited: float


async def _to_its_end(function, *arguments):
    """Work in a thread, and return what came of it even if nobody waits any more.

    A web server that stops cancels what takes too long. But a thread goes on, and an
    action that it does is done.
    """
    work = asyncio.create_task(asyncio.to_thread(function, *arguments))
    try:
        return await asyncio.shield(work)
    except asyncio.CancelledError:
        await asyncio.wait({work})
        if work.exception() is not None:
            raise
        return work.result()


def _end(behind):
    return behind["basis"]["metadata"]["exp"]


def _listed(names):
    return None if names is None else list(names)


def _read_or_none(raw):
    return None if raw is None else read_object(raw)


def _digest_of_proof(proof):
    """Return a digest of what came as a proof, or None if there was none."""
    return digest_of(proof.encode("ascii"), ALGORITHM) if proof else None


class Gate:
    """``oracle`` sends one question to the Oracle, as ``Client.ask`` does.

    ``questions`` asks supervisors, if an action needs them. ``observing`` looks later
    at what each decision has done. ``drafts`` has the reports that come in parts.
    ``daily`` limits how many decisions about one agent are recorded in a day.
    ``software`` is what the zone has made of KTP's software profile. ``reached`` knows
    how far the Oracle was before, and ``there`` says for each level since when its
    supervisors can be reached. ``problems`` says what keeps this program from doing its
    work. With any, nothing is decided, because the decision could not be recorded.
    ``unexplained`` says whether the protected data shows something that nobody has
    permitted. Then every action is refused.
    """

    def __init__(
        self,
        rules,
        store,
        *,
        put,
        clock,
        keys,
        oracle,
        questions,
        observing,
        drafts,
        daily,
        software,
        reached,
        there,
        problems=lambda: [],
        unexplained=lambda db: False,
        steady=steady,
    ):
        self._rules = rules
        self._store = store
        self._put = put
        self._clock = clock
        self._keys = keys
        self._oracle = oracle
        self._questions = questions
        self._observing = observing
        self._drafts = drafts
        self._daily = daily
        self._software = software
        self._reached = reached
        self._there = there
        self._problems = problems
        self._unexplained = unexplained
        self._steady = steady
        self._turns = Turns(_REQUESTS, seconds=_SECONDS)
        # What proofs rest on, until they end.
        self._behind = {}
        # How many stops there were for everybody, and for each agent.
        self._stops = {None: 0}

    async def stop(self, agent=None, *, oracle, state):
        """Let no action be done with facts that this program has or waits for.

        An action that is being done now is finished before this returns. ``state`` says
        how far the ``oracle`` is that sends the stop. Return the name of its run about
        which it has to say more, or None.
        """
        return await asyncio.to_thread(self._count_stop, agent, oracle, state)

    def _count_stop(self, agent, oracle, state):
        # Actions are done under the same lock. The Oracle relies on this from now on, so
        # the disk has to have it: an old copy of the Oracle must not get through after a
        # loss of power.
        with self._store.write() as db:
            self.count_stop(agent)
            self._drafts.stop(db, agent)
            return self._reached.stop(db, oracle, state)

    def count_stop(self, agent=None):
        """Do what ``stop`` does, in a transaction that somebody else began."""
        self._stops[agent] = self._stops.get(agent, 0) + 1

    def _stops_for(self, agent):
        return self._stops[None], self._stops.get(agent, 0)

    async def enforce(self, request):
        """Answer a request for an action. Do the action only if it is permitted."""
        attempt = read_attempt(self._rules, request)
        name = new_name(_DECISION)
        case = Case(
            *(self._rules, attempt),
            decision_id=name,
            questions=self._questions,
            software=self._software,
        )
        async with self._turns.take(attempt.agent):
            if await asyncio.to_thread(self._problems):
                raise Refusal(503, "UNAVAILABLE", "No action can be decided now")
            await asyncio.to_thread(self._daily.admit, attempt.agent)
            decision = await self._decide(case)
        named = {DECISION_HEADER: name}
        if case.refusal is not None:
            case.refusal.headers = {**case.refusal.headers, **named}
            raise case.refusal
        if decision.reason != VALID:
            status, headers, body = refusal_reply(
                decision, case.request_bytes, asked=case.asked
            )
            return Response(status, body, headers={**headers, **named})
        return json_response(
            say_done(
                attempt.request_id,
                decision_id=case.decision_id,
                operation=attempt.action.operation,
                parameters=attempt.parameters,
                replay_domain=self._rules.replay_domain,
                finished=case.part and case.part.last,
            )
        )

    def result(self, agent, request_id):
        """Return the answer to an earlier request again, or None if it was not done."""
        return self._questions.result(agent, request_id)

    async def _decide(self, case):
        """Return the decision, which is recorded, and done if it permits that."""
        if (reason := case.attempt.reason) is not None:
            invalid = reason == "PROOF_UNREADABLE"
            decision = case.refuse(reason, proof_is_invalid=invalid)
            return await self._refuse(case, decision)
        try:
            behind = await self._ask_behind(case.attempt.proof_id)
            refused = await asyncio.to_thread(self._prepare, case, behind)
            if refused is not None:
                return await self._refuse(case, refused)
            for _ in range(_TRIES):
                # Whoever takes over in between lets a stop count.
                stops = self._stops_for(case.attempt.agent)
                if reason := await self._look_at_part(case):
                    return await self._refuse(case, case.refuse(reason))
                reached, asked_at = self._reached.known(), self._steady()
                facts = await self._ask_facts(case, *reached)
                waited = self._steady() - asked_at
                question = _Question(stops, reached, asked_at, waited)
                if facts is None:
                    refused = case.refuse("PROOF_UNKNOWN", proof_is_invalid=True)
                    return await self._refuse(case, refused)
                try:
                    return await _to_its_end(self._settle, case, facts, question)
                except TooOld:
                    continue
        except _NoAnswer as error:
            _LOG.warning("the Oracle does not answer: %s", error)
            return await self._refuse(case, case.refuse("ORACLE_UNAVAILABLE"))
        return await self._refuse(case, case.refuse("FACTS_TOO_OLD"))

    async def _look_at_part(self, case):
        """Find out which part of a report this is. Return why it is not taken, or None."""
        if case.attempt.action.parts is None:
            return None
        case.part = await asyncio.to_thread(self._find_part, case.attempt)
        return case.part.reason

    def _find_part(self, attempt):
        with self._store.read() as db:
            return self._drafts.part(db, attempt)

    async def _ask(self, *question, **more):
        try:
            return await self._oracle(*question, seconds=_LONGEST_WAIT, **more)
        except CallFailed as error:
            raise _NoAnswer(error) from None

    def _read(self, reply):
        if reply.status != 200:
            raise _NoAnswer(f"it answers {reply.status}")
        try:
            return reply.json()
        except CallFailed as error:
            raise _NoAnswer(error) from None

    async def _ask_behind(self, proof_id):
        """Return what a proof rests on, which stays the same until it ends."""
        now = self._clock.read().time
        for name in [n for n, found in self._behind.items() if _end(found) <= now]:
            del self._behind[name]
        if proof_id in self._behind:
            return self._behind[proof_id]
        return self._read(
            await self._ask("GET", f"/v1/trust-proofs/{proof_id}/evidence")
        )

    async def _ask_facts(self, case, oracle, known):
        """Return the facts for one request, or None if its proof does not count.

        ``known`` is how far this ``oracle`` was before. If another one is in charge since
        then, its numbers would be compared with the wrong ones.
        """
        if oracle is None:
            raise _NoAnswer("no Oracle is in charge")
        attempt = case.attempt
        question = {
            "agent_id": attempt.agent,
            "operation": attempt.action.operation,
            "request_id": attempt.request_id,
            "proof_id": attempt.proof_id,
            "execution": case.ask(self._there()),
            "known_run": known and known.run,
        }
        # To ask twice after a lost connection changes nothing.
        reply = await self._ask("POST", "/v1/facts", question, again=True, of=oracle)
        return None if reply.status == 404 else self._read(reply)

    def _prepare(self, case, behind):
        reading = self._clock.read()
        refused = case.prepare(behind, now=reading.time, clock_healthy=reading.healthy)
        if refused is None:
            # Only of a proof that is right, or anybody could fill the memory.
            self._behind[case.attempt.proof_id] = behind
            # If this fails, the signature is made later, and that says why.
            with suppress(Exception), self._store.read() as db:
                case.look_for_question(db)
                case.sign_ahead(
                    KeyInside(self._keys, db, GEOMETRY),
                    now=reading.time,
                    clock_healthy=reading.healthy,
                )
        return refused

    def _settle(self, case, facts, asked):
        """Decide, do the action if that is permitted, and record it, all at once.

        A refusal counts even if the facts for it are older. It permits nothing.
        """
        attempt, written = case.attempt, None
        with self._store.write() as db:
            if asked.stops != self._stops_for(attempt.agent):
                raise TooOld
            if case.part != self._drafts.part(db, attempt):
                # Its size was part of the question.
                raise TooOld
            if (refused := self._look_at_state(db, case, facts, asked)) is not None:
                self._record(db, case, refused)
                return refused
            reading = self._clock.read()
            decision = self._evaluate(db, case, facts, reading)
            decision, reading = self._look_again(case, decision)
            if decision.reason == VALID and (reason := self._hindered(db, attempt)):
                decision = decision.refuse(reason)
            carrier = case.sign(
                decision,
                KeyInside(self._keys, db, GEOMETRY),
                now=reading.time,
                clock_healthy=reading.healthy,
            )
            if decision.reason == VALID and carrier is None:
                decision = decision.refuse("RECORD_UNSIGNED")
            # To sign took time as well.
            decision, reading = self._look_again(case, decision)
            if decision.reason == VALID:
                age = self._steady() - asked.at
                if age > _FRESH_SECONDS:
                    # If it is always so slow, nothing can be permitted.
                    _LOG.warning(
                        "the facts for a decision were %.1f ms old, and may be %d. "
                        "The Oracle took %.1f of them",
                        *(each * 1000 for each in (age, _FRESH_SECONDS, asked.waited)),
                    )
                    raise TooOld
                written = write_report(
                    db,
                    attempt,
                    replay_domain=self._rules.replay_domain,
                    at=reading.time,
                    decision_id=case.decision_id,
                )
                self._questions.note_done(db, case.operation)
                if case.part is not None:
                    self._drafts.add(
                        db, attempt, case.part, decision_id=case.decision_id
                    )
            case.supervise(db, decision)
            self._record(db, case, decision, carrier, written)
        return decision

    def _look_at_state(self, db, case, facts, asked):
        """Refuse the action if the Oracle has less than it had before."""
        try:
            state = facts["execution"]["state"]
            check_state(state, "state")
            check_restrictions(facts["execution"]["restrictions"], "restrictions")
        except Exception as error:
            return case.fail(error)
        if self._reached.take(db, asked.reached, state):
            return None
        return case.refuse("ORACLE_SET_BACK")

    def _evaluate(self, db, case, facts, reading):
        """Let Library decide, unless somebody has to answer first. The name of the
        request is not used up as long as that is so, and as long as it helps."""
        attempt = case.attempt
        case.question = found = self._questions.find(
            db, attempt.request_id, agent=attempt.agent
        )
        if (
            found is not None
            and self._questions.waits_for(found, case.operation, case.bond)
            and not case.is_overtaken(facts["execution"]["restrictions"])
        ):
            return case.refuse("SUPERVISION_PENDING")
        return case.decide(db, facts, now=reading.time, clock_healthy=reading.healthy)

    def _hindered(self, db, attempt):
        """Say why the protected data takes nothing now, or return None."""
        if self._unexplained(db):
            return "BYPASS_OPEN"
        # This program would remember its own.
        if is_taken(db, attempt.request_id, self._rules.replay_domain):
            return "REPORT_EXISTS"
        return None

    def _look_again(self, case, decision):
        """Return the decision as it is now, and what the clock says."""
        reading = self._clock.read()
        if decision.reason != VALID:
            return decision, reading
        if not reading.healthy:
            return decision.refuse("CLOCK_UNTRUSTED"), reading
        # Library never lets a decision last longer than its proof.
        if reading.time >= decision.expires_at:
            over = reading.time >= case.proof_ends
            reason = "NATIVE_EVALUATION_EXPIRED"
            return decision.refuse(reason, proof_is_invalid=over), reading
        if reading.time >= case.software_ends:
            raise TooOld
        try:
            case.attempt.admit()
        except Refusal as refusal:
            case.refusal = refusal
            return decision.refuse("CALLER_NOT_ADMITTED"), reading
        return decision, reading

    async def _refuse(self, case, decision):
        """Record a refusal that no facts are needed for."""
        await asyncio.to_thread(self._note, case, decision)
        return decision

    def _note(self, case, decision):
        with self._store.write() as db:
            self._record(db, case, decision)

    def _record(self, db, case, decision, carrier=None, written=None):
        account, action, part = decision.account, case.attempt.action, case.part
        record = new_record(
            _DECISION,
            name=case.decision_id,
            at=self._clock.milliseconds(),
            agent_id=case.attempt.agent,
            action=case.attempt.name,
            resource=None if action is None else action.resource,
            supervision=decision.supervision,
            reason=decision.reason,
            carrier=carrier,
            content=self._content(case, decision, account, carrier),
        )
        self._put(db, record)
        self._daily.count(db, case.attempt.agent)
        whole = part is None or part.last
        self._observing.decided(db, record, written=written, whole=whole)
        if decision.reason == _VETO:
            self._put(db, self._veto(record))

    @staticmethod
    def _veto(decision):
        """Say again which action a framework stopped.

        KTP-AUDIT keeps these records for seven years, and the zone can delete the
        decision before that.
        """
        found = decision["content"]
        same = ("agent_id", "action", "resource", "supervision", "reason")
        return new_record(
            "soul_veto",
            at=read_time(decision["timestamp"]),
            **{name: decision[name] for name in same},
            content={
                "event": "action_refused",
                "decision_id": decision["record_id"],
                "request_id": found["request_id"],
                "request_digest": found["request_digest"],
                "action_risk": found["action_risk"],
                "constraints": found["soul_constraints"],
                "soul": found["evidence"]["soul"],
            },
        )

    def _content(self, case, decision, account, carrier):
        """Say what the decision rests on. What was not established is null.

        The geometry is here only if ``carrier`` does not have it.
        """
        association, facts = decision.association, case.facts
        geometry = decision.canonical_geometry_bytes
        denied = decision.reason != VALID
        request, proof = association.canonical_request_bytes, association.compact_proof
        evidence = facts and Evidence(**facts["evidence"]).shortened(ALGORITHM)
        return {
            "outcome": "denied" if denied else "written",
            "request_id": case.attempt.request_id,
            "replay_domain": self._rules.replay_domain,
            "part": case.part and case.part.shown(case.attempt.parameters),
            "proof_id": case.attempt.proof_id,
            "proof_reason": association.proof_reason,
            "expires_at": decision.expires_at
            and write_time(decision.expires_at * 1000),
            "request_digest": request and digest_of(request, ALGORITHM),
            "proof_digest": _digest_of_proof(proof),
            "action_risk": account.action_risk,
            "e_trust": account.e_trust,
            "live_e_trust": account.live_e_trust,
            "hibernating": account.hibernating,
            "soul_clear": account.soul_clear,
            "soul_constraints": account.soul_constraints,
            "review_routes": account.review_routes if denied else [],
            "checks_not_installed": _listed(decision.checks_not_installed),
            "settings_missing": _listed(decision.settings_missing),
            "geometry": None if carrier else _read_or_none(geometry),
            "constraints": _read_or_none(decision.tightened_constraints_bytes),
            "live_reading": _read_or_none(decision.live_reading_bytes),
            "facts_taken_at": facts and facts["taken_at"],
            "evidence": evidence,
            "readiness": facts and facts["readiness"],
            "execution": facts and {**case.answered, **facts["execution"]},
            "question": case.asked,
            "agreement": case.agreement,
        }
