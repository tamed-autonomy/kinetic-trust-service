"""What the enforcement point needs to know right before it decides about a request.

Everything here is from this moment. The enforcement point calculates with it, and
asks again a moment later, so that a change counts at once. The decisions about the
readiness test and about this moment are signed. The rest is as good as the connection,
on which both programs show who they are.
"""

import re
from dataclasses import asdict
from functools import partial

from ..common.documents import read_object
from ..common.dormancy import is_behind
from ..common.entries import bad, checked, unknown, unknown_agent
from ..common.execution import KIND, WISH, Asked, Found
from ..common.forms import WORDS, check_number, check_object, check_text
from ..common.jws import sign_over
from ..common.keys import KeyRefused
from ..common.proof_check import DECISION, EXECUTION, PROOF, SIGNED_WITH
from ..common.records import write_time
from ..common.refusal import Refusal
from ..common.rules import SIZES
from ..common.supervisors import LEVELS, is_level
from .registry import Registry

__all__ = ["Facts"]

# The enforcement point takes no other name for a request either.
_REQUEST_ID = re.compile(r"[A-Za-z0-9._~:-]{1,255}")
_KIND = "ktp-readiness-decision-v1"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_LARGEST = 2**53 - 1


def _check_wish(wish):
    """Check what the enforcement point says about the request, for a decision about
    this moment."""
    where = "execution"
    check_object(wish, where, *WISH)
    for name in ("parameters_digest", "session_digest"):
        check_text(wish[name], _DIGEST, f"{where}.{name}")
    check_object(wish["sizes"], f"{where}.sizes", *SIZES)
    for name, size in wish["sizes"].items():
        check_number(size, _LARGEST, f"{where}.sizes.{name}", lowest=0)
    if not is_level(wish["least"]):
        raise bad(f"{where}.least: this is no level that somebody can ask for")
    check_object(wish["there"], f"{where}.there", *LEVELS)
    for name, moment in wish["there"].items():
        if moment is not None:
            check_number(moment, _LARGEST, f"{where}.there.{name}", lowest=0)


class Facts:
    """``profile`` makes the six pieces of evidence of KTP's software profile.
    ``progress`` says how far the memory of this Oracle has come, and ``stop`` how long
    the last stop took."""

    def __init__(self, rules, measuring, proofs, *, keys, profile, progress, stop):
        self._rules = rules
        self._measuring = measuring
        self._proofs = proofs
        self._keys = keys
        self._profile = profile
        self._progress = progress
        self._stop = stop
        self._registry = Registry(rules, keys)

    def about(self, body):
        """Return the facts for one request with a proof of this Oracle."""
        with checked():
            check_object(
                body,
                "the question",
                *("agent_id", "operation", "request_id", "proof_id", "execution"),
                "known_run",
            )
            for name in ("agent_id", "operation", "proof_id"):
                check_text(body[name], WORDS, name)
            check_text(body["request_id"], _REQUEST_ID, "request_id")
            _check_wish(body["execution"])
            if body["known_run"] is not None:
                check_text(body["known_run"], WORDS, "known_run")
        agent, operation = body["agent_id"], body["operation"]
        name, request = body["proof_id"], body["request_id"]
        # Whatever changes from here on can only be missing in this number.
        progress, stop = self._progress.now(body["known_run"]), self._stop()
        proof = self._proofs.current(name)
        if (proof.agent, proof.operation) != (agent, operation):
            raise unknown("proof")
        restrictions = self._measuring.knowledge.restrictions.about(agent, operation)
        measured = self._measuring.measure(agent, operation, request_id=request)
        if measured is None:
            raise unknown_agent()
        try:
            # The proof or its key can have been revoked in the meantime.
            proof, keys = self._proofs.current(name), self._registry.proof_keys()
            readiness = decision = None
            if not proof.revoked and not keys[proof.key]["revoked"]:
                readiness = self._readiness(measured, proof)
            if readiness is not None:
                decision = self._decide(
                    *(measured, proof, readiness, body["execution"]),
                    state=progress,
                    stop=stop,
                    restrictions=restrictions,
                )
        except BaseException:
            # The proof has ended, or something failed. A low score counts even so.
            self._measuring.keep(measured, accepted=False)
            raise
        allowed, note = readiness is not None, self._measuring.knowledge.acts.note
        state = self._measuring.keep(
            measured,
            accepted=allowed,
            # If the action is done, it earns something for this stress.
            also=partial(note, measured=measured) if allowed else None,
        )
        if state is not None and is_behind(measured.at, state):
            raise Refusal(503, "UNAVAILABLE", "This answer came too late")
        return {
            "request_id": request,
            "taken_at": write_time(measured.evidence.taken_at),
            "evidence": asdict(measured.evidence),
            "dormancy": state
            and {
                "hibernating": state.hibernating,
                "recovering_since": state.recovering_since,
                "read_at": state.read_at,
            },
            "proof": {"revoked": proof.revoked},
            "keys": {
                PROOF: keys,
                DECISION: self._registry.decision_keys(),
                EXECUTION: self._registry.execution_keys(),
            },
            "readiness": readiness,
            "execution": {
                "state": progress,
                "stop": stop,
                "restrictions": restrictions,
                "decision": decision,
            },
        }

    def _sign(self, body, purpose, kind, key):
        """Return it with a signature, or None if the key does not count any more."""
        signer = self._keys.signer(purpose)
        sign = partial(signer.sign, algorithm=SIGNED_WITH, kid=key.kid)
        try:
            return sign_over(
                body, algorithm=SIGNED_WITH, kid=key.kid, kind=kind, sign=sign
            )
        except KeyRefused:
            return None

    def _decide(self, measured, proof, readiness, wish, **known):
        """Return KTP's software decision about this moment, or None if there is none that
        the enforcement point could use. It makes the same evidence for itself."""
        key = self._keys.current(EXECUTION)
        if key is None or measured.estimate is None:
            return None
        asked = Asked.about(
            measured.operation,
            session=wish["session_digest"],
            sizes=wish["sizes"],
            parameters_digest=wish["parameters_digest"],
        )
        found = Found(
            at=measured.at,
            readings=measured.evidence.readings,
            attestation=readiness["attestation"],
            there=wish["there"],
            active=True,
            **known,
        )
        ready = readiness["decision"]
        body = self._profile.decision(
            asked,
            found,
            self._profile.judge(
                asked,
                found,
                trust=min(proof.e_trust, measured.estimate),
                known=measured.trust is not None,
                least=wish["least"],
            ),
            proof_digest=proof.digest,
            ready=ready,
            issuer=self._keys.owner,
            until=min(ready["expires_at"], key.not_after),
        )
        return body and self._sign(body, EXECUTION, KIND, key)

    def _readiness(self, measured, proof):
        """Return the test that allows this request, and the Oracle's word on it."""
        ready = self._measuring.knowledge.assessments.check(
            measured.operation, at=measured.at
        )
        key = self._keys.current(DECISION)
        if not ready.valid or key is None:
            return None
        body = {
            "decision_version": _KIND,
            "request_digest": ready.request_digest,
            # Of the proof that this Oracle signed, whatever the caller shows.
            "proof_digest": proof.digest,
            "attestation_digest": ready.attestation_digest,
            "readiness_profile_digest": ready.readiness_profile_digest,
            "deployment_profile_digest": ready.deployment_profile_digest,
            "readiness_epoch": ready.readiness_epoch,
            "evaluated_at": measured.at,
            "expires_at": min(proof.expires_at, ready.expires_at, key.not_after),
            "issuer_id": self._keys.owner,
        }
        decision = self._sign(body, DECISION, _KIND, key)
        return decision and {
            "request": read_object(ready.actual_request_bytes),
            "state": read_object(ready.authenticated_state_bytes),
            "attestation": read_object(ready.attestation_bytes),
            "decision": decision,
        }
