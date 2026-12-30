"""What the enforcement point needs to know right before it decides about a request.

Everything here is from this moment. The enforcement point calculates with it, and
asks again a moment later, so that a change counts at once. The readiness decision is
signed. The rest is as good as the connection, on which both programs show who they
are.

What the enforcement point has from the proof is not sent again, if it is still so. The
answer counts only for a moment, and to send hundreds of acts takes a good part of that.
"""

import json
import re
from dataclasses import asdict, replace
from functools import partial

from ..common.documents import read_object
from ..common.dormancy import is_behind
from ..common.entries import checked, unknown, unknown_agent
from ..common.forms import WORDS, check_object, check_text
from ..common.jws import sign_over
from ..common.keys import KeyRefused
from ..common.proof_check import DECISION, PROOF, SIGNED_WITH
from ..common.records import write_time
from ..common.refusal import Refusal
from .registry import Registry

__all__ = ["Facts"]

# The enforcement point takes no other name for a request either.
_REQUEST_ID = re.compile(r"[A-Za-z0-9._~:-]{1,255}")
_KIND = "ktp-readiness-decision-v1"


def _without_known(evidence, proof):
    """Return the evidence, with None for the agent if the proof has the same one."""
    known = json.loads(proof.basis)["evidence"]["agent"]
    return replace(evidence, agent=None) if evidence.agent == known else evidence


class Facts:
    def __init__(self, rules, measuring, proofs, *, keys):
        self._rules = rules
        self._measuring = measuring
        self._proofs = proofs
        self._keys = keys
        self._registry = Registry(rules, keys)

    def about(self, body):
        """Return the facts for one request with a proof of this Oracle."""
        with checked():
            check_object(
                body,
                "the question",
                *("agent_id", "operation", "request_id", "proof_id"),
            )
            for name in ("agent_id", "operation", "proof_id"):
                check_text(body[name], WORDS, name)
            check_text(body["request_id"], _REQUEST_ID, "request_id")
        agent, operation = body["agent_id"], body["operation"]
        name, request = body["proof_id"], body["request_id"]
        proof = self._proofs.current(name)
        if (proof.agent, proof.operation) != (agent, operation):
            raise unknown("proof")
        measured = self._measuring.measure(agent, operation, request_id=request)
        if measured is None:
            raise unknown_agent()
        try:
            # The proof or its key can have been revoked in the meantime.
            proof, keys = self._proofs.current(name), self._registry.proof_keys()
            readiness = None
            if not proof.revoked and not keys[proof.key]["revoked"]:
                readiness = self._readiness(measured, proof)
        except BaseException:
            # The proof has ended, or something failed. A low score counts even so.
            self._measuring.keep(measured, accepted=False)
            raise
        state = self._measuring.keep(measured, accepted=readiness is not None)
        if state is not None and is_behind(measured.at, state):
            raise Refusal(503, "UNAVAILABLE", "This answer came too late")
        return {
            "request_id": request,
            "taken_at": write_time(measured.evidence.taken_at),
            "evidence": asdict(_without_known(measured.evidence, proof)),
            "dormancy": state
            and {
                "hibernating": state.hibernating,
                "recovering_since": state.recovering_since,
                "read_at": state.read_at,
            },
            "proof": {"revoked": proof.revoked},
            "keys": {PROOF: keys, DECISION: self._registry.decision_keys()},
            "readiness": readiness,
        }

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
        signer = self._keys.signer(DECISION)
        sign = partial(signer.sign, algorithm=SIGNED_WITH, kid=key.kid)
        try:
            decision = sign_over(
                body, algorithm=SIGNED_WITH, kid=key.kid, kind=_KIND, sign=sign
            )
        except KeyRefused:
            return None
        return {
            "request": read_object(ready.actual_request_bytes),
            "state": read_object(ready.authenticated_state_bytes),
            "attestation": read_object(ready.attestation_bytes),
            "decision": decision,
        }
