"""KTP's software profile at the moment of an action.

The Oracle signs what follows from six pieces of evidence. This program makes the same
six for itself from the same facts, and Library compares everything: who signed, what
for, until when, and whether the result is at least as strict as it has to be. A decision
that is right permits nothing by itself. It only keeps what was decided before.
"""

from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.software_evidence import InstalledSoftwareEvidenceVerifier
from kinetic_trust_library.v3.software_readiness import (
    InstalledSoftwareReadinessVerifier,
)

from ..common.decision import VALID
from ..common.execution import LASTS, WISH, Asked, Found
from ..common.proof_check import EXECUTION
from ..common.restricted import NO_LEVEL, level_with, limits_with
from ..common.rules import ALGORITHM, digest, size_of
from ..common.supervisors import is_stricter

__all__ = ["Moment", "TooOld", "about", "wish_of"]

_RIGHT = "SOFTWARE_CONDITIONAL_CONSUMPTION"
_RESTRICTED = "SOFTWARE_RESTRICTED"
# The trust of an agent changes with time. This program can calculate it in the second
# after that of the Oracle, and then both are right.
_ANOTHER_SECOND = "SOFTWARE_ASSESSMENT_WIDENED_OR_SUBSTITUTED"


class TooOld(Exception):
    """The facts are from too long ago, or something was taken away since then."""


def about(attempt, operation, *, before=0):
    """Say which request the evidence is about. ``before`` counts the bytes of the parts
    of the same report that are there already."""
    return Asked.about(
        operation,
        session=digest({"agent_id": attempt.agent, "key_id": attempt.key_id}),
        sizes=size_of(attempt.parameters, before=before),
    )


def wish_of(asked, *, least, there):
    """Return what the Oracle has to know of the request."""
    found = asked.parameters_digest, asked.session, asked.sizes, least, there
    return dict(zip(WISH, found, strict=True))


class Moment:
    """What the Oracle has answered to one ``wish``, and what this program knows."""

    def __init__(self, rules, profile, asked, *, wish, facts):
        self._deployment = rules.policy.deployment
        self._profile = profile
        self._asked = asked
        self._least = wish["least"]
        self._keys = facts["keys"][EXECUTION]
        said = facts["execution"]
        self._restrictions = said["restrictions"]
        self._signed = said["decision"]
        self._found = facts["readiness"] and Found(
            at=facts["evidence"]["taken_at"] // 1000,
            readings=facts["evidence"]["readings"],
            stop=said["stop"],
            attestation=facts["readiness"]["attestation"],
            there=wish["there"],
            state=said["state"],
            restrictions=self._restrictions,
            active=not facts["proof"]["revoked"],
        )
        # When the decision ends, once it has turned out to be right.
        self.ends = None

    @property
    def level(self):
        """Return the supervision that the Oracle's decision and the operator ask for. If
        one of them stops everything, nobody can be asked. That is looked at later."""
        level = self._signed and self._signed["result"]["supervision"]
        least = "stable" if level in (None, NO_LEVEL) else level
        level = level_with(self._restrictions, least)
        return least if level == NO_LEVEL else level

    @property
    def is_stopped(self):
        """Say whether the operator has stopped this, whoever could agree."""
        return level_with(self._restrictions, "stable") == NO_LEVEL

    def limits(self, granted):
        """Return the largest sizes that count now, of those ``granted`` by the rules."""
        return limits_with(self._restrictions, granted)

    def needs_more(self, level):
        """Say whether the Oracle has to decide again, for a stricter ``level``. If it stops
        everything already, it has nothing to add."""
        signed = self._signed and self._signed["result"]["supervision"]
        return signed not in (None, NO_LEVEL) and is_stricter(level, signed)

    def look(self, verifier, result, *, operation, e_trust, estimate, known, now):
        """Return why the system cannot take this action now, or None.

        ``result`` is what Library's ``verifier`` has found out about everything else. It
        permits the action, or would if somebody agreed. ``e_trust`` is from the proof, and
        ``estimate`` of this moment. ``known`` says whether every input of it was there.
        """
        if now >= self._found.at + LASTS:
            raise TooOld
        trust, signed = min(e_trust, estimate), self._signed and self._signed["result"]
        own = self._profile.judge(
            *(self._asked, self._found), trust=trust, known=known, least=self._least
        )
        # Library wants to have exactly what is signed, and that can be less.
        for name in ("environmentalCapacity", "capacityKnown"):
            own[name] = min(own[name], signed[name]) if signed else own[name]
        source = self._profile.source(
            *(self._asked, self._found),
            keys=self._keys,
            assessed=own,
            least=self._least,
        )
        evidence = InstalledSoftwareEvidenceVerifier(
            *(self._deployment, self._profile.evidence, source, ALGORITHM)
        )
        moment = {
            "actual_operation": operation,
            "evaluated_at": now,
            "clock_healthy": True,
        }
        if signed is None or result.reason != VALID:
            seen = evidence.evaluate(**moment)
            if not seen.valid:
                return seen.reason
            if signed is None:
                return "SOFTWARE_DECISION_MISSING"
            stops = signed["supervision"] == NO_LEVEL
            return self._why(signed) if stops else None
        found = InstalledSoftwareReadinessVerifier(
            *(verifier, evidence, self._profile.signature, self._profile.consumer)
        ).evaluate(canonical_json(self._signed), result, **moment)
        if found.reason == _ANOTHER_SECOND:
            raise TooOld
        if found.reason == _RIGHT:
            self.ends = found.expires_at
            return None
        return self._why(signed) if found.reason == _RESTRICTED else found.reason

    @staticmethod
    def _why(signed):
        """KTP has a code for too much risk. Otherwise somebody would have to agree whom
        nobody can reach."""
        return signed.get("policyCode", _RESTRICTED)
