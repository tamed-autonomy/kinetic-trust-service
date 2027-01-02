"""Who stands behind the agents of this zone, checked again for each decision.

The Oracle keeps the attestations. Both programs check every signature by themselves,
with the keys in the declaration. So nothing counts any more as soon as its key is gone.
"""

from functools import lru_cache

from kinetic_trust_library.v3.api import (
    AuthenticatedRootInstrument,
    RootLifecycleEvent,
)
from kinetic_trust_library.v3.canonical_json import canonical_json

from .attestations import (
    ATTESTATION,
    FOR_CAUSE,
    STATEMENT,
    WITHOUT_CAUSE,
    answered_in,
    check_attestation,
    check_statement,
)
from .documents import read_object
from .forms import DeclarationRefused
from .jws import check_over
from .rules import digest

__all__ = ["Attestations"]

_ACTIONS = {
    FOR_CAUSE: "withdraw_for_cause",
    WITHOUT_CAUSE: "withdraw_without_cause",
}
# So many that an agent does not wait for the signatures of another one.
_REMEMBERED = 1024


class Attestations:
    """``people`` have the keys, and ``adjudicator`` judges what they attested."""

    def __init__(self, zone, people, adjudicator):
        self._zone = zone
        self._people = people
        self.adjudicator = adjudicator
        # The same file always gets the same answer, because the times stand in it.
        self._remembered = lru_cache(_REMEMBERED)(self._check)

    def read(self, agent, root):
        """Return the signed bytes of an attestation, and what Library has to know.

        ``root`` has it with every statement about it. If one of them cannot be
        verified, Library hears None, because it could be a withdrawal.
        """
        instrument = self._remembered(agent, canonical_json(root))
        return canonical_json(root["attestation"]), instrument

    def _check(self, agent, raw):
        root = read_object(raw)
        try:
            return self.check(agent, root["attestation"], root["statements"])
        except DeclarationRefused:
            return None

    def key_of(self, signed, at):
        """Return the key that signed something in this second, or None."""
        return self._people.keys_of(signed["person"], at=at).get(signed["key_id"])

    def counts(self, signed, *, at):
        """Tell whether the key of who signed this counts in this second."""
        return self.key_of(signed, at) is not None

    def can_judge(self, *, at):
        """Tell whether the judge can sign anything in this second."""
        return bool(self._people.keys_of(self.adjudicator, at=at))

    def check(self, agent, signed, statements):
        """Return what Library has to know, or raise DeclarationRefused."""
        check_attestation(signed)
        self._check_signature(signed, ATTESTATION, at=signed["start_time"])
        if (signed["zone_id"], signed["agent"]["agent_id"]) != (self._zone, agent):
            raise DeclarationRefused("this attestation is for another agent or zone")
        if signed["adjudicator"] != self.adjudicator:
            raise DeclarationRefused(
                f"adjudicator: {self.adjudicator} is the judge of this zone, and this "
                f"names {signed['adjudicator']}"
            )
        # KTP-CORE 5.1: who stands behind an agent is able to revoke that.
        if not self.counts(signed, at=signed["end_time"] - 1):
            raise DeclarationRefused(
                f"end_time: the key of {signed['person']} ends before that, and after "
                "it they could not withdraw this"
            )
        claims, events = {}, []
        for statement in statements:
            check_statement(statement, signed, answered_in(claims, statement))
            self._check_signature(statement, STATEMENT, at=statement["signed_at"])
            name = digest(statement)
            claims[name] = statement
            events.append(_event(name, statement))
        return AuthenticatedRootInstrument(_body(signed), tuple(events))

    def _check_signature(self, signed, kind, *, at):
        """Refuse what its person has not signed with a key that counted then."""
        person, kid = signed["person"], signed["key_id"]
        key = self.key_of(signed, at)
        if key is None or not check_over(signed, key, kid=kid, kind=kind):
            raise DeclarationRefused(
                f"signature: this is none of {person} with a key that counts"
            )


def _event(name, statement):
    answered = finding = None
    action = _ACTIONS.get(statement["kind"])
    if action is None:
        action, finding = "finding", statement["finding"]
        answered = statement["claim_digest"]
    return RootLifecycleEvent(
        name,
        statement["attestation_digest"],
        statement["agent_id"],
        statement["signed_at"],
        action,
        answered,
        finding,
    )


def _body(signed):
    """Write an attestation in the words of Library."""
    exposure = signed["exposure"]
    return canonical_json(
        {
            "kind": "external_attestation",
            "id": signed["attestation_id"],
            "issuer": signed["person"],
            "subject": signed["agent"]["agent_id"],
            "root_person": signed["person"],
            "terminator": signed["institution"],
            "chain_length": signed["chain_length"],
            "inputs": {
                "exposure_class": exposure["class"],
                "declared_exposure": exposure["amount"],
                "anchored_capacity": exposure["capacity"],
            },
            "start_time": signed["start_time"],
            "end_time": signed["end_time"],
        }
    )
