"""What somebody outside the zone signs to stand behind an agent.

KTP-CORE 5.1 calls this an external attestation. Its person is the root of the agent,
and behind the person stands an institution. Later the same person can withdraw it, and
the judge whom the zone declares decides whether something in it was false.
"""

import re

from kinetic_trust_library import ValidationError
from kinetic_trust_library._uri import validate_absolute_uri

from .forms import (
    WORDS,
    DeclarationRefused,
    check_amount,
    check_number,
    check_object,
    check_text,
)
from .jws import sign_over
from .people import LITERAL, alike
from .rules import digest

__all__ = [
    "ATTESTATION",
    "DRAFT",
    "FALSE",
    "FINDING",
    "FINDINGS",
    "FOR_CAUSE",
    "INSTITUTIONS",
    "LONGEST",
    "STATEMENT",
    "WITHOUT_CAUSE",
    "answered_in",
    "check_attestation",
    "check_draft",
    "check_statement",
    "make_attestation",
    "make_statement",
]

DRAFT = "ktp-attestation-draft-v1"
ATTESTATION = "ktp-attestation-v1"
STATEMENT = "ktp-attestation-statement-v1"

# This package's choice. The end is also the notice of who withdraws without a cause.
LONGEST = 366 * 86_400
# Who signs is the person themself, and the next one is the institution.
_CHAIN = 2
INSTITUTIONS = ("employer", "licensing_body", "board")

FOR_CAUSE = "withdraw-for-cause"
WITHOUT_CAUSE = "withdraw-without-cause"
FINDING = "finding"
FALSE = "misattestation"
FINDINGS = ("sustained", "rejected", FALSE)

# KTP allows no longer name for an attestation.
_NAME = re.compile(r"[A-Za-z0-9._:-]{1,255}")
# The largest whole number that every reader of JSON has.
_LARGEST = 2**53 - 1
# That of the year 9999.
_LAST_SECOND = 253_402_300_799
_AGENT = ("agent_id", "lineage_id", "name", "purpose", "owner")
_ALL = (
    *("statement_version", "zone_id", "agent_id", "attestation_id"),
    *("attestation_digest", "kind", "person", "key_id", "signed_at"),
)
# What each kind says besides what all of them say.
_KINDS = {
    FOR_CAUSE: ("reason", "happened_at"),
    WITHOUT_CAUSE: (),
    FINDING: ("claim_digest", "finding", "reason"),
}


def _check_agent(agent):
    check_object(agent, "agent", *_AGENT)
    for name in _AGENT:
        check_text(agent[name], WORDS, f"agent.{name}")


def check_draft(draft):
    """Refuse anything that has not the form of a draft."""
    try:
        check_object(
            draft,
            "the file",
            *("draft_version", "zone_id", "agent", "adjudicator", "hop_bound"),
        )
        if draft["draft_version"] != DRAFT:
            raise DeclarationRefused("draft_version: this is another one")
        for name in ("zone_id", "adjudicator"):
            check_text(draft[name], WORDS, name)
        _check_agent(draft["agent"])
        check_number(draft["hop_bound"], 12, "hop_bound")
    except DeclarationRefused as error:
        raise DeclarationRefused(
            f"this is no draft of an attestation: {error}"
        ) from None


def _scheme(value, where):
    """Return how an address starts, if KTP takes it as one."""
    try:
        validate_absolute_uri(value, name=where)
    except ValidationError:
        raise DeclarationRefused(f"{where}: {value!r} is no address (URI)") from None
    return value.partition(":")[0].lower()


def _check_person(person):
    _scheme(person, "person")
    if not person.startswith("person:"):
        raise DeclarationRefused(f"person: {person!r} does not start with person:")


def _check_judge(body):
    """KTP-CORE 5.1: the judge is neither the attestor nor the agent. The owner of an
    agent speaks for it."""
    judge = body["adjudicator"]
    check_text(judge, WORDS, "adjudicator")
    if alike(judge) in map(alike, (body["person"], body["agent"]["owner"])):
        raise DeclarationRefused(
            f"adjudicator: {judge} is the judge, and nobody judges their own case"
        )


def _check_institution(institution):
    check_object(institution, "institution", "kind", "reference")
    if institution["kind"] not in INSTITUTIONS:
        raise DeclarationRefused(
            f"institution.kind: is one of {', '.join(INSTITUTIONS)}"
        )
    where = "institution.reference"
    if _scheme(institution["reference"], where) in ("person", "agent"):
        raise DeclarationRefused(f"{where}: is no person and no agent")


def _check_exposure(exposure):
    """Check what somebody can lose. Library compares it with what it stands for."""
    names = ("class", "amount", "capacity", "unit", "cannot_be_shed")
    check_object(exposure, "exposure", *names)
    for name in ("class", "unit"):
        check_text(exposure[name], WORDS, f"exposure.{name}")
    for name in ("amount", "capacity"):
        check_amount(exposure[name], _LARGEST, f"exposure.{name}")
        if exposure[name] == 0:
            raise DeclarationRefused(f"exposure.{name}: has to be more than 0")
    if exposure["cannot_be_shed"] is not True:
        raise DeclarationRefused(
            "exposure.cannot_be_shed: KTP counts only what nobody can get rid of"
        )


def _check_members(body):
    check_object(
        body,
        "the file",
        *("attestation_version", "attestation_id", "zone_id", "agent"),
        *("adjudicator", "person", "key_id", "institution", "chain_length"),
        *("exposure", "start_time", "end_time"),
    )
    if body["attestation_version"] != ATTESTATION:
        raise DeclarationRefused("attestation_version: this is another one")
    check_text(body["attestation_id"], _NAME, "attestation_id")
    check_text(body["zone_id"], WORDS, "zone_id")
    _check_agent(body["agent"])
    _check_person(body["person"])
    _check_judge(body)
    check_text(body["key_id"], LITERAL, "key_id")
    _check_institution(body["institution"])
    check_number(body["chain_length"], _CHAIN, "chain_length", lowest=_CHAIN)
    _check_exposure(body["exposure"])
    start = body["start_time"]
    check_number(start, _LAST_SECOND - LONGEST, "start_time")
    check_number(body["end_time"], start + LONGEST, "end_time", lowest=start + 1)


def _signed_body(signed):
    if type(signed.get("signature")) is not str:
        raise DeclarationRefused("signature: is missing")
    return {name: value for name, value in signed.items() if name != "signature"}


def check_attestation(signed):
    """Refuse anything that has not the form of a signed attestation.

    This does not check the signature, because only the zone knows the keys.
    """
    try:
        _check_members(_signed_body(signed))
    except DeclarationRefused as error:
        raise DeclarationRefused(f"this is no attestation: {error}") from None


def make_attestation(
    draft, *, name, person, key, kid, now, institution, exposure, end_time
):
    """Return the signed attestation of ``person``, if the zone would take it.

    ``check_draft`` comes first, with a draft that somebody sent.
    """
    if draft["hop_bound"] < _CHAIN:
        raise DeclarationRefused(
            f"hop_bound: this zone takes a chain of {draft['hop_bound']}, and you and "
            f"your institution are {_CHAIN}"
        )
    body = {
        "attestation_version": ATTESTATION,
        "attestation_id": name,
        "zone_id": draft["zone_id"],
        "agent": draft["agent"],
        "adjudicator": draft["adjudicator"],
        "person": person,
        "key_id": kid,
        "institution": institution,
        "chain_length": _CHAIN,
        "exposure": {**exposure, "cannot_be_shed": True},
        "start_time": now,
        "end_time": end_time,
    }
    _check_members(body)
    return sign_over(body, algorithm="EdDSA", kid=kid, kind=ATTESTATION, sign=key.sign)


def _about(attestation):
    """Return what ties a statement to its attestation."""
    return {
        "statement_version": STATEMENT,
        "zone_id": attestation["zone_id"],
        "agent_id": attestation["agent"]["agent_id"],
        "attestation_id": attestation["attestation_id"],
        "attestation_digest": digest(attestation),
    }


def answered_in(claims, signed):
    """Return the one of ``claims``, by their digests, that a statement answers, or
    None. Nobody has checked the form of that statement yet."""
    name = signed.get("claim_digest")
    return claims.get(name) if type(name) is str else None


def _answered(attestation, claim):
    """Return the digest of what a finding answers.

    That is a withdrawal for cause, or the attestation itself without one.
    """
    if claim is None or claim["kind"] != FOR_CAUSE:
        return digest(attestation)
    return digest(claim)


def _check_role(body, attestation):
    role, does = "person", "withdraw this attestation"
    if body["kind"] == FINDING:
        role, does = "adjudicator", "judge this attestation"
    if body["person"] != attestation[role]:
        raise DeclarationRefused(
            f"{body['person']}: only {attestation[role]} can {does}"
        )


def _check_finding(body, attestation, claim):
    check_text(body["reason"], WORDS, "reason")
    if body["finding"] not in FINDINGS:
        raise DeclarationRefused(f"finding: is one of {', '.join(FINDINGS)}")
    answered = _answered(attestation, claim)
    if body["claim_digest"] != answered:
        raise DeclarationRefused("claim_digest: this is about another withdrawal")
    if answered == digest(attestation):
        if body["finding"] != FALSE:
            raise DeclarationRefused(
                f"finding: nobody has withdrawn this for cause, so only {FALSE} fits"
            )
    elif body["signed_at"] < claim["signed_at"]:
        raise DeclarationRefused(
            "signed_at: this was signed before the withdrawal. One of the two clocks "
            "can be wrong"
        )


def _check_statement(body, attestation, claim):
    kind = body.get("kind")
    if type(kind) is not str or kind not in _KINDS:
        raise DeclarationRefused(f"kind: is one of {', '.join(_KINDS)}")
    check_object(body, "the statement", *_ALL, *_KINDS[kind])
    if body["statement_version"] != STATEMENT:
        raise DeclarationRefused("statement_version: this is another one")
    if any(body[name] != value for name, value in _about(attestation).items()):
        raise DeclarationRefused("this statement is about another attestation")
    check_text(body["person"], WORDS, "person")
    check_text(body["key_id"], LITERAL, "key_id")
    _check_role(body, attestation)
    # KTP-CORE 5.1: nothing about an attestation can come after its end.
    first, end = attestation["start_time"], attestation["end_time"]
    check_number(body["signed_at"], end - 1, "signed_at", lowest=first)
    if kind == FOR_CAUSE:
        check_text(body["reason"], WORDS, "reason")
        check_number(body["happened_at"], body["signed_at"], "happened_at", lowest=0)
    if kind == FINDING:
        _check_finding(body, attestation, claim)


def check_statement(signed, attestation, claim=None):
    """Refuse a statement that is not complete, or not about ``attestation``.

    ``claim`` is the withdrawal of it, if there is one. A finding answers that. This
    does not check the signature, because only the zone knows the keys.
    """
    _check_statement(_signed_body(signed), attestation, claim)


def make_statement(attestation, kind, *, person, key, kid, now, claim=None, **more):
    """Return the signed statement of ``person``, if the zone would take it.

    ``check_attestation`` comes first, with one that somebody sent.
    """
    if kind == FINDING:
        more["claim_digest"] = _answered(attestation, claim)
    body = {
        **_about(attestation),
        "kind": kind,
        "person": person,
        "key_id": kid,
        "signed_at": now,
        **more,
    }
    _check_statement(body, attestation, claim)
    return sign_over(body, algorithm="EdDSA", kid=kid, kind=STATEMENT, sign=key.sign)
