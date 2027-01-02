"""Who has to agree to an action that needs supervision, and how they say so.

KTP names what each level asks for: the agent's own check, a consensus, or an approval.
It has no form for that, so the form here is this package's. Whoever agrees signs with
the key of their certificate, and sends the certificate along. So everybody who knows the
zone's authority can check it, also years later.
"""

import base64
import uuid
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.supervision_evidence import SUPERVISION_KINDS

from .certificates import (
    NAME,
    UNREADABLE,
    Caller,
    CertificateRefused,
    RevocationsUnavailable,
    component_id,
    read_caller,
)
from .documents import read_object
from .forms import WORDS, DeclarationRefused, check_number, check_object, check_text
from .jws import segment, unsegment
from .keys import is_es256, sign_es256
from .rules import digest

__all__ = [
    "LEVELS",
    "LONGEST_OPEN",
    "SELF_CHECK",
    "Signed",
    "StatementRefused",
    "Supervisors",
    "fill_in",
    "is_level",
    "is_stricter",
    "read_statement",
    "read_supervisors",
    "sign_statement",
]

_TYPE = "ktp-supervision-statement-v1"
# At this level the agent looks at its own action again. Others ask somebody else.
SELF_CHECK = "metacognitive"
LEVELS = ("assisted", "regulated")
# What an action can need, the least first.
_ORDER = ("stable", SELF_CHECK, *LEVELS)
# Library takes no more.
_MOST = 64
# So many seconds a zone can let a question be open.
LONGEST_OPEN = 3600
_LONGEST_STATEMENT = 2**13
# KTP-HUMAN wants to know this of everybody who supervises.
_ANSWERS = {
    "scope": "what the supervisors look at",
    "authority": "what they can do",
    "conflicts": "how it is made sure that they are independent of the agents",
}


def is_level(level):
    """Say whether an action can need this. What nobody may do has no such level."""
    return level in _ORDER


def is_stricter(level, other):
    return _ORDER.index(level) > _ORDER.index(other)


class StatementRefused(ValueError):
    """This is no statement, or not one of somebody who counts now."""


class Supervisors:
    """The supervisors of a zone, as the operator declares them."""

    def __init__(self, zone, body):
        self._zone = zone
        self._body = body
        self.open_seconds = body["open_seconds"]
        self._names = {
            level: tuple(component_id("supervisor", zone, name) for name in body[level])
            for level in LEVELS
        }

    def asked(self, level, agent):
        """Return who has to agree at this level to what ``agent`` wants to do."""
        return (agent,) if level == SELF_CHECK else self._names[level]

    def profile(self, rules):
        """Return what Library has to know of them, as canonical JSON."""
        answers = {
            # A name for Library, which takes no text with spaces.
            name: f"urn:ktp:supervision:{digest({name: self._body[name]})}"
            for name in _ANSWERS
        }
        return canonical_json(
            {
                "id": f"urn:ktp:profile:{self._zone}:supervision",
                "version": rules.version,
                "zone_id": self._zone,
                "deployment_digest": rules.deployment_digest,
                "participants": {
                    level: [
                        {
                            "id": name,
                            "kind": "automated",
                            "capability": SUPERVISION_KINDS[level],
                        }
                        for name in names
                    ]
                    for level, names in self._names.items()
                },
                "maximum_statement_seconds": self.open_seconds,
                "human_operation": None,
                "monitoring_scope": answers["scope"],
                "response_authority": answers["authority"],
                "conflict_policy_id": answers["conflicts"],
            }
        )


def read_supervisors(body, zone, where="supervision"):
    """Return what the operator declared, or raise DeclarationRefused."""
    check_object(body, where, "open_seconds", *_ANSWERS, *LEVELS)
    check_number(body["open_seconds"], LONGEST_OPEN, f"{where}.open_seconds", lowest=10)
    for level in LEVELS:
        names = body[level]
        if type(names) is not list or len(names) > _MOST:
            raise DeclarationRefused(f"{where}.{level}: list up to {_MOST} supervisors")
        for name in names:
            check_text(name, NAME, f"{where}.{level}")
        if len(set(names)) != len(names):
            raise DeclarationRefused(f"{where}.{level}: something is listed twice")
    anybody = any(body[level] for level in LEVELS)
    for name, what in _ANSWERS.items():
        text = body[name]
        # An agent that only checks itself leaves nothing to answer.
        if text == "" and not anybody:
            continue
        if type(text) is not str or not text.strip():
            raise DeclarationRefused(f"{where}.{name}: say {what}")
        check_text(text, WORDS, f"{where}.{name}")
    return Supervisors(zone, body)


def fill_in(terms, participant, *, favorable, now):
    """Return a whole statement. ``terms`` has what is the same for everybody."""
    return {
        **terms,
        "participant_id": participant,
        "favorable": favorable,
        "iat": now,
        "jti": f"statement-{uuid.uuid4()}",
    }


def sign_statement(body, identity, *, kind=_TYPE):
    """Return ``body`` with a signature by the key of a certificate, in one text.

    ``identity`` is an Identity, or its Signer. ``kind`` says what the text is, so that
    nobody can take it for something else.
    """
    certificate = base64.b64encode(identity.raw_certificate()).decode("ascii")
    head = {"alg": "ES256", "typ": kind, "x5c": [certificate]}
    message = f"{segment(canonical_json(head))}.{segment(canonical_json(body))}"
    signature = sign_es256(identity.private_key(), message.encode("ascii"))
    return f"{message}.{segment(signature)}"


@dataclass(frozen=True)
class Signed:
    """What somebody signed, as canonical JSON, and who that is, with the bytes of their
    certificate."""

    signer: Caller
    payload: bytes
    certificate: bytes


def _read_head(raw, kind):
    """Return the certificate that a statement names."""
    match read_object(raw):
        case {"alg": "ES256", "typ": str(found), "x5c": [str(text)], **more} if (
            found == kind and not more
        ):
            certificate = base64.b64decode(text, validate=True)
            if base64.b64encode(certificate).decode() == text:
                return certificate
    raise ValueError("it has another head")


def _check_certificate(raw, authority, zone):
    try:
        certificate = x509.load_der_x509_certificate(raw)
        certificate.verify_directly_issued_by(authority)
    except (*UNREADABLE, InvalidSignature):
        raise StatementRefused(
            "the zone's authority did not issue the certificate of the statement"
        ) from None
    try:
        return certificate, read_caller(raw, zone)
    except CertificateRefused as error:
        raise StatementRefused(str(error)) from None


def _check_time(certificate, signer, *, at, revoked):
    if at < certificate.not_valid_before_utc.timestamp():
        raise StatementRefused(f"the certificate of {signer.ktp_id} has not begun")
    if at >= signer.expires_at:
        raise StatementRefused(f"the certificate of {signer.ktp_id} has ended")
    try:
        if revoked(signer.serial, at):
            raise StatementRefused(f"the certificate of {signer.ktp_id} is revoked")
    except RevocationsUnavailable as error:
        raise StatementRefused(str(error)) from None


def read_statement(compact, *, authority, zone, at, revoked, kind=_TYPE):
    """Return what was signed and by whom, or raise StatementRefused.

    The certificate has to count at ``at``, and ``revoked(serial, at)`` tells whether it
    is revoked. What the statement says is for Library to judge.
    """
    if type(compact) is not str or len(compact) > _LONGEST_STATEMENT:
        raise StatementRefused("a statement is a text, and not a long one")
    message, _, end = compact.rpartition(".")
    try:
        head, body = (unsegment(part) for part in message.split("."))
        signature, raw = unsegment(end), _read_head(head, kind)
        canonical = canonical_json(read_object(body)) == body
    except ValueError:
        raise StatementRefused("this has not the form of a statement") from None
    if not canonical or canonical_json(read_object(head)) != head:
        raise StatementRefused("the statement is not canonical JSON")
    certificate, signer = _check_certificate(raw, authority, zone)
    if not is_es256(certificate.public_key(), signature, message.encode("ascii")):
        raise StatementRefused(f"the signature is none of {signer.ktp_id}")
    _check_time(certificate, signer, at=at, revoked=revoked)
    return Signed(signer, body, raw)
