"""The form of what a zone tells people outside.

KTP-ZONES and KTP-REPAIR want some things published, and have no form for a copy that
anybody can hand on. So the form here is this package's. The Oracle signs each page with
the key of its certificate. Whoever knows the zone's authority can check that, without
asking a program of the zone.
"""

import hashlib
from dataclasses import dataclass

from kinetic_trust_library.v3.canonical_json import canonical_json

from .certificates import CertificateRefused
from .documents import read_object
from .records import read_time, write_time
from .supervisors import StatementRefused, read_statement, sign_statement

__all__ = ["PAGES", "Page", "PublicationRefused", "read_page", "sign_page"]

ZONE_PAGE = "ktp-zone"
PAGES = (ZONE_PAGE, "keys.json", "revoked-keys.json", "repair.json")

_KIND = "ktp-publication-v1"
# The Oracle writes a page every minute. A copy that somebody keeps back must not count
# for long, and a web server can be without a new one for a while.
_COUNTS = 60 * 60 * 1000
# So much the clocks of two computers can differ.
_AHEAD = 60 * 1000


class PublicationRefused(ValueError):
    """This is not what the zone says now, or nobody can tell."""


@dataclass(frozen=True)
class Page:
    """What one page says, and since when and until when. Times are in milliseconds."""

    oracle: str
    written_at: int
    counts_until: int
    content: dict


def _digest(page):
    return "sha256:" + hashlib.sha256(canonical_json(page)).hexdigest()


def sign_page(name, content, signer, *, at):
    """Return the bytes of a page that was written at ``at``."""
    page = {
        **content,
        "written_at": write_time(at),
        "counts_until": write_time(at + _COUNTS),
    }
    said = {"page": name, "digest": _digest(page)}
    return canonical_json(
        {**page, "statement": sign_statement(said, signer, kind=_KIND)}
    )


def _take_apart(raw):
    """Return the statement, the page that it is about, and the times in there."""
    page = read_object(raw)
    match page:
        case {"statement": str(), "written_at": str(at), "counts_until": str(until)}:
            return page.pop("statement"), page, read_time(at), read_time(until)
    raise ValueError


def read_page(name, raw, *, authority, zone, revoked, at):
    """Return the page with this ``name``, or raise PublicationRefused.

    The certificate of the Oracle has to count at ``at``, and ``revoked(serial, second)``
    tells whether it is revoked.
    """
    try:
        statement, page, written_at, counts_until = _take_apart(raw)
    except ValueError:
        raise PublicationRefused(
            f"{name}: this has not the form of a published page"
        ) from None
    try:
        signed = read_statement(
            statement,
            authority=authority,
            zone=zone,
            # The clock of whoever looks can be a little behind.
            at=max(at, written_at) // 1000,
            revoked=revoked,
            kind=_KIND,
        )
    except (StatementRefused, CertificateRefused) as error:
        raise PublicationRefused(f"{name}: {error}") from None
    signer, said = signed.signer, read_object(signed.payload)
    if signer.kind != "oracle":
        raise PublicationRefused(f"{name}: {signer.ktp_id} is no Oracle")
    if said.get("page") != name:
        raise PublicationRefused(f"{name}: this is signed as {said.get('page')}")
    if said != {"page": name, "digest": _digest(page)}:
        raise PublicationRefused(f"{name}: this was changed after it was signed")
    if written_at > at + _AHEAD:
        raise PublicationRefused(f"{name}: {page['written_at']} is in the future")
    if at >= counts_until:
        raise PublicationRefused(f"{name}: this counted until {page['counts_until']}")
    del page["written_at"], page["counts_until"]
    return Page(signer.ktp_id, written_at, counts_until, page)
