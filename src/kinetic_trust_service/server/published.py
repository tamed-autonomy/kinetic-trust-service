"""``ktp-zone``: check what a zone has published, without a certificate of the zone.

The files can come from anywhere, for example from a web server or from somebody else. The
only thing that has to be known already is the fingerprint of the zone's authority.
"""

import sys
from argparse import ArgumentParser
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from .common.certificates import (
    UNREADABLE,
    CertificateRefused,
    Revocations,
    RevocationsUnavailable,
    describe_authority,
    read_authority,
)
from .common.command import printable, run_command
from .common.files import FileRefused, read_public
from .common.publication import PAGES, PublicationRefused, read_page
from .common.records import write_time

__all__ = ["Published", "look", "main"]

_AUTHORITY = "authority.pem"
_LARGEST_PAGE = 2**22


@dataclass(frozen=True)
class Published:
    """What a zone says, by the name of each page. ``written_at`` is the time of the
    oldest page, and ``counts_until`` says when the first one ends. ``revocations`` is the
    number of the list of revoked certificates. The one with the highest number counts."""

    zone: str
    oracle: str
    written_at: int
    counts_until: int
    revocations: int
    pages: dict


def _read_authority(path, fingerprint, now):
    """Return the certificate of the authority with this fingerprint, and its zone."""
    authority = read_authority(path)
    try:
        zone, found = describe_authority(authority)
        if found != fingerprint:
            raise PublicationRefused(f"{path}: this is another authority, {found}")
        # Everybody has the public key, and can write a certificate around it.
        authority.verify_directly_issued_by(authority)
    except PublicationRefused:
        raise
    except (*UNREADABLE, InvalidSignature):
        raise PublicationRefused(f"{path}: this is no authority") from None
    if now < authority.not_valid_before_utc:
        raise PublicationRefused(f"{path}: this has not begun")
    if now >= authority.not_valid_after_utc:
        raise PublicationRefused(f"{path}: this has ended")
    return authority, zone


def _read_revocations(path, known, authority, now):
    """Return the list of revoked certificates in ``path``. ``known`` is None or the path
    of another one, and then this one must not be older."""
    lists = {"floor": (0, "")}
    for each in filter(None, (known, path)):
        found = Revocations(each, authority, **lists)
        try:
            # Any number will do. This tells whether there is an answer at all.
            found.contains(0, int(now.timestamp()))
        except RevocationsUnavailable as error:
            raise PublicationRefused(f"{each}: {error}") from None
        lists["floor"] = found.floor
    return found


def look(directory, fingerprint, *, now=None, known=None):
    """Check all files in ``directory``. Return what they say, or raise
    PublicationRefused.

    Nothing in there tells that the list of revoked certificates is an old one. If you
    have one from before or from somebody else, ``known`` is where it is.
    """
    directory, now = Path(directory), now or datetime.now(UTC)
    try:
        authority, zone = _read_authority(directory / _AUTHORITY, fingerprint, now)
        revocations = _read_revocations(
            directory / "revoked.pem", known, authority, now
        )
        found = {
            name: read_page(
                name,
                read_public(directory / name, limit=_LARGEST_PAGE),
                authority=authority,
                zone=zone,
                revoked=revocations.contains,
                at=int(now.timestamp() * 1000),
            )
            for name in PAGES
        }
    except (CertificateRefused, FileRefused) as error:
        raise PublicationRefused(str(error)) from None
    oracle = found[PAGES[0]].oracle
    for name, page in found.items():
        if page.oracle != oracle:
            raise PublicationRefused(f"{name}: another Oracle has signed this")
    _check_keys(found["keys.json"].content, found["revoked-keys.json"].content)
    return Published(
        zone=zone,
        oracle=oracle,
        written_at=min(page.written_at for page in found.values()),
        counts_until=min(page.counts_until for page in found.values()),
        revocations=revocations.floor[0],
        pages={name: page.content for name, page in found.items()},
    )


def _check_keys(keys, revoked):
    """Refuse a key that counts and is revoked. One of the files is from before then."""
    gone = {each["key_id"] for each in revoked["revoked_keys"]}
    for each in keys["keys"]:
        if each["key_id"] in gone:
            raise PublicationRefused(
                f"keys.json: {each['key_id']} is revoked by revoked-keys.json. One of "
                "them is older, so get both again"
            )


def _verify(options):
    found = look(options.directory, options.authority, known=options.revoked)
    repair = found.pages["repair.json"]
    keys, revoked = (
        [each["key_id"] for each in found.pages[page][name]]
        for page, name in (("keys.json", "keys"), ("revoked-keys.json", "revoked_keys"))
    )
    account = repair["account"]
    # Library refuses such an account, and with it every action.
    breaches = "unknown" if account is None else account["open"]
    for line in (
        f"{found.zone} has published this. {found.oracle} signed it.",
        f"Written at {write_time(found.written_at)}, counts until "
        f"{write_time(found.counts_until)}.",
        f"The list of revoked certificates has the number {found.revocations}.",
        f"keys: {', '.join(keys) or 'none'}",
        f"revoked: {', '.join(revoked) or 'none'}",
        f"breaches to repair: {breaches}",
        f"how to ask for a repair: {repair['profile']['route']}",
    ):
        print(printable(line))


def _parser():
    parser = ArgumentParser(
        prog="ktp-zone", description="Check what a KTP zone has published."
    )
    commands = parser.add_subparsers(required=True)
    found = commands.add_parser("verify", help="Check the files of a zone")
    found.add_argument("directory", type=Path, help="where the files are")
    found.add_argument(
        "--authority",
        required=True,
        metavar="FINGERPRINT",
        help="sha256:… of the zone's authority, from somebody you trust",
    )
    found.add_argument(
        "--revoked",
        type=Path,
        metavar="FILE",
        help="a list of revoked certificates of this zone that you have already. An "
        "older one is refused then",
    )
    found.set_defaults(run=_verify)
    return parser


def main(arguments=None):
    return run_command(_parser(), arguments, PublicationRefused)


if __name__ == "__main__":
    sys.exit(main())
