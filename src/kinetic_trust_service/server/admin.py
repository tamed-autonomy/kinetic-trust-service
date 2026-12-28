"""``ktp-admin``: the operator's command. It works on files, not on programs."""

import argparse
import getpass
import sys
from datetime import timedelta
from pathlib import Path

from .common.certificates import (
    KINDS,
    Authority,
    CertificateRefused,
    create_request,
)
from .common.files import FileRefused, read_private, read_public, write_public
from .common.sealed import SealRefused, create_secret, load_secret

__all__ = ["main"]


class _Mistake(Exception):
    """The operator typed something that cannot be."""


def _passphrase(options, prompt, *, twice=False):
    """Ask for a passphrase, or read it from a file that only this user can open."""
    if options.passphrase_file is not None:
        return read_private(options.passphrase_file).decode().rstrip("\r\n")
    typed = getpass.getpass(f"{prompt}: ")
    if twice and getpass.getpass(f"{prompt} again: ") != typed:
        raise _Mistake("the two passphrases do not agree")
    return typed


def _open(options):
    return Authority.open(options.directory, _passphrase(options, "Zone passphrase"))


def _ends(certificate):
    return certificate.not_valid_after_utc.date().isoformat()


def _zone_create(options):
    passphrase = _passphrase(options, "New zone passphrase", twice=True)
    authority = Authority.create(options.directory, options.zone, passphrase)
    print(
        f"Created {authority.zone}. Its authority ends {_ends(authority.certificate)}."
    )


def _zone_renew(options):
    authority = _open(options)
    authority.renew()
    print(f"The authority now ends {_ends(authority.certificate)}.")
    print("Restart every program, so that it reads the new certificate.")


def _secret_create(options):
    passphrase = None
    if options.with_passphrase:
        passphrase = _passphrase(options, "New passphrase", twice=True)
    create_secret(options.file, passphrase)
    print(f"Created {options.file}.")


def _check_new(path):
    """Refuse early, before anything else is made."""
    if path.exists():
        raise FileRefused(f"{path}: this file exists already")


def _certificate_request(options):
    _check_new(options.out)
    secret = load_secret(options.secret, lambda: _passphrase(options, "Passphrase"))
    write_public(options.out, create_request(options.key, secret))
    print(f"Created {options.key} and {options.out}.")


def _certificate_issue(options):
    _check_new(options.out)
    request = read_public(options.request)
    raw = _open(options).issue(
        request,
        kind=options.kind,
        name=options.name,
        hosts=options.host,
        identifier=options.agent_id,
        lifetime=timedelta(days=options.days),
    )
    write_public(options.out, raw)
    print(f"Created {options.out}.")


def _certificate_revoke(options):
    certificate = read_public(options.certificate)
    _open(options).revoke(certificate)
    print("Revoked. Programs that read this zone's list refuse it from now on.")


def _parser():
    parser = argparse.ArgumentParser(
        prog="ktp-admin", description="Set up a KTP zone on this computer."
    )
    asks = argparse.ArgumentParser(add_help=False)
    asks.add_argument(
        "--passphrase-file",
        type=Path,
        help="read the passphrase from this private file instead of asking",
    )
    subjects = parser.add_subparsers(title="subjects", required=True, metavar="SUBJECT")

    def subject(name, text):
        found = subjects.add_parser(name, help=text, description=text)
        return found.add_subparsers(title="commands", required=True, metavar="COMMAND")

    def command(where, name, run, text):
        found = where.add_parser(name, help=text, description=text, parents=[asks])
        found.set_defaults(run=run)
        return found

    zone = subject("zone", "The zone and its certificate authority")
    found = command(zone, "create", _zone_create, "Make a new zone")
    found.add_argument("directory", type=Path, help="a new directory for the zone")
    found.add_argument("--zone", required=True, help="the zone's identifier")
    found = command(zone, "renew", _zone_renew, "Give the authority another year")
    found.add_argument("directory", type=Path)

    secret = subject("secret", "The secret that opens a program's other files")
    found = command(secret, "create", _secret_create, "Make a new random secret")
    found.add_argument("file", type=Path)
    found.add_argument(
        "--with-passphrase",
        action="store_true",
        help="protect it, so that somebody has to type the passphrase at each start",
    )

    certificate = subject("certificate", "Certificates of programs and callers")
    found = command(
        certificate,
        "request",
        _certificate_request,
        "Make a key, and a request for its certificate. Run this as the user that "
        "will own the key",
    )
    found.add_argument("--key", type=Path, required=True, help="the new key file")
    found.add_argument("--secret", type=Path, required=True)
    found.add_argument("--out", type=Path, required=True, help="the new request")
    found = command(certificate, "issue", _certificate_issue, "Answer a request")
    found.add_argument("directory", type=Path, help="the zone's directory")
    found.add_argument("--request", type=Path, required=True)
    found.add_argument("--kind", choices=sorted(KINDS), required=True)
    found.add_argument("--name", required=True)
    found.add_argument(
        "--host",
        action="append",
        default=[],
        help="a name or address at which a server is reached; can be repeated",
    )
    found.add_argument("--agent-id", help="the KTP identifier of an agent")
    found.add_argument("--days", type=int, default=365, help="at most 365")
    found.add_argument("--out", type=Path, required=True)
    found = command(certificate, "revoke", _certificate_revoke, "Withdraw one")
    found.add_argument("directory", type=Path, help="the zone's directory")
    found.add_argument("certificate", type=Path)
    return parser


def main(arguments=None):
    options = _parser().parse_args(arguments)
    try:
        options.run(options)
    except (CertificateRefused, FileRefused, SealRefused, _Mistake) as error:
        print(f"ktp-admin: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"ktp-admin: {error.filename}: {error.strerror}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
