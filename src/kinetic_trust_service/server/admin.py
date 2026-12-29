"""``ktp-admin``: the operator's command.

Most of it works on the zone's files. Some commands ask a program that runs.
"""

import argparse
import asyncio
import json
import sys
import time
from datetime import timedelta
from pathlib import Path

from .common.certificates import (
    KINDS,
    Authority,
    Identity,
    Revocations,
    component_id,
    create_request,
    describe_authority,
    read_authority,
)
from .common.command import Mistake, ask_passphrase, passphrase_option, run_command
from .common.declaration import (
    RECORDS,
    create_operator_key,
    load_declaration,
    open_operator_key,
    read_operator_key,
    sign_declaration,
)
from .common.documents import moment, read_object
from .common.files import FileRefused, read_public, write_public
from .common.keys import PURPOSES, REASONS
from .common.records import RECORD_TYPES
from .common.rules import RULES
from .common.sealed import create_secret, load_secret
from .common.store import Store
from .common.versions import SOFTWARE

__all__ = ["main"]

_SEVEN_YEARS = 2557  # days, with two leap days


def _open(options):
    return Authority.open(options.directory, ask_passphrase(options, "Zone passphrase"))


def _ends(certificate):
    return certificate.not_valid_after_utc.date().isoformat()


def _zone_create(options):
    passphrase = ask_passphrase(options, "New zone passphrase", twice=True)
    authority = Authority.create(options.directory, options.zone, passphrase)
    create_operator_key(options.directory, passphrase)
    print(
        f"Created {authority.zone}. Its authority ends {_ends(authority.certificate)}."
    )


def _zone_renew(options):
    authority = _open(options)
    authority.renew()
    print(f"The authority now ends {_ends(authority.certificate)}.")
    print("Restart every program, so that it reads the new certificate.")


def _authority(options):
    """Return the zone and the digest that a declaration names."""
    return describe_authority(read_authority(options.directory / "authority.pem"))


def _current(directory):
    """Return the declaration that counts now, or None."""
    path = directory / "declaration.json"
    if not path.exists():
        return None
    return load_declaration(read_public(path), read_operator_key(directory)[0])


def _declaration_draft(options):
    zone, authority = _authority(options)
    current = _current(options.directory)
    if current is not None:
        body = {**current.body, "version": current.version + 1}
        if body["rules"]["software"] != SOFTWARE:
            body["rules"]["software"] = SOFTWARE
            body["rules"]["version"] += 1
    else:
        body = {
            "zone": zone,
            "version": 1,
            "authority": authority,
            "programs": {
                kind: {
                    "name": f"{kind}-1",
                    "listen": "127.0.0.1",
                    "host": "localhost",
                    "port": port,
                }
                for kind, port in (("oracle", 8443), ("pep", 8445), ("recorder", 8447))
            },
            "time_servers": [],
            "limits": {"connections": 8, "requests": 100},
            "records": RECORDS,
            "replay_domain": 1,
            "rules": RULES,
        }
    print(json.dumps(body, indent=2))


def _declaration_sign(options):
    try:
        body = read_object(read_public(options.body))
    except ValueError as error:
        raise Mistake(f"{options.body}: {error}") from None
    key = open_operator_key(
        options.directory, ask_passphrase(options, "Zone passphrase")
    )
    raw = sign_declaration(body, key)
    declared = load_declaration(raw, key.public_key())
    declared.check_software()
    zone, authority = _authority(options)
    if body["zone"] != zone:
        raise Mistake(f"zone: this directory belongs to {zone}")
    if body["authority"] != authority:
        raise Mistake(f"authority: the zone's own is {authority}")
    current = _current(options.directory)
    if current is not None:
        if declared.version <= current.version:
            raise Mistake(f"version: needs to be higher than {current.version}")
        declared.check_floors(current.editions.get)
    write_public(options.directory / "declaration.json", raw, replace=True)
    print(f"Signed version {body['version']}. Restart every program to use it.")
    if body["records"]["kept"]["soul_veto"]["days"] < _SEVEN_YEARS:
        print(
            "Look at records.kept.soul_veto: KTP-AUDIT wants seven years, unless the "
            "law says something else."
        )


def _secret_create(options):
    passphrase = None
    if options.with_passphrase:
        passphrase = ask_passphrase(options, "New passphrase", twice=True)
    create_secret(options.file, passphrase)
    print(f"Created {options.file}.")


def _check_new(path):
    """Refuse early, before anything else is made."""
    if path.exists():
        raise FileRefused(f"{path}: this file exists already")


def _certificate_request(options):
    _check_new(options.out)
    secret = load_secret(options.secret, lambda: ask_passphrase(options, "Passphrase"))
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


def _clock_reset(options):
    """Without this, a program would wait until its wrong time comes."""
    now = int(time.time())
    before = Store.lower_floor(options.program / "state.db", "clock", now, "retention")
    print(f"The latest time was {moment(before)}. It is now {moment(now)}.")


def _ask(options, method, path, body=None):
    """Ask a program that runs, with the operator's own certificate."""
    # Only these commands need the server's extra packages.
    from .common.client import CallFailed, Client

    directory = options.identity
    declaration = _current(options.directory)
    if declaration is None:
        raise Mistake("the zone has no declaration yet")
    identity = Identity(
        zone=declaration.zone,
        certificate=directory / "tls.pem",
        key=directory / "tls.key",
        secret=load_secret(
            directory / "secret", lambda: ask_passphrase(options, "Your passphrase")
        ),
        authority=read_authority(options.directory / "authority.pem"),
        revoked=options.directory / "revoked.pem",
    )
    address = declaration.program(options.program)
    server = component_id(options.program, declaration.zone, address["name"])

    async def ask():
        client = Client(
            identity,
            (address["host"], address["port"]),
            server,
            revocations=Revocations(identity.revoked, identity.authority),
        )
        try:
            reply = await client.ask(method, path, body)
            return reply.status, reply.json()
        finally:
            await client.close()

    try:
        status, answer = asyncio.run(ask())
    except CallFailed as error:
        raise Mistake(str(error)) from None
    if status != 200:
        error = answer["error"]
        raise Mistake(f"{server} refuses: {error['code']}: {error['message']}")
    return answer


def _key_list(options):
    for key in _ask(options, "GET", "/v1/keys")["keys"]:
        print(f"{key['key_id']}  until {key['valid_until']}  {key['status']}")


def _key_rotate(options):
    body = {"purpose": options.purpose}
    key = _ask(options, "POST", "/v1/keys/rotate", body)["key_id"]
    print(f"{key} signs now. The former key stays valid for 7 days at most.")


def _key_revoke(options):
    body = {"key_id": options.key, "reason": options.reason}
    _ask(options, "POST", "/v1/keys/revoke", body)
    print(f"Revoked {options.key}.")


def _time(text, moment="00:00:00.000"):
    """Take a day as its first moment in UTC, or as another one."""
    return text if "T" in text else f"{text}T{moment}Z"


def _hold_place(options):
    given = {
        name: getattr(options, name)
        for name in ("agent_id", "record_type", "authority", "reason", "reviewer")
    }
    for name in ("start", "end", "review_at"):
        value = getattr(options, name)
        given[name] = None if value is None else _time(value)
    # The last day is a whole one.
    given["ends_at"] = _time(options.ends_at, "23:59:59.999")
    hold = _ask(options, "POST", "/v1/flight-recorder/holds", given)
    receipt = hold["receipt"]
    print(f"{hold['hold_id']} keeps {hold['records']} records, and new ones that fit.")
    print(f"See record {receipt['record_id']}, number {receipt['chain_position']}.")


def _hold_list(options):
    holds = _ask(options, "GET", "/v1/flight-recorder/holds")["holds"]
    if not holds:
        print("There is no hold.")
    for hold in holds:
        print(hold["hold_id"])
        for name, value in hold.items():
            if name != "hold_id" and value is not None:
                print(f"  {name}: {value}")


def _hold_end(options):
    body = {"hold_id": options.hold, "reason": options.reason}
    _ask(options, "POST", "/v1/flight-recorder/holds/end", body)
    print(f"Ended {options.hold}. What is due now is deleted within the hour.")


def _clock_confirm(options):
    _ask(options, "POST", "/v1/flight-recorder/date", {"date": options.date})
    print("Confirmed. The Flight Recorder deletes again what is due.")


def _program_status(options):
    found = _ask(options, "GET", "/v1/status")
    state = "is not healthy" if found["problems"] else "is healthy"
    print(f"{found['component_id']} {state}.")
    for problem in found["problems"]:
        print(f"  problem: {problem}")
    for warning in found["warnings"]:
        print(f"  look at: {warning}")


def _parser():
    parser = argparse.ArgumentParser(
        prog="ktp-admin", description="Set up a KTP zone on this computer."
    )
    asks = passphrase_option()
    subjects = parser.add_subparsers(title="subjects", required=True, metavar="SUBJECT")

    def subject(name, text):
        found = subjects.add_parser(name, help=text, description=text)
        return found.add_subparsers(title="commands", required=True, metavar="COMMAND")

    def command(where, name, run, text):
        found = where.add_parser(name, help=text, description=text, parents=[asks])
        found.set_defaults(run=run)
        return found

    def asking(where, name, run, text):
        """Add a command that asks a program that runs."""
        found = command(where, name, run, text)
        found.add_argument("directory", type=Path, help="the zone's directory")
        found.add_argument(
            "--as",
            dest="identity",
            type=Path,
            required=True,
            help="your directory with secret, tls.key and tls.pem",
        )
        return found

    zone = subject("zone", "The zone and its certificate authority")
    found = command(zone, "create", _zone_create, "Make a new zone")
    found.add_argument("directory", type=Path, help="a new directory for the zone")
    found.add_argument("--zone", required=True, help="the zone's identifier")
    found = command(zone, "renew", _zone_renew, "Give the authority another year")
    found.add_argument("directory", type=Path)

    declaration = subject("declaration", "What the operator decides for the zone")
    found = command(
        declaration,
        "draft",
        _declaration_draft,
        "Print the next declaration, to be edited and signed",
    )
    found.add_argument("directory", type=Path, help="the zone's directory")
    found = command(declaration, "sign", _declaration_sign, "Sign and publish one")
    found.add_argument("directory", type=Path, help="the zone's directory")
    found.add_argument("body", type=Path, help="the edited draft")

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

    clock = subject("clock", "The latest time that a program has seen")
    found = command(
        clock,
        "reset",
        _clock_reset,
        "Set it back to the present time of this computer. Do this only after the "
        "clock was wrong, and while the program is stopped",
    )
    found.add_argument("program", type=Path, help="the program's directory")
    found = asking(
        clock,
        "confirm",
        _clock_confirm,
        "Tell the Flight Recorder what date it is, so that it deletes again what is "
        "due after a long pause",
    )
    found.set_defaults(program="recorder")
    found.add_argument("date", help="today, such as 2027-01-15. Look at a calendar")

    program = subject("program", "The programs that run")
    found = asking(program, "status", _program_status, "Show what needs attention")
    found.add_argument("program", choices=["oracle", "pep", "recorder"])

    hold = subject("hold", "Records that must be kept longer than declared")

    def hold_command(name, run, text):
        found = asking(hold, name, run, text)
        found.set_defaults(program="recorder")
        return found

    found = hold_command(
        "place",
        _hold_place,
        "Keep records. All that you say about them has to fit. A time is a day, or "
        "looks like 2027-01-15T08:00:00Z",
    )
    found.add_argument("--agent-id", help="records about this agent")
    found.add_argument("--record-type", choices=RECORD_TYPES)
    found.add_argument("--start", help="records of this time and later")
    found.add_argument("--end", help="records before this time")
    found.add_argument("--authority", required=True, help="by what right")
    found.add_argument("--reason", required=True)
    found.add_argument("--reviewer", required=True, help="who looks at it again")
    found.add_argument("--review", dest="review_at", required=True, help="when")
    found.add_argument(
        "--until", dest="ends_at", required=True, help="the last day of the hold"
    )
    hold_command("list", _hold_list, "Show the holds that count now")
    found = hold_command("end", _hold_end, "End one")
    found.add_argument("hold", help="its name, as the list shows it")
    found.add_argument("--reason", required=True)

    key = subject("key", "The keys with which a running program signs")

    def key_command(name, run, text):
        found = asking(key, name, run, text)
        found.add_argument("program", choices=["oracle", "pep"])
        return found

    key_command("list", _key_list, "Show the keys that readers need now")
    found = key_command("rotate", _key_rotate, "Replace a key as planned")
    found.add_argument("purpose", choices=sorted(PURPOSES))
    found = key_command("revoke", _key_revoke, "Stop trusting a key at once")
    found.add_argument("key", help="its name, as the list shows it")
    found.add_argument("--reason", choices=REASONS, required=True)
    return parser


def main(arguments=None):
    return run_command(_parser(), arguments)


if __name__ == "__main__":
    sys.exit(main())
