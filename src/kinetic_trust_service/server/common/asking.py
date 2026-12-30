"""How a command asks a program that runs, with the certificate of its user."""

import asyncio
import sys
from pathlib import Path

from .certificates import Identity, Revocations, component_id, read_authority
from .command import Mistake, ask_passphrase
from .declaration import load_declaration, read_operator_key
from .files import read_public
from .sealed import load_secret

__all__ = [
    "ask_as",
    "ask_program",
    "asking_options",
    "current_declaration",
    "day",
    "join_as",
    "join_zone",
]

_NOT_CONFIRMED = (
    "Warning: this counts, but the enforcement point has not confirmed it. "
    "A request that it checked just before can still go through."
)


def current_declaration(directory):
    """Return the declaration that counts now in the zone's directory, or None."""
    path = directory / "declaration.json"
    if not path.exists():
        return None
    return load_declaration(read_public(path), read_operator_key(directory)[0])


def day(text, moment="00:00:00.000"):
    """Take a day as its first moment in UTC, or as another one."""
    return text if "T" in text else f"{text}T{moment}Z"


def asking_options(command):
    """Let a command say in which zone it asks, and as whom."""
    command.add_argument("directory", type=Path, help="the zone's directory")
    command.add_argument(
        "--as",
        dest="identity",
        type=Path,
        required=True,
        help="your directory with secret, tls.key and tls.pem",
    )


def join_zone(zone, directory, ask):
    """Return the declaration of the zone, and the identity in ``directory``.

    ``ask`` returns the passphrase, if one protects the secret there.
    """
    declaration = current_declaration(zone)
    if declaration is None:
        raise Mistake("the zone has no declaration yet")
    identity = Identity(
        zone=declaration.zone,
        certificate=directory / "tls.pem",
        key=directory / "tls.key",
        secret=load_secret(directory / "secret", ask),
        authority=read_authority(zone / "authority.pem"),
        revoked=zone / "revoked.pem",
    )
    return declaration, identity


def join_as(options):
    """Join the zone that a command names, as its user. A command that asks more than once
    needs the passphrase only the first time."""
    if getattr(options, "joined", None) is None:
        options.joined = join_zone(
            options.directory,
            options.identity,
            lambda: ask_passphrase(options, "Your passphrase"),
        )
    return options.joined


def ask_as(options, participant, question, *, code=1):
    """Return the answer to ``question``, which gets the ``participant`` of the zone that
    the user of a command is.

    ``code`` is what the command ends with if there is no answer or a refusal.
    """
    # Only these commands need the server's extra packages.
    from .client import CallFailed, Refused

    declaration, identity = join_as(options)

    async def ask():
        async with participant(identity, declaration) as asking:
            return await question(asking)

    try:
        return asyncio.run(ask())
    except Refused as error:
        more = [] if error.remedy is None else [error.remedy]
        if error.wait is not None:
            more.append(f"Seconds to wait: {error.wait}")
        if error.decision_id is not None:
            more.append(f"If that is wrong: ktp-agent contest with {error.decision_id}")
        raise Mistake(str(error), code, more) from None
    except CallFailed as error:
        raise Mistake(str(error), code) from None
    except ValueError as error:
        raise Mistake(str(error)) from None


def ask_program(options, method, path, body=None):
    """Return the answer of ``options.program``, or None if it has no content."""
    # Only these commands need the server's extra packages.
    from .client import CallFailed, Client

    declaration, identity = join_as(options)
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
            if reply.headers.get("x-ktp-stop") == "unconfirmed":
                print(_NOT_CONFIRMED, file=sys.stderr)
            return reply.status, reply.json() if reply.body else None
        finally:
            await client.close()

    try:
        status, answer = asyncio.run(ask())
    except CallFailed as error:
        raise Mistake(str(error)) from None
    if status not in (200, 201, 202, 204):
        error = answer["error"]
        raise Mistake(f"{server} refuses: {error['code']}: {error['message']}")
    return answer
