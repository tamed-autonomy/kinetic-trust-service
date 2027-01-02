"""How a command asks a program that runs, with the certificate of its user."""

import asyncio
import sys
from pathlib import Path

from .certificates import Identity, Revocations, component_id, read_authority
from .command import Mistake, ask_passphrase
from .declaration import (
    DeclarationRefused,
    load_declaration,
    open_declaration,
    read_operator_key,
)
from .files import read_public
from .sealed import load_secret

__all__ = [
    "ask_as",
    "ask_each",
    "ask_program",
    "ask_status",
    "asking_options",
    "current_declaration",
    "day",
    "declared_names",
    "former_declaration",
    "join_as",
    "join_zone",
]

_NOT_CONFIRMED = (
    "Warning: this counts, but the enforcement point has not confirmed it. "
    "A request that it checked just before can still go through."
)


def _read_declaration(directory, read):
    path = directory / "declaration.json"
    if not path.exists():
        return None
    key, _ = read_operator_key(directory)
    try:
        return read(read_public(path), key)
    except DeclarationRefused as error:
        raise DeclarationRefused(f"{path}: {error}") from None


def current_declaration(directory):
    """Return the declaration that counts now in the zone's directory, or None."""
    return _read_declaration(directory, load_declaration)


def former_declaration(directory):
    """Return the same for whoever makes the next one, or None. Older software can have
    signed it, with rules that this one does not know."""
    return _read_declaration(directory, open_declaration)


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


def _ask(options, question):
    """Return the answer to ``question``, which gets a client for every program that does
    the job of ``options.program``, the main one first."""
    # Only these commands need the server's extra packages.
    from .client import CallFailed, Client

    declaration, identity = join_as(options)

    async def ask():
        clients = [
            Client(
                identity,
                (address["host"], address["port"]),
                component_id(options.program, declaration.zone, address["name"]),
                revocations=Revocations(identity.revoked, identity.authority),
            )
            for address in declaration.programs(options.program)
        ]
        try:
            return await question(clients)
        finally:
            for client in clients:
                await client.close()

    try:
        return asyncio.run(ask())
    except CallFailed as error:
        raise Mistake(str(error)) from None


def _name(client):
    return client.server.rpartition(":")[2]


def _read(server, reply):
    """Return the content of an answer, or None if it has none."""
    if reply.headers.get("x-ktp-stop") == "unconfirmed":
        print(_NOT_CONFIRMED, file=sys.stderr)
    answer = reply.json() if reply.body else None
    if reply.status not in (200, 201, 202, 204):
        error = answer["error"]
        raise Mistake(f"{server} refuses: {error['code']}: {error['message']}")
    return answer


def ask_program(options, method, path, body=None, *, at=None):
    """Return the answer of ``options.program``, or None if it has no content. If two
    programs do its job, that is the answer of the one in charge, or of the one whose name
    is ``at``."""

    async def question(clients):
        from .either import either

        asked = either([each for each in clients if at in (None, _name(each))])
        reply = await asked.ask(method, path, body)
        return _read(asked.server, reply)

    return _ask(options, question)


def declared_names(options):
    """Return the names of the programs that do the job of ``options.program``."""
    declaration, _ = join_as(options)
    return [address["name"] for address in declaration.programs(options.program)]


def ask_each(options, path):
    """Return what every program that does the job of ``options.program`` says there, for
    its name, and the trouble with each that says nothing."""

    async def question(clients):
        from .client import CallFailed

        answers, troubles = {}, []
        for client in clients:
            try:
                found = _read(client.server, await client.ask("GET", path))
                answers[_name(client)] = found
            except (CallFailed, Mistake) as error:
                troubles.append(str(error))
        return answers, troubles

    return _ask(options, question)


def ask_status(options):
    """Return the state of ``options.program``, or of the one in charge if there are
    two."""
    answers, troubles = ask_each(options, "/v1/status")
    for found in answers.values():
        if found.get("charge") is None or found["charge"]["in_charge"]:
            return found
    raise Mistake("; ".join(troubles) or "nobody is in charge")
