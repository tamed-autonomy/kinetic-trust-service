"""The command that makes and runs one program."""

import argparse
import asyncio
import logging
import resource
import signal
from pathlib import Path

from .command import Mistake, ask_passphrase, passphrase_option, run_command
from .declaration import load_declaration, read_operator_key
from .files import read_public
from .keys import KeyRefused
from .program import ProgramRefused, create_program

__all__ = ["raise_file_limit", "serve", "start"]

_OPEN_FILES = 1024


def raise_file_limit():
    """Allow enough open files for all connections that the server takes."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft == resource.RLIM_INFINITY or soft >= _OPEN_FILES:
        return
    most = _OPEN_FILES if hard == resource.RLIM_INFINITY else min(_OPEN_FILES, hard)
    resource.setrlimit(resource.RLIMIT_NOFILE, (most, hard))


async def serve(made, stop, *, note=lambda made: None):
    """Run a program until ``stop`` is set, or until it ends by itself.

    One of two programs that do the same has another part to play when the other one
    takes over. Its ``follow_up`` returns what comes next, and ``note`` hears of it. It
    opens the same files again, so nothing that the former part knew counts any more.
    """
    while made is not None:
        try:
            await made.program.run(made.routes, stop)
        finally:
            await asyncio.to_thread(made.program.close)
        follow_up = getattr(made, "follow_up", lambda: None)
        made = None if stop.is_set() else await asyncio.to_thread(follow_up)
        if made is not None:
            note(made)


async def _serve(made):
    stop = asyncio.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(number, stop.set)
    await serve(made, stop)


def start(command, kind, make, upgrades, arguments=None):
    """Run ``command`` for a program of this kind. Return the exit code.

    ``make`` returns an object with the ``program`` and its own ``routes``. See ``serve``.
    """

    def create(options):
        key, _ = read_operator_key(options.zone)
        raw = read_public(options.zone / "declaration.json")
        declared = load_declaration(raw, key).programs(kind)
        if getattr(options, "standby", False):
            del declared[0]
            if not declared:
                raise Mistake("the zone declares no standby")
        passphrase = None
        if options.with_passphrase:
            passphrase = ask_passphrase(options, "New passphrase", twice=True)
        create_program(
            options.directory,
            options.zone,
            kind=kind,
            name=declared[0]["name"],
            upgrades=upgrades,
            passphrase=passphrase,
        )
        print(f"Give {options.directory / 'tls.csr'} to the operator of the zone.")
        print(f"The certificate belongs into {options.directory / 'tls.pem'}.")

    def run(options):
        logging.basicConfig(
            level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
        )
        raise_file_limit()
        made = make(
            options.directory,
            options.zone,
            ask=lambda: ask_passphrase(options, "Passphrase"),
        )
        asyncio.run(_serve(made))

    parser = argparse.ArgumentParser(
        prog=command, description="Make or run this program of a KTP zone."
    )
    commands = parser.add_subparsers(title="commands", required=True, metavar="COMMAND")
    for name, function, text in (
        ("create", create, "Make the files of a new program"),
        ("run", run, "Run it until a signal ends it"),
    ):
        found = commands.add_parser(
            name, help=text, description=text, parents=[passphrase_option()]
        )
        found.set_defaults(run=function)
        found.add_argument("directory", type=Path, help="the program's own directory")
        found.add_argument(
            "--zone", type=Path, required=True, help="the zone's directory"
        )
        if name == "create":
            found.add_argument(
                "--with-passphrase",
                action="store_true",
                help="protect the files, so that somebody has to type the passphrase "
                "at each start",
            )
            if kind == "oracle":
                found.add_argument(
                    "--standby",
                    action="store_true",
                    help="make the second Oracle of the zone, which can take over",
                )
    return run_command(parser, arguments, KeyRefused, ProgramRefused)
