"""What all commands of the server share: passphrases, and errors in one line."""

import argparse
import getpass
import json
import sqlite3
import sys
from pathlib import Path

from .certificates import CertificateRefused
from .declaration import DeclarationRefused
from .documents import read_object
from .files import FileRefused, read_private, read_public
from .sealed import SealRefused
from .store import StoreRefused

__all__ = [
    "MISTAKES",
    "Mistake",
    "ask_passphrase",
    "passphrase_option",
    "plain",
    "printable",
    "read_file",
    "reason",
    "run_command",
    "type_passphrase",
]


class Mistake(Exception):
    """Somebody typed something that cannot be, or it did not work.

    ``code`` is the exit code, for a command with several ways to fail. ``more`` are
    further lines. No text makes a new line itself, because it can quote somebody.
    """

    def __init__(self, text, code=1, more=()):
        super().__init__(text)
        self.code, self.more = code, more


def passphrase_option():
    """Return a parser with the option that ``ask_passphrase`` reads."""
    found = argparse.ArgumentParser(add_help=False)
    found.add_argument(
        "--passphrase-file",
        type=Path,
        help="read the passphrase from this private file instead of asking",
    )
    return found


def ask_passphrase(options, prompt, *, twice=False):
    """Ask for a passphrase, or read it from a file that only this user can open."""
    if options.passphrase_file is not None:
        return read_private(options.passphrase_file).decode().rstrip("\r\n")
    return type_passphrase(prompt, twice=twice)


def type_passphrase(prompt, *, twice=False):
    """Ask for a passphrase that is not in a file."""
    typed = getpass.getpass(f"{prompt}: ")
    if twice and getpass.getpass(f"{prompt} again: ") != typed:
        raise Mistake("the two passphrases do not agree")
    return typed


def plain(value):
    """Return a text without anything that a screen would obey or that looks alike."""
    return json.dumps(value)[1:-1] if type(value) is str else json.dumps(value)


def printable(line):
    """Return a line that a screen shows as one, whoever wrote a part of it."""
    return "".join(c if c.isprintable() else plain(c) for c in line)


def read_file(path, **limit):
    """Return the JSON object in a file that somebody else can have written."""
    try:
        return read_object(read_public(path, **limit))
    except ValueError as error:
        raise Mistake(f"{path}: {error}") from None


# What a person can understand and put right.
MISTAKES = (
    CertificateRefused,
    DeclarationRefused,
    FileRefused,
    Mistake,
    SealRefused,
    StoreRefused,
    sqlite3.Error,
)


def reason(error):
    """Return what to say about one of the ``MISTAKES``, or about an OSError."""
    if isinstance(error, sqlite3.Error):
        return f"the database: {error}"
    if isinstance(error, OSError) and error.strerror:
        where = f"{error.filename}: " if error.filename else ""
        return where + error.strerror
    return str(error)


def run_command(parser, arguments, *errors, check=None):
    """Do what the command line says. Return the exit code.

    ``errors`` are more exceptions like the ``MISTAKES``. ``check`` gets the parser and
    the options, and ends the command if they do not fit together.
    """
    options = parser.parse_args(arguments)
    if check is not None:
        check(parser, options)
    try:
        options.run(options)
    except (OSError, *MISTAKES, *errors) as error:
        code, more = getattr(error, "code", 1), getattr(error, "more", ())
        text = reason(error)
    else:
        return 0
    # Each can quote what somebody else wrote. In a line of its own, that would look
    # like something that this command says.
    for line in (f"{parser.prog}: {text}", *more):
        print(printable(line), file=sys.stderr)
    return code
