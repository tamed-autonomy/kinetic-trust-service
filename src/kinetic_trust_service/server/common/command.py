"""What all commands of the server share: passphrases, and errors in one line."""

import argparse
import getpass
import sys
from pathlib import Path

from .certificates import CertificateRefused
from .declaration import DeclarationRefused
from .files import FileRefused, read_private
from .sealed import SealRefused
from .store import StoreRefused

__all__ = ["Mistake", "ask_passphrase", "passphrase_option", "run_command"]


class Mistake(Exception):
    """Somebody typed something that cannot be, or it did not work.

    ``code`` is the exit code, for a command with several ways to fail.
    """

    def __init__(self, text, code=1):
        super().__init__(text)
        self.code = code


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
    typed = getpass.getpass(f"{prompt}: ")
    if twice and getpass.getpass(f"{prompt} again: ") != typed:
        raise Mistake("the two passphrases do not agree")
    return typed


def run_command(parser, arguments, *errors):
    """Do what the command line says. Return the exit code.

    ``errors`` are more exceptions that a person can understand and put right.
    """
    options = parser.parse_args(arguments)
    try:
        options.run(options)
    except (
        CertificateRefused,
        DeclarationRefused,
        FileRefused,
        Mistake,
        SealRefused,
        StoreRefused,
        *errors,
    ) as error:
        text, code = str(error), getattr(error, "code", 1)
    except OSError as error:
        text = f"{error.filename}: {error.strerror}" if error.filename else None
        text, code = text or error.strerror, 1
    else:
        return 0
    print(f"{parser.prog}: {text}", file=sys.stderr)
    return code
