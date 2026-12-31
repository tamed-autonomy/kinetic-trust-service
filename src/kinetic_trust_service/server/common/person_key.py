"""The key with which somebody signs who takes part in a zone, and is no program.

They have one key for all of that: who stands behind an agent and withdraws that for a
cause was affected by a breach, and takes part in its repair.
"""

import json
from pathlib import Path

from .command import ask_passphrase, passphrase_option
from .files import check_new, write_public
from .forms import WORDS, check_text
from .signing_key import create_signing_key, open_signing_key

__all__ = ["add_key_command", "open_person_key"]

# This stands in each file. Another name would make all of them useless.
_PURPOSE = "repair-key"


def _make_key(options):
    check_text(options.person, WORDS, "--person")
    # Before the passphrase, and before there is a key without its public half.
    check_new(options.file, options.out)
    passphrase = ask_passphrase(options, "New passphrase for this key", twice=True)
    kid, public = create_signing_key(
        options.file, passphrase, purpose=_PURPOSE, holder=options.person, prefix="key"
    )
    entry = {"person": options.person, **public, "verifies": False}
    write_public(options.out, json.dumps({kid: entry}, indent=2).encode())
    print(f"Keep {options.file}. {options.out} is for the operator.")


def add_key_command(commands):
    """Let a command make such a key."""
    text = "Make your key. Only you should do this, on your own computer"
    found = commands.add_parser(
        "key", help=text, description=text, parents=[passphrase_option()]
    )
    found.set_defaults(run=_make_key)
    found.add_argument("file", type=Path, help="the new key file")
    found.add_argument("--person", required=True, help="your name in the zone")
    found.add_argument("--out", type=Path, required=True, help="for the operator")


def open_person_key(options):
    """Return the private key of ``options``, its name, and whose it is."""
    passphrase = ask_passphrase(options, "Passphrase of this key")
    return open_signing_key(options.key, passphrase, purpose=_PURPOSE)
