"""``ktp-repair``: take part in the repair of a breach.

This runs where the person works, with a key that no program of the zone has. It needs
only the order that the operator sends, and it tells nobody anything by itself.
"""

import argparse
import json
import sys
import time
from pathlib import Path

from ..common.asking import day
from ..common.command import (
    Mistake,
    ask_passphrase,
    passphrase_option,
    plain,
    read_file,
    run_command,
)
from ..common.documents import moment
from ..common.files import check_new, write_public
from ..common.forms import WORDS, check_text
from ..common.records import read_time
from ..common.signing_key import create_signing_key, open_signing_key
from .statements import UNREPAIRABLE, agents_of, check_order, make_statement

__all__ = ["main"]

_KEY = "repair-key"


def _make_key(options):
    check_text(options.person, WORDS, "--person")
    # Before the passphrase, and before there is a key without its public half.
    check_new(options.file, options.out)
    passphrase = ask_passphrase(options, "New passphrase for this key", twice=True)
    kid, public = create_signing_key(
        options.file, passphrase, purpose=_KEY, holder=options.person, prefix="key"
    )
    entry = {"person": options.person, **public, "verifies": False}
    write_public(options.out, json.dumps({kid: entry}, indent=2).encode())
    print(f"Keep {options.file}. {options.out} is for the operator.")


def _show(order):
    """Print everything that the signature is about."""
    breach = order["breach"]
    print(f"The order {plain(order['order_id'])} for the repair of a breach:")
    for title, value in (
        ("breach", breach["breach_id"]),
        ("record", breach["anchor"]),
        ("agent", breach["agent_id"]),
        ("lineage", breach["lineage_id"]),
        ("kind", breach["entry_class"]),
        ("when", breach["breached_at"]),
        ("what happened", breach["reason"]),
        ("zone", order["zone_id"]),
        ("route to follow", order["route"]),
        ("answers for the agent", order["seeker"]),
        ("verifies the repair", order["verifier"]),
        ("ordered at", moment(order["issued_at"])),
        ("random number", order["nonce"]),
    ):
        print(f"  {title}: {plain(value)}")
    for person, names in order["affected"].items():
        print(f"  affected: {plain(person)}")
        for name in names:
            if name != person:
                print(f"    for: {plain(name)}")


def _read_order(options):
    """Return the order, if there is a place for what somebody signs about it."""
    check_new(options.out)
    order = read_file(options.order)
    check_order(order)
    return order


def _sign(options, order, kind, said, **more):
    """Sign one statement, after showing what it is about and what it means."""
    _show(order)
    print(said)
    passphrase = ask_passphrase(options, "Passphrase of this key")
    key, kid, person = open_signing_key(options.key, passphrase, purpose=_KEY)
    signed = make_statement(
        order, kind, person=person, key=key, kid=kid, now=int(time.time()), **more
    )
    write_public(options.out, json.dumps(signed, indent=2).encode())
    print(f"Signed for {plain(person)}. {options.out} is for the operator.")


def _seek(options):
    try:
        until = read_time(day(options.until, "23:59:59.999")) // 1000
    except ValueError as error:
        raise Mistake(f"--until {options.until}: {error}") from None
    _sign(
        options,
        _read_order(options),
        "seek",
        "You ask for this repair, and will take part in it until "
        f"{moment(until)}.\nIf you do not, that is another breach.",
        attend_until=until,
    )


def _acknowledge(options):
    _sign(
        options,
        _read_order(options),
        "acknowledge",
        "You took part, and acknowledge that this breach happened.",
    )


def _harm(options):
    harm = UNREPAIRABLE if options.unrepairable else options.remains
    check_text(harm, WORDS, "--remains")
    order = _read_order(options)
    said = f"You took part. This harm remains: {plain(harm)}."
    if options.unrepaired:
        said += "\nYou say that it is not repaired. KTP lets it cost the agent more."
    more = {"residual_harm": harm, "unrepaired": options.unrepaired}
    _sign(options, order, "harm", said, **more)


def _decline(options):
    order = _read_order(options)
    said = [
        "You do not take part. No person who was harmed has to, and the repair can go "
        "on without you."
    ]
    for person in order["affected"]:
        agents = ", ".join(map(plain, agents_of(order["affected"], person)))
        if agents:
            said.append(
                f"But {plain(person)} answers for {agents}, and has to take part once "
                "the route was followed. Not to do so is another breach."
            )
    _sign(options, order, "decline", "\n".join(said))


def _add_statement(commands, name, run, text):
    found = commands.add_parser(
        name, help=text, description=text, parents=[passphrase_option()]
    )
    found.set_defaults(run=run)
    found.add_argument("order", type=Path, help="the order from the operator")
    found.add_argument("--key", type=Path, required=True, help="your key file")
    found.add_argument("--out", type=Path, required=True, help="for the operator")
    return found


def main(arguments=None):
    parser = argparse.ArgumentParser(
        prog="ktp-repair", description="Take part in the repair of a breach."
    )
    commands = parser.add_subparsers(title="commands", required=True, metavar="COMMAND")
    text = "Make your key. Only you should do this, on your own computer"
    found = commands.add_parser(
        "key", help=text, description=text, parents=[passphrase_option()]
    )
    found.set_defaults(run=_make_key)
    found.add_argument("file", type=Path, help="the new key file")
    found.add_argument("--person", required=True, help="your name in the zone")
    found.add_argument("--out", type=Path, required=True, help="for the operator")
    found = _add_statement(
        commands, "seek", _seek, "Ask for the repair, as who answers for the agent"
    )
    found.add_argument(
        "--until", required=True, help="the last day on which you will take part"
    )
    _add_statement(
        commands,
        "acknowledge",
        _acknowledge,
        "Say that you took part and that the breach happened, as who answers for the "
        "agent",
    )
    found = _add_statement(
        commands, "harm", _harm, "Say which harm remains, as who was affected"
    )
    harm = found.add_mutually_exclusive_group(required=True)
    harm.add_argument("--remains", metavar="TEXT", help="the harm in your words")
    harm.add_argument(
        "--unrepairable", action="store_true", help="nobody can repair the harm"
    )
    found.add_argument(
        "--unrepaired", action="store_true", help="the harm is not repaired"
    )
    _add_statement(
        commands, "decline", _decline, "Say that you do not take part, if affected"
    )
    return run_command(parser, arguments)


if __name__ == "__main__":
    sys.exit(main())
