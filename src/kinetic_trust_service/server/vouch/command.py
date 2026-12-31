"""``ktp-vouch``: stand behind an agent of a zone, or judge about who did.

This runs where the person works, with a key that no program of the zone has. It needs
only the file that the operator sends. Only ``send`` tells anybody anything.
"""

import argparse
import json
import math
import sys
import time
import uuid
from pathlib import Path

from ..common.asking import asking_options, day
from ..common.attestations import (
    ATTESTATION,
    FALSE,
    FINDING,
    FINDINGS,
    FOR_CAUSE,
    INSTITUTIONS,
    WITHOUT_CAUSE,
    check_attestation,
    check_draft,
    make_attestation,
    make_statement,
)
from ..common.command import Mistake, passphrase_option, plain, read_file, run_command
from ..common.documents import moment
from ..common.files import check_new, write_public
from ..common.forms import WORDS, check_text
from ..common.key_beside import check_with, public_of
from ..common.person_key import add_key_command, open_person_key
from ..common.records import read_time
from .case import check_case, open_claim
from .sending import send

__all__ = ["main"]


def _second(option, text, clock="00:00:00.000"):
    """Read a moment, or a day with ``clock``."""
    try:
        return read_time(day(text, clock)) // 1000
    except ValueError as error:
        raise Mistake(f"{option} {text}: {error}") from None


def _amount(option, text):
    """Read a number as JSON has it: with decimals only if there are some."""
    try:
        found = float(text)
    except ValueError:
        found = math.nan
    if not math.isfinite(found):
        raise Mistake(f"{option} {text}: is no number")
    return int(found) if found.is_integer() else found


def _print(*pairs):
    for title, value in pairs:
        print(f"  {title}: {plain(value)}")


def _show_agent(zone, agent):
    _print(
        ("agent", agent["agent_id"]),
        ("lineage", agent["lineage_id"]),
        ("name", agent["name"]),
        ("purpose", agent["purpose"]),
        ("answers for it", agent["owner"]),
        ("zone", zone),
    )


def _show_backing(institution, exposure):
    _print(
        ("institution", f"{institution['kind']}, {institution['reference']}"),
        ("can lose", exposure["class"]),
        ("how much", f"{exposure['amount']} of {exposure['capacity']} "
         f"{exposure['unit']}"),
    )  # fmt: skip


def _show(attestation):
    """Print everything that somebody attested."""
    print(f"The attestation {plain(attestation['attestation_id'])}:")
    _show_agent(attestation["zone_id"], attestation["agent"])
    _print(("stands behind it", attestation["person"]))
    _show_backing(attestation["institution"], attestation["exposure"])
    _print(
        ("judge", attestation["adjudicator"]),
        ("from", moment(attestation["start_time"])),
        ("until", moment(attestation["end_time"])),
    )


def _write(options, signed):
    write_public(options.out, json.dumps(signed, indent=2).encode())
    print(f"Signed for {plain(signed['person'])}. {options.out} is for the operator.")


def _attest(options):
    check_new(options.out)
    end = _second("--until", options.until, "23:59:59.999")
    if end <= time.time():
        raise Mistake(f"--until {options.until}: this is over")
    loses, of = _amount("--loses", options.loses), _amount("--of", options.of)
    if loses > of:
        raise Mistake(f"--loses {options.loses}: is more than --of {options.of}")
    draft = read_file(options.draft)
    check_draft(draft)
    kind, reference = options.institution
    institution = {"kind": kind, "reference": reference}
    exposure = {
        "class": options.exposure,
        "amount": loses,
        "capacity": of,
        "unit": options.unit,
    }
    print("You stand behind this agent:")
    _show_agent(draft["zone_id"], draft["agent"])
    print("This stands behind you:")
    _show_backing(institution, exposure)
    print(
        "You say that you would really lose this if you attested something false, and "
        f"that nobody can take over that loss.\n{plain(draft['adjudicator'])} is the "
        "judge, and can find that something in this was false. Nobody else can.\n"
        f"It counts until {moment(end)}. If you withdraw it before without a cause, it "
        "still counts until then, and you cannot renew it."
    )
    key, kid, person = open_person_key(options)
    signed = make_attestation(
        draft,
        name=f"attestation-{uuid.uuid4()}",
        person=person,
        key=key,
        kid=kid,
        now=int(time.time()),
        institution=institution,
        exposure=exposure,
        end_time=end,
    )
    _write(options, signed)


def _check_own(attestation, key, kid):
    """Refuse a file that somebody has changed since the person of this key signed it.
    Only the key that signed it can tell."""
    if attestation["key_id"] != kid:
        print(
            "You signed that with another key, so nothing here has checked whether the "
            "file is still the same."
        )
        return
    check_with(attestation, public_of(key), kind=ATTESTATION)


def _sign(options, attestation, kind, *, claim=None, **more):
    key, kid, person = open_person_key(options)
    if person == attestation["person"]:
        _check_own(attestation, key, kid)
    signed = make_statement(
        attestation,
        kind,
        person=person,
        key=key,
        kid=kid,
        now=int(time.time()),
        claim=claim,
        **more,
    )
    _write(options, signed)


def _withdraw(options):
    check_new(options.out)
    if (options.cause is None) != (options.happened is None):
        raise Mistake("--happened: says when the cause was, and needs one")
    more = {}
    if options.cause is not None:
        check_text(options.cause, WORDS, "--cause")
        more["reason"] = options.cause
        more["happened_at"] = _second("--happened", options.happened)
    attestation = read_file(options.attestation)
    check_attestation(attestation)
    _show(attestation)
    if not more:
        print(
            f"You withdraw this without a cause. It counts until "
            f"{moment(attestation['end_time'])}, and you cannot renew it before."
        )
        _sign(options, attestation, WITHOUT_CAUSE)
        return
    print(
        f"You withdraw this for a cause: {plain(more['reason'])}\n"
        f"That was at {moment(more['happened_at'])}. The attestation ends at once, and "
        "this is a breach of the agent.\nThe judge of the zone can find that you had no "
        "cause. Then you attested something false."
    )
    _sign(options, attestation, FOR_CAUSE, **more)


def _show_statement(signed, key):
    person, kind = plain(signed["person"]), signed["kind"]
    if kind == FOR_CAUSE:
        print(f"  {person} withdrew it for a cause: {plain(signed['reason'])}")
        print(f"    when that was: {moment(signed['happened_at'])}")
    elif kind == WITHOUT_CAUSE:
        print(f"  {person} withdrew it without a cause")
    else:
        print(f"  {person} found {signed['finding']}: {plain(signed['reason'])}")
    print(f"    signed at: {moment(signed['signed_at'])}")
    print(f"    signed with: {key['x']}")


def _meaning(finding, attestation, claim):
    """Say what a finding says about people, in whole sentences."""
    person = plain(attestation["person"])
    if finding == "sustained":
        return f"You find that {person} had a cause. The breach of the agent stays."
    if finding == "rejected":
        found = f"You find that {person} had no cause, so there was no breach."
    else:
        found = f"You find that {person} attested something false."
        if claim is not None:
            found += " This answers the withdrawal, so there was no breach either."
    return f"{found} The attestation ends, and does not come back."


def _decide(options):
    check_new(options.out)
    check_text(options.reason, WORDS, "--reason")
    case = read_file(options.case)
    check_case(case)
    attestation, statements = case["attestation"], case["statements"]
    _show(attestation)
    print(f"    signed with: {case['keys'][attestation['key_id']]['x']}")
    if statements:
        print("What was signed about it:")
    for signed in statements:
        _show_statement(signed, case["keys"][signed["key_id"]])
    claim = open_claim(statements)
    if claim is not None or options.finding == FALSE:
        print(_meaning(options.finding, attestation, claim))
        print(f"Your reason: {plain(options.reason)}")
    _sign(
        options,
        attestation,
        FINDING,
        claim=claim,
        finding=options.finding,
        reason=options.reason,
    )


def _add(commands, name, run, file, about, text):
    found = commands.add_parser(
        name, help=text, description=text, parents=[passphrase_option()]
    )
    found.set_defaults(run=run)
    found.add_argument(file, type=Path, help=about)
    found.add_argument("--key", type=Path, required=True, help="your key file")
    found.add_argument("--out", type=Path, required=True, help="for the operator")
    return found


def main(arguments=None):
    parser = argparse.ArgumentParser(
        prog="ktp-vouch",
        description="Stand behind an agent of a zone, or judge about who did.",
    )
    commands = parser.add_subparsers(title="commands", required=True, metavar="COMMAND")
    add_key_command(commands)
    found = _add(
        commands, "attest", _attest, "draft", "the draft from the operator",
        "Stand behind an agent, as a person with an institution behind them",
    )  # fmt: skip
    found.add_argument(
        "--institution",
        nargs=2,
        required=True,
        metavar=("KIND", "ADDRESS"),
        help=f"{', '.join(INSTITUTIONS)}, and an address (URI) that says which one",
    )
    found.add_argument(
        "--exposure",
        required=True,
        metavar="TEXT",
        help="what you can lose, such as a license, and nobody can take over",
    )
    found.add_argument(
        "--loses", required=True, metavar="NUMBER", help="how much of it this is about"
    )
    found.add_argument(
        "--of", required=True, metavar="NUMBER", help="how much of it there is"
    )
    found.add_argument("--unit", required=True, help="what both numbers count")
    found.add_argument(
        "--until",
        required=True,
        help="the last day, at most in a year and before your key ends",
    )
    found = _add(
        commands, "withdraw", _withdraw, "attestation", "what you have signed",
        "Stop standing behind an agent",
    )  # fmt: skip
    why = found.add_mutually_exclusive_group(required=True)
    why.add_argument(
        "--cause",
        metavar="TEXT",
        help="what the agent did, for the agent as well. It ends now",
    )
    why.add_argument(
        "--without-cause", action="store_true", help="it counts until its end"
    )
    found.add_argument(
        "--happened", metavar="TIME", help="when, such as 2027-01-15T08:00:00Z"
    )
    found = _add(
        commands, "decide", _decide, "case", "the case from the operator",
        "Say as the judge of the zone whether something attested was false",
    )  # fmt: skip
    found.add_argument("--finding", choices=FINDINGS, required=True)
    found.add_argument("--reason", required=True, help="what led you to it")
    text = "Give the Oracle a withdrawal or a decision yourself, without the operator"
    found = commands.add_parser(
        "send", help=text, description=text, parents=[passphrase_option()]
    )
    found.set_defaults(run=send)
    asking_options(found)
    found.add_argument("file", type=Path, help="what you have signed")
    return run_command(parser, arguments)


if __name__ == "__main__":
    sys.exit(main())
