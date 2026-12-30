"""What ``ktp-admin`` can tell the Oracle about who stands behind an agent."""

import json
from pathlib import Path

from ..common.asking import ask_program
from ..common.command import plain, read_file
from ..common.files import check_new, write_public
from ..vouch.sending import send

__all__ = ["add_attestation_commands"]

_PAGE = "/v1/attestations"
# What the list says about one, by the word that KTP or this package has for it.
_STATES = {
    "current": "it counts",
    "non_renewable": "withdrawn without a cause. It counts until its end",
    "for_cause_pending": "withdrawn for a cause. {judge} has not decided about it",
    "for_cause_sustained": "withdrawn for a cause, and {judge} agreed",
    "for_cause_rejected": "withdrawn, but {judge} found that they had no cause",
    "misattestation": "{judge} found that something in it was false",
    "expired": "it has ended",
    "unresolved_lapse": "it has ended, and nobody decided about the cause before",
    "unverifiable": "the declaration does not fit any more to who signed it",
    "replaced": "a newer one has replaced it",
    "agent_changed": "the agent is not the same any more",
    "overtaken": "something was said about an earlier one after this was signed",
    "over_hop_bound": "the rules allow no chain this long",
    "invalid_instrument": "it does not count, because it is not right, or not yet",
}
# None of these can become anything else.
_OVER = {
    *("for_cause_sustained", "for_cause_rejected", "misattestation", "expired"),
    *("unresolved_lapse", "replaced", "agent_changed", "overtaken"),
}


def _ask(options, method, path, body=None):
    options.program = "oracle"
    return ask_program(options, method, path, body)


def _write(options, value, to):
    write_public(options.out, json.dumps(value, indent=2).encode())
    print(f"Created {options.out}. {to}")


def _draft(options):
    check_new(options.out)
    draft = _ask(options, "POST", f"{_PAGE}/draft", {"agent_id": options.agent})
    _write(options, draft, "Send it to the person who will stand behind this agent.")


def _enter(options):
    signed = read_file(options.file)
    found = _ask(options, "POST", _PAGE, signed)
    print(
        f"Entered {found['attestation_id']}: {found['person']} stands behind "
        f"{found['agent_id']} until {found['end_time']}."
    )


def _case(options):
    check_new(options.out)
    body = {"attestation_id": options.attestation}
    case = _ask(options, "POST", f"{_PAGE}/case", body)
    _write(options, case, f"Send it to: {case['attestation']['adjudicator']}.")


def _list(options):
    found = _ask(options, "GET", _PAGE)
    shown = [
        each
        for each in found["attestations"]
        if options.all or each["state"] not in _OVER
    ]
    if not shown:
        print("Nobody stands behind an agent.")
    for each in shown:
        exposure = {name: plain(value) for name, value in each["exposure"].items()}
        # Library can have a word that is not in this list.
        state = _STATES.get(each["state"], f"it does not count: {each['state']}")
        state = state.format(judge=plain(each["adjudicator"]))
        print(f"{plain(each['attestation_id'])}  {each['agent_id']}")
        print(
            f"  {plain(each['person'])}, {each['institution']['kind']} "
            f"{plain(each['institution']['reference'])}"
        )
        print(
            f"  can lose {exposure['amount']} of {exposure['capacity']} "
            f"{exposure['unit']}: {exposure['class']}"
        )
        print(f"  until {each['end_time']}, {state}")


def add_attestation_commands(subject, asking):
    """Add them with the functions that ``ktp-admin`` has for that."""
    found = subject("attestation", "People outside the zone who stand behind an agent")
    draft = asking(found, "draft", _draft, "Write down what somebody would sign")
    draft.add_argument("agent", help="its KTP identifier")
    draft.add_argument("--out", type=Path, required=True, help="for that person")
    enter = asking(
        found,
        "enter",
        _enter,
        "Enter an attestation. Before that, make sure that the person, the institution "
        "and what they can lose are real",
    )
    enter.add_argument("file", type=Path, help="what ktp-vouch attest made")
    statement = asking(
        found, "statement", send, "Enter a withdrawal, or what the judge has decided"
    )
    statement.add_argument("file", type=Path)
    case = asking(
        found, "case", _case, "Write down for the judge what was signed about one"
    )
    case.add_argument("attestation", help="its name, as the list shows it")
    case.add_argument("--out", type=Path, required=True, help="for the judge")
    listed = asking(found, "list", _list, "Show who stands behind an agent")
    listed.add_argument("--all", action="store_true", help="what is over as well")
