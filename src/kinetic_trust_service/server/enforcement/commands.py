"""What ``ktp-admin`` can tell the enforcement point."""

from ..common.asking import ask_program
from ..common.command import plain, printable

__all__ = ["add_bypass_commands", "add_charge_commands"]

_PAGE = "/v1/bypasses"
_CHARGE = "/v1/charge"
_KINDS = {
    "undecided": "nobody has decided about this report",
    "refused": "{agent} did this after {decision} had refused it",
    "changed": "this report is not what {decision} permitted",
    "deleted": "the report that {decision} permitted is gone",
}
_BY_ORACLE = "The Oracle enters a breach for this. That closes the case."
_NOT_BY_ORACLE = (
    "The Oracle has entered no breach. It knows no such agent, or it cannot read what "
    "is noted here."
)


def _ask(options, method, path, body=None):
    options.program = "pep"
    return ask_program(options, method, path, body)


def _list(options):
    cases = _ask(options, "GET", _PAGE)["bypasses"]
    if not cases:
        print("The protected data shows nothing that no decision permitted.")
        return
    for case in cases:
        what = _KINDS[case["kind"]].format(
            agent=plain(case["agent_id"]), decision=plain(case["decision_id"])
        )
        print(f"{case['number']}  {case['found_at']}  {what}")
        if (report := case["report"]) is not None:
            print(
                f"  row {plain(report['row'])} of the reports, request "
                f"{plain(report['request_id'])}. It names {plain(report['agent_id'])}"
            )
        if case["kind"] == "refused":
            by_oracle = case["waits_for"] == "oracle"
            print(f"  {_BY_ORACLE if by_oracle else _NOT_BY_ORACLE}")
    print(
        "\nUntil these are closed, no action is permitted. If you know which agent did "
        "one that is yours to close, enter a breach of that agent first."
    )


def _close(options):
    body = {"number": options.number, "reason": options.reason}
    _ask(options, "POST", f"{_PAGE}/close", body)
    print(f"Closed {options.number}. The records of it stay.")


def add_bypass_commands(subject, asking):
    """Add them with the functions that ``ktp-admin`` has for that."""
    found = subject("bypass", "What is in the protected data without a decision")
    asking(found, "list", _list, "Show what nobody has explained yet")
    close = asking(found, "close", _close, "Say what one of them was")
    close.add_argument("number", type=int, help="as the list shows it")
    close.add_argument("--reason", required=True, help="who did it, and why")


def _show_charge(options):
    found = _ask(options, "GET", _CHARGE)
    if found["why"] is not None:
        print(printable(f"Look at this: {found['why']}"))
    leader, declared = found["in_charge"], found["declared"]
    for each in sorted(declared, key=lambda each: each != leader):
        name = each.rpartition(":")[2]
        if each == leader:
            print(f"{name} is in charge.")
            if len(declared) > 1:
                print(f"  It said so {found['silent_seconds']} seconds ago.")
        elif each == found["complete"]:
            if (trouble := found["trouble"]) is None:
                print(f"{name} has everything, and can take over.")
            else:
                print(f"{name} has everything, but could not take over now: {trouble}")
        elif leader is not None:
            print(f"{name} misses changes, and cannot take over.")
        else:
            print(f"{name} is not in charge.")
            if (newest := found["newest"]) is not None and len(declared) > 1:
                knows = "has everything" if each in newest else "can miss something"
                print(f"  It {knows} that the other one has.")
    if len(declared) == 1:
        print("The zone declares no other Oracle, so nobody can take over.")


def _give_charge(options):
    body = {"oracle": options.name, "reason": options.reason, "loses": options.loses}
    _ask(options, "POST", f"{_CHARGE}/give", body)
    print(f"{options.name} is in charge now. It begins its work within a few seconds.")
    if options.loses:
        print(
            "What it did not know is lost. The other one can still answer for up to 10 "
            "seconds, but the enforcement point does not ask it any more."
        )


def add_charge_commands(subject, asking):
    """Add them with the functions that ``ktp-admin`` has for that."""
    found = subject("oracle", "Which of two Oracles is in charge")
    asking(found, "show", _show_charge, "Show who is in charge, and who can take over")
    text = "Let another Oracle be in charge"
    found = asking(found, "give", _give_charge, text)
    found.add_argument("name", help="its name in the declaration, like oracle-2")
    found.add_argument("--reason", required=True)
    found.add_argument(
        "--lose-changes",
        dest="loses",
        action="store_true",
        help="accept that it does not know the latest changes. They are lost",
    )
