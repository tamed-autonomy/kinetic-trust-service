"""How an operator and an agent see what was contested, and how an operator answers."""

from ..common.asking import ask_program
from ..common.command import plain

__all__ = ["add_contest_commands", "print_contest"]

_PAGE = "/v1/contests"


def print_contest(contest):
    """Print one of them. Characters beyond ASCII appear as numbers."""
    about = contest["breach_id"] or contest["decision_id"]
    print(f"{contest['contest_id']}  {contest['agent_id']}")
    print(
        f"  about {about}, filed at {contest['filed_at']}: {plain(contest['reason'])}"
    )
    if contest["answered_at"] is not None:
        found = "right" if contest["upheld"] else "wrong"
        print(
            f"  answered at {contest['answered_at']}: the agent was {found}: "
            f"{plain(contest['answer'])}"
        )
        return
    if contest["due_at"] is None:
        print("  no answer yet, and nobody has declared until when there has to be one")
        return
    print(f"  no answer yet. There has to be one until {contest['due_at']}")
    if contest["escalation"] is not None:
        print(f"  if there is none: {plain(contest['escalation'])}")


def _ask(options, method, path, body=None):
    options.program = "oracle"
    return ask_program(options, method, path, body)


def _list(options):
    found, after = [], 0
    while after is not None:
        part = _ask(options, "GET", f"{_PAGE}?after={after}")
        found += part["contests"]
        after = part["next"]
    if all(contest["answered_at"] for contest in found):
        print("No contest waits for an answer.")
    for contest in found:
        if options.all or contest["answered_at"] is None:
            print_contest(contest)


def _answer(options):
    body = {
        "contest_id": options.contest,
        "upheld": options.upheld,
        "reason": options.reason,
    }
    _ask(options, "POST", f"{_PAGE}/answer", body)
    print(f"Answered {options.contest}. That alone corrects nothing.")


def add_contest_commands(subject, asking):
    """Add them with the functions that ``ktp-admin`` has for that."""
    contest = subject("contest", "What agents say against a breach or a decision")
    found = asking(contest, "list", _list, "Show those that wait for an answer")
    found.add_argument("--all", action="store_true", help="the answered ones as well")
    found = asking(contest, "answer", _answer, "Say whether an agent was right")
    found.add_argument("contest", help="its name, as the list shows it")
    said = found.add_mutually_exclusive_group(required=True)
    said.add_argument(
        "--right",
        dest="upheld",
        action="store_true",
        help="the agent was right. If a breach never happened, withdraw it first",
    )
    said.add_argument(
        "--wrong", dest="upheld", action="store_false", help="it was not right"
    )
    found.add_argument("--reason", required=True, help="for the agent")
