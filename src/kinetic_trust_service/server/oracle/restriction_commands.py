"""How an operator stops something, or limits it, and how that ends."""

from ..common.asking import ask_program
from ..common.command import Mistake, plain
from ..common.restricted import NO_LEVEL
from ..common.supervisors import LEVELS

__all__ = ["add_restriction_commands"]

_PAGE = "/v1/restrictions"


def _ask(options, method, path, body=None):
    options.program = "oracle"
    return ask_program(options, method, path, body)


def _print(found):
    """Print one of them. Characters beyond ASCII appear as numbers."""
    agent = found["agent_id"] or "every agent"
    operation = found["operation"] or "every action"
    print(f"{found['number']}  {plain(agent)}, {plain(operation)}")
    level, reason = found["supervision"], plain(found["reason"])
    if level == NO_LEVEL:
        print(f"  stopped since {found['set_at']}: {reason}")
        return
    said = [] if level is None else [f"at least {level}"]
    said += [f"{name} up to {size}" for name, size in found["limits"].items()]
    print(f"  since {found['set_at']}, {', '.join(said)}: {reason}")


def _read_limits(given):
    limits = {}
    for name, size in given:
        if name in limits:
            raise Mistake(f"the limit {name} is there twice")
        try:
            limits[name] = int(size)
        except ValueError:
            raise Mistake(f"{name}: needs a whole number") from None
    return limits


def _set(options):
    body = {
        "agent_id": options.agent,
        "operation": options.operation,
        "supervision": NO_LEVEL if options.stop else options.supervision,
        "limits": _read_limits(options.limit),
        "reason": options.reason,
    }
    _print(_ask(options, "POST", _PAGE, body))


def _list(options):
    found = _ask(options, "GET", _PAGE)["restrictions"]
    if not found:
        print("There is no restriction.")
    for each in found:
        _print(each)


def _lift(options):
    body = {"number": options.number, "reason": options.reason}
    lifted = _ask(options, "POST", f"{_PAGE}/lift", body)
    print("Lifted. The others still count. This was it:")
    _print(lifted)


def add_restriction_commands(subject, asking):
    """Add them with the functions that ``ktp-admin`` has for that."""
    restriction = subject("restriction", "What you have stopped or limited")
    found = asking(
        restriction, "set", _set, "Stop or limit something until you lift that"
    )
    found.add_argument("--agent", help="only this one. Without it, every agent")
    found.add_argument("--operation", help="only this action. Without it, every one")
    level = found.add_mutually_exclusive_group()
    level.add_argument("--stop", action="store_true", help="nobody can do it any more")
    level.add_argument(
        "--supervision", choices=LEVELS, help="who has to agree to it at least"
    )
    found.add_argument(
        "--limit",
        nargs=2,
        action="append",
        default=[],
        metavar=("NAME", "SIZE"),
        help="a smaller size than in the declaration, such as effectBytes 100",
    )
    found.add_argument("--reason", required=True)
    asking(restriction, "list", _list, "Show all that count now")
    found = asking(restriction, "lift", _lift, "End one of them")
    found.add_argument("number", type=int, help="as the list shows it")
    found.add_argument("--reason", required=True)
