"""``ktp-agent``: send one request as an agent, ask what came of one, or contest that."""

import argparse
import sys
import uuid
from pathlib import Path

from .agent import Agent, Refused, Unknown
from .common.asking import ask_as, asking_options
from .common.command import Mistake, passphrase_option, plain, run_command
from .common.documents import read_object
from .common.files import read_public
from .common.supervisors import SELF_CHECK
from .oracle.contest_commands import print_contest
from .supervise_command import answer_question, digest_option, show_question

__all__ = ["main"]

# The exit code if nobody knows whether the action was done.
_UNKNOWN = 3


def _ask(options, question, *, code=1):
    """Return the answer to ``question``, which gets the agent."""

    async def ask(agent):
        try:
            return await question(agent)
        except Unknown as error:
            raise Mistake(str(error), _UNKNOWN) from None
        except Refused as error:
            if error.supervision is None:
                raise
            raise Mistake(str(error), code, _say_who(error)) from None

    try:
        return ask_as(options, Agent, ask, code=code)
    except KeyboardInterrupt:
        raise Mistake("stopped before the answer came", _UNKNOWN) from None


def _say_who(refused):
    """Return the lines that say who has to agree, and what to do then."""
    asked = refused.supervision
    name = asked["request_id"]
    if asked["level"] == SELF_CHECK:
        what = (
            f"The agent itself has to look at it again, until {asked['ends_at']}: "
            f"ktp-agent show with {name}, and then ktp-agent confirm with that and "
            "the digest that show prints."
        )
    else:
        who = ", ".join(str(each) for each in asked["asked"])
        what = f"Asked until {asked['ends_at']} about {name}: {who}"
    return what, f"After that, send the same action again with --request-id {name}"


def _tell(done):
    print(
        f"{plain(done.request_id)} was done, by the decision "
        f"{plain(done.decision_id)}: {plain(done.operation)}"
    )
    if done.report == "finished":
        print("The report is finished.")
    elif done.report is not None:
        print("The report waits for its next part.")


def _act(options):
    try:
        content = read_object(read_public(options.file))
    except ValueError as error:
        raise Mistake(f"{options.file}: {error}") from None
    name = options.request_id
    if name is None:
        name = f"request-{uuid.uuid4()}"
    # Whoever stops this command has to know what to ask for.
    print(f"The request is {name}", file=sys.stderr, flush=True)
    _tell(
        _ask(
            options,
            lambda agent: agent.act(
                options.method,
                options.path,
                content,
                request_id=name,
                patience=options.wait,
            ),
        )
    )


def _show(options):
    show_question(options, Agent)


def _confirm(options):
    answer_question(options, Agent, favorable=True)


def _seconds(text):
    found = int(text)
    if found < 0:
        raise ValueError
    return found


def _result(options):
    done = _ask(options, lambda agent: agent.result(options.request_id), code=_UNKNOWN)
    if done is None:
        raise Mistake(
            f"{options.request_id} was not done. If you sent it less than ten "
            "seconds ago, ask again."
        )
    _tell(done)


def _contest(options):
    found = _ask(options, lambda agent: agent.contest(options.name, options.reason))
    print("Filed:")
    print_contest(found)


def _contests(options):
    found = _ask(options, lambda agent: agent.contests())
    breaches, contests = found["breaches"], found["contests"]
    if not breaches and not contests:
        print(
            "Nobody has entered a breach of this agent, and it has contested nothing."
        )
    if breaches:
        print("What somebody has entered. Each can be contested once:")
    for breach in breaches:
        # What happened is forgotten after a while.
        reason = plain(breach["reason"] or "forgotten")
        print(f"{breach['breach_id']}  {breach['entry_class']}")
        print(f"  {breach['breached_at']}: {reason}")
    if contests:
        print("What this agent has contested:")
    for contest in contests:
        print_contest(contest)


def main(arguments=None):
    parser = argparse.ArgumentParser(
        prog="ktp-agent", description="Ask for an action as an agent of a KTP zone."
    )
    commands = parser.add_subparsers(title="commands", required=True, metavar="COMMAND")
    for name, run, text in (
        ("act", _act, "Get a Trust Proof and ask for one declared action"),
        ("result", _result, "Ask whether an earlier request was done"),
        ("show", _show, "Show a request that somebody has to agree to"),
        ("confirm", _confirm, "Sign that the agent still wants a request"),
        ("contest", _contest, "Say why a breach or a decision about it is wrong"),
        ("contests", _contests, "Show what can be contested, and the answers"),
    ):
        found = commands.add_parser(
            name, help=text, description=text, parents=[passphrase_option()]
        )
        found.set_defaults(run=run)
        asking_options(found)
        if name == "act":
            found.add_argument("method", help="the method that the rules declare")
            found.add_argument("path", help="the path, such as /reports/2026")
            found.add_argument("file", type=Path, help="the content, as JSON")
            found.add_argument(
                "--request-id", help="a new name for this request, or one is made"
            )
            found.add_argument(
                "--wait",
                type=_seconds,
                default=0,
                metavar="SECONDS",
                help="so long at most if somebody has to agree first",
            )
        elif name == "contest":
            found.add_argument(
                "name", help="that of the breach, or of the decision that a refusal has"
            )
            found.add_argument("--reason", required=True, help="for the operator")
        elif name != "contests":
            found.add_argument("request_id", help="the name of the request")
        if name == "confirm":
            digest_option(found)
    return run_command(parser, arguments)


if __name__ == "__main__":
    sys.exit(main())
