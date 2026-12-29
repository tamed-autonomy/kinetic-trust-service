"""``ktp-agent``: send one request as an agent, or ask what came of one."""

import argparse
import asyncio
import sys
from pathlib import Path

from .agent import Agent, Refused
from .common.asking import asking_options, join_zone
from .common.client import CallFailed
from .common.command import Mistake, passphrase_option, run_command
from .common.documents import read_object
from .common.files import read_public

__all__ = ["main"]


def _ask(options, question):
    """Return the answer to ``question``, which gets the agent."""
    declaration, identity = join_zone(options)

    async def ask():
        async with Agent(identity, declaration) as agent:
            return await question(agent)

    try:
        return asyncio.run(ask())
    except Refused as error:
        said = [str(error)]
        if error.remedy is not None:
            said.append(error.remedy)
        if error.wait is not None:
            said.append(f"Wait {error.wait} second{'s'[: error.wait != 1]}.")
        raise Mistake("\n".join(said)) from None
    except (CallFailed, ValueError) as error:
        raise Mistake(str(error)) from None


def _tell(done):
    print(f"{done.request_id} was done, by the decision {done.decision_id}.")


def _act(options):
    try:
        content = read_object(read_public(options.file))
    except ValueError as error:
        raise Mistake(f"{options.file}: {error}") from None
    _tell(
        _ask(
            options,
            lambda agent: agent.act(
                options.method, options.path, content, request_id=options.request_id
            ),
        )
    )


def _result(options):
    done = _ask(options, lambda agent: agent.result(options.request_id))
    if done is None:
        raise Mistake(
            f"{options.request_id} was not done. If you sent it less than ten "
            "seconds ago, ask again."
        )
    _tell(done)


def main(arguments=None):
    parser = argparse.ArgumentParser(
        prog="ktp-agent", description="Ask for an action as an agent of a KTP zone."
    )
    commands = parser.add_subparsers(title="commands", required=True, metavar="COMMAND")
    for name, run, text in (
        ("act", _act, "Get a Trust Proof and ask for one declared action"),
        ("result", _result, "Ask whether an earlier request was done"),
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
        else:
            found.add_argument("request_id", help="the name of the request")
    return run_command(parser, arguments)


if __name__ == "__main__":
    sys.exit(main())
