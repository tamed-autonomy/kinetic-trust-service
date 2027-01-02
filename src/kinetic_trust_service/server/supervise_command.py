"""``ktp-supervise``: see what agents want to do, and agree to it or not.

A signature counts for one request. It says exactly what ``show`` prints, and nobody
can take it back. To agree needs the digest that ``show`` printed, so nobody agrees to
something that they have not seen.
"""

import argparse
import json
import sys

from .common.asking import ask_as, asking_options
from .common.command import Mistake, passphrase_option, plain, run_command
from .common.records import write_time
from .supervise import Supervisor

__all__ = ["answer_question", "digest_option", "main", "show_question"]

_SAID = {True: "agrees", False: "does not agree", None: "has not answered"}


def _clock(seconds):
    return write_time(seconds * 1000)


def _show(question):
    before = ""
    if question.first_request_id != question.request_id:
        before = f", which was {plain(question.first_request_id)} before"
    print(f"{plain(question.agent)} wants to do this until {_clock(question.ends_at)}:")
    print(f"  {plain(question.method)} {plain(question.path)}")
    print(f"  {plain(question.operation['operation'])}")
    # With \u escapes, because letters of two scripts can look the same.
    print(json.dumps(question.operation["parameters"], indent=2))
    print(f"This is the request {plain(question.request_id)}{before}.")
    trust = f"the trust in the agent is {question.e_trust}"
    if question.e_trust is None:
        trust = "nobody knows how far the agent can be trusted now"
    print(
        f"The risk of the action is {question.action_risk}, and {trust}. So it needs "
        f"supervision: {plain(question.level)}."
    )
    # Only the enforcement point can check these two. Whoever agrees signs them.
    print(f"  The agent has the key {plain(question.terms['cnf_jkt'])}")
    print(f"  Its limits have the digest {plain(question.terms['grant_digest'])}")
    for name, says in question.answers.items():
        print(f"  {plain(name)} {_SAID[says]}")
    print(f"Whoever agrees signs exactly this: {question.digest}")


async def _look(participant, name):
    question = await participant.look(name)
    if question is None:
        raise Mistake(f"there is no open question {name} that you have to do with")
    return question


def show_question(options, kind):
    """Print an open question for somebody of this kind."""
    _show(ask_as(options, kind, lambda asked: _look(asked, options.request_id)))


def answer_question(options, kind, *, favorable):
    """Print an open question, and sign an answer to exactly that. To agree needs the
    digest of what ``show`` printed before."""

    async def answer(asked):
        question = await _look(asked, options.request_id)
        seen = not favorable or question.digest == options.digest
        if seen:
            await asked.answer(question, favorable=favorable)
        return asked.ktp_id, question, seen

    who, question, seen = ask_as(options, kind, answer)
    _show(question)
    if not seen:
        raise Mistake("nothing was signed, because this is not what you have seen")
    said = "agreed to" if favorable else "did not agree to"
    print(f"{who} {said} {plain(question.request_id)}")


def digest_option(command):
    """Let a command take the digest of what somebody has seen."""
    command.add_argument(
        "digest", metavar="DIGEST", help="what show printed as what you sign"
    )


def _list(options):
    found = ask_as(options, Supervisor, lambda supervisor: supervisor.waiting())
    if not found:
        print("Nothing waits for you")
    for each in found:
        print(
            f"{plain(each.request_id)}  until {_clock(each.ends_at)}  "
            f"{plain(each.level)}  {plain(each.agent)}  {plain(each.operation)}"
        )


def main(arguments=None):
    parser = argparse.ArgumentParser(
        prog="ktp-supervise",
        description="Agree, or do not agree, to what an agent of a KTP zone wants.",
    )
    commands = parser.add_subparsers(title="commands", required=True, metavar="COMMAND")

    def answer(favorable):
        return lambda options: answer_question(options, Supervisor, favorable=favorable)

    for name, run, text in (
        ("list", _list, "Show what waits for your answer"),
        ("show", lambda options: show_question(options, Supervisor), "Show a request"),
        ("agree", answer(True), "Sign that you agree to a request"),
        ("disagree", answer(False), "Sign that you do not agree to a request"),
    ):
        found = commands.add_parser(
            name, help=text, description=text, parents=[passphrase_option()]
        )
        found.set_defaults(run=run)
        asking_options(found)
        if name != "list":
            found.add_argument("request_id", help="the name of the request")
        if name == "agree":
            digest_option(found)
    return run_command(parser, arguments)


if __name__ == "__main__":
    sys.exit(main())
