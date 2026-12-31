"""Commands that end without any goodbye, just before a step that a test names.

    python -m tests.server.killing DIRECTORY

Each line of the input is a list: the number of the step, the passphrases to give, and the
words of the command. The answer is the exit code, or 9 if the command was killed. A step
is whatever changes or opens a file below ``DIRECTORY``, or waits for the disk.
"""

import json
import os
import sys
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from kinetic_trust_service.server.admin import main
from kinetic_trust_service.server.common import copies, files, restoring

from .test_copies import SMALL

__all__ = ["KILLED"]

KILLED = 9
_EVENTS = frozenset(
    {"open", "os.rename", "os.remove", "os.mkdir", "os.link", "sqlite3.connect"}
)


def _do_until(step, answers, words, home):
    left = step

    def count():
        nonlocal left
        left -= 1
        if left == 0:
            os._exit(KILLED)

    def watch(event, arguments):
        if event in _EVENTS and isinstance(arguments[0], (str, bytes, os.PathLike)):
            if home in os.fsencode(arguments[0]):
                count()

    def counted(function):
        def ending(*arguments):
            count()
            return function(*arguments)

        return ending

    for module in (copies, files, restoring):
        module.sync = counted(module.sync)
    copies._PART = SMALL
    sys.addaudithook(watch)
    with (
        open(os.devnull, "w") as nothing,
        patch("getpass.getpass", lambda prompt: answers.pop(0)),
        redirect_stdout(nothing),
        redirect_stderr(nothing),
    ):
        return main(words)


def _main(home):
    # Only a process with a single thread can be doubled safely.
    for line in sys.stdin:
        child = os.fork()
        if child == 0:
            code = 1
            try:
                code = _do_until(*json.loads(line), os.fsencode(home))
            finally:
                os._exit(code)
        _, status = os.waitpid(child, 0)
        print(os.waitstatus_to_exitcode(status), flush=True)


if __name__ == "__main__":
    _main(*sys.argv[1:])
