"""The enforcement point as a program.

Agents send it their requests for actions, and there is no other way to the data that
it protects. The Oracle tells it at once when something was taken away.
"""

import sys
from functools import partial

from ..common.client import Link
from ..common.geometry import GEOMETRY
from ..common.program import SIGNING_TABLES, Program
from ..common.refusal import Refusal
from ..common.start import start
from ..common.web import Response, Route
from .gate import ENFORCEMENT_TABLES, Gate

__all__ = ["UPGRADES", "Enforcer", "main"]

UPGRADES = (*SIGNING_TABLES, ENFORCEMENT_TABLES)

_ORACLE = frozenset({"oracle"})


class Enforcer:
    """The program and its ``routes``."""

    def __init__(self, directory, zone_directory, *, ask):
        self.program = Program(
            directory,
            zone_directory,
            kind="pep",
            upgrades=UPGRADES,
            ask=ask,
            purposes=(GEOMETRY,),
        )
        program = self.program
        self.oracle = Link(partial(program.client, "oracle"))
        self.gate = Gate(
            program.declaration.rules,
            program.store,
            put=program.outbox.put,
            clock=program.clock,
            keys=program.keys,
            oracle=self.oracle.ask,
            problems=program.problems,
        )
        program.tasks.append(self.oracle.hold)
        self.routes = (
            Route("POST", "/v1/stops", self._stop, callers=_ORACLE),
            # Every attempt has to be known, whatever its path looks like.
            Route("*", "*", self.gate.enforce, malformed=True),
        )

    async def _stop(self, request):
        """Confirm that nothing from before counts any more."""
        match request.json():
            case {"event": str(), "agent_id": str() | None as agent, **more} if (
                not more
            ):
                await self.gate.stop(agent)
                return Response(204)
        raise Refusal(400, "BAD_REQUEST", "The body has exactly: event, agent_id")


def main(arguments=None):
    return start("ktp-enforce", "pep", Enforcer, UPGRADES, arguments)


if __name__ == "__main__":
    sys.exit(main())
