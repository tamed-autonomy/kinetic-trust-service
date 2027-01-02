"""Let an agent ask for an action that somebody has to agree to, and agree to it.

    PYTHONPATH=src python examples/one_agreement.py

This sets up the same zone as one_report.py, and then follows "Who has to agree" in
docs/server.md. Here the supervisor agrees to whatever comes. In a real zone it has to
look at the request, and nobody who runs the agent can run the supervisor.
"""

import re

from one_report import PACKAGE, WRITE, Example, Failed, say, show

SUPERVISE = f"{PACKAGE}.supervise_command"
NAME = "report-1"


class Agreement(Example):
    def change(self, rules):
        """Declare so much risk that the trust in the agent is only just enough."""
        rules["actions"][WRITE]["demand"] = 31

    def supervision(self):
        return {
            "open_seconds": 300,
            "scope": "Every report before it is written",
            "authority": "They agree to one request, or stop it",
            "conflicts": "This example has only one person, so nobody is independent",
            "assisted": ["supervisor-1"],
            "regulated": [],
        }

    async def supervise(self, command, *words):
        zone = (self.zone, "--as", self.home / "supervisor", *self.secretly())
        printed = await self.do(SUPERVISE, command, *zone, *words)
        print(printed, end="")
        return printed

    async def work(self):
        await self.certify("supervisor")
        await self.register_agent()
        await self.answer("clear")
        await self.assess()

        say("The supervisor is there. Nobody is asked who cannot be reached")
        await self.supervise("list")

        say("The agent wants to write a report, and hears who has to agree")
        await self.act("--request-id", NAME, fails=True)

        say("The supervisor finds the question, and looks at it")
        printed = await self.supervise("list")
        found = re.match(r"(request-\S+) ", printed)
        if found is None:
            raise Failed(f"there is no question: {printed}")
        shown = await self.supervise("show", found[1])

        say("The supervisor signs that it agrees")
        seen = re.search(r"exactly this: (sha256:\S+)", shown)
        await self.supervise("agree", found[1], seen[1])

        say("The agent sends the same action again, and now it is done")
        await self.act("--request-id", NAME)

        say("An auditor checks the records, with what the supervisor has signed")
        await self.audit()


if __name__ == "__main__":
    show(Agreement)
