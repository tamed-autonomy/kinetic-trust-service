"""Let an agent break the rules, repair that, and let it write again.

    PYTHONPATH=src python examples/one_repair.py

This sets up the same zone as one_report.py, and then follows "The repair of a breach" in
docs/server.md. Everybody signs with a key of their own. Here one person plays them all,
so the verifier is independent of nobody. In a real zone that would be a lie.
"""

import asyncio
import re
from datetime import UTC, datetime, timedelta

from one_report import ACT, AGENT, PACKAGE, Example, Failed, now, say, show

REPAIR = f"{PACKAGE}.repair.command"
OWNER, CUSTOMER, VERIFIER = "Team", "Customer", "Example Audit"


class Repair(Example):
    async def people(self):
        owner, verifier = await self.key(OWNER), await self.key(VERIFIER, verifies=True)
        return owner | verifier

    async def key(self, person, **more):
        return await super().key(REPAIR, person, **more)

    async def say(self, person, command, file, *words):
        """Let a person sign something, and the operator enter it."""
        signed = await self.sign(REPAIR, person, command, file, *words)
        await self.ask("breach", "statement", signed)

    async def breach(self):
        """Enter what the agent did, and return the name of the breach."""
        await self.ask(
            *("breach", "enter", AGENT, "misattestation", "--at", now()),
            *("--affected", CUSTOMER, "--reason", "The report says what is not true"),
        )
        client = self.client("operator", "oracle")
        try:
            found = (await client.ask("GET", "/v1/breaches")).json()["breaches"]
        finally:
            await client.close()
        return found[0]["breach_id"]

    async def closed(self):
        """Wait until the Flight Recorder has the record of the repair."""
        zone = (self.zone, "--as", self.home / "operator")
        for _ in range(100):
            printed = await self.admin("breach", "list", *zone)
            if "There is no open breach" in printed:
                return
            await asyncio.sleep(0.2)
        raise Failed(f"the breach stays open: {printed}")

    async def confirm(self, printed):
        """Let the agent look at what it was asked about. Return the name of that."""
        if (found := re.search(r"ktp-agent show with (request-\S+),", printed)) is None:
            raise Failed(f"there is no question: {printed}")
        zone = self.zone, "--as", self.home / "agent"
        shown = await self.do(ACT, "show", *zone, found[1])
        print(shown, end="")
        seen = re.search(r"exactly this: (sha256:\S+)", shown)
        print(await self.do(ACT, "confirm", *zone, found[1], seen[1]), end="")
        return found[1]

    async def work(self):
        say("An agent writes a report")
        await self.register_agent()
        await self.answer("clear")
        await self.assess()
        await self.act()

        say("The report was wrong. The operator enters that as a breach")
        name = await self.breach()
        await self.act(fails=True)

        say("The operator orders the repair, and everybody gets the order")
        await self.key(CUSTOMER)
        await self.ask("breach", "key", name, self.of(CUSTOMER, "public"))
        order, review = self.home / "repair.json", self.home / "review.json"
        await self.ask(
            *("breach", "order", name, "--verifier", VERIFIER, "--out", order)
        )

        say("The owner of the agent asks for the repair, and acknowledges the breach")
        day = (datetime.now(UTC) + timedelta(days=7)).date()
        await self.say(OWNER, "seek", order, "--until", day)
        await self.say(OWNER, "acknowledge", order)

        say("The customer says which harm remains")
        await self.say(
            *(CUSTOMER, "harm", order, "--remains", "Two days of work are lost")
        )

        say("The verifier checks all of that")
        await self.ask("breach", "review", name, "--out", review)
        await self.say(VERIFIER, "verify", review)
        await self.closed()
        await self.ask("breach", "list", "--all")

        say("The readiness test from before the breach does not count any more")
        await self.act(fails=True)

        say("After a new one, the agent may write again, but it has less trust now")
        await self.assess("second-test")
        printed = await self.act(fails=True)

        say("So it looks at its own report again, and signs that it still wants that")
        await self.act("--request-id", await self.confirm(printed))


if __name__ == "__main__":
    show(Repair)
