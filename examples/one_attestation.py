"""Let a person outside the zone stand behind an agent, and withdraw that again.

    PYTHONPATH=src python examples/one_attestation.py

This sets up the same zone as one_report.py, and then follows "Who stands behind an
agent" in docs/server.md. Everybody signs with a key of their own. Here one person plays
them all, so nobody can really lose anything. In a real zone that would be a lie, and
whoever signs it would have to answer for it.
"""

import json
from datetime import UTC, datetime, timedelta

from one_report import AGENT, PACKAGE, WRITE, Example, now, say, show

VOUCH = f"{PACKAGE}.vouch.command"
PERSON, JUDGE = "person:dana", "Review Board"


class Attestation(Example):
    # With the lowest level, no agent gets more than 40 points.
    assurance = 2

    def change(self, rules):
        """Declare an action that needs more trust than an agent has by itself."""
        rules["external_root"]["adjudicator"] = JUDGE
        rules["actions"][WRITE]["class"] = "Write (append)"

    async def people(self):
        return await self.key(VOUCH, PERSON) | await self.key(VOUCH, JUDGE)

    async def work(self):
        say("An agent with a long history wants to write a report")
        await self.register_agent()
        await self.answer("clear")
        await self.assess()
        await self.act(fails=True)

        say("The operator writes down what somebody has to know who stands behind it")
        draft, case = self.home / "attestation-draft.json", self.home / "case.json"
        await self.ask("attestation", "draft", AGENT, "--out", draft)

        say("A person outside the zone signs that they do, and what they can lose")
        day = (datetime.now(UTC) + timedelta(days=90)).date()
        signed = await self.sign(
            *(VOUCH, PERSON, "attest", draft, "--until", day),
            *("--institution", "licensing_body", "https://example.com/board"),
            *("--exposure", "A license that belongs to one person"),
            *("--loses", 1, "--of", 1, "--unit", "license"),
        )
        await self.ask("attestation", "enter", signed)
        await self.act()

        say("The person withdraws it for a cause, without asking the operator")
        await self.certify("attestor")
        withdrawal = await self.sign(
            *(VOUCH, PERSON, "withdraw", signed, "--happened", now()),
            *("--cause", "The report says what is not true"),
        )
        zone = (self.zone, "--as", self.home / "attestor")
        print(await self.do(VOUCH, "send", *zone, withdrawal, *self.secretly()), end="")
        await self.act(fails=True)

        say("The judge finds that there was no cause")
        name = json.loads(signed.read_text())["attestation_id"]
        await self.ask("attestation", "case", name, "--out", case)
        decision = await self.sign(
            *(VOUCH, JUDGE, "decide", case, "--finding", "rejected"),
            *("--reason", "The report was right"),
        )
        await self.ask("attestation", "statement", decision)
        await self.ask("attestation", "list", "--all")

        say("The breach is gone, but nobody stands behind the agent any more")
        await self.act(fails=True)


if __name__ == "__main__":
    show(Attestation)
