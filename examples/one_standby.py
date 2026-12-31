"""Lose the Oracle of a zone, and let its standby take over.

    PYTHONPATH=src python examples/one_standby.py

This sets up the same zone as one_report.py with a second Oracle, as "A second Oracle" in
docs/server.md says. The first one is killed while it is in charge. The enforcement point
waits half a minute before it believes that. This takes about two minutes.
"""

import asyncio
import sys
from pathlib import Path

# The other example is beside this one.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from one_report import (  # noqa: E402
    PROGRAMS,
    CallFailed,
    Example,
    Failed,
    free_port,
    say,
    show,
)

SECOND = "oracle-2"
READY = "has everything, and can take over"
LONGEST_WAIT = 120


class Standby(Example):
    programs = {**PROGRAMS, SECOND: PROGRAMS["oracle"]}

    def __init__(self, home):
        super().__init__(home)
        self.changing = False

    def change_programs(self, programs):
        first = programs["oracle"]
        first["standby"] = {**first, "name": SECOND, "port": free_port(programs)}

    async def watch(self):
        """The sensors go on trying while no Oracle is in charge."""
        while True:
            try:
                await super().watch()
            except (CallFailed, Failed):
                if not self.changing:
                    raise
            await asyncio.sleep(0.2)

    async def start_second(self):
        home = self.home / SECOND
        words = "create", home, "--zone", self.zone, "--standby"
        await self.do(PROGRAMS["oracle"], *words)
        await self.admin(
            *("certificate", "issue", self.zone, "--request", home / "tls.csr"),
            *("--kind", "oracle", "--name", SECOND, "--host", "localhost"),
            *("--out", home / "tls.pem"),
        )
        await self.launch(SECOND)

    async def until_it_says(self, text, *command):
        """Ask as the operator until the answer has this text, and show it."""
        zone = self.zone, "--as", self.home / "operator"
        until = asyncio.get_running_loop().time() + LONGEST_WAIT
        while True:
            try:
                printed = await self.admin(*command[:2], *zone, *command[2:])
            except Failed as error:
                printed = str(error)
            if text in printed:
                return print(printed, end="")
            if asyncio.get_running_loop().time() > until:
                raise Failed(printed)
            await asyncio.sleep(1)

    async def wait_for(self, kind):
        if kind == "oracle":
            # Nobody is in charge before both of them have said something.
            say("The second Oracle starts, and gets everything that the first one has")
            await self.start_second()
            await self.until_it_says(f"{SECOND} {READY}", "oracle", "show")
        await super().wait_for(kind)

    async def work(self):
        say("The operator registers an agent, and others say that it may act")
        await self.register_agent()
        await self.answer("clear")
        await self.assess()

        say("The agent writes a report")
        await self.act()

        say("The Oracle in charge is killed")
        self.changing = True
        first = self.running[list(PROGRAMS).index("oracle")]
        first.kill()
        await first.wait()
        await self.act(fails=True)
        await self.until_it_says(f"{SECOND} is in charge", "oracle", "show")
        await super().wait_for("oracle")
        self.changing = False

        say(
            "The agent writes another report. Nobody has to enter or test anything again"
        )
        await self.act_again()

        say("The first Oracle comes back, and follows the other one now")
        await self.launch("oracle")
        await self.until_it_says(f"oracle-1 {READY}", "oracle", "show")
        # That one hears it a moment later than the operator.
        await self.until_it_says(", and can take over", "program", "status", "oracle")

        say("An auditor reads what the Flight Recorder kept")
        await self.audit()

    async def act_again(self):
        """Ask until the new one has heard of the sensors."""
        for left in reversed(range(10)):
            try:
                return await self.act()
            except Failed:
                if not left:
                    raise
            await asyncio.sleep(1)


if __name__ == "__main__":
    show(Standby)
