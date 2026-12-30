"""Lose all programs of a zone, and come back from encrypted copies of them.

    PYTHONPATH=src python examples/one_restore.py

This sets up the same zone as one_report.py, and then follows "Copies, and the way back"
in docs/server.md. The programs are killed, and their directories deleted. What is left is
the directory of the zone, the copies, and the second place that each program has. In a
real zone these are on three different computers or disks. This takes about two minutes.
"""

import asyncio
import json
import shutil
import sys
from pathlib import Path

# The other example is beside this one.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from one_report import PROGRAMS, CallFailed, Example, Failed, say, show  # noqa: E402

AS_LONG_AS_IT_IS_LOST = 0.2
# An agent sleeps on if it asks for nothing for ten seconds, and needs a good minute.
BETWEEN_TWO_REQUESTS = 2
LONGEST_SLEEP = 180


class Restore(Example):
    def __init__(self, home):
        super().__init__(home)
        self.generation = 1
        self.lost = False
        self.copies = home / "copies"
        self.copies.mkdir()
        self.recovery = home / "recovery.key", home / "recovery.pub"

    def second_place(self, kind):
        place = self.home / "second" / kind / str(self.generation)
        place.mkdir(parents=True)
        return place

    def name_of(self, kind):
        if kind in PROGRAMS:
            return f"{kind}-{self.generation}"
        return super().name_of(kind)

    async def watch(self):
        """The sensors go on trying while there is no Oracle."""
        while True:
            try:
                await super().watch()
            except (CallFailed, Failed):
                if not self.lost:
                    raise
            await asyncio.sleep(AS_LONG_AS_IT_IS_LOST)

    async def copy(self):
        await self.admin("backup", "key", *self.recovery)
        for kind in PROGRAMS:
            words = ("--key", self.recovery[1], "--to", self.copies)
            where = self.home / kind, "--zone", self.zone
            print(await self.admin("backup", "make", *where, *words), end="")

    async def lose(self):
        """Everything of the programs is gone, as if their disk had failed."""
        self.lost = True
        for process in self.running:
            process.kill()
            await process.wait()
        self.running.clear()
        for kind in PROGRAMS:
            shutil.rmtree(self.home / kind)

    async def restore(self):
        """Make new programs from the copies, and declare them."""
        former, self.generation = self.generation, self.generation + 1
        for kind in PROGRAMS:
            (copy,) = self.copies.glob(f"{kind}.*")
            print(
                await self.admin("backup", "check", copy, "--zone", self.zone), end=""
            )
            home = self.home / kind
            words = (
                *("--key", self.recovery[0], "--to", home),
                *("--name", self.name_of(kind)),
                *("--witness", self.home / "second" / kind / str(former)),
            )
            await self.admin("backup", "restore", copy, "--zone", self.zone, *words)
            await self.admin("certificate", "revoke", self.zone, home / "former.pem")
            await self.certify(kind, "--host", "localhost")
        draft = json.loads((self.home / "declaration.json").read_text())
        draft["version"] += 1
        draft["replay_domain"] += 1
        for kind, address in draft["programs"].items():
            address["name"] = self.name_of(kind)
            address["witness"] = str(self.second_place(kind))
        file = self.write("declaration.json", draft)
        await self.admin("declaration", "sign", self.zone, file)

    async def confirm(self, kind, reason):
        zone = (self.zone, "--as", self.home / "operator", kind)
        print(await self.admin("restored", "show", *zone), end="")
        print(
            await self.admin("restored", "confirm", *zone, "--reason", reason), end=""
        )

    async def work(self):
        await self.register_agent()
        await self.answer("clear")
        await self.assess()
        await self.act()

        say("The operator makes an encrypted copy of each program")
        await self.copy()

        say("After that, the council forbids the action")
        veto = "veto", "--type", "care", "--authority", "https://example.com/council"
        await self.answer(*veto)
        await self.act(fails=True)

        say("The disk with all three programs is lost")
        await asyncio.sleep(2)  # so long the second places need at most
        await self.lose()

        say("The operator makes three new programs from the copies")
        await self.restore()
        for kind in PROGRAMS:
            await self.launch(kind)

        say("Each says what it lost, and does nothing before that is entered again")
        await self.until_it_listens("oracle")
        await self.confirm("recorder", "No hold was ever placed here")
        await self.act(fails=True)
        await self.answer(*veto)
        await self.confirm("oracle", "The answer of the council is entered again")
        await self.confirm("pep", "Nothing was entered here")
        for kind in PROGRAMS:
            await self.wait_for(kind)
        self.lost = False
        await self.act(fails=True)

        say("The council allows it again, and the agent is tested again")
        await self.answer("clear")
        await self.assess("again")
        await self.act(fails=True)

        say(
            "Every agent sleeps after a restore. This one asks for a minute, and wakes up"
        )
        await self.wake()

        say("An auditor checks the chain of the Flight Recorder, with its gap")
        await self.audit()

    async def wake(self):
        """Ask until the agent may act. The Oracle measures it each time, and lets it wake
        up if it was well for a minute."""
        until = asyncio.get_running_loop().time() + LONGEST_SLEEP
        while True:
            try:
                return await self.act()
            except Failed as error:
                late = asyncio.get_running_loop().time() > until
                if late or "AGENT_HIBERNATING" not in str(error):
                    raise
            await asyncio.sleep(BETWEEN_TWO_REQUESTS)

    async def until_it_listens(self, kind):
        """Wait until a program answers, also if it can do nothing yet."""
        client = self.client("operator", kind)
        try:
            for _ in range(300):
                try:
                    return await client.ask("GET", "/v1/health")
                except CallFailed:
                    await asyncio.sleep(0.1)
        finally:
            await client.close()
        raise Failed(f"the program {kind} does not start")


if __name__ == "__main__":
    show(Restore)
