"""Set up a whole KTP zone, let an agent write one report, and stop everything again.

    PYTHONPATH=src python examples/one_report.py

This runs the real programs and the commands of docs/server.md, one after the other,
in a new directory that it deletes at the end. It shows how the parts work together.
It is no example of a safe zone: here one person plays every role, and the history of
the agent and what the sensors see are invented. In a real zone that would be a lie, and
all trust rests on them.
"""

import asyncio
import json
import os
import signal
import socket
import sys
import tempfile
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path

from kinetic_trust_service.server.common.asking import join_zone
from kinetic_trust_service.server.common.certificates import Revocations, component_id
from kinetic_trust_service.server.common.client import CallFailed, Client
from kinetic_trust_service.server.common.either import either

PACKAGE = "kinetic_trust_service.server"
ADMIN, ACT = f"{PACKAGE}.admin", f"{PACKAGE}.agent_command"
PROGRAMS = {
    "recorder": f"{PACKAGE}.recorder.app",
    "oracle": f"{PACKAGE}.oracle.app",
    "pep": f"{PACKAGE}.enforcement.app",
}
ZONE = "zone:example"
AGENT = "agent:guarantor:7gen:optimized:a1b2c3d4"
WRITE = "urn:ktp:operation:write-report"
DIGEST = "sha256:" + "0" * 64
_TRIES = 10
# What each sensor says while nothing is wrong.
CALM = {
    "actions": 1,
    "stability": 0.95,
    "anomaly": 5,
    "drift": 0.02,
    "controller": "reachable",
    "store": 10,
}


class Failed(Exception):
    """A step did not do what it should."""


def say(text):
    print(f"\n== {text}", flush=True)


def now():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def free_port(programs):
    """Return one that none of these programs has. As long as they do not run, the system
    can offer one of theirs, so this asks for one more than there are."""
    theirs = {each["port"] for each in programs.values()}
    with ExitStack() as held:
        asked = [held.enter_context(socket.socket()) for _ in range(len(theirs) + 1)]
        for each in asked:
            each.bind(("127.0.0.1", 0))
        offered = [each.getsockname()[1] for each in asked]
    return next(port for port in offered if port not in theirs)


class Example:
    # How sure the operator is about who the agent is.
    assurance = 1
    # The directory of each program, and the module that runs it.
    programs = PROGRAMS

    def __init__(self, home):
        self.home = home
        self.zone = home / "zone"
        self.passphrase = home / "passphrase"
        self.passphrase.touch(mode=0o600)
        self.passphrase.write_text("Only for this example")
        self.running = []

    # Commands and programs

    async def do(self, module, *words, fails=False):
        """Run one command as a person would, and return what it printed."""
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            *("-m", module, *map(str, words)),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            printed = (await process.communicate())[0].decode()
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
        if (process.returncode != 0) != fails:
            raise Failed(f"{module} {words[0]} {words[1]}: {printed}")
        return printed

    async def admin(self, subject, command, *words):
        secret = "--passphrase-file", self.passphrase
        return await self.do(ADMIN, subject, command, *secret, *words)

    async def ask(self, subject, command, *words):
        """Give a command that asks the Oracle, as the operator."""
        zone = (self.zone, "--as", self.home / "operator")
        print(await self.admin(subject, command, *zone, *words), end="")

    def client(self, who, program):
        """Return a connection to one program, with the certificate of ``who``."""
        declaration, identity = join_zone(self.zone, self.home / who, None)
        # A zone can have two Oracles, and then the one in charge has to answer.
        return either(
            [
                Client(
                    identity,
                    (address["host"], address["port"]),
                    component_id(program, declaration.zone, address["name"]),
                    revocations=Revocations(identity.revoked, identity.authority),
                )
                for address in declaration.programs(program)
            ]
        )

    # The steps

    async def make_zone(self):
        await self.admin("zone", "create", self.zone, "--zone", ZONE)
        draft = json.loads(await self.admin("declaration", "draft", self.zone))
        for kind, address in draft["programs"].items():
            address["port"] = free_port(draft["programs"])
            if (place := self.second_place(kind)) is not None:
                address["witness"] = str(place)
        draft["records"] |= {"owner": "Audit", "authority": "The data policy"}
        draft["contests"]["escalation"] = "The board"
        self.change_programs(draft["programs"])
        rules = draft["rules"]
        rules["soul_veto"]["frameworks"] = ["example-council"]
        rules["external_root"]["adjudicator"] = "example-adjudicator"
        rules["boundary"] |= {
            "jurisdictions": ["example"],
            "authority_limits": ["the reports of this zone"],
            "affected_outside": [],
        }
        rules["repair"]["route"] = "https://example.com/repair"
        printed = await self.admin(
            *("assessment", "key", self.home / "assessor.key"),
            *("--assessor", "assessor-1"),
        )
        # The first line is for people.
        rules["assessors"] = json.loads(printed.partition("\n")[2])
        rules["actions"][WRITE]["affected_outside"] = []
        rules["actions"][WRITE]["assessment"]["specification"] = DIGEST
        self.change(rules)
        draft["people"] = await self.people()
        draft["supervision"] |= self.supervision()
        file = self.write("declaration.json", draft)
        await self.admin("declaration", "sign", self.zone, file)

    def change(self, rules):
        """Change what the zone declares. This example leaves it as it is."""

    def change_programs(self, programs):
        """Change which programs there are. This example leaves them as they are."""

    def second_place(self, kind):
        """Return where a program notes how far it has come. Here none does."""

    def supervision(self):
        """Return who has to agree to an action. Nobody has to here."""
        return {}

    async def people(self):
        """Return the keys of those who sign something about agents. Here nobody does."""
        return {}

    async def key(self, command, person, **more):
        """Let a person make a key, and return the public half."""
        secret, public = self.of(person, "key"), self.of(person, "public")
        words = ("--person", person, "--out", public)
        await self.do(command, "key", secret, *words, *self.secretly())
        return {
            kid: entry | more for kid, entry in json.loads(public.read_text()).items()
        }

    def of(self, person, what):
        """Return where a person has a file."""
        name = person.lower().replace(" ", "-").replace(":", "-")
        return self.home / f"{name}-{what}.json"

    def secretly(self):
        return "--passphrase-file", self.passphrase

    async def sign(self, module, person, command, file, *words):
        """Let a person sign something, and return the signed file."""
        signed = self.of(person, command)
        print(
            await self.do(
                *(module, command, file, "--key", self.of(person, "key")),
                *("--out", signed, *self.secretly(), *words),
            ),
            end="",
        )
        return signed

    def write(self, name, value):
        path = self.home / name
        path.write_text(json.dumps(value))
        return path

    def name_of(self, kind):
        """Return the name of a component, which its certificate shows."""
        return "monitor" if kind == "sensor" else f"{kind}-1"

    async def certify(self, kind, *more):
        """Let a component make its key, and the operator certify it."""
        home = self.home / kind
        if kind not in PROGRAMS:
            home.mkdir(mode=0o700)
            secret, key = home / "secret", home / "tls.key"
            await self.admin("secret", "create", secret)
            await self.admin(
                *("certificate", "request", "--key", key),
                *("--secret", secret, "--out", home / "tls.csr"),
            )
        await self.admin(
            *("certificate", "issue", self.zone, "--request", home / "tls.csr"),
            *("--kind", kind, "--name", self.name_of(kind)),
            *("--out", home / "tls.pem", *more),
        )

    async def start(self, kind):
        """Make a program, and run it."""
        await self.do(PROGRAMS[kind], "create", self.home / kind, "--zone", self.zone)
        await self.certify(kind, "--host", "localhost")
        await self.launch(kind)

    async def launch(self, kind):
        module, home = self.programs[kind], self.home / kind
        with (self.home / f"{kind}.log").open("ab") as log:
            self.running.append(
                await asyncio.create_subprocess_exec(
                    sys.executable,
                    *("-m", module, "run", home, "--zone", self.zone),
                    stdout=log,
                    stderr=log,
                )
            )

    async def wait_for(self, kind):
        client = self.client("operator", kind)
        try:
            for _ in range(300):
                try:
                    if (await client.ask("GET", "/v1/health")).status == 200:
                        return
                except CallFailed:
                    pass
                await asyncio.sleep(0.1)
        finally:
            await client.close()
        raise Failed(f"the program {kind} does not start")

    def logged(self):
        """Return what the programs have logged, because it is deleted at the end."""
        logs = {kind: self.home / f"{kind}.log" for kind in self.programs}
        return "".join(
            f"\n== {kind}\n{log.read_text()}"
            for kind, log in logs.items()
            if log.exists()
        )

    async def watch(self):
        """Report every second what the sensors see."""
        client = self.client("sensor", "oracle")
        try:
            while True:
                for feed, value in CALM.items():
                    path = f"/v1/sensors/{feed}/readings"
                    reading = {"timestamp": now(), "value": value}
                    reply = await client.ask("POST", path, reading)
                    if reply.status != 202:
                        raise Failed(f"the sensor {feed}: {reply.body.decode()}")
                await asyncio.sleep(1)
        finally:
            await client.close()

    async def register_agent(self):
        text = await self.admin("agent", "draft", AGENT)
        body = json.loads(text) | {
            "lineage_id": "example-lineage",
            "assurance_level": self.assurance,
            "transaction_count": 20000,
            "resilience_history": [
                {
                    "attestation_id": f"invented-{number}",
                    "friction": 0.95,
                    "friction_category": "CRISIS",
                    "action_risk": 0.9,
                    "outcome": "success",
                }
                for number in range(500)
            ],
        }
        body["metadata"] = {"name": "Reporter", "purpose": "Reports", "owner": "Team"}
        body["software"] = dict.fromkeys(body["software"], DIGEST)
        await self.ask("agent", "register", self.write("agent.json", body))

    async def answer(self, state, *more):
        day = (datetime.now(UTC) + timedelta(days=7)).date()
        await self.ask(
            *("soul", "answer", "example-council", WRITE, state),
            *("--until", day, "--reason", "This example asked itself", *more),
        )

    async def assess(self, name="test"):
        """Let the assessor test the agent. ``name`` is that of new files."""
        order, signed = (
            self.home / f"{name}-{part}.json" for part in ("order", "done")
        )
        result = self.home / "result.txt"
        result.write_text("This example tested nothing.")
        await self.ask(
            *("assessment", "order", AGENT, WRITE),
            *("--assessor", "assessor-1", "--out", order),
        )
        checks = [
            word
            for check in json.loads(order.read_text())["required_checks"]
            for word in ("--check", check, now(), result)
        ]
        await self.admin(
            *("assessment", "sign", order, "--key", self.home / "assessor.key"),
            *("--out", signed, *checks),
        )
        await self.ask("assessment", "enter", signed)

    async def act(self, *others, **more):
        report = self.write("report.json", {"text": "All programs are running."})
        zone = (self.zone, "--as", self.home / "agent")
        words = ("act", *zone, "PUT", "/reports/2026", report, *others)
        for left in reversed(range(_TRIES)):
            try:
                printed = await self.do(ACT, *words, **more)
                print(printed, end="")
                return printed
            except Failed as error:
                # The facts for an action count for a tenth of a second only. If
                # the computer needs longer, nothing was done, and the agent may ask
                # again.
                if not left or "ORACLE_UNAVAILABLE" not in str(error):
                    raise
            print("This computer was too slow just now. The agent asks again.")
            await asyncio.sleep(3)

    async def audit(self):
        """Show the decisions, and check the whole chain with its signatures."""
        client = self.client("auditor", "recorder")
        pages = "/v1/flight-recorder"
        try:
            chain = (await client.ask("GET", f"{pages}/chain")).json()["lines"]
            ends = {
                "start_record_id": chain[0]["record_id"],
                "end_record_id": chain[-1]["record_id"],
            }
            checked = (await client.ask("POST", f"{pages}/verify", ends)).json()
            find = f"{pages}/records?record_type=authorization_decision"
            found = (await client.ask("GET", find)).json()["records"]
        finally:
            await client.close()
        for entry in found:
            record = entry["record"]
            print(f"{record['record_id']}  {record['agent_id']}")
            print(f"  {record['action']}: {record['content']['outcome']}")
        for name in ("records_checked", "signatures_checked", "verified"):
            print(f"{name}: {checked[name]}")

    async def run(self):
        say("The operator makes a zone and signs what holds in it")
        await self.make_zone()
        for kind in ("operator", "auditor", "sensor"):
            await self.certify(kind)
        await self.certify("agent", "--agent-id", AGENT)

        say("The Flight Recorder, the Oracle and the enforcement point start")
        for kind in PROGRAMS:
            await self.start(kind)
        for kind in PROGRAMS:
            await self.wait_for(kind)
        tasks = [asyncio.create_task(one()) for one in (self.watch, self.work)]
        try:
            # The sensors report until the work is done, unless one of the two fails.
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def work(self):
        say("The operator registers an agent, and others say that it may act")
        await self.register_agent()
        await self.answer("clear")
        await self.assess()

        say("The agent writes a report")
        await self.act()

        say("The council forbids it now, so the same action is refused")
        await self.answer(
            "veto", "--type", "care", "--authority", "https://example.com/council"
        )
        await self.act(fails=True)

        say("An auditor reads what the Flight Recorder kept")
        await self.audit()

    async def stop(self):
        for process in self.running:
            # One that has ended can be the reason why this stops.
            if process.returncode is None:
                process.send_signal(signal.SIGTERM)
        for process in self.running:
            await process.wait()


async def main(kind=Example):
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="ktp-example-") as directory:
        example = kind(Path(directory))
        try:
            await example.run()
        except (Failed, CallFailed) as error:
            raise Failed(f"{error}\n{example.logged()}") from error
        finally:
            await example.stop()
    say("Everything is stopped, and the directory is deleted")


def show(kind):
    """Run one example, and say what went wrong if something did."""
    try:
        asyncio.run(main(kind))
    except Failed as error:
        sys.exit(str(error))


if __name__ == "__main__":
    show(Example)
