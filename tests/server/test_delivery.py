"""Two real programs: one that decides, and the Flight Recorder behind it."""

import asyncio
from unittest.mock import patch

from kinetic_trust_service.server.recorder.app import Recorder
from kinetic_trust_service.server.recorder.chain import CHAIN_TABLES

from .test_program import MODULE, ProgramCase, SigningCase
from .test_web import client_for

ORACLE = "oracle:zone:test:oracle-1"
RECORDER = "recorder:zone:test:recorder-1"


class DeliveryCase(SigningCase):
    def setUp(self):
        super().setUp()
        self.recorder_home = self.zone.program("recorder", upgrades=(CHAIN_TABLES,))
        looking = patch(f"{MODULE}._LOOK_EVERY", 0.05)
        looking.start()
        self.addCleanup(looking.stop)

    async def start_recorder(self):
        self.recorder = Recorder(self.recorder_home, self.zone.directory, ask=self.fail)
        self.addCleanup(self.recorder.program.close)
        return await ProgramCase.start(
            self, self.recorder.program, self.recorder.routes
        )

    async def end(self, running, program):
        stop, task = running
        stop.set()
        await task
        program.close()

    async def problems_until(self, program, wanted):
        """Wait until the problems of the program are as wanted. Return them."""
        for _ in range(600):
            if wanted(problems := program.problems()):
                return problems
            await asyncio.sleep(0.05)
        self.fail(f"the problems are still {problems}")

    async def until_well(self, program):
        await self.problems_until(program, lambda problems: not problems)

    async def records(self):
        """Return who recorded which event, as an auditor sees it."""
        client = client_for(self.zone.issue("auditor", "somebody"))
        self.addAsyncCleanup(client.aclose)
        port = self.body["programs"]["recorder"]["port"]
        reply = await client.get(f"https://localhost:{port}/v1/flight-recorder/records")
        self.assertEqual(reply.status_code, 200, reply.text)
        return [
            (found["sender"], found["record"]["content"]["event"])
            for found in reply.json()["records"]
        ]


class Delivery(DeliveryCase):
    async def test_a_program_works_when_its_start_is_confirmed(self):
        program = self.open()
        await self.start(program)
        (problem,) = await self.problems_until(
            program, lambda problems: len(problems) == 1
        )
        self.assertIn("has not confirmed the start", problem)
        self.assertEqual((await self.get("/v1/health")).status_code, 503)
        await self.start_recorder()
        await self.until_well(program)
        program.keys.rotate("trust-proof", by="operator:zone:test:robin")
        for _ in range(600):
            found = await self.records()
            if (ORACLE, "key_retired") in found:
                break
            await asyncio.sleep(0.05)
        self.assertEqual(
            [each for each in found if each[1] != "records_searched"],
            [
                (RECORDER, "program_started"),
                (ORACLE, "program_started"),
                (ORACLE, "key_created"),
                (ORACLE, "key_created"),
                (ORACLE, "key_created"),
                (ORACLE, "key_retired"),
            ],
        )
        self.assertEqual(self.recorder.chain.verify().problem, None)

    async def test_an_old_copy_of_the_senders_database_does_not_start(self):
        """It would have forgotten which requests were used already."""
        await self.start_recorder()
        program = self.open()
        await self.end(await self.start(program), program)
        file = self.home / "state.db"
        old = file.read_bytes()
        program = self.open()
        running = await self.start(program)
        await self.until_well(program)
        await self.end(running, program)
        file.write_bytes(old)
        program = self.open()
        await self.start(program)
        await self.problems_until(
            program, lambda problems: any("SENDER_IS_BEHIND" in p for p in problems)
        )

    async def test_an_old_copy_of_the_recorders_database_is_noticed(self):
        running = await self.start_recorder()
        await self.end(running, self.recorder.program)
        file = self.recorder_home / "state.db"
        old = file.read_bytes()
        running = await self.start_recorder()
        program = self.open()
        await self.start(program)
        await self.until_well(program)
        await self.end(running, self.recorder.program)
        file.write_bytes(old)
        await self.start_recorder()
        program.keys.rotate("trust-proof", by="operator:zone:test:robin")
        await self.problems_until(
            program, lambda problems: any("RECORDER_IS_BEHIND" in p for p in problems)
        )
        self.assertIn(ORACLE, self.recorder.program.problems()[0])
