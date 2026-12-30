"""Two programs that do one job: which of them is asked, and what is sent only once."""

import asyncio

from kinetic_trust_service.server.common.client import CallFailed, Client, NotReached
from kinetic_trust_service.server.common.either import Either, either
from kinetic_trust_service.server.common.web import Refusal, Route

from .test_client import ORACLE, ClientCase
from .test_web import json_response, revocations

SECOND = "oracle:zone:test:oracle-2"


class EitherCase(ClientCase):
    async def begin(self):
        """Let two servers run. The first one is in charge."""
        self.in_charge, self.asked = ORACLE, []
        self.servers = {}
        for name in (ORACLE, SECOND):
            await self.run_server(name)
        self.either = Either([self.connect(name) for name in (ORACLE, SECOND)])
        self.addAsyncCleanup(self.either.close)

    async def run_server(self, name):
        async def answer(request, name=name):
            self.asked.append(name)
            if self.in_charge != name:
                raise Refusal(503, "NOT_IN_CHARGE", "This Oracle is not in charge")
            return json_response({"by": name})

        async def refuse(request):
            raise Refusal(503, "UNAVAILABLE", "Not now")

        async def slow(request, name=name):
            self.asked.append(name)
            await asyncio.sleep(1)
            return json_response({})

        routes = [
            Route("GET", "/leader", answer),
            Route("POST", "/leader", answer),
            Route("GET", "/refuse", refuse),
            Route("POST", "/slow", slow),
        ]
        identity = self.zone.issue("oracle", name.rpartition(":")[2])
        self.servers[name] = await self.serve(routes, identity=identity)

    def connect(self, name):
        return Client(
            self.pep,
            ("localhost", self.servers[name].port),
            name,
            revocations=revocations(self.pep),
        )

    async def who(self, method="POST"):
        value = {} if method == "POST" else None
        reply = await self.either.ask(method, "/leader", value)
        self.assertEqual(reply.status, 200, reply.body)
        return reply.json()["by"]


class Asking(EitherCase):
    async def test_the_one_in_charge_answers(self):
        await self.begin()
        self.assertEqual(await self.who(), ORACLE)
        self.assertEqual(self.asked, [ORACLE])
        self.in_charge = SECOND
        self.asked.clear()
        self.assertEqual(await self.who(), SECOND)
        self.assertEqual(self.asked, [ORACLE, SECOND])
        # The next question goes there at once.
        self.assertEqual(await self.who("GET"), SECOND)
        self.assertEqual(self.asked, [ORACLE, SECOND, SECOND])

    async def test_one_that_does_not_run(self):
        await self.begin()
        await self.servers[ORACLE].stop()
        self.in_charge = SECOND
        self.assertEqual(await self.who(), SECOND)
        self.assertEqual(self.asked, [SECOND])

    async def test_any_other_refusal_is_the_answer(self):
        await self.begin()
        reply = await self.either.ask("GET", "/refuse")
        self.assertEqual((reply.status, reply.code()), (503, "UNAVAILABLE"))

    async def test_nobody_is_in_charge(self):
        await self.begin()
        self.in_charge = None
        with self.assertRaises(NotReached) as caught:
            await self.who()
        text = "nobody in charge answers ({}: not in charge; {}: not in charge)"
        self.assertEqual(str(caught.exception), text.format(ORACLE, SECOND))
        self.assertEqual(self.asked, [ORACLE, SECOND])
        await self.servers[ORACLE].stop()
        with self.assertRaisesRegex(NotReached, "ConnectError"):
            await self.who("GET")

    async def test_what_may_have_arrived_is_not_sent_to_the_other_one(self):
        """It could be done twice."""
        await self.begin()
        with self.assertRaises(CallFailed) as caught:
            await self.either.ask("POST", "/slow", {}, seconds=0.3)
        self.assertNotIsInstance(caught.exception, NotReached)
        self.assertEqual(self.asked, [ORACLE])
        # But the next question goes to the other one first, because this one hangs.
        self.in_charge = SECOND
        self.assertEqual(await self.who(), SECOND)
        self.assertEqual(self.asked, [ORACLE, SECOND])

    async def test_a_connection_that_is_lost(self):
        await self.begin()
        self.assertEqual(await self.who(), ORACLE)
        await self.servers[ORACLE].stop()
        self.in_charge = SECOND
        # Whatever only reads can go to the other one at once.
        self.assertEqual(await self.who("GET"), SECOND)

    async def test_who_has_answered(self):
        await self.begin()
        self.in_charge = SECOND
        await self.who()
        self.assertEqual(self.either.server, SECOND)

    async def test_a_program_that_is_the_only_one(self):
        """Nobody has to choose then, and its errors stay as they are."""
        await self.begin()
        client = self.connect(ORACLE)
        self.assertIs(either([client]), client)
        self.assertIsInstance(either([client, self.connect(SECOND)]), Either)

    async def test_it_ends_both_connections(self):
        await self.begin()
        self.assertEqual(await self.who(), ORACLE)
        self.in_charge = SECOND
        self.assertEqual(await self.who(), SECOND)
        await self.either.close()
        with self.assertRaisesRegex(CallFailed, "closed"):
            await self.who()
        await asyncio.sleep(0.1)
        for server in self.servers.values():
            self.assertEqual(len(server._connections), 0)
