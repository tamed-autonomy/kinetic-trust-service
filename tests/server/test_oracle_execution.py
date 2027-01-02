"""What the Oracle signs about the moment of an action, and what it knows for that."""

import asyncio
import hashlib
import json
import sqlite3
import unittest
import unittest.mock
from contextlib import closing
from types import SimpleNamespace

from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.software_decision_signature import (
    InstalledSoftwareDecisionSignatureVerifier,
)

from kinetic_trust_service.server.common.client import CallFailed, Reply
from kinetic_trust_service.server.common.execution import Asked, Found
from kinetic_trust_service.server.common.proof_check import EXECUTION
from kinetic_trust_service.server.common.records import new_record
from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.rules import digest
from kinetic_trust_service.server.common.store import Store, StoreClosed, StoreRefused
from kinetic_trust_service.server.oracle import progress as progresses
from kinetic_trust_service.server.oracle import stops as stop_module
from kinetic_trust_service.server.oracle.progress import Progress
from kinetic_trust_service.server.oracle.stops import Stops

from .issuing import IssuingCase
from .oracle import AGENT, NOW, OPERATOR, KnowledgeCase
from .test_rules import changed
from .zone import REPORT


class Counting(KnowledgeCase):
    """Nobody can take an older memory for the newest one."""

    def note(self):
        self.register(agent_id=f"agent:guarantor:7gen:optimized:{self.count:08d}")
        self.count += 1

    def setUp(self):
        super().setUp()
        self.count = 0

    def test_each_record_makes_it_grow(self):
        progress = Progress(self.store)
        first = progress.now()
        self.assertEqual((first["epoch"], first["revision"]), (1, 1))
        self.assertEqual(progress.now(), first)
        self.note()
        self.assertEqual(progress.now(), {**first, "revision": 2})

    def test_a_record_that_is_delivered_still_counts(self):
        progress = Progress(self.store)
        self.note()
        with self.store.write() as db:
            db.execute("DELETE FROM outbox")
        self.assertEqual(progress.now()["revision"], 2)

    def test_a_loss_of_power_takes_nothing_away_that_was_named(self):
        """Somebody would take the database for an old copy afterwards."""
        progress = Progress(self.store)
        before = progress.now()
        with self.store.write(wait=False) as db:
            self.put(db, new_record("system_event", at=NOW, content={"event": "x"}))
        self.assertEqual(progress.now(), before)
        # This changes nothing, so the disk hears nothing of it.
        with self.store.write():
            pass
        self.assertEqual(progress.now(), before)
        with self.assertRaises(ValueError), self.store.write() as db:
            self.put(db, new_record("system_event", at=NOW, content={"event": "x"}))
            raise ValueError
        self.assertEqual(progress.now(), before)
        self.note()
        self.assertEqual(progress.now()["revision"], 3)

    def test_a_change_that_is_none(self):
        """SQLite writes nothing for a row that stays as it was. Then the disk would hear
        nothing of what came before."""
        progress = Progress(self.store)
        with self.store.write(wait=False) as db:
            self.put(db, new_record("system_event", at=NOW, content={"event": "x"}))
        log = self.path.with_name("state.db-wal")
        before = log.stat().st_size
        with self.store.write() as db:
            changed = db.execute("UPDATE runs SET run = run").rowcount
        self.assertEqual(changed, 1)
        self.assertEqual(progress.now()["revision"], 2)
        self.assertGreater(log.stat().st_size, before)

    def test_the_first_number_is_on_the_disk(self):
        with self.store.write(wait=False) as db:
            self.put(db, new_record("system_event", at=NOW, content={"event": "x"}))
        log = self.path.with_name("state.db-wal")
        before = log.stat().st_size
        self.assertEqual(Progress(self.store).now()["epoch"], 2)
        # Only then does SQLite wait for what came before.
        self.assertGreater(log.stat().st_size, before)

    def test_how_far_a_former_run_has_come(self):
        runs = []
        for number in range(3):
            progress = Progress(self.store)
            runs.append(progress.now()["run"])
            for _ in range(number):
                self.note()
        # The first one has recorded nothing, and the second one has one record.
        for run, end in ((runs[0], 1), (runs[1], 2), ("run-of-nobody", None)):
            found = progress.now(run)
            self.assertEqual(found["former"], {"run": run, "revision": end})
            self.assertEqual({**found, "former": None}, progress.now())
        for run in (None, runs[2]):
            self.assertIsNone(progress.now(run)["former"])

    def test_an_old_copy_never_says_enough(self):
        """Not either after it was started more often than the right one."""
        self.note()
        known = Progress(self.store)
        copy = self.path.with_name("copy")
        with self.store.read() as db, closing(sqlite3.connect(copy)) as other:
            db.backup(other)
        copy.chmod(0o600)
        self.note()
        newest = known.now()
        with closing(Store(copy, owner=self.owner, upgrades=self.UPGRADES)) as store:
            for _ in range(4):
                progress = Progress(store)
                with store.write() as db:
                    event = {"event": "x"}
                    content = {"at": NOW, "content": event}
                    self.put(db, new_record("system_event", **content))
            found = progress.now(newest["run"])
        self.assertGreater(found["epoch"], newest["revision"])
        self.assertLess(found["former"]["revision"], newest["revision"])

    def runs(self):
        with self.store.read() as db:
            rows = db.execute("SELECT run, silent FROM runs ORDER BY number")
            return [(run, bool(silent)) for run, silent in rows]

    def test_a_run_whose_name_nobody_has_heard(self):
        """Its records are not those of the run before. Only the first one has to stay."""
        first = Progress(self.store)
        run = first.now()["run"]
        self.note()
        first.leave()
        self.assertEqual(self.runs(), [(run, False)])
        for _ in range(3):
            silent = Progress(self.store)
            self.note()
            silent.leave()
        self.assertEqual([silent for _, silent in self.runs()], [False, True])
        # The program was killed.
        killed = Progress(self.store)
        for each in range(2):
            found = Progress(self.store).now(run)["former"]
            self.assertEqual(found, {"run": run, "revision": 2})
        known = [name for name, _ in self.runs()]
        self.assertEqual(len(known), 5)
        self.assertEqual(known[2], killed._run)

    def test_it_cannot_say_at_the_end_that_nobody_has_heard_it(self):
        """Somebody has exchanged the database, or it is closed."""
        for error in (StoreRefused, StoreClosed):
            silent = Progress(self.store)
            with unittest.mock.patch.object(self.store, "write", side_effect=error):
                silent.leave()
        self.assertEqual([silent for _, silent in self.runs()], [False, False])

    def test_it_remembers_many_runs(self):
        first = Progress(self.store).now()["run"]
        with unittest.mock.patch.object(progresses, "_MOST", 3):
            for known in (True, True, False):
                found = Progress(self.store).now(first)["former"]["revision"]
                self.assertEqual(found is not None, known)
        with self.store.read() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM runs").fetchone(), (3,))

    def test_another_run_begins_where_the_former_one_ended(self):
        before = Progress(self.store)
        self.note()
        after = Progress(self.store)
        self.note()
        former, now = before.now(), after.now()
        self.assertNotEqual(former["run"], now["run"])
        self.assertEqual((former["epoch"], now["epoch"]), (1, 2))
        self.assertEqual(now["revision"], 3)


class Measured(unittest.IsolatedAsyncioTestCase):
    """How long a stop takes until the enforcement point has confirmed it."""

    def setUp(self):
        self.steady, self.now = 100.0, 1_800_000_000_000
        self.sent, self.slow, self.answers, self.waits = [], 0.0, [], []
        self.stops = Stops(
            SimpleNamespace(ask=self.ask),
            None,
            put=None,
            now=lambda: self.now,
            progress=SimpleNamespace(now=self.state),
            longest=1000,
            every=10,
            steady=lambda: self.steady,
        )

    def state(self, former=None):
        return {"revision": 4, "former": former}

    async def ask(self, method, path, body, *, seconds, again):
        self.sent.append(body)
        self.waits.append(seconds)
        self.steady += self.slow
        answer = self.answers.pop(0) if self.answers else 204
        if answer is None:
            raise CallFailed("it is away")
        if type(answer) is dict:
            return Reply(200, {}, json.dumps(answer).encode())
        return Reply(answer, {}, b"")

    async def test_nobody_knows_it_before_the_first_one(self):
        self.assertIsNone(self.stops.last)

    async def test_a_real_one(self):
        self.slow = 0.0121
        found = await self.stops.tell("proof_revoked", AGENT)
        self.assertEqual(found, {"X-KTP-Stop": "complete"})
        # A part of a millisecond counts as a whole one.
        self.assertEqual(self.stops.last, {"took_ms": 13, "measured_at": self.now})
        stop = {"event": "proof_revoked", "agent_id": AGENT, "state": self.state()}
        self.assertEqual(self.sent, [stop])

    async def test_both_together_take_no_longer_than_one(self):
        """An operator waits for that."""
        asks = {"known_run": "run-0"}
        for self.slow, waits in ((0.5, [2, 1.5]), (2, [2]), (2.5, [2])):
            self.answers = [asks, 204]
            self.waits.clear()
            with self.subTest(self.slow):
                self.assertEqual(await self.stops.probe(), len(waits) == 2)
                self.assertEqual(self.waits, waits)

    async def test_the_other_side_knows_a_former_run(self):
        """It has confirmed the stop only if it has heard what became of that."""
        asks = {"known_run": "run-0"}
        for answers, confirmed, count in (
            ([asks, 204], True, 2),
            ([asks, asks], False, 2),
            ([asks, 503], False, 2),
            ([{"known_run": 5}], False, 1),
            ([{}], False, 1),
        ):
            self.answers, self.slow = list(answers), 0.1
            with self.subTest(answers):
                self.sent.clear()
                self.assertEqual(await self.stops.probe(), confirmed)
                states = [self.state(), self.state("run-0")][:count]
                self.assertEqual([each["state"] for each in self.sent], states)
                self.assertEqual(self.answers, [])
                # Both of them belong to the time that it took.
                self.assertEqual(self.stops.last["took_ms"], 200 if confirmed else None)

    async def test_one_that_nobody_confirms(self):
        for answer in (None, 503):
            self.answers = [204, answer]
            await self.stops.probe()
            self.assertEqual(self.stops.last["took_ms"], 0)
            with self.subTest(answer):
                self.assertFalse(await self.stops.probe())
                self.assertIsNone(self.stops.last["took_ms"])

    async def test_the_operator_hears_why_nobody_can_do_anything(self):
        self.assertEqual(self.stops.warnings(), [])
        for slow, answers, text in (
            (1, [], None),
            (1.5, [], "took 1500 ms, and the rules allow 1000"),
            (0, [CallFailed("no answer")], "has not confirmed the last stop"),
            (0, [], None),
        ):
            with self.subTest(text, slow=slow):
                self.slow, self.answers = slow, answers
                await self.stops.probe()
                found = self.stops.warnings()
                self.assertEqual(len(found), 0 if text is None else 1)
                self.assertIn(text or "", " ".join(found))

    async def test_a_probe_is_about_nobody(self):
        self.assertTrue(await self.stops.probe())
        (sent,) = self.sent
        self.assertEqual((sent["event"], sent["agent_id"]), ("probe", "nobody"))

    async def watched(self, count):
        """Return how long the program waits after each of the first ones."""
        pauses, real = [], asyncio.timeout

        def note(seconds):
            pauses.append(seconds)
            if len(pauses) == count:
                raise asyncio.CancelledError

        async def sleep(seconds):
            note(seconds)

        def timeout(seconds):
            if self.stops._trouble.is_set():
                return real(seconds)
            note(seconds)
            return real(0)

        with (
            unittest.mock.patch.object(asyncio, "sleep", sleep),
            unittest.mock.patch.object(asyncio, "timeout", timeout),
            self.assertRaises(asyncio.CancelledError),
        ):
            await self.stops.watch()
        return pauses

    async def test_it_ends_with_the_program(self):
        """Python 3.11 can forget that in ``wait_for``, and the program never ends."""
        for steps in range(8):
            self.answers = [None] * 9
            task = asyncio.create_task(self.stops.watch())
            for _ in range(steps):
                await asyncio.sleep(0)
            task.cancel()
            _, waits = await asyncio.wait({task}, timeout=5)
            while not task.done():
                task.cancel()
                await asyncio.sleep(0)
            with self.subTest(steps):
                self.assertFalse(waits)

    async def test_it_is_measured_again_and_again(self):
        self.answers = [204, None, None, 204]
        # After a trouble, soon.
        self.assertEqual(await self.watched(4), [10, 1, 1, 10])

    async def test_soon_also_after_one_that_was_slow(self):
        """It is confirmed, but the rules want it faster."""
        slow, ask = [0.5, 1.5, 1.001, 1, 0], self.ask

        async def slower(*arguments, **more):
            self.slow = slow.pop(0)
            return await ask(*arguments, **more)

        self.stops._pep.ask = slower
        self.assertEqual(await self.watched(5), [10, 1, 1, 10, 10])

    async def test_a_real_one_can_be_slow_as_well(self):
        """Nobody has to wait for the next usual one then."""
        self.stops._every = 30
        watching = asyncio.create_task(self.stops.watch())
        self.addCleanup(watching.cancel)
        while not self.sent:
            await asyncio.sleep(0)
        with unittest.mock.patch.object(stop_module, "_SOON", 0.01):
            self.slow = 1.5
            await self.stops.tell("proof_revoked", AGENT)
            self.slow = 0
            async with asyncio.timeout(5):
                while self.stops.last["took_ms"]:
                    await asyncio.sleep(0.01)
        self.assertEqual([each["event"] for each in self.sent][-1], "probe")

    async def test_an_older_one_that_ends_later(self):
        """Then the newer one says more about this moment."""
        gate, ask = asyncio.Event(), self.ask

        async def wait(method, path, body, **more):
            if body["event"] == "proof_revoked":
                await gate.wait()
                raise CallFailed("no answer")
            return await ask(method, path, body, **more)

        self.stops._pep.ask = wait
        older = asyncio.create_task(self.stops._send({"event": "proof_revoked"}))
        await asyncio.sleep(0)
        self.steady += 1
        await self.stops.probe()
        newest = self.stops.last
        self.assertEqual(newest["took_ms"], 0)
        # By now, the older one takes too long as well.
        self.steady += 1
        self.assertEqual(self.stops.last, newest)
        gate.set()
        self.assertIsNotNone(await older)
        self.assertEqual(self.stops.last, newest)
        self.assertFalse(self.stops._trouble.is_set())

    async def test_one_that_takes_too_long_already(self):
        """Nobody has to wait for its end to know that."""
        gate, ask = asyncio.Event(), self.ask

        async def wait(method, path, body, **more):
            await gate.wait()
            return await ask(method, path, body, **more)

        await self.stops.probe()
        before = self.stops.last
        self.stops._pep.ask = wait
        began, self.now = self.now + 5000, self.now + 5000
        sending = asyncio.create_task(self.stops.probe())
        await asyncio.sleep(0)
        self.steady += 1
        self.assertEqual(self.stops.last, before)
        self.steady += 0.25
        unknown = {"took_ms": None, "measured_at": began}
        self.assertEqual(self.stops.last, unknown)
        self.assertIn("has not confirmed the last stop", self.stops.warnings()[0])
        gate.set()
        self.assertTrue(await sending)
        self.assertEqual(self.stops.last, {"took_ms": 1250, "measured_at": began})
        # One that the program gives up is no longer on its way.
        gate.clear()
        sending = asyncio.create_task(self.stops.probe())
        await asyncio.sleep(0)
        sending.cancel()
        await asyncio.wait({sending})
        self.steady += 9
        self.assertEqual(self.stops.last["took_ms"], 1250)


class SigningCase(IssuingCase):
    def setUp(self):
        super().setUp()
        self.proof = self.issue()

    def signed(self, **changes):
        """Return the answer and its decision, whose signature counts."""
        found = self.ask(self.proof, **changes)
        decision = found["execution"]["decision"]
        if decision is not None:
            verifier = InstalledSoftwareDecisionSignatureVerifier(
                canonical_json(found["keys"][EXECUTION]), self.software.signature
            )
            checked = verifier.verify(
                canonical_json(decision), now=self.now // 1000, clock_healthy=True
            )
            self.assertTrue(checked.verified)
        return found, decision

    def unsigned(self, **changes):
        found, decision = self.signed(**changes)
        self.assertIsNone(decision)
        return found


class Signing(SigningCase):
    def test_what_the_decision_is_about(self):
        found, decision = self.signed()
        wish = self.wish()
        at = self.now // 1000
        operation = self.rules.operation(REPORT, agent=AGENT, request_id="request-1")
        asked = Asked.about(
            operation,
            session=wish["session_digest"],
            sizes=wish["sizes"],
            parameters_digest=wish["parameters_digest"],
        )
        known = Found(
            at=at,
            readings=found["evidence"]["readings"],
            stop=found["execution"]["stop"],
            attestation=found["readiness"]["attestation"],
            there=wish["there"],
            state=found["execution"]["state"],
            restrictions=found["execution"]["restrictions"],
            active=True,
        )
        self.assertEqual(decision["request_binding"], self.software.binding(asked))
        records = [record for record, _ in self.software.six(asked, known)]
        self.assertEqual(decision["evidence_digest"], digest(records))
        self.assertEqual(decision["proof_digest"], found_digest(self.proof))
        self.assertEqual(
            decision["prerequisite_digests"], [digest(found["readiness"]["decision"])]
        )
        self.assertEqual(
            decision["result"],
            self.software.judge(
                *(asked, known), trust=self.trust(), known=True, least="stable"
            ),
        )
        self.assertEqual(decision["issuer_id"], self.owner)
        self.assertEqual(
            (decision["evaluated_at"], decision["expires_at"]), (at, at + 2)
        )

    def trust(self):
        with self.store.read() as db:
            return self.proofs.find(db, self.proof["proof_id"]).e_trust

    def test_it_has_a_key_of_its_own(self):
        found = self.ask(self.proof)
        kinds = {
            name: {key["kid"] for key in found["keys"][name].values()}
            for name in found["keys"]
        }
        self.assertEqual(len(set.union(*kinds.values())), 3)

    def test_the_lower_trust_counts(self):
        """Of the proof, and of this moment."""
        before = self.signed()[1]["result"]["environmentalCapacity"]
        self.pass_time(1, anomaly=60)
        worse = self.signed()[1]["result"]["environmentalCapacity"]
        self.assertLess(worse, before)
        self.proof = self.issue()
        self.pass_time(1)
        # Now the moment is better than the proof.
        found, decision = self.signed()
        self.assertEqual(decision["result"]["environmentalCapacity"], worse)

    def test_the_operators_limits(self):
        self.proof = self.issue()
        sizes = {"effectBytes": 5000, "affectedObjects": 1, "fanoutTargets": 1}
        _, decision = self.signed(execution=self.wish(sizes=sizes))
        ceilings = decision["result"]["tightenedConstraints"]["ceilings"]
        self.assertEqual(ceilings[0], {"magnitude": "effectBytes", "max": 1000})

    def test_a_level_that_somebody_asks_for(self):
        now = self.now
        there = {"assisted": now, "regulated": now}
        for least in ("metacognitive", "assisted", "regulated"):
            _, decision = self.signed(execution=self.wish(least=least, there=there))
            # Nobody is declared for the last two in this zone.
            expected = least if least == "metacognitive" else "silent_veto"
            self.assertEqual(decision["result"]["supervision"], expected)

    def test_a_silent_sensor(self):
        """Library's estimate counts then, and somebody has to agree."""
        self.now += 4000
        self.report(drift=None)
        self.proof = self.issue()
        self.now += 2000
        _, decision = self.signed()
        result = decision["result"]
        self.assertIs(result["capacityKnown"], False)
        self.assertLess(result["environmentalCapacity"], self.trust())
        self.assertEqual(result["supervision"], "silent_veto")


class Refusing(SigningCase):
    """Nothing is signed that no enforcement point could use."""

    def test_nobody_knows_how_long_a_stop_takes(self):
        at = self.now
        for stop in (
            None,
            {"took_ms": None, "measured_at": at},
            {"took_ms": 1001, "measured_at": at},
            {"took_ms": 1, "measured_at": at - 29_000},
        ):
            self.stop = stop
            with self.subTest(stop):
                found = self.unsigned()
                self.assertEqual(found["execution"]["stop"], stop)
                self.assertIsNotNone(found["readiness"])

    def test_without_a_test_or_a_proof(self):
        self.suspend_test()
        self.assertIsNone(self.unsigned()["readiness"])

    def test_a_proof_that_was_revoked(self):
        self.proofs.revoke(self.proof["proof_id"], by=OPERATOR)
        self.unsigned()

    def test_a_framework_says_no(self):
        self.answer("veto")
        self.unsigned()

    def test_without_a_key(self):
        kid = self.keys.current(EXECUTION).kid
        # Usually there is a new one at once.
        with unittest.mock.patch.object(self.keys, "make_missing"):
            self.keys.revoke(kid, "key_compromise", by=OPERATOR)
        found = self.unsigned()
        self.assertIsNotNone(found["readiness"])

    def test_a_question_that_makes_no_sense(self):
        wish, sizes = self.wish(), {"effectBytes": 1, "affectedObjects": 1}
        for changes in (
            {"parameters_digest": "sha256:1"},
            {"session_digest": None},
            {"least": "silent_veto"},
            {"least": "any"},
            {"sizes": sizes},
            {"sizes": {**sizes, "fanoutTargets": -1}},
            {"sizes": {**sizes, "fanoutTargets": 1.0}},
            {"sizes": {**sizes, "fanoutTargets": 2**53}},
            {"there": {"assisted": None}},
            {"there": {"assisted": None, "regulated": "now"}},
            {"more": 1},
        ):
            with self.subTest(changes), self.assertRaises(Refusal) as caught:
                self.ask(self.proof, execution={**wish, **changes})
            self.assertEqual(caught.exception.status, 400)
        with self.assertRaises(Refusal):
            self.ask(self.proof, execution=None)


class Numbers(SigningCase):
    def test_the_state_is_from_before_the_measurement(self):
        """What happens meanwhile can only be missing in it, never the reverse."""
        measure, seen = self.measuring.measure, []

        def late(*arguments, **more):
            seen.append(self.progress.now())
            self.knowledge.agents.change(AGENT, {"assurance_level": 2}, by=OPERATOR)
            return measure(*arguments, **more)

        self.measuring.measure = late
        found = self.ask(self.proof)
        self.assertEqual(found["execution"]["state"], seen[0])
        self.assertLess(seen[0]["revision"], self.progress.now()["revision"])

    def test_other_shares_need_no_other_proof(self):
        """They are rules like any other, so the program starts again with them."""
        before = self.signed()[1]["result"]["environmentalCapacity"]
        self.open(changed("execution/shares/irreversibility", 1))
        self.answer()
        self.assess()
        self.report_again()
        self.proof = self.issue()
        after = self.signed()[1]["result"]["environmentalCapacity"]
        self.assertAlmostEqual(after / 0.9, before / 0.99, 1)

    def report_again(self):
        self.pass_time(1)
        self.stop = {"took_ms": 0, "measured_at": self.now}


def found_digest(proof):
    return "sha256:" + hashlib.sha256(proof["jws"].encode()).hexdigest()


if __name__ == "__main__":
    unittest.main()
