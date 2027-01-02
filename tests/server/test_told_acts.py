"""How the enforcement point tells the Oracle what the agents have done."""

import asyncio
import unittest
from unittest.mock import patch

import rfc8785

from kinetic_trust_service.server.common.client import CallFailed, Reply
from kinetic_trust_service.server.common.web import Limits
from kinetic_trust_service.server.enforcement import acts

from .test_observing import ObservingCase
from .test_rules import changed
from .zone import AGENT, REPORT

OTHER_HASH = "sha256:" + "d" * 64
# R is then 0.3134.
STRESS = {"actions": 100}


class TellingCase(ObservingCase):
    def setUp(self):
        super().setUp()
        self.told = []
        self.answer_with = 204

    async def ask(self, method, path, value, *, again):
        self.assertEqual((method, path, again), ("POST", "/v1/acts", True))
        self.told.append(value["acts"])
        if self.answer_with is None:
            raise CallFailed("no answer")
        return Reply(self.answer_with, {}, b"")

    def tell(self):
        """Return what the Oracle hears in one turn, and whether there is more."""
        self.told = []
        more = asyncio.run(self.to_tell.tell_once(self.ask))
        return self.told, more

    def hear(self, record, record_hash):
        """The Flight Recorder has confirmed the record of an observation."""
        with self.pep_store.write() as db:
            self.to_tell.confirmed(db, record["record_id"], record_hash)

    def do(self, name):
        """Do something, until both of its records are in the chain."""
        decision = self.act(name)
        (seen,) = self.confirm(decision)
        self.hear(seen, OTHER_HASH)
        return decision


class Telling(TellingCase):
    def test_an_act_that_somebody_saw(self):
        decision = self.act()
        self.assertEqual(self.tell(), ([], False))
        (seen,) = self.confirm(decision)
        self.assertEqual(self.tell(), ([], False))
        self.hear(seen, OTHER_HASH)
        act = {
            "decision_id": decision["record_id"],
            "agent_id": AGENT,
            "request_id": "request-1",
            "decided_at": decision["timestamp"],
            "facts_taken_at": decision["content"]["facts_taken_at"],
            "record_hash": OTHER_HASH,
        }
        self.assertEqual(self.tell(), ([[act]], False))
        self.assertEqual(self.tell(), ([], False))

    def test_a_refusal_is_no_act(self):
        self.assertEqual(self.confirm(self.refuse()), [])
        self.assertEqual(self.select("SELECT count(*) FROM untold_acts"), [(0,)])

    def test_what_is_not_there_any_more_does_not_count(self):
        """That is a case for the operator, and nothing that earns trust."""
        for statement in ("DELETE FROM reports", "UPDATE reports SET operation = 'x'"):
            with self.subTest(statement):
                self.doCleanups()
                self.setUp()
                decision = self.act()
                self.change_data(statement)
                (seen,) = self.confirm(decision)
                self.hear(seen, OTHER_HASH)
                self.assertEqual(self.tell(), ([], False))
                self.assertEqual(
                    self.select("SELECT count(*) FROM untold_acts"), [(0,)]
                )

    def test_an_act_is_told_until_the_oracle_has_it(self):
        self.do("request-1")
        for answer in (None, 503, 400, 200):
            with self.subTest(answer=answer):
                self.answer_with = answer
                with self.assertLogs("kinetic_trust_service.server", "WARNING"):
                    told, more = self.tell()
                self.assertEqual((len(told), more), (1, False))
        self.start()
        self.answer_with = 204
        self.assertEqual(len(self.tell()[0]), 1)
        self.assertEqual(self.tell(), ([], False))

    def test_the_program_ends_between_the_receipts(self):
        (seen,) = self.confirm(self.act())
        self.start()
        self.hear(seen, OTHER_HASH)
        self.assertEqual(len(self.tell()[0]), 1)

    def test_many_are_told_in_their_order(self):
        names = [self.do(f"request-{number}")["record_id"] for number in range(5)]
        with patch.object(acts, "_AT_ONCE", 2):
            turns = [self.tell() for _ in range(3)]
        found = [act["decision_id"] for (told,), _ in turns for act in told]
        self.assertEqual(found, names)
        self.assertEqual([more for _, more in turns], [True, True, False])

    def test_no_message_is_too_long_for_the_oracle(self):
        """Otherwise one agent with long names would keep all others from counting."""
        with self.pep_store.write() as db:
            for number in range(250):
                name = f"{number:03}"
                db.execute(
                    """INSERT INTO untold_acts (decision_id, agent_id, request_id,
                           decided_at, facts_taken_at, observation, record_hash)
                       VALUES (?, ?, ?, 0, 0, ?, ?)""",
                    (name, "a" * 1600, name + "\u00e9" * 252, name, OTHER_HASH),
                )
        told, more = [], True
        while more:
            (message,), more = self.tell()
            told += message
            self.assertLess(len(rfc8785.dumps({"acts": message})), Limits().body)
        self.assertEqual(
            [act["decision_id"] for act in told],
            [f"{number:03}" for number in range(250)],
        )

    def test_one_that_is_too_long_goes_alone(self):
        names = [self.do(f"request-{number}")["record_id"] for number in range(3)]
        with patch.object(acts, "_BYTES_AT_ONCE", 1):
            turns = [self.tell() for _ in range(3)]
        self.assertEqual([told[0]["decision_id"] for (told,), _ in turns], names)
        self.assertEqual([len(told) for (told,), _ in turns], [1, 1, 1])

    def test_the_operator_hears_of_it_if_nothing_counts(self):
        self.assertEqual(self.to_tell.warnings(), [])
        for number in range(3):
            self.do(f"request-{number}")
        self.assertEqual(self.to_tell.warnings(), [])
        self.answer_with = 413
        with self.assertLogs("kinetic_trust_service.server", "WARNING"):
            self.tell()
        (warning,) = self.to_tell.warnings()
        self.assertRegex(warning, "not counted 3 acts.* answers 413")
        self.answer_with = 204
        self.tell()
        self.assertEqual(self.to_tell.warnings(), [])

    def test_nothing_waits_any_more(self):
        self.do("request-1")
        self.answer_with = None
        with self.assertLogs("kinetic_trust_service.server", "WARNING"):
            self.tell()
        self.assertRegex(self.to_tell.warnings()[0], "1 acts.*no answer")
        with self.pep_store.write() as db:
            db.execute("DELETE FROM untold_acts")
        self.tell()
        self.assertEqual(self.to_tell.warnings(), [])

    def test_the_tables_are_not_as_they_were(self):
        """Then nobody can say that it was done, and nothing waits for that."""
        decision = self.act()
        self.change_data("ALTER TABLE decisions RENAME TO others")
        self.assertEqual(self.confirm(decision), [])
        self.assertEqual(self.select("SELECT count(*) FROM untold_acts"), [(0,)])

    def test_after_a_full_message_the_next_one_follows_at_once(self):
        for number in range(3):
            self.do(f"request-{number}")

        async def pause(seconds):
            self.assertEqual(seconds, 5)
            raise asyncio.CancelledError

        with patch.object(acts, "_AT_ONCE", 2), patch("asyncio.sleep", pause):
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(self.to_tell.tell(self.ask))
        self.assertEqual([len(told) for told in self.told], [2, 1])

    def test_the_oracle_takes_it(self):
        # So much stress leaves less trust. A larger action would need supervision.
        self.open(changed(f"actions/{REPORT}/demand", 18))
        self.answer()
        self.assess()
        self.pass_time(1, **STRESS)
        self.proof = self.issue()
        self.start()
        self.do("request-1")
        ((act,),), _ = self.tell()
        self.knowledge.acts.enter({"acts": [act]}, keys=self.keys)
        (record,) = [r for r in self.records() if r["record_type"] == "attestation"]
        attested = record["content"]["attestation"]
        self.assertEqual(attested["friction"], 0.3134)
        self.assertEqual(attested["transaction_ref"], OTHER_HASH)
        history = self.knowledge.evidence(AGENT, REPORT).agent
        self.assertEqual(history["trajectory_length"], 20001)


if __name__ == "__main__":
    unittest.main()
