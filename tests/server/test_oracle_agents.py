"""The agents that the Oracle knows."""

import unittest

from kinetic_trust_service.server.common.records import write_time
from kinetic_trust_service.server.common.restored import add_copy

from .issuing import IssuingCase
from .oracle import NOW, OPERATOR, OTHER, KnowledgeCase, crisis, digest, registration
from .test_rules import changed
from .zone import AGENT


class Registering(KnowledgeCase):
    def test_a_registered_agent_is_known_after_a_restart(self):
        self.register()
        self.open()
        found = self.knowledge.agents.shown(AGENT)
        self.assertEqual(found.pop("registered_at"), write_time(NOW * 1000))
        self.assertEqual(found, registration())
        (record,) = self.records()
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(
            record["content"],
            {
                "event": "agent_registered",
                "by": OPERATOR,
                "registration": registration(),
            },
        )

    def test_nobody_is_known_without_a_registration(self):
        self.assertIsNone(self.knowledge.agents.shown(AGENT))
        self.assertEqual(self.knowledge.agents.listed(), [])

    def test_the_same_agent_is_not_registered_twice(self):
        """Otherwise a second registration would replace a history."""
        self.register()
        self.refused(409, "registered already", self.register, transaction_count=1)

    def test_all_agents_are_listed_by_their_names(self):
        self.register(agent_id=OTHER, lineage_id="lineage-2")
        self.register()
        names = [agent["agent_id"] for agent in self.knowledge.agents.listed()]
        self.assertEqual(names, [AGENT, OTHER])

    def test_every_part_is_checked(self):
        metadata, software = registration()["metadata"], registration()["software"]
        cases = (
            ("agent_id", "agent:nobody", "agent_id"),
            ("agent_id", 7, "agent_id"),
            ("agent_id", "agent:guarantor:6gen:optimized:a1b2c3d4", "lineage"),
            ("agent_id", "agent:guarantor:7gen:a%20b:a1b2c3d4", "agent_id"),
            ("lineage", {"type": "independent", "generation": 7}, "lineage"),
            ("lineage", {"type": "guarantor", "generation": 8}, "lineage"),
            ("lineage", {"type": "guarantor", "generation": True}, "lineage"),
            ("lineage", {"type": "guarantor"}, "lineage: generation is missing"),
            ("lineage_id", "", "lineage_id"),
            ("lineage_id", "two words", "lineage_id"),
            ("metadata", {**metadata, "owner": ""}, "metadata.owner"),
            ("metadata", {**metadata, "more": "x"}, "metadata: more is unknown"),
            ("metadata", {**metadata, "owner": AGENT}, "owner: is a person"),
            ("metadata", {"name": "x", "purpose": "x"}, "owner is missing"),
            ("assurance_level", 0, "assurance_level"),
            ("assurance_level", 4, "assurance_level"),
            ("assurance_level", True, "assurance_level"),
            ("software", {}, "configuration_digest is missing"),
            ("software", {**software, "model_digest": "x"}, "software.model_digest"),
            ("transaction_count", -1, "transaction_count"),
            ("transaction_count", 1.5, "transaction_count"),
            ("resilience_history", {}, "resilience_history"),
            ("resilience_history", [{}], "resilience_history"),
            ("resilience_history", [crisis(1), crisis(1)], "resilience_history"),
            ("resilience_history", [crisis(1, friction=0.1)], "resilience_history"),
            ("resilience_history", [crisis(1, action_risk=2)], "resilience_history"),
            ("resilience_history", [crisis(n) for n in range(501)], "at most 500"),
            ("public_key", "AAAA", "public_key is unknown"),
        )
        for name, value, text in cases:
            with self.subTest(name=name, value=str(value)[:40]):
                self.refused(400, text, self.register, **{name: value})
        self.assertEqual(self.knowledge.agents.listed(), [])
        self.register(resilience_history=[crisis(n) for n in range(500)])

    def test_an_agent_with_a_sponsor_is_refused(self):
        """Its sponsor would answer for it with a bond, and nobody keeps one here."""
        self.refused(
            400,
            "bond",
            self.register,
            agent_id="agent:sponsored:tool:test:a1b2c3d4",
            lineage={"type": "sponsored", "generation": 1},
        )

    def test_an_agent_that_the_zone_does_not_entitle_is_refused(self):
        """It could be tested, but it would never get a proof."""
        self.refused(
            400,
            "only agents of: guarantor",
            self.register,
            agent_id="agent:independent:4gen:optimized:a1b2c3d4",
            lineage={"type": "independent", "generation": 4},
        )

    def test_the_list_leaves_out_what_an_agent_has_done(self):
        """With 500 acts of each agent, nobody could read the answer."""
        self.register()
        (found,) = self.knowledge.agents.listed()
        self.assertNotIn("resilience_history", found)
        self.assertEqual(found["metadata"]["owner"], "team-reports")
        self.assertIn("resilience_history", self.knowledge.agents.shown(AGENT))

    def test_an_agent_can_be_new(self):
        self.register(transaction_count=0, resilience_history=[])
        self.assertEqual(self.knowledge.standing(AGENT), 0)

    def test_library_computes_the_standing(self):
        """Without an external root, 70 is the most that KTP-CORE allows."""
        self.register()
        first = self.knowledge.standing(AGENT)
        self.assertGreater(first, 0)
        history = [crisis(number) for number in range(60)]
        self.knowledge.agents.change(
            AGENT, {"resilience_history": history}, by=OPERATOR
        )
        self.assertGreater(self.knowledge.standing(AGENT), first)
        self.open(changed("mass_ceiling", 5))
        self.assertEqual(self.knowledge.standing(AGENT), 5)

    def test_a_registration_counts_only_with_its_record(self):
        with self.assertRaises(OSError):
            self.fail_to_record().agents.register(registration(), by=OPERATOR)
        self.assertEqual(self.knowledge.agents.listed(), [])


class Sleeping(IssuingCase):
    def test_a_restored_oracle_does_not_know_whether_a_new_agent_slept(self):
        """The former one did, also after the agent was removed for a while."""
        with self.store.write() as db:
            db.execute("DELETE FROM agents")
            db.execute("DELETE FROM agent_dormancy")
        self.register()
        self.assertIsNone(self.measuring.state(AGENT))
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        with self.store.write() as db:
            add_copy(
                db,
                **dict.fromkeys(("receipts", "waiting", "missing"), []),
                **dict.fromkeys(("copied_at", "newest", "replay_domain"), 0),
                **{"was": "oracle:zone:test:oracle-0", "digest": "sha256:a"},
                **{"lost": None, "at_most": False, "forgotten": False},
            )
        self.register()
        self.assertTrue(self.measuring.state(AGENT).hibernating)
        # What this one knows itself counts.
        with self.store.write() as db:
            db.execute("UPDATE agent_dormancy SET hibernating = 0")
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.register()
        self.assertFalse(self.measuring.state(AGENT).hibernating)


class Changing(KnowledgeCase):
    def setUp(self):
        super().setUp()
        self.register()

    def change(self, **members):
        return self.knowledge.agents.change(AGENT, members, by=OPERATOR)

    def test_a_change_replaces_only_what_it_names(self):
        software = {**registration()["software"], "model_digest": digest(9)}
        self.change(software=software, transaction_count=20001)
        found = self.knowledge.agents.shown(AGENT)
        del found["registered_at"]
        self.assertEqual(
            found, registration(software=software, transaction_count=20001)
        )
        self.assertEqual(
            self.records()[-1]["content"],
            {
                "event": "agent_changed",
                "by": OPERATOR,
                "changes": {"software": software, "transaction_count": 20001},
            },
        )

    def test_metadata_can_be_changed_in_parts(self):
        """KTP-TRANSPORT shows a change of the purpose alone."""
        self.change(metadata={"purpose": "Reads reports"})
        self.assertEqual(
            self.knowledge.agents.shown(AGENT)["metadata"],
            {**registration()["metadata"], "purpose": "Reads reports"},
        )

    def test_what_an_agent_is_cannot_be_changed(self):
        """Another lineage would leave the breaches of this one behind."""
        for name in ("agent_id", "lineage", "lineage_id"):
            with self.subTest(name=name):
                value = {name: registration()[name]}
                self.refused(400, f"{name} is unknown", self.change, **value)

    def test_a_change_is_checked_like_a_registration(self):
        for members, text in (
            ({"assurance_level": 4}, "assurance_level"),
            ({"metadata": {"purpose": ""}}, "metadata.purpose"),
            ({"metadata": "x"}, "metadata"),
            ({"software": {"model_digest": digest(1)}}, "software"),
            ({"resilience_history": [{}]}, "resilience_history"),
            ({}, "nothing"),
        ):
            with self.subTest(members=members):
                self.refused(400, text, self.change, **members)

    def test_only_a_known_agent_can_be_changed(self):
        self.refused(
            404,
            "no such agent",
            self.knowledge.agents.change,
            OTHER,
            {"transaction_count": 1},
            by=OPERATOR,
        )

    def test_since_when_it_is_not_what_it_was(self):
        """What it was up to a moment does not matter for that moment itself."""

        def owner(agent):
            return agent["metadata"]["owner"]

        def ended(moment, what):
            with self.store.read() as db:
                return self.knowledge.agents.ended(db, AGENT, moment, owner, what)

        changed = self.now
        for name in ("team-others", "team-reports"):
            self.now = changed = changed + 1000
            change = {"metadata": {"owner": name}}
            self.knowledge.agents.change(AGENT, change, by=OPERATOR)
        self.assertIsNone(ended(changed, "team-reports"))
        self.assertEqual(ended(changed - 1, "team-others"), changed)
        self.assertEqual(ended(changed - 1000, "team-others"), changed)
        self.assertEqual(ended(changed - 1001, "team-reports"), changed - 1000)

    def test_a_change_counts_only_with_its_record(self):
        with self.assertRaises(OSError):
            self.fail_to_record().agents.change(
                AGENT, {"transaction_count": 1}, by=OPERATOR
            )
        found = self.knowledge.agents.shown(AGENT)
        self.assertEqual(found["transaction_count"], 20000)


class Removing(KnowledgeCase):
    def test_a_removed_agent_is_unknown(self):
        self.register()
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.assertIsNone(self.knowledge.agents.shown(AGENT))
        self.assertIsNone(self.knowledge.standing(AGENT))
        record = self.records()[-1]
        self.assertEqual(record["agent_id"], AGENT)
        self.assertEqual(record["content"], {"event": "agent_removed", "by": OPERATOR})
        self.refused(
            404, "no such agent", self.knowledge.agents.remove, AGENT, by=OPERATOR
        )

    def test_it_comes_back_after_the_clock_went_back_a_little(self):
        """A new registration never begins before the last one has ended."""
        self.register()
        self.now += 1000
        self.knowledge.agents.remove(AGENT, by=OPERATOR)
        self.now -= 700
        self.register()
        with self.store.read() as db:
            (until,) = db.execute("SELECT max(until) FROM former_agents").fetchone()
            (begins,) = db.execute(
                "SELECT registered_at FROM agents WHERE agent_id = ?", (AGENT,)
            ).fetchone()
        self.assertGreater(begins, until)

    def test_a_removal_counts_only_with_its_record(self):
        self.register()
        with self.assertRaises(OSError):
            self.fail_to_record().agents.remove(AGENT, by=OPERATOR)
        self.assertIsNotNone(self.knowledge.agents.shown(AGENT))


if __name__ == "__main__":
    unittest.main()
