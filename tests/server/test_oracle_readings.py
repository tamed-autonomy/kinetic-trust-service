"""The newest reading of each sensor feed."""

import copy
import unittest

from kinetic_trust_service.server.common.records import write_time

from .oracle import SENSOR, KnowledgeCase
from .zone import with_backup, zone_rules

ANOMALY = "world.security.anomaly_score"


class Reading(KnowledgeCase):
    def setUp(self):
        super().setUp()
        self.readings = self.knowledge.readings

    def report(self, value=10, *, feed="anomaly", late=0, by=SENSOR, **more):
        body = {"timestamp": write_time(self.now - late), "value": value, **more}
        return self.readings.add(feed, body, by=by)

    def test_the_newest_reading_is_kept(self):
        self.report(late=100)
        name = self.report(20)
        self.assertRegex(name, r"\Areading-[0-9a-f-]{36}\Z")
        self.assertEqual(
            self.readings.newest(),
            {
                "anomaly": {
                    ANOMALY: {
                        "raw": 20,
                        "observed_at_ms": self.now,
                        "observation_id": name,
                    }
                }
            },
        )

    def test_an_answer_in_words_becomes_its_declared_stress(self):
        self.report("reachable", feed="controller")
        ((reading,),) = [r.values() for r in self.readings.newest().values()]
        self.assertEqual(reading["normalized"], 0)

    def test_what_was_read_stays_as_it_was(self):
        """A calculation that has begun must not see a later reading."""
        self.report(late=100)
        before = self.readings.newest()
        kept = copy.deepcopy(before)
        self.report(20)
        self.assertEqual(before, kept)

    def test_an_older_or_repeated_reading_is_refused(self):
        self.report()
        for late in (0, 1, 1000):
            with self.subTest(late=late):
                self.refused(409, "newer reading", self.report, 0, late=late)
        self.assertEqual(self.readings.newest()["anomaly"][ANOMALY]["raw"], 10)

    def test_a_reading_from_the_future_is_refused(self):
        self.refused(400, "future", self.report, late=-1)
        self.assertEqual(self.readings.newest(), {})

    def test_only_the_declared_sensor_reports_a_feed(self):
        """The answer does not say whether there is such a feed."""
        other = "sensor:zone:test:other"
        for feed, by in (("anomaly", other), ("nothing", SENSOR), (ANOMALY, SENSOR)):
            with self.subTest(feed=feed, by=by):
                self.refused(404, "no such feed", self.report, feed=feed, by=by)

    def test_a_sensor_stands_only_for_its_own_feed(self):
        rules = zone_rules()
        rules["sensors"][ANOMALY]["feeds"][0]["sensor"] = "other"
        self.open(rules)
        self.readings = self.knowledge.readings
        self.refused(404, "no such feed", self.report)
        self.report(by="sensor:zone:test:other")

    def test_the_form_is_checked(self):
        for value, more, text in (
            ("10", {}, "number"),
            (True, {}, "number"),
            (None, {}, "number"),
            (2**53, {}, "number"),
            (10, {"timestamp": "now"}, "time"),
            (10, {"timestamp": 5}, "time"),
            (10, {"metadata": "x"}, "metadata"),
            (10, {"more": 1}, "more is unknown"),
        ):
            with self.subTest(value=value, more=more):
                self.refused(400, text, self.report, value, **more)
        self.refused(400, "one of", self.report, "x", feed="controller")
        self.refused(400, "missing", self.readings.add, "anomaly", {}, by=SENSOR)
        self.report(metadata={"sample_count": 100}, confidence=1)

    def test_a_reading_that_its_own_sensor_doubts_is_refused(self):
        """KTP gives the confidence no meaning, so less than all of it is unknown."""
        for confidence in (0.95, 0, "1", True, 2):
            with self.subTest(confidence=confidence):
                self.refused(400, "confidence", self.report, confidence=confidence)

    def test_a_batch_keeps_the_newest(self):
        def batch(*readings):
            body = {
                "readings": [
                    {"timestamp": write_time(self.now - late), "value": value}
                    for late, value in readings
                ]
            }
            return self.readings.add_all("anomaly", body, by=SENSOR)

        self.assertEqual(batch((3, 1), (1, 2), (2, 3), (-1, 4), (0, "x")), (2, 3))
        self.assertEqual(self.readings.newest()["anomaly"][ANOMALY]["raw"], 2)
        self.assertEqual(batch(), (0, 0))

    def test_a_batch_has_a_form_and_a_length(self):
        add = self.readings.add_all
        for body, text in (
            ({}, "readings is missing"),
            ({"readings": {}}, "list"),
            ({"readings": [5]}, "object"),
            ({"readings": [{}] * 1001}, "at most 1000"),
        ):
            with self.subTest(text=text):
                self.refused(400, text, add, "anomaly", body, by=SENSOR)
        self.refused(404, "no such feed", add, "x", {"readings": []}, by=SENSOR)

    def test_a_feed_is_silent_after_five_reports_that_did_not_come(self):
        def silent():
            return [feed["feed"] for feed in self.readings.listed() if feed["silent"]]

        others = ["actions", "controller", "drift", "stability", "store"]
        self.assertIn("anomaly", silent())
        self.report()
        self.now += 5000
        self.assertEqual(silent(), others)
        self.now += 1
        self.assertEqual(silent(), ["actions", "anomaly", *others[1:]])

    def test_which_feed_the_rules_prefer(self):
        self.open(with_backup("world.security.anomaly_score"))
        is_before = self.knowledge.readings.is_before
        self.assertTrue(is_before("anomaly", "second"))
        self.assertFalse(is_before("second", "anomaly"))
        self.assertFalse(is_before("second", "second"))

    def test_no_reading_survives_a_restart(self):
        """It says what was true a moment ago, and a restart takes longer."""
        self.report()
        self.open()
        self.assertEqual(self.knowledge.readings.newest(), {})


if __name__ == "__main__":
    unittest.main()
