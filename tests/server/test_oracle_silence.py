"""What the Flight Recorder and the operator hear of silent sensors."""

import unittest
from unittest.mock import patch

from kinetic_trust_service.server.common.records import write_time

from .oracle import CALM, SENSOR, KnowledgeCase, Voices
from .zone import with_backup

ANOMALY = "world.security.anomaly_score"
SECOND = "sensor:zone:test:second"


class Silence(Voices, KnowledgeCase):
    def setUp(self):
        super().setUp()
        self.start()

    def start(self, *changes):
        """The time of the feeds begins with the first look."""
        self.open(*(changes or (with_backup(ANOMALY),)))
        self.knowledge.silence.look()

    def second(self, value=5):
        body = {"timestamp": write_time(self.now), "value": value}
        self.knowledge.readings.add("second", body, by=SECOND)

    def look(self):
        """Return what the Flight Recorder hears of now."""
        before = len(self.records())
        self.knowledge.silence.look()
        return [record["content"] for record in self.records()[before:]]

    def all_report(self, **changes):
        self.report(**changes)
        self.second()

    def test_a_sensor_falls_silent_and_comes_back(self):
        self.all_report()
        # It looks often, and stores nothing as long as nothing has changed.
        with patch.object(self.store, "write", self.fail):
            self.assertEqual(self.look(), [])
        last = self.now
        self.now += 5001
        self.all_report(anomaly=None)
        about = {"feed": "anomaly", "signal": ANOMALY, "sensor": SENSOR}
        self.assertEqual(
            self.look(),
            [
                {
                    "event": "feed_silent",
                    **about,
                    "last_reading": write_time(last),
                    "counts_now": "second",
                }
            ],
        )
        # It is said once.
        self.now += 5000
        self.all_report(anomaly=None)
        self.assertEqual(self.look(), [])
        self.report(**{**dict.fromkeys(CALM), "anomaly": CALM["anomaly"]})
        self.assertEqual(
            self.look(), [{"event": "feed_reports", **about, "counts_now": "anomaly"}]
        )
        self.assertEqual(self.look(), [])

    def test_nobody_stands_in(self):
        self.all_report()
        self.now += 5001
        self.report(anomaly=None)
        found = {each["feed"]: each["counts_now"] for each in self.look()}
        self.assertEqual(found, {"anomaly": None, "second": None})

    def test_a_backup_that_nobody_needs_yet(self):
        """Its silence matters as well, because the next one takes everything."""
        self.all_report()
        self.now += 5001
        self.report()
        (found,) = self.look()
        self.assertEqual((found["feed"], found["counts_now"]), ("second", "anomaly"))

    def test_after_a_start_every_feed_has_its_time(self):
        self.assertEqual(self.look(), [])
        self.now += 5000
        self.assertEqual(self.look(), [])
        self.now += 1
        found = self.look()
        self.assertEqual(len(found), 6)
        self.assertEqual({each["last_reading"] for each in found}, {None})

    def test_a_start_does_not_say_it_again(self):
        self.now += 5001
        self.assertEqual(len(self.look()), 6)
        self.start()
        self.now += 5001
        self.assertEqual(self.look(), [])
        # One that reported again before the first look was silent until then.
        self.open(with_backup(ANOMALY))
        self.second()
        (found,) = self.look()
        self.assertEqual(
            (found["event"], found["feed"], found["counts_now"]),
            ("feed_reports", "second", "second"),
        )

    def test_silent_before_and_after_a_start(self):
        """It has not come back, only because it has some time again."""
        self.now += 5001
        self.look()
        self.open(with_backup(ANOMALY))
        self.assertEqual(self.look(), [])

    def test_a_feed_that_is_not_declared_any_more(self):
        self.now += 5001
        self.look()
        self.open()
        self.report()
        self.assertEqual(len(self.look()), 5)
        with self.store.read() as db:
            self.assertEqual(db.execute("SELECT feed FROM silent_feeds").fetchall(), [])

    def test_nobody_knows_that_without_a_clock(self):
        """The Oracle takes no reading then. So each feed has its time after that."""
        self.all_report()
        self.now += 5001
        self.clock.distrust()
        self.assertEqual(self.look(), [])
        self.clock.trust()
        self.assertEqual(self.look(), [])
        self.now += 5001
        self.assertEqual(len(self.look()), 6)

    def test_a_start_with_a_wrong_clock(self):
        """What it said before somebody trusts it means nothing."""
        self.now += 86_400_000
        self.clock.distrust()
        self.start()
        self.now -= 86_400_000
        self.clock.trust()
        self.assertEqual(self.look(), [])
        self.now += 5001
        self.assertEqual(len(self.look()), 6)

    def test_the_oracle_looks_by_itself(self):
        self.now += 5001
        self.assertIn(self.knowledge.silence.look, self.knowledge.jobs)

    def test_the_record_and_the_memory_are_one(self):
        self.now += 5001
        broken = self.fail_to_record()
        broken.silence._began = 0
        with self.assertRaises(OSError):
            broken.silence.look()
        self.assertEqual(len(self.look()), 6)

    def test_the_operator_is_warned(self):
        def warned():
            found = self.knowledge.warnings()
            return [text for text in found if "silent" in text or "reading" in text]

        self.all_report()
        self.assertEqual(warned(), [])
        self.now += 5001
        self.all_report(anomaly=None)
        self.assertEqual(
            warned(),
            [f"the feed anomaly of {SENSOR} is silent, and second stands in for it"],
        )
        self.now += 5001
        self.report(anomaly=None, drift=None)
        self.assertEqual(warned(), ["no current reading: anomaly, drift, second"])
        self.now += 1
        self.report()
        self.assertEqual(
            warned(),
            [f"the feed second of {SECOND} is silent, and it is a backup for anomaly"],
        )


if __name__ == "__main__":
    unittest.main()
