"""Local clocks never let time run backwards unnoticed."""

from unittest import TestCase, main
from unittest.mock import patch

from kinetic_trust_service.v3.clock import (
    ClockReading,
    ForwardClock,
    SimulatedClock,
    SystemClock,
)


class ClockTests(TestCase):
    def test_simulated_clock_moves_by_hand(self):
        clock = SimulatedClock(1000)
        clock.advance(7)
        clock.healthy = False
        self.assertEqual(clock.read(), ClockReading(1007, False))

    def test_system_clock_reads_whole_seconds(self):
        with patch("time.time", lambda: 1000.9), patch("time.monotonic", lambda: 5.0):
            self.assertEqual(SystemClock().read(), ClockReading(1000, True))

    def test_system_clock_is_unhealthy_while_it_lags_after_being_set_back(self):
        wall, steady = [1000.0], [0.0]
        with (
            patch("time.time", lambda: wall[0]),
            patch("time.monotonic", lambda: steady[0]),
        ):
            clock = SystemClock()
            # Twelve seconds pass, but the clock was set back by ten.
            wall[0], steady[0] = 1002.0, 12.0
            self.assertEqual(clock.read(), ClockReading(1002, False))
            self.assertFalse(clock.read().healthy)
            wall[0] = 1012.0
            self.assertTrue(clock.read().healthy)

    def test_small_set_backs_add_up(self):
        """Each one is within the allowance for drift. Together they are not."""
        wall, steady = [1000.0], [0.0]
        with (
            patch("time.time", lambda: wall[0]),
            patch("time.monotonic", lambda: steady[0]),
        ):
            clock = SystemClock()
            seen = []
            for _ in range(4):
                # Half a second passes, and each time the clock is set back by it.
                steady[0] += 0.5
                seen.append(clock.read().healthy)
            self.assertEqual(seen, [True, True, False, False])
            # The clock is right again, so its lag is gone.
            wall[0] += 2
            self.assertTrue(clock.read().healthy)

    def test_ordinary_drift_is_forgiven_for_good(self):
        wall, steady = [1000.0], [0.0]
        with (
            patch("time.time", lambda: wall[0]),
            patch("time.monotonic", lambda: steady[0]),
        ):
            clock = SystemClock()
            for _ in range(1000):
                steady[0] += 60
                wall[0] += 60 * 0.9995
                self.assertTrue(clock.read().healthy)
            # The time that has passed does not excuse a real set-back.
            wall[0] -= 2
            self.assertFalse(clock.read().healthy)

    def test_forward_clock_distrusts_a_rollback_until_time_catches_up(self):
        source = SimulatedClock(1009)
        clock = ForwardClock(source)
        self.assertEqual(clock.read(), ClockReading(1009, True))
        source.time = 1003
        self.assertEqual(clock.read(), ClockReading(1003, False))
        source.time = 1010
        self.assertEqual(clock.read(), ClockReading(1010, True))

    def test_forward_clock_ignores_the_time_of_an_unhealthy_clock(self):
        source = SimulatedClock(9999, healthy=False)
        clock = ForwardClock(source)
        self.assertEqual(clock.read(), ClockReading(9999, False))
        source.time, source.healthy = 1000, True
        self.assertEqual(clock.read(), ClockReading(1000, True))

    def test_forward_clock_distrusts_a_clock_that_fails(self):
        class Broken:
            def read(self):
                raise OSError("private time server")

        with self.assertLogs("kinetic_trust_service.v3", "WARNING") as logged:
            self.assertEqual(ForwardClock(Broken()).read(), ClockReading(0, False))
        self.assertNotIn("private", logged.output[0])

        class Imprecise:
            def read(self):
                return ClockReading(1000.5, True)

        self.assertFalse(ForwardClock(Imprecise()).read().healthy)

    def test_forward_clock_distrusts_a_malformed_reading(self):
        class Incomplete:
            time = 1000

        class Private:
            time = 1000

            @property
            def healthy(self):
                raise LookupError("private time server")

        for malformed in (None, 1000, (1000, True), Incomplete(), Private()):
            source = SimulatedClock(1000)
            clock = ForwardClock(source)
            clock.read()
            source.read = lambda malformed=malformed: malformed
            with (
                self.subTest(malformed=type(malformed).__name__),
                self.assertLogs("kinetic_trust_service.v3", "WARNING") as logged,
            ):
                self.assertEqual(clock.read(), ClockReading(1000, False))
            self.assertNotIn("private", logged.output[0])


if __name__ == "__main__":
    main()
