"""How several restrictions count together."""

import unittest

from kinetic_trust_service.server.common.restricted import (
    stops_as_events,
    level_with,
    limits_with,
)

STOP = "silent_veto"


def one(number=1, supervision=None, *, set_at=0, **limits):
    return {
        "number": number,
        "supervision": supervision,
        "limits": limits,
        "set_at": set_at,
    }


class Together(unittest.TestCase):
    def test_the_strictest_level(self):
        for levels, before, after in (
            ((), "stable", "stable"),
            ((None,), "assisted", "assisted"),
            (("assisted",), "metacognitive", "assisted"),
            (("assisted",), "regulated", "regulated"),
            (("regulated", "assisted"), "stable", "regulated"),
            (("silent_veto", "assisted"), "stable", "silent_veto"),
            (("assisted", "silent_veto"), "regulated", "silent_veto"),
            (("assisted",), "silent_veto", "silent_veto"),
        ):
            with self.subTest(levels, before=before):
                found = [one(supervision=level) for level in levels]
                self.assertEqual(level_with(found, before), after)

    def test_the_smallest_of_each_size(self):
        granted = {"effectBytes": 100, "affectedObjects": 3}
        self.assertEqual(limits_with([], granted), granted)
        found = [one(effectBytes=50), one(affectedObjects=0), one(effectBytes=70)]
        self.assertEqual(
            limits_with(found, granted), {"effectBytes": 50, "affectedObjects": 0}
        )
        # The rules can have got stricter since.
        self.assertEqual(limits_with([one(effectBytes=200)], granted), granted)

    def test_library_gets_them_in_order(self):
        """The clock can have been wrong, before or after."""
        found = [
            *(one(3, STOP, set_at=9000), one(4, STOP, set_at=2000)),
            # These two stop nothing. Their sizes and levels count elsewhere.
            *(one(5, "regulated"), one(6, effectBytes=0)),
            one(8, STOP, set_at=50_000),
        ]
        events = stops_as_events(found, "zone:test", "urn:x", at=20)
        self.assertEqual([each["sequence"] for each in events], [3, 4, 8])
        self.assertEqual([each["occurred_at"] for each in events], [9, 9, 20])
        self.assertEqual(len({each["anchor"] for each in events}), 3)
        self.assertEqual({each["authority"] for each in events}, {"urn:x"})


if __name__ == "__main__":
    unittest.main()
