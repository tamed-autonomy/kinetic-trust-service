"""JSON that is read in only one way, also the second time."""

import json
import unittest
from unittest.mock import patch

from kinetic_trust_service.server.common import documents
from kinetic_trust_service.server.common.documents import read_object

WRONG = {
    "a member occurs twice": b'{"a":1,"a":1}',
    "a member inside occurs twice": b'{"a":[{"b":1,"b":2}]}',
    "a number is too large": b'{"a":9007199254740992}',
    "a number has no end": b'{"a":1e999}',
    "no number": b'{"a":NaN}',
    "half a letter": b'{"a":"\\ud800"}',
    "another encoding": '{"a":1}'.encode("utf-16"),
    "a mark in front": b'\xef\xbb\xbf{"a":1}',
    "no text": b'{"a":"\xff"}',
    "no object": b"[1]",
    "nothing": b"",
    "too deep": b'{"a":' + b"[" * 64 + b"]" * 64 + b"}",
    "much too deep": b'{"a":' + b"[" * 100_000 + b"]" * 100_000 + b"}",
}


class Reading(unittest.TestCase):
    def setUp(self):
        # What other tests have read does not count here.
        self.enterContext(patch.object(documents, "_READ", documents.Passed()))

    def test_the_same_bytes_are_looked_at_once(self):
        raw = b'{"a": [1, 2.5, "\\u00e4", null], "b": {"c": true}}'
        wanted = {"a": [1, 2.5, "\u00e4", None], "b": {"c": True}}
        with patch.object(documents, "_members", wraps=dict) as looked:
            first = read_object(raw)
            self.assertEqual(looked.call_count, 2)
            again = read_object(raw)
            self.assertEqual(looked.call_count, 2)
            read_object(raw + b" ")
            self.assertEqual(looked.call_count, 4)
        self.assertEqual((first, again), (wanted, wanted))
        self.assertEqual(json.dumps(first), json.dumps(again))

    def test_everybody_gets_their_own(self):
        """Some of them change what they have read."""
        raw = b'{"a":{"b":[1]}}'
        for _ in range(3):
            found = read_object(raw)
            self.assertEqual(found, {"a": {"b": [1]}})
            found["a"]["b"].append(2)

    def test_what_is_wrong_stays_wrong(self):
        for why, raw in WRONG.items():
            for time in ("first", "second"):
                with self.subTest(why, time=time), self.assertRaises(ValueError):
                    read_object(raw)

    def test_a_full_stack(self):
        """That is no error of its own, whether the bytes were read before or not."""
        raw = b'{"a":1}'
        for _ in range(2):
            with patch.object(documents.json, "loads", side_effect=RecursionError):
                with self.assertRaisesRegex(ValueError, "too deeply"):
                    read_object(raw)
            self.assertEqual(read_object(raw), {"a": 1})


if __name__ == "__main__":
    unittest.main()
