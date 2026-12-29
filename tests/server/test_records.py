"""The form of a record, which its sender and the Flight Recorder share."""

import unittest

from kinetic_trust_service.server.common.records import (
    RECORD_TYPES,
    check_record,
    new_record,
    read_time,
    write_time,
)

NOW = 1_800_000_000_123
AGENT = "agent:guarantor:7gen:optimized:a1b2c3d4"


def decision(**changes):
    return {
        **new_record(
            "authorization_decision",
            at=NOW,
            agent_id=AGENT,
            action="write",
            resource="/reports/2026",
            supervision="silent_veto",
            reason="TRUST_INSUFFICIENT",
            content={"action_risk": 40},
        ),
        **changes,
    }


class Records(unittest.TestCase):
    def test_a_new_record_is_complete(self):
        record = decision()
        self.assertEqual(check_record(record), NOW)
        self.assertRegex(record.pop("record_id"), r"\Adr-[0-9a-f-]{36}\Z")
        self.assertEqual(
            record,
            {
                "record_type": "authorization_decision",
                "timestamp": "2027-01-15T08:00:00.123Z",
                "agent_id": AGENT,
                "action": "write",
                "resource": "/reports/2026",
                "supervision": "silent_veto",
                "reason": "TRUST_INSUFFICIENT",
                "carrier": None,
                "content": {"action_risk": 40},
            },
        )

    def test_every_type_of_ktp_audit_exists(self):
        self.assertEqual(
            set(RECORD_TYPES),
            {
                "authorization_decision",
                "trust_score_change",
                "tier_transition",
                "soul_veto",
                "attestation",
                "reconciliation",
                "system_event",
            },
        )
        for name in RECORD_TYPES:
            check_record(new_record(name, at=NOW, content={}))

    def test_each_record_has_its_own_name(self):
        names = {new_record("system_event", at=0, content={})["record_id"]}
        names.add(new_record("system_event", at=0, content={})["record_id"])
        self.assertEqual(len(names), 2)
        self.assertEqual({name[:3] for name in names}, {"fr-"})

    def test_another_type_is_refused(self):
        with self.assertRaises(ValueError):
            check_record(new_record("decision", at=NOW, content={}))

    def test_every_member_is_checked(self):
        for change in (
            {"record_id": "dr-1"},
            {"record_id": decision()["record_id"].upper()},
            {"record_id": decision()["record_id"].replace("dr-", "fr-")},
            {"record_id": decision()["record_id"] + "\n"},
            {"record_id": None},
            {"record_type": "decision"},
            {"record_type": None},
            {"record_type": ["system_event"]},
            {"timestamp": "2027-01-15T08:00:00Z"},
            {"timestamp": NOW},
            {"agent_id": 1},
            {"action": ["write"]},
            {"resource": {}},
            {"supervision": "denied"},
            {"supervision": ["stable"]},
            {"reason": True},
            {"carrier": {}},
            {"content": None},
            {"content": []},
            {"sender": "oracle:zone:test:oracle-1"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_record(decision(**change))
        for name in decision():
            record = decision()
            del record[name]
            with self.subTest(missing=name), self.assertRaises(ValueError):
                check_record(record)


class Times(unittest.TestCase):
    def test_a_time_has_one_spelling(self):
        for at, text in (
            (0, "1970-01-01T00:00:00.000Z"),
            (NOW, "2027-01-15T08:00:00.123Z"),
            (1_709_164_800_999, "2024-02-29T00:00:00.999Z"),
        ):
            with self.subTest(text=text):
                self.assertEqual(write_time(at), text)
                self.assertEqual(read_time(text), at)

    def test_whole_seconds_can_be_read_too(self):
        self.assertEqual(read_time("2027-01-15T08:00:00Z"), 1_800_000_000_000)

    def test_other_texts_are_no_times(self):
        for text in (
            "2027-01-15",
            "2027-01-15T08:00:00",
            "2027-01-15T08:00:00+00:00",
            "2027-01-15 08:00:00Z",
            "2027-01-15T08:00:00.12Z",
            "2027-02-29T08:00:00Z",
            "2027-01-15T24:00:00Z",
            "2027-01-15T08:00:60Z",
            "٢٠٢٧-01-15T08:00:00Z",
            "2027-01-15T08:00:00Z\n",
            "0000-01-01T00:00:00Z",
            "",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                read_time(text)


if __name__ == "__main__":
    unittest.main()
