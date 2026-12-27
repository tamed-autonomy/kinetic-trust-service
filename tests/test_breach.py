"""An agent with an unreconciled breach does not act (KTP-REPAIR, Standing)."""

import json
from dataclasses import replace
from unittest import main

from kinetic_trust_service.v3 import local
from tests.test_local_v3 import LocalCase, history


def breached():
    return replace(history(), open_breach=True)


class BreachTests(LocalCase):
    def refused(self, action, reason):
        outcome = action.dispatch(self.target)
        self.assertEqual((outcome.dispatched, outcome.reason), (False, reason))
        self.assertEqual(self.written(), [])
        return self.recover()[-1]

    def test_both_breach_checks_are_installed(self):
        self.assertTrue(self.action().dispatch(self.target).dispatched)
        (record,) = self.recover()
        self.assertFalse({"repair", "ambient"} & set(record["checks_not_installed"]))
        (term,) = [
            entry
            for entry in json.loads(record["geometry"])["inputs"]
            if entry["name"] == "ambient_repair"
        ]
        self.assertEqual(term["value"]["pressure_floor"], {"n": "0", "d": "1"})

    def test_a_breach_that_opens_after_issuance_stops_the_action(self):
        action = self.action()
        self.current = breached()
        record = self.refused(action, "REPAIR_UNRECONCILED")
        self.assertEqual(
            record["review_routes"],
            [{"class": "customer", "review_route": "urn:review:customer"}],
        )

    def test_an_open_breach_gives_no_way_to_act(self):
        self.current = breached()
        with self.assertRaisesRegex(local.IssuanceFailure, "REPAIR_UNRECONCILED"):
            self.action()
        (record,) = local.recover_issuances(self.ledger)
        self.assertEqual(
            (record["outcome"], record["reason"]), ("refused", "REPAIR_UNRECONCILED")
        )

    def test_a_breach_check_that_cannot_answer_stops_the_action(self):
        action = self.action()
        self.current = None
        with self.assertLogs("kinetic_trust_library.v3", "WARNING") as logged:
            self.refused(action, "REPAIR_UNAVAILABLE")
        self.assertNotIn("private", "".join(logged.output))


class DeclarationTests(LocalCase):
    def test_a_signal_without_a_feed_gives_no_proof(self):
        del self.profile["deployment"]["feeds"]["feed-04"]
        with self.assertRaisesRegex(local.IssuanceFailure, "TP_UNDETERMINED"):
            self.action()

    def test_a_requester_that_nobody_vouches_for_counts_as_a_person(self):
        for change in (dict(software_requesters=[]), None):
            with self.subTest(change=change):
                if change is None:
                    self.profile.pop("software_requesters")
                else:
                    self.profile.update(change)
                name = "listed-empty" if change else "not-listed"
                outcome = self.action(name).dispatch(self.target)
                self.assertEqual(
                    (outcome.dispatched, outcome.reason),
                    (False, "HUMAN_POLICY_REQUIRED"),
                )


if __name__ == "__main__":
    main()
