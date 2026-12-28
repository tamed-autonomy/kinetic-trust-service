"""Each declared sovereignty framework answers for itself."""

from dataclasses import replace
from unittest import main

from kinetic_trust_service.v3 import local
from tests.test_local_v3 import LocalCase, history

# What the frameworks answer, how that stops the action, and who is named.
STOPS = (
    ({"one": "veto", "two": "clear"}, "CONSTRAINT", {"one": "veto"}),
    ({"one": "clear", "two": "veto"}, "CONSTRAINT", {"two": "veto"}),
    ({"one": "veto"}, "CONSTRAINT", {"one": "veto", "two": "absent"}),
    ({"one": "clear"}, "UNDETERMINED", {"two": "absent"}),
    (
        {"one": "clear", "two": "unanswered"},
        "UNDETERMINED",
        {"two": "unanswered"},
    ),
    ({}, "UNDETERMINED", {"one": "absent", "two": "absent"}),
)
# Neither True nor False, so nobody knows whether there is a veto.
UNKNOWN = (None, 0, 1, "", "false", [], float("nan"))


class FrameworkTests(LocalCase):
    def setUp(self):
        super().setUp()
        self.profile["deployment"]["soul_veto"]["frameworks"] = ["one", "two"]

    def answer(self, soul, **changes):
        self.current = replace(history(), soul=soul, **changes)

    def test_every_framework_must_clear_the_action(self):
        self.answer({"one": "clear", "two": "clear"})
        self.assertTrue(self.action().dispatch(self.target).dispatched)

    def test_one_framework_stops_the_action(self):
        for number, (soul, stop, named) in enumerate(STOPS):
            with self.subTest(soul=soul):
                self.current = history()
                action = self.action(f"stop-{number}")
                self.answer(soul)
                outcome = action.dispatch(self.target)
                self.assertEqual(
                    (outcome.dispatched, outcome.reason),
                    (False, f"SOVEREIGNTY_{stop}"),
                )
                record = self.recover()[-1]
                self.assertEqual(
                    {c["framework"]: c["state"] for c in record["soul_constraints"]},
                    named,
                )
        self.assertEqual(self.written(), [])

    def test_one_framework_stops_the_proof(self):
        for number, (soul, stop, named) in enumerate(STOPS):
            with self.subTest(soul=soul):
                self.answer(soul)
                reason = "TP_VETO" if stop == "CONSTRAINT" else "TP_UNDETERMINED"
                with self.assertRaisesRegex(local.IssuanceFailure, reason):
                    self.action(f"proof-{number}")
                record = local.recover_issuances(self.ledger)[-1]
                self.assertEqual(record["reason"], reason)
                self.assertEqual(
                    {c["framework"]: c["state"] for c in record["soul_constraints"]},
                    named,
                )

    def test_simple_form_answers_for_every_framework(self):
        action = self.action()
        self.current = replace(history(), veto=True)
        self.assertEqual(action.dispatch(self.target).reason, "SOVEREIGNTY_CONSTRAINT")
        self.assertEqual(
            [c["framework"] for c in self.recover()[-1]["soul_constraints"]],
            ["one", "two"],
        )
        self.current = history()
        self.assertTrue(self.action("clear").dispatch(self.target).dispatched)

    def test_simple_veto_wins_over_separate_answers(self):
        action = self.action()
        self.answer({"one": "clear", "two": "clear"}, veto=True)
        self.assertEqual(action.dispatch(self.target).reason, "SOVEREIGNTY_CONSTRAINT")

    def test_nothing_hides_a_stop(self):
        """KTP-CORE 6.7: Soul is asked first, whatever else is wrong."""
        for number, (name, value) in enumerate(
            (
                ("open_breach", True),
                ("stress", 2),
                ("stress", None),
                ("history", ({"unreadable": 1},)),
            )
        ):
            for soul, stop, _ in (STOPS[0], STOPS[3]):
                with self.subTest(soul=soul, **{name: value}):
                    self.current = history()
                    action = self.action(f"hidden-{number}-{stop}")
                    self.answer(soul, **{name: value})
                    self.assertEqual(
                        action.dispatch(self.target).reason, f"SOVEREIGNTY_{stop}"
                    )
                    record = self.recover()[-1]
                    self.assertTrue(record["soul_constraints"])
                    reason = "TP_VETO" if stop == "CONSTRAINT" else "TP_UNDETERMINED"
                    with self.assertRaisesRegex(local.IssuanceFailure, reason):
                        self.action(f"hidden-proof-{number}-{stop}")
                    record = local.recover_issuances(self.ledger)[-1]
                    self.assertEqual(record["reason"], reason)
                    self.assertTrue(record["soul_constraints"])

    def test_a_veto_that_is_not_known_clears_nothing(self):
        clear, vetoed = (
            {"one": "clear", "two": "clear"},
            {"one": "clear", "two": "veto"},
        )
        cases = [(value, None, "UNDETERMINED", "absent") for value in UNKNOWN]
        cases += [(None, clear, "UNDETERMINED", "absent")]
        # A framework's own veto is known whatever the simple form says.
        cases += [(None, vetoed, "CONSTRAINT", "veto")]
        for number, (veto, soul, stop, second) in enumerate(cases):
            with self.subTest(veto=veto, soul=soul):
                self.current = history()
                action = self.action(f"unknown-{number}")
                self.answer(soul, veto=veto)
                outcome = action.dispatch(self.target)
                self.assertEqual(
                    (outcome.dispatched, outcome.reason),
                    (False, f"SOVEREIGNTY_{stop}"),
                )
                record = self.recover()[-1]
                self.assertEqual(
                    {c["framework"]: c["state"] for c in record["soul_constraints"]},
                    {"one": "absent", "two": second},
                )
                reason = "TP_VETO" if stop == "CONSTRAINT" else "TP_UNDETERMINED"
                with self.assertRaisesRegex(local.IssuanceFailure, reason):
                    self.action(f"unknown-proof-{number}")
        self.assertEqual(self.written(), [])

    def test_answer_that_cannot_be_used_is_not_clear(self):
        for number, soul in enumerate(
            (
                {"one": "clear", "two": "clear", "undeclared": "clear"},
                {"one": "clear", "two": "yes"},
            )
        ):
            with self.subTest(soul=soul):
                self.current = history()
                action = self.action(f"unusable-{number}")
                self.answer(soul)
                self.assertFalse(action.dispatch(self.target).dispatched)
                with self.assertRaises(local.IssuanceFailure):
                    self.action(f"unusable-proof-{number}")


if __name__ == "__main__":
    main()
