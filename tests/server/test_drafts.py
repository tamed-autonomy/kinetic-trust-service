"""A report that comes in parts: each one is decided for itself."""

import json
import sqlite3
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import rfc8785
from kinetic_trust_library.v3.canonical_json import canonical_json

from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.rules import LONGEST_PAUSE, Parts
from kinetic_trust_service.server.enforcement import drafts

from .crashing import MOMENTS
from .enforcing import EVIDENCE, FACTS, silent
from .oracle import AGENT, OTHER
from .test_enforcement import EndingCase
from .test_enforcement_restricted import STOP, STOPPED, TOO_LARGE, RestrictedCase
from .test_enforcement_software import POLICY, SILENT
from .test_observing import HASH, ObservingCase
from .supervising import ASSISTED, DEMANDS, SupervisedCase
from .zone import REPORT, parted_rules, ranged_rules

PAUSE = 60


class PartsCase(ObservingCase, RestrictedCase):
    usual_rules = parted_rules()

    def setUp(self):
        super().setUp()
        self.count = 0

    def renew(self, rules):
        """Let other rules count, and ask for everything again that they need."""
        self.open(rules)
        self.answer()
        self.assess()
        self.pass_time(1)
        self.start()
        self.proof = self.issue()

    @staticmethod
    def content(part, *, last=False, report="r-1", text="Some text."):
        return {"report": report, "part": part, "last": last, "text": text}

    def part_request(self, number, name=None, **more):
        """Return the request for one part, with a name of its own."""
        self.count += 1
        name = name or f"request-{self.count}"
        body = rfc8785.dumps(self.content(number, **more))
        return self.request(request_id=name, body=body)

    def add(self, number, **more):
        """Send a part that is done, and return the record of its decision."""
        answer = self.send(self.part_request(number, **more))
        self.assertEqual(answer.status, 200, answer.found)
        self.assertEqual(answer.found["outcome"], "written")
        state = "finished" if more.get("last") else "unfinished"
        self.assertEqual(answer.found["report"], state)
        return self.decisions()[-1]

    def not_added(self, number, reason, **more):
        return self.denied(*reason, self.part_request(number, **more))

    def go_on(self, seconds):
        """Let time pass, and get a proof for what comes then."""
        self.pass_time(seconds)
        self.proof = self.issue()

    def drop(self):
        """Let the program look for what is over, and return the records of that."""
        before = len(self.sent())
        self.drafts.tidy()
        return self.sent()[before:]

    def result(self, name):
        return self.gate.result(AGENT, name)


TABLES = "reports", "decisions", "bypasses", "drafts", "draft_parts"
UNEXPECTED = "PART_UNEXPECTED", *POLICY
DROPPED = "REPORT_DROPPED", *POLICY
FINISHED = "REPORT_FINISHED", *POLICY


class InParts(PartsCase):
    def test_a_whole_report(self):
        """Each part has its own decision, record and effect."""
        records = [self.add(1), self.add(2), self.add(3, last=True)]
        self.assertEqual(self.written(), ["request-1", "request-2", "request-3"])
        total = 0
        for number, record in enumerate(records, 1):
            last = number == 3
            total += len(canonical_json(self.content(number, last=last)))
            part = record["content"]["part"]
            self.assertRegex(part.pop("of"), "^sha256:[0-9a-f]{64}$")
            self.assertEqual(part, {"number": number, "last": last, "bytes": total})
            self.assertEqual(record["content"]["outcome"], "written")
            sizes = record["content"]["execution"]["sizes"]
            self.assertEqual(
                sizes, {"effectBytes": total, "affectedObjects": 1, "fanoutTargets": 1}
            )
            (seen,) = self.confirm(record)
            self.assertEqual(seen["content"]["evidence_state"], "effect_confirmed")
        self.assertEqual(len({r["content"]["part"].get("of") for r in records}), 1)
        for name in self.written():
            self.assertEqual(self.result(name)["report"], "finished")

    def test_the_parts_of_one_report_have_the_same_mark(self):
        private = "only-for-the-agent"
        marks = [
            self.add(number, **more)["content"]["part"]["of"]
            for number, more in (
                (1, {}),
                (1, {"report": private}),
                (2, {}),
                (2, {"report": private}),
            )
        ]
        self.assertEqual(marks[:2], marks[2:])
        self.assertNotEqual(*marks[:2])
        # The name is a word of the agent, and can be private.
        self.assertNotIn(private, json.dumps(self.decisions()))

    def test_as_long_as_the_last_part_is_missing(self):
        self.add(1)
        self.assertEqual(self.result("request-1")["report"], "unfinished")
        self.add(2, last=True)
        self.assertEqual(self.result("request-1")["report"], "finished")
        self.assertEqual(self.result("request-2")["report"], "finished")

    def test_only_the_next_part_is_taken(self):
        self.not_added(2, UNEXPECTED)
        self.add(1)
        for number in (1, 3):
            _, record = self.not_added(number, UNEXPECTED)
            self.assertEqual(record["content"]["part"]["number"], number)
        # It has used up no name, so the same request can come in its turn.
        self.add(2, name="request-5")
        self.not_added(4, UNEXPECTED, name="request-6", last=True)
        self.add(3, name="request-7")
        self.add(4, name="request-6", last=True)

    def test_after_the_greatest_number_nothing_can_follow(self):
        for number in range(1, 4):
            self.add(number)
        self.not_added(4, UNEXPECTED)
        self.add(4, last=True)

    def test_a_finished_report_takes_no_more(self):
        self.add(1, last=True)
        for number in (1, 2):
            self.not_added(number, FINISHED)
        # Nor does a new one get its name.
        self.go_on(PAUSE + 1)
        self.assertEqual(self.drop(), [])
        self.not_added(1, FINISHED)

    def test_a_name_belongs_to_one_agent(self):
        self.register_other()
        self.add(1)
        mine, self.proof = self.proof, self.issue(OTHER)
        request = self.part_request(1)
        request.caller.ktp_id = OTHER
        request.caller.key_id = f"the key of {OTHER}"
        # Those that are open for somebody else are no obstacle either.
        with patch.object(drafts, "_MOST_OPEN", 1):
            self.assertEqual(self.send(request).status, 200)
        self.proof = mine
        self.add(2, last=True)

    def test_what_names_a_report(self):
        """One with the same name for another action, or in another domain, is another."""
        found = {
            self.named(domain=domain, agent=agent, operation=operation, report=report)
            for domain in ("domain-1", "domain-2")
            for agent in (AGENT, OTHER)
            for operation in (REPORT, "urn:example:other")
            for report in ("r-1", "r-2")
        }
        self.assertEqual(len(found), 16)

    def named(self, *, domain, agent, operation, report):
        attempt = SimpleNamespace(
            agent=agent,
            action=SimpleNamespace(operation=operation, parts=Parts(9, PAUSE)),
            parameters=json.dumps(self.content(1, report=report)),
        )
        rules = SimpleNamespace(replay_domain=domain)
        book = drafts.Drafts(rules, self.pep_store, put=self.put, clock=self.clock)
        with self.pep_store.read() as db:
            return book.part(db, attempt).of

    def test_an_agent_has_only_so_many_open_reports(self):
        """Or a stop about it would take too long."""
        with patch.object(drafts, "_MOST_OPEN", 2):
            self.add(1, report="r-1")
            self.add(1, report="r-2")
            reason = "REPORTS_UNFINISHED", *POLICY
            self.not_added(1, reason, name="request-x", report="r-3")
            # A whole one is never open.
            self.add(1, report="r-4", last=True)
            self.add(2, report="r-1")
            self.add(3, report="r-1", last=True)
            # The refusal did not use up the name of the request.
            self.add(1, name="request-x", report="r-3")
            self.count_stop(AGENT)
            self.drop()
            self.add(1, report="r-5")

    def test_the_name_of_a_report_is_only_in_the_protected_data(self):
        self.add(1, report="r-secret")
        self.add(2, report="r-secret", last=True)
        self.add(1, report="r-secret-2")
        self.go_on(PAUSE)
        self.drop()
        for table in ("drafts", "draft_parts", "decisions", "outbox"):
            rows = self.select(f"SELECT * FROM {table}")
            self.assertNotIn("r-secret", repr(rows), table)

    def test_other_actions_have_no_parts(self):
        rules = parted_rules()
        del rules["actions"][REPORT]["parts"]
        self.renew(rules)
        answer = self.send(self.part_request(3))
        self.assertEqual(answer.status, 200)
        self.assertNotIn("report", answer.found)
        self.assertNotIn("report", self.result("request-1"))
        self.assertIsNone(self.decisions()[-1]["content"]["part"])
        self.assertEqual(self.select("SELECT * FROM drafts"), [])


class Sizes(PartsCase):
    """Nobody gets around a limit with many small parts."""

    @staticmethod
    def size(number, **more):
        return len(canonical_json(PartsCase.content(number, **more)))

    def limit(self, most):
        rules = parted_rules()
        rules["actions"][REPORT]["limits"]["effectBytes"] = most
        self.renew(rules)

    def test_all_parts_count_together(self):
        both = self.size(1) + self.size(2)
        self.limit(both)
        self.add(1)
        # ``true`` is one letter shorter than ``false``.
        _, record = self.not_added(2, TOO_LARGE, last=True, text="Some text...")
        self.assertEqual(record["content"]["part"]["bytes"], both + 1)
        self.add(2, last=True, text="Some text..")

    def test_the_operator_has_lowered_the_limit(self):
        self.add(1)
        self.restrict(limits={"effectBytes": self.size(1) + self.size(2) - 1})
        self.not_added(2, TOO_LARGE)
        self.add(2, last=True)


class Stopping(PartsCase):
    """What was permitted for one part says nothing about the next one."""

    def test_no_oracle(self):
        self.add(1)
        for what in (EVIDENCE, FACTS):
            self.start()
            self.oracle.before = lambda asked, what=what: (
                silent(asked) if asked == what else None
            )
            self.not_added(2, ("ORACLE_UNAVAILABLE", *SILENT))
        self.start()
        self.go_on(PAUSE - 1)
        self.add(2, last=True)

    def test_a_proof_that_ended(self):
        self.add(1)
        self.pass_time(10)
        self.not_added(2, ("RB_PROOF", 401, "INVALID_TRUST_PROOF"), name="request-9")
        self.proof = self.issue()
        self.add(2, last=True)

    def test_the_operator_stops_the_action(self):
        self.add(1)
        number = self.restrict(STOP)
        self.not_added(2, STOPPED)
        self.lift(number)
        self.add(2, last=True)


class Agreed(SupervisedCase, PartsCase):
    """Whoever agrees does so to one part."""

    usual_rules = parted_rules(demand=DEMANDS[ASSISTED])

    def add_supervised(self, number, **more):
        asked = self.ask_first(self.part_request(number, **more))
        self.agree(asked)
        return asked, self.add(number, name=asked.request_id, **more)

    def test_each_part_needs_its_own_agreement(self):
        first, record = self.add_supervised(1)
        self.assertEqual(len(record["content"]["agreement"]["statements"]), 2)
        self.assertEqual(self.shown_parts(), [1, 1])
        self.assertEqual(self.result("request-1")["request_id"], first.request_id)
        second, _ = self.add_supervised(2, last=True)
        self.assertNotEqual(first.request_id, second.request_id)
        self.assertEqual(self.result("request-1")["report"], "finished")

    def shown_parts(self):
        return [r["content"]["part"]["number"] for r in self.decisions()]

    def test_nobody_is_asked_about_a_part_that_does_not_come_next(self):
        self.not_added(2, UNEXPECTED)
        self.assertEqual(self.questions.listed(self.people["checker-1"].caller()), [])

    def test_it_gets_too_large_while_they_think(self):
        """One part is small enough, but not the whole."""
        _, record = self.add_supervised(1)
        asked = self.ask_first(self.part_request(2))
        size = record["content"]["part"]["bytes"]
        self.restrict(limits={"effectBytes": size + 1})
        self.not_added(2, TOO_LARGE, name=asked.request_id)
        self.assertEqual(self.questions.listed(self.people["checker-1"].caller()), [])

    def test_they_agree_too_late(self):
        self.add_supervised(1)
        asked = self.ask_first(self.part_request(2))
        self.go_on(PAUSE)
        self.agree(asked)
        self.not_added(2, DROPPED, name=asked.request_id)
        self.drop()
        self.assertEqual(self.written(), [])


class Again(PartsCase):
    def test_a_new_replay_domain(self):
        """Names count again. What nobody has finished before then is thrown away."""
        self.add(1)
        self.add(1, report="r-2", last=True)
        self.replay_domain = 2
        self.renew(self.usual_rules)
        self.not_added(2, UNEXPECTED)
        self.add(1, report="r-2", name="request-1")
        self.go_on(PAUSE - 1)
        (record,) = self.drop()
        self.assertEqual(record["content"]["bytes"], len(self.sent_text(1)))
        self.add(2, report="r-2", last=True)
        self.assertEqual(len(self.written()), 3)

    def sent_text(self, number):
        return canonical_json(self.content(number))

    def test_the_rules_have_no_parts_any_more(self):
        self.add(1)
        self.renew(ranged_rules())
        self.go_on(PAUSE)
        self.assertEqual(len(self.drop()), 1)
        self.assertEqual(self.written(), [])


class Dropped(PartsCase):
    def dropped(self, why, records, **more):
        (record,) = self.drop()
        self.assertEqual(
            (record["record_type"], record["agent_id"], record["action"]),
            ("system_event", AGENT, REPORT),
        )
        part = records[-1]["content"]["part"]
        self.assertEqual(
            record["content"],
            {
                "event": "report_dropped",
                "part_of": part["of"],
                "why": why,
                "parts": part["number"],
                "bytes": part["bytes"],
                "decisions": [record["record_id"] for record in records],
                "changed": [],
                **more,
            },
        )
        self.assertEqual(self.drop(), [])

    def test_no_next_part_in_time(self):
        records = [self.add(1), self.add(2)]
        self.go_on(PAUSE - 0.001)
        self.assertEqual(self.drop(), [])
        self.now += 1
        # From this moment on it takes no more, also if nobody has looked yet.
        self.not_added(3, DROPPED)
        self.assertEqual(len(self.written()), 2)
        self.dropped("no_part_came", records)
        self.assertEqual(self.written(), [])
        self.assertIsNone(self.result("request-1"))
        self.not_added(3, DROPPED)
        # Its name does not come back, and neither do those of its requests.
        self.not_added(1, DROPPED)
        self.not_added(1, ("RB_COLLISION", *POLICY), name="request-1", report="r-2")
        self.add(1, report="r-3", last=True)

    def test_the_pause_ends_while_the_oracle_is_asked(self):
        """Nobody knows before what comes first, so it is looked at again."""
        self.add(1)
        self.go_on(PAUSE - 0.01)

        def after(what):
            if what == FACTS:
                self.now += 10

        self.oracle.after = after
        self.not_added(2, DROPPED)
        self.assertEqual(self.oracle.asked[-2:], [EVIDENCE, FACTS])

    def test_each_part_begins_a_new_pause(self):
        for number in range(1, 4):
            self.add(number)
            self.go_on(PAUSE - 1)
            self.assertEqual(self.drop(), [])
        self.add(4, last=True)

    def test_something_was_taken_away_from_the_agent(self):
        record = self.add(1)
        self.count_stop(OTHER)
        self.count_stop()
        self.assertEqual(self.drop(), [])
        self.add(2)
        record = [record, self.decisions()[-1]]
        self.add(1, report="r-2", last=True)
        self.count_stop(AGENT)
        self.not_added(3, DROPPED)
        self.dropped("agent_stopped", record)
        # What was finished stays.
        self.assertEqual(self.written(), ["request-3"])
        self.add(1, report="r-3")

    def test_nobody_takes_it_for_a_bypass(self):
        """And what was thrown away does not come back."""
        record = self.add(1)
        self.confirm(record)
        (row,) = self.select("SELECT * FROM reports")
        self.go_on(PAUSE)
        self.drop()
        self.bypasses.look()
        self.assertEqual(self.bypasses.listed(), [])
        marks = ", ".join("?" * len(row))
        self.change_data(f"INSERT INTO reports VALUES ({marks})", *row)
        self.bypasses.look()
        (case,) = self.bypasses.listed()
        self.assertEqual(
            (case["kind"], case["decision_id"]), ("changed", record["record_id"])
        )

    def test_the_flight_recorder_confirms_it_later(self):
        record = self.add(1)
        self.go_on(PAUSE)
        self.drop()
        (seen,) = self.confirm(record)
        self.assertEqual(seen["content"]["evidence_state"], "dispatched")
        self.assertIsNone(seen["content"]["report_digest"])

    def test_somebody_has_changed_a_part(self):
        """Then it stays, so that somebody can find out what it was."""
        records = [self.add(1), self.add(2)]
        names = [record["record_id"] for record in records]
        self.change_data(
            "UPDATE reports SET parameters = 'x' WHERE decision_id = ?", names[0]
        )
        self.go_on(PAUSE)
        self.dropped("no_part_came", records, decisions=names[1:], changed=names[:1])
        self.assertEqual(self.written(), ["request-1"])
        self.bypasses.look()
        (case,) = self.bypasses.listed()
        self.assertEqual((case["kind"], case["decision_id"]), ("changed", names[0]))

    def found(self):
        """Look for bypasses, and return the open cases."""
        self.bypasses.look()
        return [(case["kind"], case["decision_id"]) for case in self.bypasses.listed()]

    def test_a_changed_part_does_not_become_right_again(self):
        """As long as it is there, somebody has to say what it was."""
        record = self.add(1)
        (row,) = self.select("SELECT * FROM reports")
        self.change_data("UPDATE reports SET parameters = 'x'")
        self.go_on(PAUSE)
        self.assertEqual(self.drop()[0]["content"]["changed"], [record["record_id"]])
        self.change_data("DELETE FROM reports")
        marks = ", ".join("?" * len(row))
        self.change_data(f"INSERT INTO reports VALUES ({marks})", *row)
        self.assertEqual(self.found(), [("changed", record["record_id"])])

    def test_a_second_row_for_one_part(self):
        record = self.add(1)
        name = record["record_id"]
        (row,) = self.select("SELECT * FROM reports")
        marks = ", ".join("?" * len(row))
        self.change_data(
            f"INSERT INTO reports VALUES ({marks})", 99, row[1], "another", *row[3:]
        )
        self.go_on(PAUSE)
        self.assertEqual(self.drop()[0]["content"]["changed"], [name])
        self.assertEqual(len(self.written()), 2)
        self.change_data("DELETE FROM reports WHERE number = 99")
        self.assertEqual(self.found(), [("changed", name)])

    def test_a_part_that_somebody_has_deleted(self):
        """This program has not thrown it away."""
        record = self.add(1)
        self.change_data("DELETE FROM reports")
        self.go_on(PAUSE)
        self.assertEqual(self.drop()[0]["content"]["changed"], [record["record_id"]])
        self.assertEqual(self.found(), [("deleted", record["record_id"])])

    def test_a_part_whose_decision_somebody_has_deleted(self):
        record = self.add(1)
        self.change_data("DELETE FROM decisions")
        self.go_on(PAUSE)
        self.assertEqual(self.drop()[0]["content"]["changed"], [record["record_id"]])
        self.assertEqual(self.found(), [("undecided", record["record_id"])])

    def test_the_tables_are_not_right(self):
        for table in TABLES:
            with self.subTest(table):
                self.doCleanups()
                self.setUp()
                self.add(1)
                self.go_on(PAUSE)
                self.change_data(f"ALTER TABLE {table} ADD COLUMN more")
                self.assertIsNotNone(self.bypasses.altered())
                self.assertEqual(self.drop(), [])
                self.change_data(f"ALTER TABLE {table} DROP COLUMN more")
                self.assertEqual(len(self.drop()), 1)

    def test_a_stop_while_the_tables_are_not_right(self):
        """It counts, and the program remembers it for the reports."""
        for change, back in (
            ("drafts RENAME COLUMN ends_at TO x", "drafts RENAME COLUMN x TO ends_at"),
            ("drafts RENAME TO x", "x RENAME TO drafts"),
        ):
            with self.subTest(change):
                self.doCleanups()
                self.setUp()
                record = self.add(1)
                self.change_data(f"ALTER TABLE {change}")
                self.count_stop(AGENT)
                self.assertEqual(self.drop(), [])
                self.change_data(f"ALTER TABLE {back}")
                self.dropped("agent_stopped", [record])
                self.add(1, report="r-2")
                self.assertEqual(self.drop(), [])

    def stopped_in_between(self, agent=AGENT):
        """Send the first part, and count a stop while a table is not right."""
        self.doCleanups()
        self.setUp()
        record = self.add(1)
        self.change_data("ALTER TABLE drafts RENAME COLUMN ends_at TO x")
        self.count_stop(agent)
        self.change_data("ALTER TABLE drafts RENAME COLUMN x TO ends_at")
        return record

    def test_such_a_stop_counts_at_once(self):
        """Also before the program has thrown anything away."""
        record = self.stopped_in_between()
        self.not_added(2, DROPPED, last=True)
        self.dropped("agent_stopped", [record])

    def test_such_a_stop_outlives_the_program(self):
        """Somebody has to stop it before they give the tables their form again."""
        record = self.stopped_in_between()
        self.renew(parted_rules())
        self.not_added(2, DROPPED, last=True)
        self.dropped("agent_stopped", [record])

    def test_such_a_stop_ends_nothing_that_comes_after_it(self):
        record = self.stopped_in_between()
        self.add(1, report="r-2")
        self.dropped("agent_stopped", [record])
        self.add(2, report="r-2", last=True)

    def test_such_a_stop_about_somebody_else(self):
        for agent in (OTHER, None):
            with self.subTest(agent):
                self.stopped_in_between(agent)
                self.add(2)
                self.assertEqual(self.drop(), [])
                self.add(3, last=True)

    def test_such_a_stop_when_throwing_away_fails(self):
        record = self.stopped_in_between()
        with (
            patch.object(self.drafts, "_drop", side_effect=sqlite3.OperationalError),
            self.assertRaises(sqlite3.OperationalError),
        ):
            self.drafts.tidy()
        self.dropped("agent_stopped", [record])

    def test_what_an_agent_hears_while_the_tables_are_not_right(self):
        self.add(1)
        for table in ("drafts", "draft_parts"):
            with self.subTest(table):
                self.change_data(f"ALTER TABLE {table} RENAME TO x")
                with self.assertRaises(Refusal) as caught:
                    self.result("request-1")
                self.assertEqual(
                    (caught.exception.status, caught.exception.code),
                    (503, "UNAVAILABLE"),
                )
                self.change_data(f"ALTER TABLE x RENAME TO {table}")
                self.assertEqual(self.result("request-1")["report"], "unfinished")

    def test_many_at_once(self):
        """Each transaction takes only some, so that others have their turn."""
        for number in range(5):
            self.add(1, report=f"r-{number}")
        self.go_on(PAUSE)
        written = []
        with (
            patch.object(drafts, "_AT_ONCE", 2),
            patch.object(drafts, "_TIMES", 2),
            self.watching_writes(written),
        ):
            self.assertEqual(len(self.drop()), 4)
            self.assertEqual(len(written), 2)
            self.assertEqual(len(self.drop()), 1)

    @contextmanager
    def watching_writes(self, written):
        write = self.pep_store.write

        def watched(**more):
            written.append(more)
            return write(**more)

        with patch.object(self.pep_store, "write", watched):
            yield

    def test_as_long_as_a_restore_is_not_confirmed(self):
        """The operator may still have to see what was there."""
        self.add(1)
        self.go_on(PAUSE)
        self.drafts._waits = lambda: True
        self.assertEqual(self.drop(), [])
        self.not_added(2, DROPPED)
        self.drafts._waits = lambda: False
        self.assertEqual(len(self.drop()), 1)

    def test_a_clock_that_nobody_trusts(self):
        self.add(1)
        self.go_on(PAUSE)
        self.clock.distrust()
        self.assertEqual(self.drop(), [])
        self.clock.trust()
        self.assertEqual(len(self.drop()), 1)

    def test_a_clock_that_goes_wrong_in_the_middle_of_a_turn(self):
        """One report is over, and the other one is not."""
        self.add(1)
        self.go_on(PAUSE)
        self.add(1, report="r-2")
        drop = self.drafts._drop_some

        def jumping():
            more = drop()
            self.now += 1000 * PAUSE
            self.clock.distrust()
            return more

        with patch.object(self.drafts, "_drop_some", jumping):
            self.assertEqual(len(self.drop()), 1)
        self.assertEqual(len(self.written()), 1)

    def test_a_clock_that_was_ahead(self):
        """An operator has put it right since. No pause is longer than an hour."""
        for ahead, is_over in ((LONGEST_PAUSE + 61, True), (LONGEST_PAUSE, False)):
            with self.subTest(ahead=ahead):
                self.doCleanups()
                self.setUp()
                self.add(1)
                query = "UPDATE drafts SET ends_at = ?"
                self.change_data(query, self.now + ahead * 1000)
                if is_over:
                    self.not_added(2, DROPPED)
                    self.assertEqual(len(self.drop()), 1)
                else:
                    self.add(2)
                    self.assertEqual(self.drop(), [])

    def test_a_clock_that_goes_wrong_while_the_oracle_is_asked(self):
        """Then nobody knows whether the time of the report is over."""
        self.add(1)
        self.go_on(1)
        now = self.now

        def after(what):
            if what == FACTS:
                self.now += 1000 * PAUSE
                self.clock.distrust()

        self.oracle.after = after
        self.not_added(2, ("CLOCK_UNTRUSTED", *POLICY))
        self.oracle.after = lambda what: None
        self.now = now
        self.clock.trust()
        self.add(2, last=True)

    def test_what_the_agent_hears(self):
        self.add(1)
        self.hears("not the next part", 3)
        self.add(1, report="r-2", last=True)
        self.hears("takes no more parts", 2, report="r-2")
        with patch.object(drafts, "_MOST_OPEN", 1):
            self.hears("reports of this agent are not finished", 1, report="r-3")
            self.assertRegex(self.heard, "Finish one of them")
        self.go_on(PAUSE)
        self.hears("takes no more parts", 2)

    def hears(self, message, number, **more):
        answer = self.send(self.part_request(number, **more))
        self.assertEqual(answer.status, 403)
        self.assertRegex(answer.found["message"], message)
        self.heard = answer.found["details"]["remediation"]


class Crashing(PartsCase, EndingCase):
    def test_a_part_is_there_with_its_record_or_not_at_all(self):
        for moment, is_done in MOMENTS.items():
            with self.subTest(moment=moment):
                self.doCleanups()
                self.setUp()
                self.add(1)
                self.end_after(moment, self.part_request(2))
                found = self.select("SELECT parts FROM drafts")
                self.assertEqual(found, [(1 + is_done,)])
                self.assertEqual(len(self.written()), 1 + is_done)
                self.add(2 + is_done, last=True)


class Counting(PartsCase):
    """The Oracle hears of a report, and not of each part."""

    def untold(self):
        return [name for (name,) in self.select("SELECT decision_id FROM untold_acts")]

    def test_a_report_is_one_act(self):
        for number in range(1, 4):
            self.confirm(self.add(number))
            self.assertEqual(self.untold(), [])
        record = self.add(4, last=True)
        self.assertEqual(self.untold(), [record["record_id"]])
        (seen,) = self.confirm(record)
        self.assertEqual(seen["content"]["decision_hash"], HASH)


if __name__ == "__main__":
    unittest.main()
