"""One way from evidence to Library, whoever collected the evidence."""

import json
import subprocess
import sys
from dataclasses import replace
from unittest import main

import rfc8785
from kinetic_trust_library import ValidationError

from kinetic_trust_service.server.common.sources import (
    BreachUnknown,
    ObligationsUnknown,
    Sources,
    measure,
)
from kinetic_trust_service.v3 import providers
from kinetic_trust_service.v3.readiness import install_readiness
from tests.test_local_v3 import LocalCase

NOW = 1000


class SourcesCase(LocalCase):
    def setUp(self):
        super().setUp()
        self.install()

    def install(self):
        # This also completes the profile's own digests.
        install_readiness(self.profile, 1, "sha256", NOW)
        self.policy = providers.modeled_policy(self.profile, "sha256", None)
        self.evidence = providers.modeled_evidence(
            self.profile, self.current, "sha256", NOW, evaluated_at=NOW
        )

    def compute(self, evidence=None, *, evaluated_at=NOW, operation=None):
        evidence = evidence or self.evidence
        asked = operation or self.profile["operation"]
        sources = Sources(
            self.policy, self.profile["operation"], lambda evaluated_at: evidence
        )
        core, _, _ = sources.compute(rfc8785.dumps(asked), evaluated_at=evaluated_at)
        return core

    def score(self, *arguments, **options):
        core = self.compute(*arguments, **options)
        return measure(core, self.profile["deployment"])[0]

    def with_reading(self, feed, signal, **changes):
        readings = json.loads(json.dumps(self.evidence.readings))
        readings[feed][signal].update(changes)
        return replace(self.evidence, readings=readings)


class EvidenceTests(SourcesCase):
    def test_evidence_is_judged_at_the_moment_when_it_was_taken(self):
        """A reading that was in time in that second can be too old within it."""
        taken = NOW * 1000 + 900
        oldest = taken - 5000
        reading = ("feed-01", "world.security.anomaly_score")
        for observed_at, known in ((oldest, True), (oldest - 1, False)):
            with self.subTest(observed_at=observed_at):
                evidence = replace(
                    self.with_reading(*reading, observed_at_ms=observed_at),
                    taken_at=taken,
                )
                self.assertEqual(self.score(evidence) is not None, known)

    def test_evidence_from_the_second_before_still_counts(self):
        evidence = replace(self.evidence, taken_at=NOW * 1000 - 40)
        for readings in evidence.readings.values():
            for reading in readings.values():
                reading["observed_at_ms"] = NOW * 1000 - 50
        self.assertEqual(self.score(evidence), self.score())

    def test_evidence_from_after_the_decision_is_refused(self):
        """Only a clock that was set back can cause this."""
        with self.assertRaises(ValidationError):
            self.compute(replace(self.evidence, taken_at=NOW * 1000 + 1000))

    def test_a_reading_from_the_future_does_not_count(self):
        evidence = self.with_reading(
            "feed-01", "world.security.anomaly_score", observed_at_ms=NOW * 1000 + 1
        )
        self.assertIsNone(self.score(evidence))

    def test_a_feed_that_never_answered_leaves_the_score_unknown(self):
        for left in ({}, {"feed-01": {}}):
            with self.subTest(left=left):
                readings = {**self.evidence.readings, **left}
                if not left:
                    del readings["feed-01"]
                evidence = replace(self.evidence, readings=readings)
                self.assertIsNone(self.score(evidence))

    def test_an_independent_backup_answers_for_a_silent_feed(self):
        signal, feeds = "world.security.anomaly_score", {}
        for vendors, known in ((("one", "two"), True), (("one", "one"), False)):
            for name, vendor in zip(("feed-01", "feed-05"), vendors):
                feeds[name] = dict(
                    populates=[signal],
                    independence_group=f"vendor-{vendor}",
                    independence_evidence="https://example.com/evidence/vendors",
                )
            self.profile["deployment"]["feeds"].update(feeds)
            self.install()
            readings = dict(self.evidence.readings)
            del readings["feed-01"]
            with self.subTest(vendors=vendors):
                evidence = replace(self.evidence, readings=readings)
                self.assertEqual(self.score(evidence) is not None, known)

    def test_no_answer_is_not_the_same_as_nothing(self):
        for member, error in (
            ("breaches", BreachUnknown),
            ("ledger", BreachUnknown),
            ("obligations", ObligationsUnknown),
        ):
            with self.subTest(member=member), self.assertRaises(error):
                self.compute(replace(self.evidence, **{member: None}))

    def test_a_framework_that_did_not_answer_stops_the_action(self):
        core = self.compute(replace(self.evidence, soul={}))
        self.assertEqual(core.soul.state.name, "UNDETERMINED")

    def test_the_sources_answer_for_one_operation_only(self):
        other = {**self.profile["operation"], "request_id": "operation-2"}
        with self.assertRaisesRegex(ValidationError, "another operation"):
            self.compute(operation=other)

    def test_evidence_has_a_json_form(self):
        """It travels between programs, so nothing in it may need more than JSON."""
        members = {
            name: json.loads(rfc8785.dumps(value))
            for name, value in vars(self.evidence).items()
        }
        self.assertEqual(replace(self.evidence, **members), self.evidence)


class PackageTests(LocalCase):
    def test_the_simulation_needs_none_of_the_servers_packages(self):
        script = (
            "import sys\n"
            "from kinetic_trust_service.v3 import local\n"
            "print(sorted({'h2', 'httpcore'} & set(sys.modules)))\n"
        )
        done = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, check=True
        )
        self.assertEqual(done.stdout.strip(), "[]")


if __name__ == "__main__":
    main()
