"""KTP's software profile: six pieces of evidence, and what follows from them."""

import json
import unittest
from dataclasses import replace
from fractions import Fraction

from kinetic_trust_library.v3.software_evidence import (
    InstalledSoftwareEvidenceVerifier,
    software_binding,
)

from kinetic_trust_service.server.common.execution import (
    KIND,
    Asked,
    Found,
    SoftwareProfile,
)
from kinetic_trust_service.server.common.forms import DeclarationRefused
from kinetic_trust_service.server.common.profiles import ZoneRules
from kinetic_trust_service.server.common.rules import ALGORITHM, digest
from kinetic_trust_service.server.common.supervisors import read_supervisors

from .test_rules import STORE, body, changed
from .test_supervisors import supervision
from .zone import AGENT, REPORT, ZONE, with_backup, zone_rules

NOW = 1_800_000_000
KEY_OF_RULES = "execution_profile_digest"
PARAMETERS = b'{"text":"A report"}'
KINDS = (
    "resource_pressure",
    "control_latency",
    "operation_assessment",
    "repair_path",
    "supervision_availability",
    "invalidation",
)
# What the draft takes from the trust for an action that is this hard to undo.
CALM = 1 - 0.1 * 0.1
KEY = {
    "subject": "oracle:zone:test:oracle-1",
    "zone_id": ZONE,
    "purpose": KIND,
    "kid": "key-1",
    "kty": "EC",
    "alg": "ES256",
    "crv": "P-256",
    "x": "x",
    "y": "y",
    "revoked": False,
    "not_before": NOW - 100,
    "not_after": NOW + 100,
}


def seconds(text):
    return NOW + text


def ms(offset):
    """Return a moment in milliseconds, from so many seconds after now."""
    return int((NOW + offset) * 1000)


def reading(raw, offset=-1):
    return {"raw": raw, "observed_at_ms": ms(offset), "observation_id": "reading-1"}


def rest(**changes):
    return changed("execution", {**zone_rules()["execution"], **changes})


class SoftwareCase(unittest.TestCase):
    declared = supervision()

    def setUp(self):
        self.use(zone_rules())

    def use(self, rules, supervisors=True):
        self.rules = ZoneRules(body(rules))
        found = read_supervisors(self.declared, ZONE) if supervisors else None
        self.profile = SoftwareProfile(self.rules, found)
        feeds = self.rules.signals[self.rules.execution.load].feeds
        self.feed, self.others = feeds[0].name, [feed.name for feed in feeds[1:]]

    def asked(self, parameters=PARAMETERS, **changes):
        operation = self.rules.operation(REPORT, agent=AGENT, request_id="request-1")
        operation["parameters"] = json.loads(parameters)
        return replace(
            Asked.about(
                operation,
                session=digest({"session": 1}),
                sizes={"effectBytes": 19, "affectedObjects": 1, "fanoutTargets": 1},
            ),
            **changes,
        )

    def found(self, **changes):
        return replace(
            Found(
                at=NOW,
                readings={self.feed: {STORE: reading(0)}},
                stop={"took_ms": 0, "measured_at": ms(-3)},
                attestation={
                    "readiness_epoch": 4,
                    "checks": [
                        {"check_id": "permissions", "observed_at": NOW - 50},
                        {"check_id": "rollback", "observed_at": NOW - 60},
                    ],
                },
                there={"assisted": ms(-20), "regulated": ms(-10)},
                state={"run": "run-1", "epoch": 7, "revision": 9, "former": None},
                restrictions=[],
                active=True,
            ),
            **changes,
        )

    def pieces(self, **changes):
        asked = self.asked()
        found = self.profile.six(asked, self.found(**changes))
        return {record["kind"]: record for record, _ in found}

    def judge(self, trust=100, *, known=True, least="stable", **changes):
        return self.profile.judge(
            self.asked(), self.found(**changes), trust=trust, known=known, least=least
        )


class SixPieces(SoftwareCase):
    def test_everything_that_the_profile_asks_for(self):
        asked, found = self.asked(), self.found()
        pieces = self.profile.six(asked, found)
        self.assertEqual([record["kind"] for record, _ in pieces], list(KINDS))
        scope = {
            "request_digest": digest(self.profile.binding(asked)),
            "target_revision": "urn:ktp:revision:"
            + self.rules.actions[REPORT].scope["environment_digest"],
            "recovery_boundary": self.rules.replay_domain,
        }
        for record, original in pieces:
            with self.subTest(record["kind"]):
                self.assertEqual(record["scope"], scope)
                self.assertEqual(record["epoch"], 7)
                self.assertEqual(record["evidence_digest"], digest(original))
                self.assertTrue(record["source"].startswith("urn:ktp:source:zone:test"))

    def test_what_each_one_says(self):
        six = self.pieces(readings={self.feed: {STORE: reading(25, -2)}})
        said = {
            kind: (six[kind]["value"], six[kind]["observed_at"] - NOW) for kind in KINDS
        }
        domain = self.profile.novelty_domain(REPORT)
        self.assertEqual(
            said,
            {
                "resource_pressure": (0.25, -2),
                "control_latency": (0, -3),
                "operation_assessment": (
                    {"irreversibility": 0.1, "novelty": 0, "novelty_domain": domain},
                    -60,
                ),
                "repair_path": (True, -60),
                "supervision_availability": (True, -20),
                "invalidation": ({"status": "active", "consumption_epoch": 7}, 0),
            },
        )
        levels = six["supervision_availability"]["available_supervision_levels"]
        self.assertEqual(levels, ["assisted", "regulated"])
        ages = {kind: six[kind]["max_age_seconds"] for kind in KINDS}
        # The draft asks the store every second, and it is silent after 5.
        self.assertEqual(
            ages,
            {
                "resource_pressure": 5,
                "control_latency": 30,
                "operation_assessment": 86400,
                "repair_path": 86400,
                "supervision_availability": 300,
                "invalidation": 2,
            },
        )

    def test_the_time_of_each_one_is_its_number(self):
        six = self.pieces()
        numbers = {kind: six[kind]["sequence"] for kind in KINDS}
        self.assertEqual(
            numbers,
            {
                "resource_pressure": ms(-1),
                "control_latency": ms(-3),
                "operation_assessment": 4,
                "repair_path": 4,
                "supervision_availability": ms(-20),
                "invalidation": 9,
            },
        )

    def test_the_load_counts_as_long_as_it_is_fresh_in_the_next_second_too(self):
        """After five seconds, KTP-SENSORS calls it stale."""
        for offset, known in ((-3, True), (-4, False), (-7, False), (1, False)):
            with self.subTest(offset):
                six = self.pieces(readings={self.feed: {STORE: reading(0, offset)}})
                found = six["resource_pressure"]
                self.assertEqual(found["value"], 0 if known else None)
                self.assertEqual(found["observed_at"], NOW + (offset if known else 0))

    def test_nobody_reports_the_load(self):
        for readings in ({}, {self.feed: {}}):
            six = self.pieces(readings=readings)
            self.assertIsNone(six["resource_pressure"]["value"])
            self.assertEqual(six["resource_pressure"]["observed_at"], NOW)

    def test_another_sensor_stands_in_for_a_silent_one(self):
        self.use(with_backup(STORE))
        readings = {
            self.feed: {STORE: reading(10, -1)},
            self.others[0]: {STORE: reading(80, -1)},
        }
        self.assertEqual(
            self.pieces(readings=readings)["resource_pressure"]["value"], 0.1
        )
        readings[self.feed] = {STORE: reading(10, -4)}
        self.assertEqual(
            self.pieces(readings=readings)["resource_pressure"]["value"], 0.8
        )

    def test_a_load_is_rounded_against_the_agent(self):
        readings = {self.feed: {STORE: reading(100 / 3)}}
        self.assertEqual(
            self.pieces(readings=readings)["resource_pressure"]["value"], 0.333334
        )

    def test_a_scale_that_is_too_fine_for_the_usual_numbers(self):
        calm, rules = 10**15, zone_rules()
        rules["sensors"][STORE] |= {"calm": calm, "alarm": calm + 1}
        self.use(rules)
        # The difference of the two would be 0.75.
        readings = {self.feed: {STORE: reading(calm + 0.8)}}
        found = self.pieces(readings=readings)["resource_pressure"]["value"]
        self.assertEqual(found, 0.8)

    def test_nobody_knows_how_long_a_stop_takes(self):
        for stop in (
            None,
            {"took_ms": None, "measured_at": ms(-1)},
            # It counts for 30 seconds, and has to count in the next one as well.
            {"took_ms": 5, "measured_at": ms(-29)},
        ):
            with self.subTest(stop):
                found = self.pieces(stop=stop)["control_latency"]
                self.assertEqual((found["value"], found["observed_at"]), (None, NOW))
        stop = {"took_ms": 5, "measured_at": ms(-28)}
        self.assertEqual(self.pieces(stop=stop)["control_latency"]["value"], 5)

    def test_a_level_needs_everybody_who_has_to_agree(self):
        for there, levels, oldest in (
            ({"assisted": ms(-20), "regulated": None}, ["assisted"], -20),
            ({"assisted": None, "regulated": ms(-10)}, ["regulated"], -10),
            (
                {"assisted": ms(-298), "regulated": ms(-10)},
                ["assisted", "regulated"],
                -298,
            ),
            ({"assisted": ms(-299), "regulated": ms(-10)}, ["regulated"], -10),
            ({"assisted": None, "regulated": None}, [], 0),
        ):
            with self.subTest(there):
                found = self.pieces(there=there)["supervision_availability"]
                self.assertEqual(found["available_supervision_levels"], levels)
                self.assertEqual(found["value"], bool(levels))
                self.assertEqual(found["observed_at"], NOW + oldest)

    def test_nobody_supervises_at_a_level_without_people(self):
        """Whoever says so is wrong. The rules know better."""
        self.declared = supervision(regulated=[])
        self.use(zone_rules())
        found = self.pieces()["supervision_availability"]
        self.assertEqual(found["available_supervision_levels"], ["assisted"])
        self.use(zone_rules(), supervisors=False)
        self.assertFalse(self.pieces()["supervision_availability"]["value"])

    def test_a_test_without_a_way_back(self):
        attestation = self.found().attestation
        del attestation["checks"][1]
        found = self.pieces(attestation=attestation)
        self.assertIs(found["repair_path"]["value"], False)
        self.assertIsNone(found["operation_assessment"]["value"])

    def test_something_was_revoked(self):
        found = self.pieces(active=False)["invalidation"]["value"]
        self.assertEqual(found, {"status": "revoked", "consumption_epoch": 7})


class Trust(SoftwareCase):
    """How much of the trust is left for this action in this moment."""

    def trust(self, trust=50, **changes):
        return self.judge(trust, **changes)["environmentalCapacity"]

    def loaded(self, raw):
        return {"readings": {self.feed: {STORE: reading(raw)}}}

    def test_a_calm_moment(self):
        self.assertEqual(self.trust(50), 49.5)
        self.assertAlmostEqual(self.trust(50), 50 * CALM)

    def test_each_condition_takes_its_share(self):
        stop = {"took_ms": 500, "measured_at": ms(-1)}
        nobody = {"assisted": None, "regulated": None}
        for changes, left in (
            (self.loaded(100), 0.8),
            (self.loaded(50), 0.9),
            ({"stop": stop}, 0.95),
            ({"there": nobody}, 0.95),
            ({**self.loaded(50), "stop": stop, "there": nobody}, 0.9 * 0.95 * 0.95),
        ):
            with self.subTest(changes):
                self.assertAlmostEqual(self.trust(**changes), 50 * CALM * left)

    def test_what_nobody_knows_counts_as_the_worst(self):
        worst = self.trust(**self.loaded(100))
        self.assertEqual(self.trust(readings={}), worst)
        late = self.trust(stop={"took_ms": 1000, "measured_at": ms(-1)})
        self.assertEqual(self.trust(stop=None), late)
        slower = self.trust(stop={"took_ms": 9000, "measured_at": ms(-1)})
        self.assertEqual(slower, late)

    def test_it_never_rises_if_anything_gets_worse(self):
        """KTP's software profile wants this of each of the conditions."""
        loads = [self.loaded(raw) for raw in (0, 0.0001, 33.3, 66.7, 99.9, 100)]
        loads.append({"readings": {}})
        stops = [{"took_ms": n, "measured_at": ms(-1)} for n in (0, 1, 333, 1000)]
        stops = [{"stop": stop} for stop in (*stops, None)]
        levels = ("assisted", "regulated")
        people = [{"there": dict.fromkeys(levels, at)} for at in (ms(-1), None)]
        for trust in (0, 0.1, 36.533090129384, 99.999999999999, 100):
            for changes in (loads, stops, people):
                found = [self.trust(trust, **each) for each in changes]
                self.assertEqual(found, sorted(found, reverse=True))
                self.assertLessEqual(found[0], trust)

    def test_an_action_that_is_harder_to_undo(self):
        found = []
        for value in (0, 0.25, 0.5, 1):
            self.use(changed(f"actions/{REPORT}/irreversibility", value))
            found.append(self.trust(50))
        self.assertEqual(found, [50, 48.75, 47.5, 45])

    def test_it_is_rounded_against_the_agent(self):
        self.use(changed("execution/shares/irreversibility", 1))
        for trust in (1 / 3 * 10, 36.533090129384, 99.999999999999, 0.1, 7e-9):
            exact = Fraction(str(trust)) * Fraction(9, 10)
            found = Fraction(str(self.trust(trust)))
            self.assertLessEqual(found, exact)
            self.assertAlmostEqual(found, exact, 9)

    def test_every_share_can_be_the_whole(self):
        self.use(changed("execution/shares/load", 1))
        self.assertEqual(self.trust(**self.loaded(100)), 0)


class Vetoed(SoftwareCase):
    """Library wants KTP's code whenever the numbers alone stop an action."""

    def test_whose_fault_it_is(self):
        code = "KINETIC_CAPACITY_EXCEEDED"
        for margins, trust, expected in (
            # The demand is 20, and 0.99 of the trust is left.
            ({}, 20.3, None),
            ({}, 20 / 0.99, code),
            ({}, 20.1, code),
            ({}, 0, code),
            ({"veto": 0.03}, 20.3, code),
            ({"veto": 0.03}, 21, None),
        ):
            with self.subTest(margins=margins, trust=trust):
                rules = changed("margins/veto", margins.get("veto", 0))
                self.use(rules)
                found = self.judge(trust)
                self.assertEqual(found.get("policyCode"), expected)
                if expected:
                    self.assertEqual(found["supervision"], "silent_veto")


class Judged(SoftwareCase):
    def test_a_usual_action(self):
        found = self.judge(30)
        self.assertEqual(
            found,
            {
                "autonomyDemand": 20,
                "environmentalCapacity": 29.7,
                "capacityKnown": True,
                "repairPathVerified": True,
                "supervisionAvailable": True,
                "supervision": "stable",
                "rationale": ["irreversibility takes 0.01 of the trust"],
                "tightenedConstraints": {
                    "profile": "software-substrate-execution-v1",
                    "ceilings": [
                        {"magnitude": "effectBytes", "max": 19},
                        {"magnitude": "affectedObjects", "max": 1},
                        {"magnitude": "fanoutTargets", "max": 1},
                    ],
                },
            },
        )

    def test_nothing_takes_anything(self):
        self.use(changed(f"actions/{REPORT}/irreversibility", 0))
        self.assertEqual(self.judge(30)["rationale"], ["nothing takes from the trust"])

    def test_the_level_rises_when_trust_gets_scarce(self):
        found = {}
        for trust in range(19, 31):
            found.setdefault(self.judge(trust)["supervision"], trust)
        margins = zone_rules()["margins"]
        self.assertEqual(
            list(found),
            ["silent_veto", "regulated", "assisted", "metacognitive", "stable"],
        )
        for level, name in (("stable", "allow"), ("metacognitive", "metacognitive")):
            left = self.judge(found[level])["environmentalCapacity"]
            self.assertGreaterEqual(1 - 20 / left, margins[name])

    def test_too_little_trust(self):
        found = self.judge(19)
        self.assertEqual(found["supervision"], "silent_veto")
        self.assertEqual(found["policyCode"], "KINETIC_CAPACITY_EXCEEDED")
        sizes = {each["max"] for each in found["tightenedConstraints"]["ceilings"]}
        self.assertEqual(sizes, {0})

    def test_nobody_is_there_who_could_agree(self):
        nobody = {"assisted": None, "regulated": None}
        found = self.judge(100, least="assisted", there=nobody)
        self.assertEqual(found["supervision"], "silent_veto")
        self.assertIs(found["supervisionAvailable"], False)
        # There would be enough trust.
        self.assertNotIn("policyCode", found)
        only = {"assisted": None, "regulated": ms(-1)}
        self.assertEqual(
            self.judge(100, least="assisted", there=only)["supervision"], "silent_veto"
        )
        # The agent checks itself.
        found = self.judge(100, least="metacognitive", there=nobody)
        self.assertEqual(found["supervision"], "metacognitive")

    def test_somebody_else_asked_for_more(self):
        for level in ("stable", "metacognitive", "assisted", "regulated"):
            self.assertEqual(self.judge(100, least=level)["supervision"], level)

    def test_without_every_number_somebody_has_to_agree(self):
        for changes in ({"readings": {}}, {"known": False}):
            with self.subTest(changes):
                found = self.judge(100, **changes)
                self.assertIs(found["capacityKnown"], False)
                self.assertEqual(found["supervision"], "assisted")

    def test_an_action_that_nobody_could_take_back(self):
        found = self.judge(100, attestation={"readiness_epoch": 4, "checks": []})
        self.assertIs(found["repairPathVerified"], False)
        self.assertEqual(found["supervision"], "silent_veto")

    def test_a_size_is_never_more_than_the_operator_grants(self):
        sizes = {"effectBytes": 5000, "affectedObjects": 1, "fanoutTargets": 1}
        found = self.profile.judge(
            self.asked(sizes=sizes), self.found(), trust=100, known=True, least="stable"
        )
        self.assertEqual(found["tightenedConstraints"]["ceilings"][0]["max"], 1000)


class Installed(SoftwareCase):
    """Library accepts these profiles, and the same evidence for two seconds."""

    def evaluate(self, now=NOW, **changes):
        asked, found = self.asked(), self.found(**changes)
        result = self.profile.judge(asked, found, trust=50, known=True, least="stable")
        source = self.profile.source(
            asked, found, keys={"key-1": KEY}, assessed=result, least="stable"
        )
        operation = self.rules.operation(REPORT, agent=AGENT, request_id="request-1")
        operation["parameters"] = json.loads(PARAMETERS)
        verifier = InstalledSoftwareEvidenceVerifier(
            self.rules.policy.deployment, self.profile.evidence, source, ALGORITHM
        )
        return verifier.evaluate(
            actual_operation=operation, evaluated_at=now, clock_healthy=True
        )

    def test_the_evidence_is_current(self):
        for now in (NOW, NOW + 1):
            found = self.evaluate(now)
            self.assertEqual(found.reason, "SOFTWARE_EVIDENCE_CURRENT")
            self.assertEqual(found.expires_at, NOW + 2)
            self.assertEqual((found.consumption_epoch, found.state_revision), (7, 9))

    def test_it_is_over_after_that(self):
        with self.assertRaisesRegex(Exception, "scope"):
            self.evaluate(NOW + 2)

    def test_the_oldest_evidence_that_counts(self):
        """Nothing that this module lets count is too old a second later."""
        found = self.evaluate(
            NOW + 1,
            readings={self.feed: {STORE: reading(0, -3)}},
            stop={"took_ms": 1, "measured_at": ms(-28)},
            there={"assisted": ms(-298), "regulated": ms(-298)},
        )
        self.assertEqual(found.reason, "SOFTWARE_EVIDENCE_CURRENT")

    def test_what_is_missing_has_a_name(self):
        slow = {"took_ms": 1001, "measured_at": ms(-1)}
        for changes, reason in (
            ({"stop": None}, "SOFTWARE_CONTROL_LATENCY_UNAVAILABLE"),
            ({"stop": slow}, "SOFTWARE_CONTROL_LATENCY"),
            ({"active": False}, "SOFTWARE_INVALIDATED"),
        ):
            with self.subTest(reason):
                found = self.evaluate(**changes)
                self.assertEqual((found.valid, found.reason), (False, reason))

    def test_without_the_load_somebody_can_still_agree(self):
        found = self.evaluate(readings={})
        self.assertEqual(found.reason, "SOFTWARE_EVIDENCE_CURRENT")
        self.assertEqual(found.undefined_classes, ("resource_pressure",))

    def test_another_rule_makes_another_profile(self):
        """The signature is about the rules by which the trust was measured."""

        def name():
            return json.loads(self.profile.evidence)[KEY_OF_RULES]

        seen = {name()}
        for path, value in (
            ("execution/longest_stop_ms", 900),
            ("execution/shares/load", 0.3),
            ("execution/max_age_seconds/stop", 40),
            (f"actions/{REPORT}/irreversibility", 0.3),
        ):
            self.use(changed(path, value))
            seen.add(name())
            self.assertEqual(self.profile.binding(self.asked())[KEY_OF_RULES], name())
        self.assertEqual(len(seen), 5)


class Names(SoftwareCase):
    def test_none_could_mean_more_than_one_thing(self):
        """KTP takes only literal names in a signed software decision, and the rules
        take no others."""
        software_binding(self.profile.binding(self.asked()))
        for name in ("urn:example:*", "urn:example:?", "urn:[a]", "urn:{a}", "u r n"):
            rules = zone_rules()
            rules["boundary"]["resources"] = [name]
            rules["actions"][REPORT]["resource"] = name
            with self.subTest(name), self.assertRaises(DeclarationRefused):
                self.use(rules)
