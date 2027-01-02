"""The rules of a zone: from the operator's words to what Library needs."""

import copy
import json
import re
import unittest
from pathlib import Path
from types import SimpleNamespace

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kinetic_trust_library.v3.ambient_ledger import compose_ambient_ledger
from kinetic_trust_library.v3.api import (
    InstalledParameterRange,
    SoftwareResilienceTotal,
    add_software_resilience,
)

from kinetic_trust_service.server.common.forms import DeclarationRefused
from kinetic_trust_service.server.common.profiles import ZoneRules
from kinetic_trust_service.server.common.rules import RULES
from kinetic_trust_service.server.common.sources import Evidence, Sources, measure

from .zone import (
    AGENT,
    PARTS,
    RANGE,
    REPORT,
    ZONE,
    assessor_key,
    parted_rules,
    ranged_rules,
    zone_rules,
)

NOW = 1_800_000_000
CUSTOMER = {"class": "customer", "review_route": "https://example.com/review"}
ANOMALY = "world.security.anomaly_score"
CONTROLLER = "body.hardware.bmc_reachable"
STORE = "world.digital.disk_utilization"


def body(rules=None, **changes):
    """Return the parts of a declaration that the rules depend on."""
    return {
        "zone": ZONE,
        "programs": {
            "oracle": {"name": "oracle-1", "host": "oracle.example", "port": 8443},
            "pep": {"name": "pep-1", "host": "pep.example", "port": 8445},
        },
        "replay_domain": 1,
        "rules": zone_rules() if rules is None else rules,
        **changes,
    }


def changed(path, value, *, remove=True):
    """Return the rules with one member replaced, or removed if the value is None."""
    rules = zone_rules()
    *parents, last = path.split("/")
    part = rules
    for name in parents:
        part = part[int(name) if name.isdigit() else name]
    if value is None and remove:
        del part[last]
    else:
        part[int(last) if last.isdigit() else last] = value
    return rules


def act(friction=0.9):
    return {
        "friction": friction,
        "friction_category": "CRISIS",
        "action_risk": 0.999,
        "outcome": "success",
    }


def evidence(rules, values=None):
    """Return evidence in which every sensor is calm, except for ``values``."""
    found, observed = values or {}, NOW * 1000
    readings = {}
    for signal, sensor in rules.signals.items():
        for feed in sensor.feeds:
            value = found.get(feed.name, sensor.calm)
            readings[feed.name] = {
                signal: {
                    **sensor.reading(value),
                    "observed_at_ms": observed,
                    "observation_id": feed.name,
                }
            }
    head = "sha256:" + "0" * 64
    return Evidence(
        taken_at=observed,
        agent={
            "generation": 7,
            "identity_assurance_level": 3,
            "trajectory_length": 20_000,
            "peer_score": 0,
            "additional_ceilings": {},
            "resilience_total": add_software_resilience(
                SoftwareResilienceTotal(),
                [{**act(), "attestation_id": f"act-{index}"} for index in range(100)],
            ).record(),
        },
        readings=readings,
        soul={"example-registry": {"state": "clear", "constraint": None}},
        breaches=[],
        ledger={
            "ledger_head": head,
            "window_ledger_head": head,
            "accountable_roots": 1,
            "consequential": True,
            "reproduction_at_idle": 0,
            **compose_ambient_ledger(rules.policy.ambient, (), evaluated_at=NOW),
        },
        obligations=[],
        roots=[],
    )


def compute(rules, values=None, action=REPORT):
    """Let Library evaluate one action. Return its core reading and the score."""
    known = evidence(rules, values)
    operation = rules.operation(action, agent=AGENT, request_id="request-1")
    sources = Sources(rules.policy, operation, lambda evaluated_at: known)
    core, _, _ = sources.compute(rfc8785.dumps(operation), evaluated_at=NOW)
    return core, measure(core, json.loads(rules.policy.deployment))[0]


class Draft(unittest.TestCase):
    def test_the_draft_leaves_open_what_only_the_operator_can_say(self):
        with self.assertRaises(DeclarationRefused):
            ZoneRules(body(copy.deepcopy(RULES)))
        for path in (
            "soul_veto/frameworks",
            "external_root/adjudicator",
            "boundary/jurisdictions",
            "boundary/authority_limits",
            "boundary/affected_outside",
            "repair/route",
            "assessors",
            f"actions/{REPORT}/affected_outside",
            f"actions/{REPORT}/assessment/specification",
        ):
            part = RULES
            for name in path.split("/"):
                part = part[name]
            with (
                self.subTest(path=path),
                self.assertRaisesRegex(DeclarationRefused, path.replace("/", ".")),
            ):
                ZoneRules(body(changed(path, part, remove=False)))

    def test_the_windows_together_begin_after_1970(self):
        """Before that Library knows no time, and would refuse every account."""
        year = 366 * 86_400
        for windows, right in ((40, True), (41, False)):
            rules = zone_rules()
            rules["repair"].update(window_seconds=year, windows=windows)
            with self.subTest(windows=windows):
                if right:
                    start, _ = ZoneRules(body(rules)).windows(1_700_000_000)[0]
                    self.assertGreater(start, 0)
                else:
                    with self.assertRaisesRegex(DeclarationRefused, "than 40 years"):
                        ZoneRules(body(rules))

    def test_the_rest_of_the_draft_works(self):
        rules = ZoneRules(body())
        core, score = compute(rules)
        self.assertEqual(score, 30)
        self.assertTrue(core.capacity.capacity_known)
        self.assertEqual(core.classified_demand.demand, 20)


class Checked(unittest.TestCase):
    def test_every_member_is_checked(self):
        action = f"actions/{REPORT}"
        sensor = f"sensors/{ANOMALY}"
        key = "assessors/assessor-key-1"
        for path, value, *text in (
            ("version", None),
            ("version", 0),
            ("extra", 1),
            ("software", []),
            ("sensors/soul.temporal.action_rate", 5),
            (f"{sensor}/feeds", {}),
            (f"sensors/{CONTROLLER}/labels", []),
            (f"sensors/{CONTROLLER}/labels", {" ": 0, "unreachable": 1}),
            ("external_root/adjudicator", 5),
            ("repair/windows", 61),
            ("repair/classes/act-outside-decision/other", 1),
            ("assessors", []),
            ("assessors/a b", assessor_key(), "rules.assessors: .a b"),
            (key, [], "rules.assessors.assessor-key-1.alg: "),
            ("actions", []),
            (action, []),
            (f"{action}/assessment", []),
            (f"{action}/assessment/specification", None),
            ("software/service", None),
            ("software/library", ""),
            ("risk_factors", {}),
            ("risk_factors/trust_trend", None),
            ("risk_factors/trust_trend/other", 1),
            ("risk_factors/trust_trend/signals", []),
            ("risk_factors/trust_trend/weight", 0.5, "rules: .* weights must sum"),
            (
                "risk_factors/trust_trend/weight",
                "0.18",
                "rules: .* at risk_factors/trust_trend/weight",
            ),
            (
                "risk_factors/trust_trend/signals",
                ["world.security.unknown"],
                "rules.sensors: .*unknown is missing",
            ),
            (
                "risk_factors/trust_trend/aggregation",
                {"method": "guess"},
                "rules: factor aggregation",
            ),
            *(
                ("risk_factors/trust_trend/aggregation", value, "rules.*aggregation")
                for value in (
                    "weighted_average",
                    None,
                    {},
                    {"method": 5},
                    {"method": "weighted_average", "parameters": 5},
                    {"method": "weighted_average", "parameters": {"weights": 5}},
                    {"method": "weighted_average", "parameters": {"weights": []}},
                    {"method": "weighted_average", "parameters": {"weights": ["1"]}},
                )
            ),
            ("aliases", {"unknown": ANOMALY}, "rules: .* alias"),
            ("sensors", {}),
            (sensor, None),
            ("sensors/world.time.unused", {"calm": 0, "alarm": 1, "feeds": []}),
            (f"{sensor}/calm", None),
            (f"{sensor}/calm", "0"),
            (f"{sensor}/calm", True),
            (f"{sensor}/alarm", 0, "rules.sensors.*: calm and alarm are the same"),
            (f"{sensor}/labels", {"a": 0, "b": 1}, "rules.sensors.*: alarm is unknown"),
            (f"{sensor}/feeds", []),
            (f"{sensor}/feeds/0/feed", "Feed 1"),
            (f"{sensor}/feeds/0/sensor", "sensor:zone:test:monitor"),
            (f"{sensor}/feeds/0/interval_ms", 99),
            (f"{sensor}/feeds/0/interval_ms", 0),
            (
                f"sensors/{STORE}/feeds/0/interval_ms",
                999,
                "rules.sensors.*feeds: the load .* once per second",
            ),
            (f"{sensor}/feeds/0/other", 1),
            (f"{sensor}/feeds/0/independence", "group"),
            (
                f"{sensor}/feeds/0/independence",
                {"group": "", "evidence": "sha256:1"},
                "rules.sensors.*.independence.group: ",
            ),
            (f"sensors/{CONTROLLER}/labels", {"reachable": 0}),
            (
                f"sensors/{CONTROLLER}/labels",
                {"reachable": 0, "unreachable": 2},
                "rules.sensors.*labels.unreachable: needs a number from 0 to 1",
            ),
            (f"sensors/{CONTROLLER}/labels", {"reachable": 0, "unreachable": 0}),
            (f"sensors/{CONTROLLER}/labels", {"reachable": 0.5, "unreachable": 1}),
            ("soul_veto", None),
            ("soul_veto/other", 1),
            ("soul_veto/frameworks", ["a", "a"]),
            ("external_root/hop_bound", 13),
            ("external_root/other", 1),
            ("boundary/other", 1),
            ("boundary/resources", []),
            ("boundary/jurisdictions", ["a", "a"]),
            ("boundary/authority_limits", ["a", "a"]),
            (
                "boundary/affected_outside",
                [{**CUSTOMER, "review_route": 5}],
                "rules.boundary.affected_outside.review_route: ",
            ),
            ("boundary/entitled_subjects", ["guarantor", "person"]),
            ("boundary/entitled_subjects", []),
            ("boundary/affected_outside", [{"class": "customer"}]),
            ("boundary/affected_outside", [CUSTOMER, CUSTOMER]),
            ("mass_ceiling", None),
            ("mass_ceiling", 101),
            ("mass_ceiling", True),
            ("margins/veto", None),
            ("margins/veto", 0.05, "rules.margins: each has to be higher"),
            ("margins/allow", 1.5),
            ("margins/allow", "0.2"),
            ("repair/other", 1),
            ("repair/window_seconds", 0),
            ("repair/window_seconds", 59),
            ("repair/windows", 1.5),
            ("repair/windows", 0),
            ("repair/capacity", 0),
            ("repair/criticality", 1),
            ("repair/criticality", 0.5),
            ("repair/lineage_share", 0),
            ("repair/lineage_share", 1.1),
            ("repair/rest_seconds", -1),
            ("repair/recurrence", 0),
            ("repair/recurrence", 101),
            ("repair/recurrence", None),
            ("repair/recovery", None),
            ("repair/recovery/other", 1),
            ("repair/recovery/open", -1),
            ("repair/recovery/open", 0.5),
            ("repair/recovery/raised", 0),
            ("repair/recovery/away", 0),
            ("repair/recovery/margin", 0),
            ("repair/recovery/margin", "0.1", "rules.repair.recovery.margin"),
            (
                "repair/recovery/margin",
                0.5,
                "rules.repair.recovery.margin: .* below 1 / criticality",
            ),
            ("repair/classes", {}),
            ("repair/classes/act-outside-decision", None),
            ("repair/classes/other", {"delta": 0.25, "unrepaired_raise": 0.15}),
            ("repair/classes/act-outside-decision/delta", 0.09),
            ("repair/classes/act-outside-decision/unrepaired_raise", 0),
            ("repair/classes/act-outside-decision/unrepaired_raise", 1.1),
            (f"{key}/assessor", ""),
            (f"{key}/assessor", "a b"),
            (
                f"{key}/x",
                "AAAA",
                "rules.assessors.assessor-key-1: this is no EdDSA key",
            ),
            (
                f"{key}/x",
                "A" * 43,
                "rules.assessors.assessor-key-1: this is no EdDSA key",
            ),
            (f"{key}/alg", "none"),
            (f"{key}/alg", "ES256", "rules.assessors.assessor-key-1: y is missing"),
            (f"{key}/d", "secret"),
            (
                f"{key}/not_after",
                "2019-01-01T00:00:00Z",
                "rules.assessors.assessor-key-1: it ends",
            ),
            (f"{key}/not_before", 5),
            ("actions", {}),
            ("actions/any *", zone_rules()["actions"][REPORT], "rules.actions: .any"),
            (f"{action}/method", "GET"),
            (f"{action}/method", "put"),
            (f"{action}/path", "reports/2026"),
            (f"{action}/path", "/reports//2026"),
            (f"{action}/path", "/reports/../secret"),
            (f"{action}/path", "/reports/%32026"),
            (f"{action}/path", "/reports/2026/"),
            (f"{action}/path", "/v1/health"),
            (f"{action}/path", "/.well-known/ktp-zone"),
            (f"{action}/resource", "urn:ktp:resource:other"),
            (f"{action}/resource", None),
            (f"{action}/parameters", []),
            (f"{action}/parameter_range", 5),
            (f"{action}/parameter_range", 0),
            (f"{action}/parameter_range", ""),
            (f"{action}/parameter_range", {}),
            (f"{action}/parameter_range", {**RANGE, "version": "parameter-range-v2"}),
            (f"{action}/parameter_range", {**RANGE, "parameters": {}}),
            (f"{action}/class", "Write"),
            (f"{action}/demand", 0),
            (f"{action}/demand", 101),
            (f"{action}/demand", "20"),
            (f"{action}/demand", True),
            (f"{action}/limits", {}),
            (f"{action}/limits", {"max_bytes": 1000}),
            *(
                (f"{action}/limits/{name}", value)
                for name in ("effectBytes", "affectedObjects", "fanoutTargets")
                for value in (0, -1, 1.5, True, "1", None, 2**53)
            ),
            (f"{action}/limits/max_bytes", 1000),
            # It could never be done.
            (
                f"{action}/limits/effectBytes",
                35,
                "rules.* this action needs at least 36",
            ),
            (f"{action}/affected_outside", ["neighbour"]),
            (f"{action}/affected_outside", ["customer", "customer"]),
            (f"{action}/assessment/checks", []),
            (f"{action}/assessment/checks", ["a", "a"]),
            (f"{action}/assessment/assessors", ["assessor-2"]),
            (f"{action}/assessment/assessors", []),
            (f"{action}/assessment/max_age_seconds", 0),
            (f"{action}/assessment/specification", "sha256:0"),
            (f"{action}/reviewed", True),
            (f"{action}/irreversibility", None),
            (f"{action}/irreversibility", 1.1),
            (f"{action}/irreversibility", True),
            (f"{action}/consequence", None),
            (f"{action}/consequence", "logistics"),
            (
                f"{action}/consequence",
                "Relational",
                "rules.actions.*.consequence: .* hands it back",
            ),
            (
                f"{action}/assessment/checks",
                ["permissions"],
                "rules.actions.*.assessment.checks: .* rollback",
            ),
            ("execution", None),
            ("execution/other", 1),
            ("execution/load", None),
            ("execution/load", 5),
            ("execution/load", "any *"),
            ("execution/longest_stop_ms", 0),
            ("execution/longest_stop_ms", 2001),
            ("execution/longest_stop_ms", 1.5),
            ("execution/max_age_seconds", 5),
            ("execution/max_age_seconds/other", 5),
            ("execution/max_age_seconds/stop", 4),
            ("execution/max_age_seconds/stop", 3601),
            ("execution/max_age_seconds/supervision", 4),
            ("execution/max_age_seconds/supervision", 86401),
            ("execution/shares", None),
            ("execution/shares/novelty", 0.1),
            ("execution/shares/load", None),
            ("execution/shares/stop", 1.1),
            ("execution/shares/irreversibility", -0.1),
            ("execution/shares/supervision", "0.1"),
        ):
            # Library would refuse most of this as well, but without naming the place.
            *parents, last = ["rules", *path.split("/")]
            where = re.escape(".".join(parents))
            place = f"{where}: {last} is (missing|unknown)"
            if value is not None:
                place = f"{place}|{where}.{re.escape(last)}: "
            with (
                self.subTest(path=path, value=value),
                self.assertRaisesRegex(
                    DeclarationRefused, f"^({text[0] if text else place})"
                ),
            ):
                ZoneRules(body(changed(path, value)))
        with self.assertRaises(DeclarationRefused):
            ZoneRules(body([]))

    def test_what_only_library_knows_is_refused_as_well(self):
        rules = zone_rules()
        expiry = "relational.power.authority_expiry"
        factors, sensors = rules["risk_factors"], rules["sensors"]
        factors["adversarial_pressure"]["signals"] = [expiry]
        sensors[expiry] = sensors.pop(ANOMALY)
        with self.assertRaisesRegex(DeclarationRefused, "^rules: .* normalizes"):
            ZoneRules(body(rules))
        rules = zone_rules()
        rules["actions"]["write-report"] = rules["actions"].pop(REPORT)
        with self.assertRaisesRegex(DeclarationRefused, "^rules: demand operation"):
            ZoneRules(body(rules))

    def test_the_sizes_have_the_units_of_ktp(self):
        """Two zones that say bytes mean the same."""
        most = {"direction": "maximum"}
        self.assertEqual(
            json.loads(ZoneRules(body()).geometry)["magnitudes"],
            {
                "effectBytes": {"unit": "bytes", **most},
                "affectedObjects": {"unit": "objects", **most},
                "fanoutTargets": {"unit": "targets", **most},
            },
        )

    def test_the_largest_limit(self):
        """Every JSON parser reads this number exactly."""
        for name in ("effectBytes", "affectedObjects", "fanoutTargets"):
            with self.subTest(name):
                path = f"actions/{REPORT}/limits/{name}"
                found = ZoneRules(body(changed(path, 2**53 - 1)))
                self.assertEqual(found.actions[REPORT].limits[name], 2**53 - 1)

    def test_one_request_means_one_action(self):
        """The enforcement point finds the action by method, path and content."""
        rules = zone_rules()
        first = rules["actions"][REPORT]
        other = "urn:ktp:operation:other-report"
        rules["actions"][other] = copy.deepcopy(first)
        with self.assertRaisesRegex(DeclarationRefused, "same request"):
            ZoneRules(body(rules))
        rules["actions"][other]["parameters"]["text"] = "Another text."
        found = ZoneRules(body(rules))
        for name in (REPORT, other):
            wanted = rules["actions"][name]
            action = found.find("PUT", "/reports/2026", wanted["parameters"])
            self.assertEqual(action.operation, name)
        self.assertIsNone(found.find("PUT", "/reports/2026", {"text": "x"}))
        self.assertIsNone(found.find("POST", "/reports/2026", first["parameters"]))
        self.assertIsNone(found.find("PUT", "/reports/2027", first["parameters"]))
        # 1 and true are not the same, although Python says so.
        rules["actions"][REPORT]["parameters"]["overwrite"] = True
        found = ZoneRules(body(rules))
        almost = {**rules["actions"][REPORT]["parameters"], "overwrite": 1}
        self.assertIsNone(found.find("PUT", "/reports/2026", almost))

    def test_a_range_covers_every_request_inside_of_it(self):
        found = ZoneRules(body(ranged_rules()))
        for text in ("a", "All programs are running.", "é" * 60):
            with self.subTest(text=text):
                action = found.find("PUT", "/reports/2026", {"text": text})
                self.assertEqual(action.operation, REPORT)
        for wrong in ({"text": ""}, {"text": "a" * 61}, {"text": "a!"}, {}, None, []):
            with self.subTest(wrong=wrong):
                self.assertIsNone(found.find("PUT", "/reports/2026", wrong))
        self.assertIsNone(found.find("POST", "/reports/2026", {"text": "a"}))
        self.assertIsNone(found.find("PUT", "/reports/2027", {"text": "a"}))

    def test_the_range_in_the_guide(self):
        guide = Path(__file__).parents[2] / "docs" / "server.md"
        whole, parts = re.findall(
            r'```json\n("parameters".*?)```', guide.read_text("utf-8"), re.S
        )
        for example, more, texts in (
            (whole, {}, (("One\nTwo: 3", True), ("What?", False))),
            (
                parts,
                {"report": "r-2", "part": 20, "last": False},
                (("Two programs are running.", True), ("What?", False)),
            ),
        ):
            rules = zone_rules()
            rules["actions"][REPORT].update(json.loads(f"{{{example}}}"))
            found = ZoneRules(body(rules))
            for text, inside in texts:
                with self.subTest(text=text, **more):
                    action = found.find("PUT", "/reports/2026", {**more, "text": text})
                    self.assertIs(action is not None, inside)

    def test_the_parameters_are_an_example_of_the_range(self):
        """The Oracle measures with them, before anybody has sent anything."""
        rules = ranged_rules()
        rules["actions"][REPORT]["parameters"]["text"] = "What?"
        with self.assertRaisesRegex(
            DeclarationRefused, f"^rules.actions.{REPORT}.parameters: .* the range"
        ):
            ZoneRules(body(rules))

    def test_no_other_action_can_have_the_address_of_a_range(self):
        """Not even one outside of it, so that nobody has to compare the ranges."""
        rules = ranged_rules()
        other = copy.deepcopy(rules["actions"][REPORT])
        rules["actions"]["urn:ktp:operation:other-report"] = other
        exact = {k: v for k, v in other.items() if k != "parameter_range"}
        exact["parameters"] = {"text": "What?"}
        for second in (other, exact):
            for names in (list(rules["actions"]), list(rules["actions"])[::-1]):
                with self.subTest(names=names, ranged=second is other):
                    each = {**rules["actions"], names[-1]: second}
                    changed = {**rules, "actions": {n: each[n] for n in names}}
                    with self.assertRaisesRegex(DeclarationRefused, "has a range"):
                        ZoneRules(body(changed))
        # Two addresses can have the same range.
        other["path"] = "/reports/2027"
        found = ZoneRules(body(rules))
        action = found.find("PUT", "/reports/2027", {"text": "a"})
        self.assertEqual(action.operation, "urn:ktp:operation:other-report")
        found.readiness_verifier(SimpleNamespace(resolve=print))

    def test_a_report_in_parts(self):
        rules = parted_rules()
        action = ZoneRules(body(rules)).actions[REPORT]
        self.assertEqual((action.parts.most, action.parts.longest_pause), (4, 60))
        self.assertIsNone(ZoneRules(body()).actions[REPORT].parts)
        # Somebody who tests the action has to know how long the store waits.
        self.assertEqual(action.tested["parts"], {"longest_pause_seconds": 60})
        rules["actions"][REPORT]["parts"]["longest_pause_seconds"] = 61
        other = ZoneRules(body(rules)).actions[REPORT]
        for name, same in (("environment_digest", False), ("parameters_digest", True)):
            self.assertIs(action.scope[name] == other.scope[name], same)

    def test_what_a_report_in_parts_needs(self):
        where = f"rules.actions.{REPORT}"

        def without(name):
            return lambda found: (
                found["parameter_range"]["parameters"].pop(name),
                found["parameters"].pop(name),
            )

        def kind(name, example, **changes):
            return lambda found: (
                found["parameter_range"]["parameters"].update({name: changes}),
                found["parameters"].update({name: example}),
            )

        whole = {"kind": "integer", "minimum": 1}
        for change, text in (
            (lambda found: found.update(parts=5), "parts: "),
            (lambda found: found.update(parts={}), "parts: longest_pause_seconds is m"),
            (lambda found: found["parts"].update(most=5), "parts: most is unknown"),
            *(
                (
                    lambda found, value=value: found["parts"].update(
                        longest_pause_seconds=value
                    ),
                    "parts.longest_pause_seconds: ",
                )
                for value in (0, 3601, 1.5, True, "60", None)
            ),
            (lambda found: found.pop("parameter_range"), "parts: .* parameter_range"),
            (without("report"), "parts: .* report"),
            (without("part"), "parts: .* part"),
            (without("last"), "parts: .* last"),
            (kind("report", "r", kind="fixed", value="r"), "parts: .* report"),
            (
                kind(
                    *("report", "r"),
                    **{**PARTS["parameters"]["report"], "min_length": 0},
                ),
                "parts: .* report",
            ),
            (kind("part", "1", kind="choice", values=["1", "2"]), "parts: .* part"),
            (kind("part", 1, **{**whole, "minimum": 0}, maximum=4), "parts: .* part"),
            (kind("part", 2, **{**whole, "minimum": 2}, maximum=4), "parts: .* part"),
            (kind("part", 1, **whole, maximum=1), "parts: .* part"),
            (kind("part", 1, **whole, maximum=101), "parts: .* part"),
            (kind("last", True, kind="fixed", value=True), "parts: .* last"),
            (kind("last", True, kind="choice", values=[True]), "parts: .* last"),
            (
                kind("last", True, kind="choice", values=[True, False, "maybe"]),
                "parts: .* last",
            ),
            (
                kind("last", "yes", kind="choice", values=["yes", "no"]),
                "parts: .* last",
            ),
            (kind("last", 1, kind="choice", values=[1, 0]), "parts: .* last"),
        ):
            rules = parted_rules()
            change(rules["actions"][REPORT])
            with (
                self.subTest(rules["actions"][REPORT].get("parameter_range"), is_=text),
                self.assertRaisesRegex(
                    DeclarationRefused, f"^{re.escape(where)}.{text}"
                ),
            ):
                ZoneRules(body(rules))
        for most in (2, 100):
            rules = parted_rules()
            change = kind("part", 1, **whole, maximum=most)
            change(rules["actions"][REPORT])
            found = ZoneRules(body(rules)).actions[REPORT]
            self.assertEqual(found.parts.most, most)
        # In any order.
        rules = parted_rules()
        kind("last", True, kind="choice", values=[True, False])(
            rules["actions"][REPORT]
        )
        ZoneRules(body(rules))

    def test_one_key_stands_for_one_assessor(self):
        """Otherwise the name in an order would not say who has to do the test."""
        rules = zone_rules()
        second = {**assessor_key(), "assessor": "assessor-2"}
        rules["assessors"]["assessor-key-2"] = second
        with self.assertRaisesRegex(
            DeclarationRefused, "assessors.assessor-key-2: .* assessor-1"
        ):
            ZoneRules(body(rules))
        # The same one can renew it.
        second.update(assessor="assessor-1", not_after="2101-01-01T00:00:00Z")
        ZoneRules(body(rules))


class Execution(unittest.TestCase):
    """What KTP's software profile wants to know before a program acts."""

    def test_the_load_is_one_more_signal_with_a_sensor(self):
        rules = ZoneRules(body())
        self.assertEqual(rules.execution.load, STORE)
        self.assertEqual([feed.name for feed in rules.signals[STORE].feeds], ["store"])
        # No Risk Factor counts it, so it changes nothing in the score.
        factors = zone_rules()["risk_factors"].values()
        self.assertNotIn(STORE, [s for factor in factors for s in factor["signals"]])
        with_load = json.loads(rules.policy.deployment)
        self.assertEqual(with_load["feeds"]["store"], {"populates": [STORE]})

    def test_a_signal_can_be_the_load_and_count_for_the_score(self):
        rules = zone_rules()
        rules["execution"]["load"] = ANOMALY
        del rules["sensors"][STORE]
        found = ZoneRules(body(rules))
        self.assertEqual(found.execution.load, ANOMALY)
        self.assertNotIn(STORE, found.signals)

    def test_what_a_reading_says_about_the_load(self):
        signals = ZoneRules(body()).signals
        for name, reading, expected in (
            (STORE, {"raw": 0}, 0),
            (STORE, {"raw": 25}, 0.25),
            (STORE, {"raw": 100}, 1),
            (STORE, {"raw": 250}, 1),
            (STORE, {"raw": -5}, 0),
            # Here the lower end means the highest stress.
            ("soul.temporal.pattern_stability", {"raw": 0.75}, 0.25),
            (CONTROLLER, {"normalized": 1}, 1),
        ):
            with self.subTest(name=name, reading=reading):
                self.assertEqual(signals[name].stress(reading), expected)

    def test_how_hard_an_action_is_to_undo_is_part_of_its_test(self):
        """Somebody who tests it signs the number that the operator has declared."""
        usual = ZoneRules(body()).actions[REPORT]
        self.assertEqual(usual.irreversibility, 0.1)
        self.assertEqual(usual.tested["irreversibility"], 0.1)
        self.assertEqual(usual.consequence, "Logistics")
        for name, value, same in (
            ("irreversibility", 0.2, False),
            ("consequence", "Coordination", True),
        ):
            with self.subTest(name=name):
                other = ZoneRules(body(changed(f"actions/{REPORT}/{name}", value)))
                found = other.actions[REPORT]
                self.assertEqual(getattr(found, name), value)
                self.assertIs(found.scope == usual.scope, same)


class Signals(unittest.TestCase):
    def test_what_a_sensor_says_counts_between_calm_and_alarm(self):
        rules = ZoneRules(body())
        stress = compute(rules)[0].risk
        self.assertEqual({factor.value for factor in stress.factors}, {0})
        for value, expected in ((100, 1), (50, 0.5), (500, 1), (-5, 0)):
            with self.subTest(value=value):
                core, _ = compute(rules, {"anomaly": value})
                (factor,) = (
                    factor
                    for factor in core.risk.factors
                    if factor.factor == "adversarial_pressure"
                )
                self.assertEqual(float(factor.value), expected)

    def test_a_scale_can_run_downwards(self):
        """More trust is less stress."""
        rules = zone_rules()
        rules["sensors"][ANOMALY].update(calm=100, alarm=0)
        found = ZoneRules(body(rules))
        self.assertEqual(compute(found)[1], 30)
        core, score = compute(found, {"anomaly": 0})
        self.assertLess(score, 30)

    def test_a_label_has_the_stress_that_the_operator_gave_it(self):
        rules = ZoneRules(body())
        sensor = rules.signals[CONTROLLER]
        self.assertEqual(sensor.reading("reachable"), {"normalized": 0})
        self.assertEqual(sensor.reading("unreachable"), {"normalized": 1})
        self.assertLess(compute(rules, {"controller": "unreachable"})[1], 30)

    def test_what_is_no_answer_is_refused(self):
        rules = ZoneRules(body())
        for signal, value in (
            (CONTROLLER, "unknown"),
            (CONTROLLER, 0),
            (CONTROLLER, ["reachable"]),
            (ANOMALY, "0"),
            (ANOMALY, True),
            (ANOMALY, None),
            (ANOMALY, float("nan")),
            (ANOMALY, float("inf")),
            (ANOMALY, 10**400),
        ):
            with self.subTest(signal=signal, value=value):
                with self.assertRaises(ValueError):
                    rules.signals[signal].reading(value)

    def test_a_backup_takes_over_in_the_declared_order(self):
        """The order of the names says nothing."""
        rules = zone_rules()
        (first,) = rules["sensors"][ANOMALY]["feeds"]
        proof = "https://example.com/independence"
        rules["sensors"][ANOMALY]["feeds"] = [
            {
                **first,
                "feed": name,
                "sensor": name,
                "independence": {"group": name, "evidence": proof},
            }
            for name in ("zulu", "mike", "alpha")
        ]
        found = ZoneRules(body(rules))
        names = [feed.name for feed in found.signals[ANOMALY].feeds]
        self.assertEqual(names, ["zulu", "mike", "alpha"])

        def pressure(known):
            operation = found.operation(REPORT, agent=AGENT, request_id="request-1")
            sources = Sources(found.policy, operation, lambda evaluated_at: known)
            core, _, _ = sources.compute(rfc8785.dumps(operation), evaluated_at=NOW)
            return next(
                float(factor.value) if factor.value is not None else None
                for factor in core.risk.factors
                if factor.factor == "adversarial_pressure"
            )

        known = evidence(found, {"zulu": 10, "mike": 20, "alpha": 30})
        for expected in (0.1, 0.2, 0.3, None):
            self.assertEqual(pressure(known), expected)
            known.readings.pop(names.pop(0), None) if names else None

    def test_a_backup_has_to_be_independent(self):
        """Library would never let another one take over."""
        rules = zone_rules()
        (first,) = rules["sensors"][ANOMALY]["feeds"]
        proof = "https://example.com/independence"
        one = {**first, "independence": {"group": "one", "evidence": proof}}
        two = {
            "feed": "second",
            "sensor": "other",
            "interval_ms": 1000,
            "independence": {"group": "two", "evidence": proof},
        }
        for feeds in (
            [one, {**two, "sensor": first["sensor"]}],
            [one, {**two, "independence": one["independence"]}],
            [first, two],
        ):
            rules["sensors"][ANOMALY]["feeds"] = feeds
            with (
                self.subTest(feeds=feeds),
                self.assertRaisesRegex(DeclarationRefused, "independent"),
            ):
                ZoneRules(body(rules))
        rules["sensors"][ANOMALY]["feeds"] = [one, two]
        ZoneRules(body(rules))

    def test_feeds_have_one_name_each(self):
        rules = zone_rules()
        rules["sensors"][ANOMALY]["feeds"][0]["feed"] = "controller"
        with self.assertRaisesRegex(DeclarationRefused, "controller"):
            ZoneRules(body(rules))


class Profiles(unittest.TestCase):
    def digests(self, rules=None, **changes):
        found = ZoneRules(body(rules, **changes))
        return found.deployment_digest, found.readiness_digest

    def test_the_profiles_belong_together(self):
        found = ZoneRules(body())
        deployment = json.loads(found.policy.deployment)
        self.assertEqual(
            deployment["standing_policy"],
            {
                "mode": "history-with-scoped-readiness-v1",
                "profile_id": "zone-test",
                "version": 1,
                "digest": found.readiness_digest,
            },
        )
        self.assertEqual(
            json.loads(found.geometry)["core_deployment_digest"],
            found.deployment_digest,
        )
        (entry,) = json.loads(found.readiness)["operations"]
        self.assertEqual(entry["operation_id"], REPORT)
        self.assertEqual(entry["scope"], found.actions[REPORT].scope)
        found.readiness_verifier(SimpleNamespace(resolve=print))

    def test_a_readiness_test_holds_for_what_was_tested(self):
        """Whatever changes the test's meaning changes the profile that it names."""
        before = self.digests()
        other = assessor_key(Ed25519PrivateKey.generate())
        action = f"actions/{REPORT}"
        for path, value in (
            (f"{action}/parameters/text", "Another text."),
            (f"{action}/path", "/reports/2027"),
            (f"{action}/method", "POST"),
            (f"{action}/assessment/specification", "sha256:" + "1" * 64),
            (f"{action}/assessment/checks", ["rollback"]),
            (f"{action}/assessment/max_age_seconds", 60),
            ("assessors/assessor-key-1", other),
            ("assessors/assessor-key-1/not_after", "2050-01-01T00:00:00Z"),
        ):
            with self.subTest(path=path):
                after = self.digests(changed(path, value))
                self.assertNotEqual(after[0], before[0])
                self.assertNotEqual(after[1], before[1])

    def test_a_test_is_about_the_whole_range(self):
        found = ZoneRules(body(ranged_rules()))
        action = found.actions[REPORT]
        self.assertEqual(
            action.scope["parameters_digest"],
            InstalledParameterRange(rfc8785.dumps(RANGE)).digest(1),
        )
        found.readiness_verifier(SimpleNamespace(resolve=print))
        before = self.digests(ranged_rules())
        self.assertNotEqual(before, self.digests())
        wider = ranged_rules()
        text = wider["actions"][REPORT]["parameter_range"]["parameters"]["text"]
        text["max_length"] = 61
        self.assertNotEqual(self.digests(wider)[1], before[1])

    def test_new_software_needs_a_new_test(self):
        before = self.digests()
        for name in ("service", "library"):
            with self.subTest(name=name):
                after = self.digests(changed(f"software/{name}", "9.9.9"))
                self.assertNotEqual(after[1], before[1])

    def test_what_has_nothing_to_do_with_it_leaves_a_test_valid(self):
        before = self.digests()
        programs = body()["programs"]
        programs["pep"]["port"] = 9000
        self.assertEqual(self.digests(programs=programs), before)
        self.assertEqual(self.digests(replay_domain=2), before)

    def test_demand_and_class_are_in_the_classification(self):
        found = ZoneRules(body())
        classifier = json.loads(found.policy.classifier)
        self.assertEqual(
            classifier["operations"],
            {REPORT: {"class": "Write (logs)", "demand": 20}},
        )


class Operations(unittest.TestCase):
    def test_what_an_operation_says(self):
        found = ZoneRules(body())
        self.assertEqual(found.issuer, "https://oracle.example:8443")
        self.assertEqual(
            found.operation(REPORT, agent=AGENT, request_id="request-1"),
            {
                "subject": AGENT,
                "actor": AGENT,
                "audience": "https://pep.example:8445",
                "operation": REPORT,
                "resource": "urn:ktp:resource:reports",
                "parameters": zone_rules()["actions"][REPORT]["parameters"],
                "request_id": "request-1",
                "replay_domain": "urn:ktp:replay:zone:test:1",
            },
        )

    def test_a_caller_cannot_change_the_rules(self):
        found = ZoneRules(body())
        operation = found.operation(REPORT, agent=AGENT, request_id="request-1")
        operation["parameters"]["text"] = "changed"
        again = found.operation(REPORT, agent=AGENT, request_id="request-1")
        self.assertNotEqual(again["parameters"]["text"], "changed")

    def test_an_operation_has_the_parameters_of_the_request(self):
        found = ZoneRules(body(ranged_rules()))
        usual = {"agent": AGENT, "request_id": "request-1"}
        example = found.operation(REPORT, **usual)
        self.assertEqual(example["parameters"], {"text": "All programs are running."})
        sent = rfc8785.dumps({"text": "a"})
        self.assertEqual(
            found.operation(REPORT, **usual, parameters=sent),
            {**example, "parameters": {"text": "a"}},
        )

    def test_a_zone_can_have_several_resources(self):
        rules = zone_rules()
        rules["boundary"]["resources"].append("urn:ktp:resource:letters")
        self.assertEqual(compute(ZoneRules(body(rules)))[1], 30)

    def test_the_zone_declares_when_it_has_recovered(self):
        rules = zone_rules()
        rules["repair"]["recovery"] = {"margin": 0.2, "open": 2, "raised": 3, "away": 6}
        ambient = json.loads(ZoneRules(body(rules)).policy.ambient)
        self.assertEqual(
            ambient["recovery"],
            {
                "margin": 0.2,
                "stock_target": 2,
                "amendment_rate_limit": 3,
                "nonattendance_rate_limit": 6,
                # No tier changes a rule here, and there are no special measures.
                "crisis_invariants_preserved": True,
                "contingency": None,
            },
        )

    def test_the_largest_margin_still_lets_a_zone_recover(self):
        ZoneRules(body(changed("repair/recovery/margin", 0.49)))

    def test_complete_windows_end_before_now(self):
        rules = zone_rules()
        rules["repair"].update(window_seconds=3600, windows=3)
        found = ZoneRules(body(rules))
        for now in (NOW, NOW + 1, NOW + 3599):
            windows = found.windows(now)
            # All programs see the same ones, whenever they look.
            self.assertEqual(windows, found.windows(NOW))
            self.assertEqual(len(windows), 3)
            self.assertLessEqual(windows[-1][1], now)
            self.assertGreater(windows[-1][1] + 3600, now)
            for (_, end), (start, _) in zip(windows, windows[1:]):
                self.assertEqual(end, start)


if __name__ == "__main__":
    unittest.main()
