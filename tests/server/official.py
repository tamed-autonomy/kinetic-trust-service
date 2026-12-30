"""The official KTP v3.0.0 cases that this package can meet, as they were released."""

import json
from hashlib import sha256
from pathlib import Path

__all__ = ["SUITES", "Suite", "cases_of", "official"]

_PLACE = Path(__file__).with_name("cases")
# The digest of each file in the release, and its members with cases. Nobody may adapt
# a case to the server.
_PINS = {
    "native-transport-v1": (
        "32bf51263c0d8a6305f0d170486d94f457f89887d05781289f40c9bd24cc9ade",
        "vectors",
    ),
    "request-binding-v1": (
        "6be3c7624ea3ee5a08226a85025e90cf82b58cd1cb5901f181c4b8d45fd8cd32",
        "cases",
    ),
    "outage-safety-v1": (
        "32a5f4dae28b08e0e51df2ec6f89ab823fcaa49e0d41b35e8e33b199f423d83d",
        "vectors",
    ),
    "capacity-gate-v1": (
        "97d84e590344005db419cc571dea137d5f2ec9f9953d01d05f98b57007764fdc",
        "vectors",
    ),
    "core-levels-v1": (
        "39738d5f119d69607deb3f84a5797dcdd9e1fea9824980d9e81fc150cfcc415b",
        "vectors",
    ),
    "breach-reconciliation-v1": (
        "4fe56f6d23d8f305de1582b4992139e6c0d1254222852d8465596ca080e1a6e5",
        "vectors",
    ),
    "external-root-v1": (
        "8fe96541b3b5986d91d2731cbfd839d0887051f1046e83535b55b92da22b364c",
        *("schema_cases", "projection_cases", "selection_cases"),
    ),
    "execution-observation-v1": (
        "d533840d2bb68c94ca7098e049d0eeb570ba44b569fed842f6351f080ef68221",
        "vectors",
    ),
}


class Suite:
    """One file of cases."""

    def __init__(self, name):
        digest, *members = _PINS[name]
        raw = (_PLACE / f"{name}.json").read_bytes()
        if sha256(raw).hexdigest() != digest:
            raise AssertionError(f"{name} is not what KTP v3.0.0 released")
        self.name = name
        self.found = json.loads(raw)
        cases = [case for member in members for case in self.found[member]]
        self.cases = {case["id"]: case for case in cases}
        if len(self.cases) != len(cases):
            raise AssertionError(f"{name} has two cases with one name")


SUITES = {name: Suite(name) for name in _PINS}


def official(suite, *names):
    """Say which official cases a test runs. It can do so for several suites."""
    known = SUITES[suite].cases

    def mark(test):
        test.official = (
            *((suite, name, known[name]) for name in names),
            *getattr(test, "official", ()),
        )
        return test

    return mark


def cases_of(test):
    """Return the official cases of the running test, in the order of its marks."""
    return [case for _, _, case in getattr(test, test._testMethodName).official]
