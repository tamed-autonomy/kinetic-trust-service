"""A zone made fresh for one test: its authority, its declaration, its programs."""

import asyncio
import base64
import copy
import socket
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kinetic_trust_service.server.common.certificates import (
    Authority,
    Identity,
    create_request,
    describe_authority,
    read_authority,
)
from kinetic_trust_service.server.common.declaration import (
    RECORDS,
    create_operator_key,
    open_operator_key,
    sign_declaration,
)
from kinetic_trust_service.server.common.files import write_public
from kinetic_trust_service.server.common.program import create_program
from kinetic_trust_service.server.common.rules import RULES

ZONE = "zone:test"
AGENT = "agent:guarantor:7gen:optimized:a1b2c3d4"
PASSPHRASE = "a passphrase for tests"
SECRET = bytes(range(32))
# Only for tests, so everybody may know it.
ASSESSOR = Ed25519PrivateKey.from_private_bytes(bytes(32))
REPORT = "urn:ktp:operation:write-report"
# What the content of a report can be if the operator declares it with a range.
RANGE = {
    "version": "parameter-range-v1",
    "parameters": {
        "text": {
            "kind": "text",
            "min_length": 1,
            "max_length": 60,
            "characters": ["A-Z", "a-z", "0-9", " ", ".", "é"],
        }
    },
}
# What one part of a report can be if the operator lets agents send it in parts.
PARTS = {
    "version": "parameter-range-v1",
    "parameters": {
        "report": {
            "kind": "text",
            "min_length": 1,
            "max_length": 20,
            "characters": ["a-z", "0-9", "-"],
        },
        "part": {"kind": "integer", "minimum": 1, "maximum": 4},
        "last": {"kind": "choice", "values": [False, True]},
        **RANGE["parameters"],
    },
}


def assessor_key(key=ASSESSOR):
    """Return what a declaration says about the key of an assessor."""
    x = base64.urlsafe_b64encode(key.public_key().public_bytes_raw())
    return {
        "assessor": "assessor-1",
        "alg": "EdDSA",
        "kty": "OKP",
        "crv": "Ed25519",
        "x": x.rstrip(b"=").decode(),
        "not_before": "2020-01-01T00:00:00Z",
        "not_after": "2100-01-01T00:00:00Z",
    }


def person_key(person, number, **changes):
    """Return the private key of somebody, and what a declaration says about it."""
    key = Ed25519PrivateKey.from_private_bytes(bytes([number]) * 32)
    x = base64.urlsafe_b64encode(key.public_key().public_bytes_raw())
    entry = {
        "person": person,
        "alg": "EdDSA",
        "kty": "OKP",
        "crv": "Ed25519",
        "x": x.rstrip(b"=").decode(),
        "not_before": "2020-01-01T00:00:00Z",
        "not_after": "2100-01-01T00:00:00Z",
        "verifies": False,
        **changes,
    }
    return key, entry


def zone_rules():
    """Return the drafted rules, with an answer to everything that they leave open."""
    rules = copy.deepcopy(RULES)
    rules["soul_veto"]["frameworks"] = ["example-registry"]
    rules["external_root"]["adjudicator"] = "example-adjudicator"
    rules["boundary"]["jurisdictions"] = ["example-jurisdiction"]
    rules["boundary"]["authority_limits"] = ["reports of this zone only"]
    rules["boundary"]["affected_outside"] = [
        {"class": "customer", "review_route": "https://example.com/review"}
    ]
    rules["repair"]["route"] = "https://example.com/repair"
    rules["assessors"] = {"assessor-key-1": assessor_key()}
    report = rules["actions"][REPORT]
    report["affected_outside"] = ["customer"]
    report["assessment"]["specification"] = "sha256:" + "0" * 64
    return rules


def with_backup(signal):
    """Return the usual rules, with a second sensor for one signal."""
    rules = zone_rules()
    feeds = rules["sensors"][signal]["feeds"]
    feeds.append({**feeds[0], "feed": "second", "sensor": "second"})
    for index, feed in enumerate(feeds):
        feed["independence"] = {
            "group": f"g-{index}",
            "evidence": "https://example.com/two-makers",
        }
    return rules


def ranged_rules():
    """Return the rules with free text, within bounds, for a report."""
    rules = zone_rules()
    rules["actions"][REPORT]["parameter_range"] = copy.deepcopy(RANGE)
    return rules


def parted_rules(**changes):
    """Return the rules with a report that comes in parts."""
    rules = zone_rules()
    rules["actions"][REPORT].update(
        {
            "parameters": {"report": "r-1", "part": 1, "last": True, "text": "All."},
            "parameter_range": copy.deepcopy(PARTS),
            "parts": {"longest_pause_seconds": 60},
            **changes,
        }
    )
    return rules


def free_ports(count):
    """Return different ports. Asked one at a time, a system may repeat one."""
    held = [socket.socket() for _ in range(count)]
    try:
        for found in held:
            found.bind(("127.0.0.1", 0))
        return [found.getsockname()[1] for found in held]
    finally:
        for found in held:
            found.close()


def another_port(programs):
    """Return a port for one more program. As long as the others do not run, the system
    can offer one of theirs."""
    theirs = {each["port"] for each in programs.values()}
    return next(port for port in free_ports(len(theirs) + 1) if port not in theirs)


async def no_more_threads():
    """Wait for a job that still runs when a program ends, as ``asyncio.run`` does.

    Nothing can stop a thread, and this one may be writing into the test's directory.
    """
    await asyncio.get_running_loop().shutdown_default_executor()


class Zone:
    def __init__(self, test, *, zone=ZONE, now=None):
        directory = tempfile.TemporaryDirectory()
        test.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.directory = self.home / "zone"
        self.zone = zone
        self.authority = Authority.create(
            self.directory, zone, PASSPHRASE, now=now or datetime.now(UTC)
        )
        self._count = 0

    def issue(
        self, kind, name, *, now=None, lifetime=timedelta(days=30), identifier=None
    ):
        """Return the identity of a new component."""
        self._count += 1
        home = self.home / f"{name}-{self._count}"
        home.mkdir(mode=0o700)
        request = create_request(home / "tls.key", SECRET)
        if kind == "agent" and identifier is None:
            identifier = AGENT
        raw = self.authority.issue(
            request,
            kind=kind,
            name=name,
            hosts=("localhost",) if kind in ("oracle", "pep", "recorder") else (),
            identifier=identifier,
            lifetime=lifetime,
            now=now or datetime.now(UTC),
        )
        write_public(home / "tls.pem", raw)
        return Identity(
            zone=self.zone,
            certificate=home / "tls.pem",
            key=home / "tls.key",
            secret=SECRET,
            authority=read_authority(self.directory / "authority.pem"),
            revoked=self.directory / "revoked.pem",
        )

    def identity_of(self, home):
        """Return the identity of a program that ``program`` has made."""
        return Identity(
            zone=self.zone,
            certificate=home / "tls.pem",
            key=home / "tls.key",
            secret=(home / "secret").read_bytes(),
            authority=read_authority(self.directory / "authority.pem"),
            revoked=self.directory / "revoked.pem",
        )

    def revoke(self, identity):
        self.authority.revoke(identity.certificate.read_bytes(), now=datetime.now(UTC))

    def declare(self, version=1, **changes):
        """Sign a declaration and put it where every program looks. Return its body."""
        if not (self.directory / "operator.pem").exists():
            create_operator_key(self.directory, PASSPHRASE)
        kinds = ("oracle", "pep", "recorder")
        rules = zone_rules()
        # As long as it can be, because the computer has much to do during the tests.
        rules["execution"]["longest_stop_ms"] = 2000
        body = {
            "zone": self.zone,
            "version": version,
            "authority": describe_authority(self.authority.certificate)[1],
            "programs": {
                kind: {
                    "name": f"{kind}-1",
                    "listen": "127.0.0.1",
                    "host": "localhost",
                    "port": port,
                }
                for kind, port in zip(kinds, free_ports(len(kinds)))
            },
            "time_servers": [],
            "limits": {"connections": 8, "requests": 100},
            "replay_domain": 1,
            "rules": rules,
            "records": {
                **copy.deepcopy(RECORDS),
                "owner": "Audit",
                "authority": "The data policy",
            },
            **changes,
        }
        write_public(
            self.directory / "declaration.json",
            sign_declaration(body, open_operator_key(self.directory, PASSPHRASE)),
            replace=True,
        )
        return body

    def program(self, kind, *, name=None, upgrades=(), **more):
        """Make the files of a new program, with its certificate. Return where."""
        self._count += 1
        home = self.home / f"{kind}-{self._count}"
        name = name or f"{kind}-1"
        about = {"kind": kind, "name": name, "upgrades": upgrades}
        create_program(home, self.directory, **about, **more)
        raw = self.authority.issue(
            (home / "tls.csr").read_bytes(), kind=kind, name=name, hosts=("localhost",)
        )
        write_public(home / "tls.pem", raw)
        return home
