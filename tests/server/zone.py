"""A zone made fresh for one test: its authority, and its certificates."""

import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from kinetic_trust_service.server.common.certificates import (
    Authority,
    Identity,
    create_request,
)
from kinetic_trust_service.server.common.files import write_public

ZONE = "zone:test"
AGENT = "agent:guarantor:7gen:optimized:a1b2c3d4"
PASSPHRASE = "a passphrase for tests"
SECRET = bytes(range(32))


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
            authority=self.directory / "authority.pem",
            revoked=self.directory / "revoked.pem",
        )

    def revoke(self, identity):
        self.authority.revoke(identity.certificate.read_bytes(), now=datetime.now(UTC))
