"""A zone made fresh for one test: its authority, its declaration, its programs."""

import socket
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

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

ZONE = "zone:test"
AGENT = "agent:guarantor:7gen:optimized:a1b2c3d4"
PASSPHRASE = "a passphrase for tests"
SECRET = bytes(range(32))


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

    def revoke(self, identity):
        self.authority.revoke(identity.certificate.read_bytes(), now=datetime.now(UTC))

    def declare(self, version=1, **changes):
        """Sign a declaration and put it where every program looks. Return its body."""
        if not (self.directory / "operator.pem").exists():
            create_operator_key(self.directory, PASSPHRASE)
        kinds = ("oracle", "pep", "recorder")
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
            "records": {**RECORDS, "owner": "Audit", "authority": "The data policy"},
            **changes,
        }
        write_public(
            self.directory / "declaration.json",
            sign_declaration(body, open_operator_key(self.directory, PASSPHRASE)),
            replace=True,
        )
        return body

    def program(self, kind, *, name=None, upgrades=()):
        """Make the files of a new program, with its certificate. Return where."""
        self._count += 1
        home = self.home / f"{kind}-{self._count}"
        name = name or f"{kind}-1"
        create_program(home, self.directory, kind=kind, name=name, upgrades=upgrades)
        raw = self.authority.issue(
            (home / "tls.csr").read_bytes(), kind=kind, name=name, hosts=("localhost",)
        )
        write_public(home / "tls.pem", raw)
        return home
