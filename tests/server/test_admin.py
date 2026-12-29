"""The operator's command."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography import x509

from kinetic_trust_service.server.admin import main
from kinetic_trust_service.server.common.certificates import Identity, Revocations
from kinetic_trust_service.server.common.declaration import (
    load_declaration,
    read_operator_key,
)
from kinetic_trust_service.server.common.files import write_private

from .zone import AGENT, PASSPHRASE, ZONE


class Admin(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.zone = self.home / "zone"

    def run_command(self, *words, answers=(PASSPHRASE,) * 2):
        """Return the exit code and what the command printed."""
        given = list(answers)
        printed = io.StringIO()
        with (
            patch("getpass.getpass", lambda prompt: given.pop(0)),
            redirect_stdout(printed),
            redirect_stderr(printed),
        ):
            try:
                code = main([str(word) for word in words])
            except SystemExit as error:
                code = error.code
        return code, printed.getvalue()

    def do(self, *words, **more):
        code, printed = self.run_command(*words, **more)
        self.assertEqual(code, 0, printed)
        return printed

    def refused(self, text, *words, **more):
        code, printed = self.run_command(*words, **more)
        self.assertNotIn("Traceback", printed)
        self.assertIn(text, printed)
        self.assertEqual(code, 1, printed)

    def identity(self, kind, name, *more, days=()):
        home = self.home / name
        home.mkdir(mode=0o700)
        self.do("secret", "create", home / "secret")
        self.do(
            "certificate", "request",
            "--key", home / "tls.key",
            "--secret", home / "secret",
            "--out", home / "tls.csr",
        )  # fmt: skip
        self.do(
            "certificate", "issue", self.zone,
            "--request", home / "tls.csr",
            "--kind", kind, "--name", name,
            "--out", home / "tls.pem",
            *more, *days,
        )  # fmt: skip
        return Identity(
            zone=ZONE,
            certificate=home / "tls.pem",
            key=home / "tls.key",
            secret=(home / "secret").read_bytes(),
            authority=self.zone / "authority.pem",
            revoked=self.zone / "revoked.pem",
        )

    def test_from_a_new_zone_to_a_revoked_certificate(self):
        printed = self.do("zone", "create", self.zone, "--zone", ZONE)
        self.assertIn(ZONE, printed)
        self.assertNotIn(PASSPHRASE, printed)
        oracle = self.identity("oracle", "oracle-1", "--host", "localhost")
        oracle.context(server=True)
        self.assertEqual(oracle.caller().ktp_id, f"oracle:{ZONE}:oracle-1")
        agent = self.identity(
            "agent", "writer", "--agent-id", AGENT, days=("--days", 5)
        )
        agent.context(server=False)
        self.assertEqual(agent.caller().ktp_id, AGENT)
        certificate = x509.load_pem_x509_certificate(agent.certificate.read_bytes())
        self.assertEqual(
            certificate.not_valid_after_utc - certificate.not_valid_before_utc,
            timedelta(days=5),
        )
        revoked = Revocations(self.zone / "revoked.pem", self.zone / "authority.pem")
        now = int(certificate.not_valid_before_utc.timestamp())
        self.assertFalse(revoked.contains(agent.caller().serial, now))
        self.do("certificate", "revoke", self.zone, agent.certificate)
        self.assertTrue(revoked.contains(agent.caller().serial, now))
        self.assertFalse(revoked.contains(oracle.caller().serial, now))
        self.do("zone", "renew", self.zone)
        self.assertTrue(revoked.contains(agent.caller().serial, now))
        oracle.context(server=True)

    def test_the_passphrase_can_come_from_a_private_file(self):
        path = self.home / "passphrase"
        write_private(path, (PASSPHRASE + "\n").encode())
        self.do(
            "zone", "create", self.zone, "--zone", ZONE, "--passphrase-file", path,
            answers=(),
        )  # fmt: skip
        self.do("zone", "renew", self.zone)
        path.chmod(0o644)
        self.refused(
            "other users",
            "zone", "renew", self.zone, "--passphrase-file", path,
            answers=(),
        )  # fmt: skip

    def test_a_secret_can_have_a_passphrase(self):
        path = self.home / "secret"
        self.do("secret", "create", path, "--with-passphrase")
        self.refused(
            "do not agree",
            "secret", "create", self.home / "other", "--with-passphrase",
            answers=(PASSPHRASE, PASSPHRASE + "x"),
        )  # fmt: skip
        self.assertFalse((self.home / "other").exists())
        words = (
            "certificate", "request", "--key", self.home / "tls.key",
            "--secret", path, "--out", self.home / "tls.csr",
        )  # fmt: skip
        self.refused("secret is wrong", *words, answers=("a wrong passphrase",))
        self.assertFalse((self.home / "tls.key").exists())
        (self.home / "tls.csr").touch()
        self.refused("exists already", *words, answers=(PASSPHRASE,))
        self.assertFalse((self.home / "tls.key").exists())
        (self.home / "tls.csr").unlink()
        self.do(*words, answers=(PASSPHRASE,))

    def test_a_mistake_is_one_plain_line(self):
        self.refused(
            "do not agree",
            "zone", "create", self.zone, "--zone", ZONE,
            answers=(PASSPHRASE, "another passphrase"),
        )  # fmt: skip
        self.assertFalse(self.zone.exists())
        self.refused(
            "at least 12",
            "zone", "create", self.zone, "--zone", ZONE, answers=("short",) * 2,
        )  # fmt: skip
        self.refused("zone:", "zone", "create", self.zone, "--zone", "a b")
        self.assertFalse(self.zone.exists())
        self.do("zone", "create", self.zone, "--zone", ZONE)
        self.refused("exists already", "zone", "create", self.zone, "--zone", ZONE)
        self.refused(
            "secret is wrong", "zone", "renew", self.zone, answers=("wrong passphrase",)
        )
        self.refused("No such file", "zone", "renew", self.home / "nowhere")
        self.refused(
            "No such file", "zone", "create", self.home / "a" / "b", "--zone", ZONE
        )
        self.refused(
            "did not issue",
            "certificate", "revoke", self.zone, self.zone / "revoked.pem",
        )  # fmt: skip

    def test_a_certificate_is_not_issued_into_an_existing_file(self):
        self.do("zone", "create", self.zone, "--zone", ZONE)
        self.identity("sensor", "sensor-1")
        home = self.home / "sensor-1"
        before = (home / "tls.pem").read_bytes()
        issued = self.zone / "private" / "issued"
        self.assertEqual(len(list(issued.iterdir())), 1)
        self.refused(
            "exists already",
            "certificate", "issue", self.zone, "--request", home / "tls.csr",
            "--kind", "sensor", "--name", "sensor-1", "--out", home / "tls.pem",
        )  # fmt: skip
        self.assertEqual((home / "tls.pem").read_bytes(), before)
        self.assertEqual(len(list(issued.iterdir())), 1)

    def test_a_declaration_is_drafted_and_signed(self):
        self.do("zone", "create", self.zone, "--zone", ZONE)
        draft = self.home / "draft.json"
        draft.write_text(self.do("declaration", "draft", self.zone, answers=()))
        body = json.loads(draft.read_text())
        self.assertEqual((body["zone"], body["version"]), (ZONE, 1))
        self.do("declaration", "sign", self.zone, draft, answers=(PASSPHRASE,))
        key, _ = read_operator_key(self.zone)
        path = self.zone / "declaration.json"
        self.assertEqual(load_declaration(path.read_bytes(), key).body, body)
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        # The next draft starts from what counts now.
        body["limits"]["requests"] = 50
        body["version"] = 2
        draft.write_text(json.dumps(body))
        self.do("declaration", "sign", self.zone, draft, answers=(PASSPHRASE,))
        again = json.loads(self.do("declaration", "draft", self.zone, answers=()))
        self.assertEqual(again, {**body, "version": 3})

    def test_a_wrong_declaration_is_not_signed(self):
        self.do("zone", "create", self.zone, "--zone", ZONE)
        draft = self.home / "draft.json"
        body = json.loads(self.do("declaration", "draft", self.zone, answers=()))
        words = ("declaration", "sign", self.zone, draft)
        draft.write_text(json.dumps(body))
        self.do(*words, answers=(PASSPHRASE,))
        before = (self.zone / "declaration.json").read_bytes()
        for change, text in (
            ({}, "version"),
            ({"version": 2, "zone": "zone:other"}, "zone"),
            ({"version": 2, "authority": "sha256:" + "0" * 64}, "authority"),
            ({"version": 2, "limits": {}}, "limits"),
        ):
            draft.write_text(json.dumps({**body, **change}))
            with self.subTest(change=change):
                self.refused(text, *words, answers=(PASSPHRASE,))
        draft.write_text("no json")
        self.refused("draft.json", *words, answers=(PASSPHRASE,))
        self.assertEqual((self.zone / "declaration.json").read_bytes(), before)

    def test_it_runs_as_a_program(self):
        done = subprocess.run(
            [sys.executable, "-m", "kinetic_trust_service.server.admin", "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        for word in ("zone", "certificate", "secret"):
            self.assertIn(word, done.stdout)
        self.assertEqual(self.run_command()[0], 2)


if __name__ == "__main__":
    unittest.main()
