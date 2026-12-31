"""The command that makes and runs one server program."""

import io
import os
import resource
import signal
import subprocess
import sys
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import httpx

from kinetic_trust_service.server.admin import main as admin
from kinetic_trust_service.server.common.files import write_private
from kinetic_trust_service.server.common.program import Program
from kinetic_trust_service.server.common.start import raise_file_limit
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.recorder.app import main

from .zone import PASSPHRASE, Zone

START = "from kinetic_trust_service.server.recorder.app import main; raise SystemExit(main())"
SOURCES = Path(__file__).resolve().parents[2] / "src"


class Commands(unittest.TestCase):
    def setUp(self):
        self.zone = Zone(self)
        self.body = self.zone.declare()
        self.home = self.zone.home / "recorder"

    def run_command(self, *words):
        printed = io.StringIO()
        with redirect_stdout(printed), redirect_stderr(printed):
            code = main([str(word) for word in words])
        self.assertNotIn("Traceback", printed.getvalue())
        return code, printed.getvalue()

    def create(self, *more):
        code, printed = self.run_command(
            "create", self.home, "--zone", self.zone.directory, *more
        )
        self.assertEqual(code, 0, printed)
        raw = self.zone.authority.issue(
            (self.home / "tls.csr").read_bytes(),
            kind="recorder",
            name="recorder-1",
            hosts=("localhost",),
        )
        self.certificate = raw
        return printed

    def certify(self):
        (self.home / "tls.pem").write_bytes(self.certificate)

    def spawn(self, *more):
        process = subprocess.Popen(
            [
                sys.executable, "-c", START, "run", self.home,
                "--zone", self.zone.directory, *more,
            ],
            env={**os.environ, "PYTHONPATH": str(SOURCES)},
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
        )  # fmt: skip
        self.addCleanup(process.stderr.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        return process

    def wait_for(self, process):
        """Ask for the program's health until it is well. It answers before that, for
        example while it does not have its witness yet."""
        identity = self.zone.issue("auditor", "somebody")
        address = f"https://localhost:{self.body['programs']['recorder']['port']}"
        with httpx.Client(verify=identity.context(server=False), http2=True) as client:
            reply = None
            for _ in range(200):
                self.assertIsNone(process.poll())
                try:
                    reply = client.get(address + "/v1/health")
                except httpx.ConnectError:
                    pass
                if reply is not None and reply.status_code == 200:
                    return reply
                time.sleep(0.05)
        self.assertIsNotNone(reply, "the program does not answer")
        return reply


class Making(Commands):
    def test_a_new_program_says_what_comes_next(self):
        printed = self.create()
        self.assertIn(str(self.home / "tls.csr"), printed)
        self.assertIn(str(self.home / "tls.pem"), printed)

    def test_the_declaration_gives_the_name(self):
        self.body["programs"]["recorder"]["name"] = "recorder-7"
        self.zone.declare(version=2, programs=self.body["programs"])
        self.create()
        self.certificate = self.zone.authority.issue(
            (self.home / "tls.csr").read_bytes(),
            kind="recorder",
            name="recorder-7",
            hosts=("localhost",),
        )
        self.certify()
        self.assertEqual(self.wait_for(self.spawn()).status_code, 200)

    def test_a_mistake_gives_one_plain_line(self):
        self.create()
        for words, text in (
            (("create", self.home, "--zone", self.zone.directory), "exists already"),
            (("run", self.home, "--zone", self.zone.directory), "tls.pem: No such"),
            (("run", self.home, "--zone", self.home), "operator.pem: No such"),
        ):
            with self.subTest(text=text):
                code, printed = self.run_command(*words)
                self.assertEqual(code, 1)
                self.assertRegex(printed, rf"\Aktp-recorder: .*{text}.*\n\Z")


class Running(Commands):
    def test_a_signal_ends_the_program_cleanly(self):
        self.create()
        self.certify()
        for number in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(signal=number):
                process = self.spawn()
                self.assertEqual(self.wait_for(process).json()["status"], "healthy")
                process.send_signal(number)
                _, said = process.communicate(timeout=20)
                self.assertEqual(process.returncode, 0, said)
                self.assertNotIn(b"Traceback", said)
                self.assertIn(b"recorder:zone:test:recorder-1 listens on", said)

    def test_a_program_that_cannot_listen_says_so(self):
        self.create()
        self.certify()
        refused = OSError(48, "Address in use")
        with (
            patch("socket.create_server", side_effect=refused),
            patch.object(
                Program, "close", autospec=True, side_effect=Program.close
            ) as closed,
            patch("resource.getrlimit", return_value=(256, 4096)),
            patch("resource.setrlimit") as files,
        ):
            code, printed = self.run_command(
                "run", self.home, "--zone", self.zone.directory
            )
        self.assertEqual(code, 1)
        self.assertIn("ktp-recorder: Address in use\n", printed)
        closed.assert_called_once()
        files.assert_called_once()

    def test_an_old_copy_says_what_is_missing(self):
        place = self.zone.home / "witness"
        place.mkdir(mode=0o700)
        self.body["programs"]["recorder"]["witness"] = str(place)
        self.zone.declare(version=2, programs=self.body["programs"])
        self.create()
        self.certify()
        run = "run", self.home, "--zone", self.zone.directory
        path = self.home / "state.db"
        old = path.read_bytes()

        def newest():
            with Store.look(path) as db:
                return db.execute("SELECT max(position) FROM chain").fetchone()[0]

        def start_once():
            before, process = newest(), self.spawn()
            self.assertEqual(self.wait_for(process).status_code, 200)
            # It is well a moment before it has recorded its start.
            for _ in range(400):
                if newest() != before:
                    break
                time.sleep(0.05)
            self.assertNotEqual(newest(), before)
            process.terminate()
            process.wait(20)

        start_once()
        path.write_bytes(old)
        code, printed = self.run_command(*run)
        self.assertEqual(code, 1)
        self.assertIn("ktp-recorder: ", printed)
        self.assertIn("belongs to another database", printed)
        # Its operator puts the witness away and says that this is on purpose.
        for file in place.iterdir():
            file.unlink()
        start_once()
        old = path.read_bytes()
        start_once()
        path.write_bytes(old)
        code, printed = self.run_command(*run)
        self.assertEqual(code, 1)
        self.assertIn("the database is older than its witness", printed)
        for file in place.iterdir():
            file.unlink()
        code, printed = self.run_command(*run)
        self.assertEqual(code, 1)
        self.assertIn("ktp-admin witness renew", printed)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(admin(["witness", "renew", str(self.home)]), 0)
        start_once()

    def test_a_passphrase_can_come_from_a_file(self):
        file = self.zone.home / "passphrase"
        write_private(file, PASSPHRASE.encode())
        self.create("--with-passphrase", "--passphrase-file", file)
        self.certify()
        process = self.spawn("--passphrase-file", file)
        self.assertEqual(self.wait_for(process).status_code, 200)
        process.terminate()
        process.wait(20)
        other = self.zone.home / "other"
        write_private(other, b"another passphrase")
        code, printed = self.run_command(
            "run", self.home, "--zone", self.zone.directory, "--passphrase-file", other
        )
        self.assertEqual(code, 1)
        self.assertIn("the secret is wrong", printed)

    def test_every_connection_needs_an_open_file(self):
        """macOS gives a program 256. The server alone can use 300."""
        for limits, expected in (
            ((256, resource.RLIM_INFINITY), (1024, resource.RLIM_INFINITY)),
            ((256, 512), (512, 512)),
            ((256, 4096), (1024, 4096)),
            ((2048, 4096), None),
            ((resource.RLIM_INFINITY, resource.RLIM_INFINITY), None),
        ):
            with (
                self.subTest(limits=limits),
                patch("resource.getrlimit", return_value=limits),
                patch("resource.setrlimit") as changed,
            ):
                raise_file_limit()
                if expected is None:
                    changed.assert_not_called()
                else:
                    changed.assert_called_once_with(resource.RLIMIT_NOFILE, expected)


if __name__ == "__main__":
    unittest.main()
