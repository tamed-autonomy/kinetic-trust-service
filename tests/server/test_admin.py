"""The operator's command."""

import asyncio
import io
import json
import logging
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography import x509

from kinetic_trust_service.server.admin import main
from kinetic_trust_service.server.common.certificates import (
    Identity,
    Revocations,
    read_authority,
)
from kinetic_trust_service.server.common import declaration
from kinetic_trust_service.server.common.declaration import (
    load_declaration,
    open_operator_key,
    read_operator_key,
    sign_declaration,
)
from kinetic_trust_service.server.common.files import write_private
from kinetic_trust_service.server.common.sealed import seal
from kinetic_trust_service.server.common.witness import WitnessRefused

from .test_program import ProgramCase, SecondPlaceCase, SigningCase
from .test_recorder import RecorderCase
from kinetic_trust_service.server.common.versions import SOFTWARE

from .zone import AGENT, PASSPHRASE, REPORT, SECRET, ZONE, zone_rules


@contextmanager
def without_the_loop():
    """Let nobody print what the event loop of a test has to say about itself."""
    log, nowhere = logging.getLogger("asyncio"), logging.NullHandler()
    log.addHandler(nowhere)
    try:
        yield
    finally:
        log.removeHandler(nowhere)


class Commands:
    main = staticmethod(main)

    def run_command(self, *words, answers=(PASSPHRASE,) * 2):
        """Return the exit code and what the command printed."""
        given = list(answers)
        printed = io.StringIO()
        with (
            patch("getpass.getpass", lambda prompt: given.pop(0)),
            without_the_loop(),
            redirect_stdout(printed),
            redirect_stderr(printed),
        ):
            try:
                code = self.main([str(word) for word in words])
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
        return printed


class Printing(Commands, unittest.TestCase):
    def test_only_what_the_command_says(self):
        """On a slow computer, the event loop of a test tells that something was slow."""

        def main(words):
            print("one")
            logging.getLogger("asyncio").warning("Executing <Task> took 0.3 seconds")
            print("two", file=sys.stderr)
            return 0

        with patch.object(Commands, "main", staticmethod(main)):
            self.assertEqual(self.do("anything"), "one\ntwo\n")


class Admin(Commands, unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.zone = self.home / "zone"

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
            authority=read_authority(self.zone / "authority.pem"),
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
        revoked = Revocations(agent.revoked, agent.authority)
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
        self.assertEqual(body["people"], {})
        # An agent can look at its own action again. Nobody supervises anything else.
        supervision = body["supervision"]
        self.assertEqual(supervision["open_seconds"], 300)
        self.assertEqual((supervision["assisted"], supervision["regulated"]), ([], []))
        # Nobody but the operator can know these.
        words = ("declaration", "sign", self.zone, draft)
        self.refused("who is responsible", *words, answers=(PASSPHRASE,))
        body["records"]["owner"] = "The head of audit"
        draft.write_text(json.dumps(body))
        self.refused("by what right", *words, answers=(PASSPHRASE,))
        body["records"]["authority"] = "The data policy, part 4"
        draft.write_text(json.dumps(body))
        self.refused("to whom somebody can turn", *words, answers=(PASSPHRASE,))
        body["contests"]["escalation"] = "The board"
        draft.write_text(json.dumps(body))
        self.refused("whom to ask", *words, answers=(PASSPHRASE,))
        body["rules"] = zone_rules()
        draft.write_text(json.dumps(body))
        self.do("declaration", "sign", self.zone, draft, answers=(PASSPHRASE,))
        key, _ = read_operator_key(self.zone)
        path = self.zone / "declaration.json"
        self.assertEqual(load_declaration(path.read_bytes(), key).body, body)
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        # The next draft starts from what counts now.
        self.assertEqual(body["limits"]["daily_requests"], 20_000)
        body["limits"]["requests"] = 50
        body["version"] = 2
        draft.write_text(json.dumps(body))
        self.do("declaration", "sign", self.zone, draft, answers=(PASSPHRASE,))
        again = json.loads(self.do("declaration", "draft", self.zone, answers=()))
        self.assertEqual(again, {**body, "version": 3})
        # One from before there were people or supervisors gets the places for them.
        nobody = {name: body.pop(name) for name in ("people", "supervision")}
        draft.write_text(json.dumps({**body, "version": 3}))
        self.do("declaration", "sign", self.zone, draft, answers=(PASSPHRASE,))
        again = json.loads(self.do("declaration", "draft", self.zone, answers=()))
        self.assertEqual(again, {**body, "version": 4, **nobody})

    def test_a_short_time_for_soul_vetoes_is_pointed_out(self):
        """KTP-AUDIT asks for seven years, unless the law says something else."""
        body = self.declared_zone()
        draft = self.home / "draft.json"
        words = ("declaration", "sign", self.zone, draft)
        for version, days, said in ((2, 2556, True), (3, 2557, False)):
            body["records"]["kept"]["soul_veto"]["days"] = days
            draft.write_text(json.dumps({**body, "version": version}))
            printed = self.do(*words, answers=(PASSPHRASE,))
            self.assertEqual("seven years" in printed, said)

    def test_changed_rules_are_signed_only_with_a_new_version(self):
        self.declared_zone()
        draft = self.home / "draft.json"
        words = ("declaration", "sign", self.zone, draft)
        body = json.loads(self.do("declaration", "draft", self.zone, answers=()))
        body["rules"]["mass_ceiling"] = 90
        draft.write_text(json.dumps(body))
        self.refused("rules: version 1 had another", *words, answers=(PASSPHRASE,))
        body["rules"]["version"] = 2
        draft.write_text(json.dumps(body))
        self.do(*words, answers=(PASSPHRASE,))

    def test_a_draft_after_an_upgrade_names_the_new_software(self):
        """The old declaration names the old one, and no program runs with it."""
        self.declared_zone()
        draft = self.home / "draft.json"
        words = ("declaration", "sign", self.zone, draft)
        old = json.loads(self.do("declaration", "draft", self.zone, answers=()))
        with patch.dict(SOFTWARE, library="9.9.9"):
            draft.write_text(json.dumps(old))
            self.refused("rules.software", *words, answers=(PASSPHRASE,))
            new = json.loads(self.do("declaration", "draft", self.zone, answers=()))
            self.assertEqual(new["rules"]["software"]["library"], "9.9.9")
            self.assertEqual(new["rules"]["version"], 2)
            draft.write_text(json.dumps(new))
            self.do(*words, answers=(PASSPHRASE,))
            again = json.loads(self.do("declaration", "draft", self.zone, answers=()))
            self.assertEqual(again["rules"], new["rules"])

    def test_rules_that_this_software_does_not_know_any_more(self):
        """Somebody signed them with an older one, and has to get on from there."""
        body = self.declared_zone()
        limits = body["rules"]["actions"][REPORT]["limits"]
        old = {**body, "rules": zone_rules()}
        old["rules"]["actions"][REPORT]["limits"] = {"max_bytes": 1000}
        place = self.zone / "declaration.json"
        with patch.object(declaration, "check_declaration"):
            key = open_operator_key(self.zone, PASSPHRASE)
            place.write_bytes(sign_declaration(old, key))
        new = json.loads(self.do("declaration", "draft", self.zone, answers=()))
        self.assertEqual(new, {**old, "version": 2})
        draft = self.home / "draft.json"
        words = ("declaration", "sign", self.zone, draft)
        draft.write_text(json.dumps(new))
        self.refused("affectedObjects is missing", *words, answers=(PASSPHRASE,))
        new["rules"]["actions"][REPORT]["limits"] = limits
        # Everything else still counts.
        draft.write_text(json.dumps(new))
        self.refused("rules: version 1 had", *words, answers=(PASSPHRASE,))
        new["rules"]["version"] = 2
        draft.write_text(json.dumps({**new, "version": 1}))
        self.refused("higher than 1", *words, answers=(PASSPHRASE,))
        self.refused(
            f"{place}: rules.actions.{REPORT}.limits: affectedObjects is missing",
            *("key", "list", self.zone, "--as", self.home, "oracle"),
            answers=(),
        )
        draft.write_text(json.dumps(new))
        self.do(*words, answers=(PASSPHRASE,))
        again = json.loads(self.do("declaration", "draft", self.zone, answers=()))
        self.assertEqual(again, {**new, "version": 3})

    def test_a_declaration_that_the_operator_did_not_sign(self):
        """Nobody goes on from that."""
        body = self.declared_zone()
        place = self.zone / "declaration.json"
        file = json.loads(place.read_bytes())
        file["declaration"]["version"] = 7
        place.write_text(json.dumps(file))
        self.refused("did not sign", "declaration", "draft", self.zone, answers=())
        draft = self.home / "draft.json"
        draft.write_text(json.dumps({**body, "version": 8}))
        words = ("declaration", "sign", self.zone, draft)
        self.refused(f"{place}: the operator", *words, answers=(PASSPHRASE,))

    def declared_zone(self):
        """Make a zone with a signed declaration."""
        self.do("zone", "create", self.zone, "--zone", ZONE)
        body = json.loads(self.do("declaration", "draft", self.zone, answers=()))
        body["records"].update(owner="Audit", authority="The data policy")
        body["contests"]["escalation"] = "The board"
        body["rules"] = zone_rules()
        draft = self.home / "first.json"
        draft.write_text(json.dumps(body))
        self.do("declaration", "sign", self.zone, draft, answers=(PASSPHRASE,))
        return body

    def test_a_wrong_declaration_is_not_signed(self):
        body = self.declared_zone()
        draft = self.home / "draft.json"
        words = ("declaration", "sign", self.zone, draft)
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


class GivingUpAWitness(Commands, SecondPlaceCase):
    """What happens after that is tested with a real program."""

    def test_only_one_that_was_there(self):
        self.refused("has no witness", "witness", "renew", self.home)
        self.refused("state.db", "witness", "renew", self.zone.directory)
        program = self.open()
        self.refused("runs already", "witness", "renew", self.home)
        self.take_and_close(program)
        printed = self.do("witness", "renew", self.home)
        self.assertIn("newest.json or changes.json is still there", printed)
        # Somebody who has two copies of the database does not get two witnesses.
        with self.assertRaisesRegex(WitnessRefused, "belongs to another database"):
            self.open()


class ResettingTheClock(Commands, ProgramCase):
    def test_a_wrong_time_is_forgotten(self):
        """Otherwise one hour with a wrong clock would end the program for good."""
        program = self.open()
        program.store.raise_floor("clock", int(time.time()) + 10**8)
        self.refused("runs already", "clock", "reset", self.home)
        program.close()
        program = self.open()
        self.assertFalse(program.clock.read().healthy)
        program.close()
        printed = self.do("clock", "reset", self.home)
        self.assertRegex(printed, r"was \d{4}-\d\d-\d\dT.* is now \d{4}-")
        program = self.open()
        self.assertTrue(program.clock.read().healthy)
        self.assertLess(abs(program.store.floor("clock")[0] - time.time()), 5)

    def test_a_right_time_is_kept(self):
        program = self.open()
        now = int(time.time())
        program.store.raise_floor("clock", now - 5)
        program.close()
        self.refused("not ahead", "clock", "reset", self.home)
        self.assertEqual(self.open().store.floor("clock")[0], now - 5)

    def test_the_date_of_the_last_deletion_is_forgotten_as_well(self):
        """Otherwise the next wrong clock could delete everything."""
        program = self.open()
        now = int(time.time())
        program.store.raise_floor("clock", now + 10**8)
        program.store.raise_floor("retention", now + 10**8)
        program.store.raise_floor("revocations", now + 10**8)
        program.close()
        self.do("clock", "reset", self.home)
        store = self.open().store
        self.assertLess(abs(store.floor("retention")[0] - time.time()), 5)
        self.assertEqual(store.floor("revocations")[0], now + 10**8)

    def test_so_is_the_date_of_the_last_copy(self):
        """Otherwise nobody hears for years that none was made."""
        program = self.open()
        now = int(time.time())
        program.store.raise_floor("clock", now + 10**8)
        program.store.raise_floor("copy", (now + 10**8) * 1000, "sha256:a")
        program.close()
        self.do("clock", "reset", self.home)
        program = self.open()
        self.assertLess(abs(program.store.floor("copy")[0] / 1000 - time.time()), 5)
        self.assertEqual(program._warn_without_copies(), [])

    def test_a_date_that_is_right_is_kept(self):
        """It says how long the pause was."""
        program = self.open()
        now = int(time.time())
        program.store.raise_floor("clock", now + 10**8)
        program.store.raise_floor("retention", now - 10**7)
        program.close()
        self.do("clock", "reset", self.home)
        self.assertEqual(self.open().store.floor("retention")[0], now - 10**7)

    def test_only_a_programs_directory_is_changed(self):
        self.refused("state.db", "clock", "reset", self.zone.directory)
        self.assertFalse((self.zone.directory / "state.db.lock").exists())


class ChangingKeys(Commands, SigningCase):
    """The operator changes the keys of a program that runs."""

    async def asyncSetUp(self):
        self.program = self.open()
        self.stop, self.task = await self.start(self.program)
        self.robin = self.zone.issue("operator", "robin").certificate.parent
        write_private(self.robin / "secret", SECRET)

    async def command(self, check, *words, robin=None, **more):
        """Run the command beside the program that it talks to."""
        subject, command, *others = words
        return await asyncio.to_thread(
            check,
            *more.pop("text", ()),
            *(subject, command, self.zone.directory),
            *("--as", robin or self.robin, *others),
            **more,
        )

    async def test_list_rotate_and_revoke(self):
        first = self.program.keys.current("trust-proof").kid
        printed = await self.command(self.do, "key", "list", "oracle")
        self.assertRegex(printed, f"{first} .*active")
        self.assertIn("readiness-decision-", printed)
        printed = await self.command(self.do, "key", "rotate", "oracle", "trust-proof")
        second = self.program.keys.current("trust-proof").kid
        self.assertNotEqual(second, first)
        self.assertIn(second, printed)
        words = ("key", "revoke", "oracle", second, "--reason", "key_compromise")
        await self.command(self.do, *words)
        self.assertTrue(self.program.keys.listed("trust-proof")[second].revoked)
        await self.command(self.refused, *words, text=("revoked already",))

    async def test_an_operator_can_always_revoke(self):
        """The programs run on the former declaration until they restart."""
        self.zone.declare(version=2, programs=self.body["programs"])
        kid = self.program.keys.current("trust-proof").kid
        await self.command(
            self.do, "key", "revoke", "oracle", kid, "--reason", "key_compromise"
        )
        self.assertTrue(self.program.keys.listed("trust-proof")[kid].revoked)

    async def test_mistakes(self):
        agent = self.zone.issue("agent", "writer").certificate.parent
        write_private(agent / "secret", SECRET)
        words = ("key", "rotate", "oracle", "trust-proof")
        await self.command(
            self.refused, *words, robin=agent, text=("CALLER_NOT_PERMITTED",)
        )
        self.stop.set()
        await self.task
        await self.command(self.refused, *words, text=("ConnectError",))

    async def test_the_operators_secret_can_have_a_passphrase(self):
        (self.robin / "secret").unlink()
        write_private(
            self.robin / "secret", seal(SECRET, PASSPHRASE, purpose="program-secret")
        )
        await self.command(self.do, "key", "list", "oracle", answers=(PASSPHRASE,))
        await self.command(
            self.refused, "key", "list", "oracle",
            answers=("another passphrase",), text=("secret is wrong",),
        )  # fmt: skip


class KeepingRecords(Commands, RecorderCase):
    """The operator places holds, and looks at a program that runs."""

    async def asyncSetUp(self):
        await self.begin()
        self.robin = self.zone.issue("operator", "robin").certificate.parent
        write_private(self.robin / "secret", SECRET)

    async def command(self, check, subject, command, *others, text=()):
        words = (subject, command, self.zone.directory, "--as", self.robin, *others)
        return await asyncio.to_thread(check, *text, *words)

    @staticmethod
    def day(days):
        return (datetime.now(UTC) + timedelta(days=days)).date().isoformat()

    async def test_place_list_and_end_a_hold(self):
        printed = await self.command(self.do, "hold", "list")
        self.assertEqual(printed, "There is no hold.\n")
        words = (
            "--agent-id", "agent:a", "--record-type", "soul_veto",
            "--start", self.day(-9), "--end", f"{self.day(-1)}T12:00:00Z",
            "--authority", "Court order 12", "--reason", "A dispute",
            "--reviewer", "The head of audit",
            "--review", self.day(30), "--until", self.day(90),
        )  # fmt: skip
        printed = await self.command(self.do, "hold", "place", *words)
        (hold,) = self.recorder.retention.holds()
        self.assertIn(hold["hold_id"], printed)
        self.assertIn("0 records", printed)
        self.assertRegex(printed, r"record fr-\S+, number \d+")
        self.assertEqual(
            {name: hold[name] for name in ("agent_id", "record_type", "start", "end")},
            {
                "agent_id": "agent:a",
                "record_type": "soul_veto",
                "start": f"{self.day(-9)}T00:00:00.000Z",
                "end": f"{self.day(-1)}T12:00:00.000Z",
            },
        )
        self.assertEqual(hold["by"], "operator:zone:test:robin")
        printed = await self.command(self.do, "hold", "list")
        for text in (
            hold["hold_id"], "agent:a", "soul_veto", self.day(30),
            # The last day is a whole one.
            f"ends_at: {self.day(90)}T23:59:59.999Z",
            "Court order 12", "A dispute", "The head of audit",
        ):  # fmt: skip
            self.assertIn(text, printed)
        words = ("hold", "end", hold["hold_id"], "--reason", "Closed")
        await self.command(self.do, *words)
        self.assertEqual(self.recorder.retention.holds(), [])
        await self.command(self.refused, *words, text=("no such hold",))

    async def test_confirm_the_date(self):
        await self.command(self.do, "clock", "confirm", self.day(0))
        await self.command(
            self.refused, "clock", "confirm", "2020-01-01", text=("here it is",)
        )

    async def test_look_at_a_program(self):
        words = ("program", "status", "recorder")
        self.assertIn("is healthy", await self.command(self.do, *words))
        program = self.recorder.program
        with (
            patch.object(program, "problems", lambda: ["something is wrong"]),
            patch.object(program, "advice", [lambda: ["look here"]]),
        ):
            printed = await self.command(self.do, *words)
        self.assertIn("is not healthy", printed)
        self.assertIn("something is wrong", printed)
        self.assertIn("look here", printed)

    async def test_nothing_that_a_screen_would_obey(self):
        """An operator reads here what others wrote."""
        strange = "\x1b[2J\r\u202e\nThere is no hold."
        program = self.recorder.program
        with (
            patch.object(program, "problems", lambda: [strange]),
            patch.object(program, "advice", [lambda: [strange]]),
        ):
            printed = await self.command(self.do, "program", "status", "recorder")
        self.assertEqual(printed.count("\n"), 3)
        self.assertEqual(printed.count("u001b[2J"), 2)
        self.assertNotRegex(printed, "[\x1b\r\u202e]")
        await self.command(
            self.do, "hold", "place", "--start", self.day(-9), "--end", self.day(-1),
            "--authority", "Court order 12", "--reason", "A dispute",
            "--reviewer", "The head of audit",
            "--review", self.day(30), "--until", self.day(90),
        )  # fmt: skip
        (hold,) = self.recorder.retention.holds()
        holds = [{**hold, "hold_id": strange, "reason": strange}]
        with patch.object(self.recorder.retention, "holds", lambda: holds):
            printed = await self.command(self.do, "hold", "list")
        self.assertEqual(printed.count("u001b[2J"), 2)
        self.assertNotRegex(printed, "(?m)[\x1b\r\u202e]|^There")


if __name__ == "__main__":
    unittest.main()
