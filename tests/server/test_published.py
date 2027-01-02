"""What the zone tells people outside, and how they check it."""

import asyncio
import io
import json
import logging
import os
import ssl
import threading
import time
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding

from kinetic_trust_service.server import published
from kinetic_trust_service.server.common.certificates import describe_authority
from kinetic_trust_service.server.common.declaration import (
    DeclarationRefused,
    check_declaration,
)
from kinetic_trust_service.server.common.program import ProgramRefused
from kinetic_trust_service.server.common.publication import (
    PAGES,
    PublicationRefused,
    sign_page,
)
from kinetic_trust_service.server.common.records import read_time, write_time
from kinetic_trust_service.server.common.store import StoreClosed
from kinetic_trust_service.server.oracle import publishing
from kinetic_trust_service.server.oracle.app import Oracle
from kinetic_trust_service.server.oracle.publishing import Publishing
from kinetic_trust_service.server.published import look

from .oracle import registration
from .test_admin import Commands
from .test_oracle import OracleCase, RepairingCase
from .zone import AGENT, Zone

HOUR = 60 * 60 * 1000


class PublishedCase(unittest.TestCase):
    """An Oracle that has only a certificate, and what it says."""

    def setUp(self):
        log = logging.getLogger("kinetic_trust_service.server")
        log.setLevel(logging.CRITICAL)
        self.addCleanup(log.setLevel, logging.NOTSET)
        # Old enough for a certificate from yesterday.
        self.zone = Zone(self, now=datetime.now(UTC) - timedelta(days=2))
        self.oracle = self.zone.issue("oracle", "oracle-1")
        self.place = self.zone.home / "public"
        self.place.mkdir(mode=0o755)
        self.now = int(time.time() * 1000)
        self.pages = {
            "ktp-zone": {"zone_id": self.zone.zone},
            "keys.json": {"keys": [{"key_id": "one"}]},
            "revoked-keys.json": {"revoked_keys": []},
            "repair.json": {
                "profile": {"route": "Ask us"},
                "account": {"open": 1, "tier": "calm"},
            },
        }
        self.publishing = self.publisher()
        self.authority = describe_authority(self.zone.authority.certificate)[1]

    def publisher(self, identity=None):
        return Publishing(
            self.place,
            lambda: self.pages,
            identity=identity or self.oracle,
            now=lambda: self.now,
            apart_from=(self.zone.directory,),
        )

    def look(self, *, authority=None, late=0, **more):
        now = datetime.fromtimestamp((self.now + late) / 1000, UTC)
        return look(self.place, authority or self.authority, now=now, **more)

    def refused(self, text, **more):
        with self.assertRaisesRegex(PublicationRefused, text):
            self.look(**more)

    def change(self, name, **changes):
        body = json.loads((self.place / name).read_bytes())
        (self.place / name).write_text(json.dumps({**body, **changes}))


class Reading(PublishedCase):
    def test_everybody_can_check_what_the_zone_says(self):
        self.publishing.write()
        self.assertEqual(
            sorted(path.name for path in self.place.iterdir()),
            sorted((*PAGES, "authority.pem", "revoked.pem")),
        )
        found = self.look()
        self.assertEqual(found.zone, "zone:test")
        self.assertEqual(found.oracle, "oracle:zone:test:oracle-1")
        self.assertEqual(found.written_at, self.now)
        self.assertEqual(found.counts_until, self.now + HOUR)
        self.assertEqual(found.pages, self.pages)

    def test_the_web_server_can_read_them(self):
        self.publishing.write()
        for path in self.place.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_the_times_are_in_each_file(self):
        self.publishing.write()
        for name in PAGES:
            found = json.loads((self.place / name).read_bytes())
            self.assertEqual(read_time(found["written_at"]), self.now)
            self.assertEqual(read_time(found["counts_until"]), self.now + HOUR)

    def test_an_old_file_does_not_count(self):
        self.publishing.write()
        self.look(late=HOUR - 1)
        self.refused("ktp-zone: this counted until", late=HOUR)

    def test_a_file_from_the_future(self):
        """The clock of whoever looks can be wrong, but not by much."""
        self.publishing.write()
        self.look(late=-60_000)
        self.refused("ktp-zone: .* is in the future", late=-61_000)

    def test_a_changed_file(self):
        for name in PAGES:
            for changes in (
                {"more": 1},
                {"written_at": write_time(self.now - 1)},
                {"counts_until": write_time(self.now + 2 * HOUR)},
            ):
                self.publishing.write()
                self.change(name, **changes)
                with self.subTest(name=name, changes=changes):
                    self.refused(f"{name}: this was changed after it was signed")

    def test_two_files_that_are_exchanged(self):
        self.publishing.write()
        (self.place / "repair.json").replace(self.place / "keys.json")
        self.refused("keys.json: this is signed as repair.json")

    def test_a_file_that_is_not_there(self):
        for name in (*PAGES, "authority.pem", "revoked.pem"):
            self.publishing.write()
            (self.place / name).unlink()
            with self.subTest(name=name):
                self.refused(f"{name}: No such file")

    def test_something_else_in_a_file(self):
        good = {"written_at": write_time(self.now), "counts_until": write_time(0)}
        for raw in (
            b"",
            b"[]",
            b"{}",
            b"\xff",
            json.dumps(good).encode(),
            json.dumps({**good, "statement": 5}).encode(),
            json.dumps({**good, "statement": "a.b.c"}).encode(),
        ):
            self.publishing.write()
            (self.place / "keys.json").write_bytes(raw)
            with self.subTest(raw=raw):
                self.refused("keys.json: ")

    def test_a_signed_file_without_its_times(self):
        """Only an Oracle with another program can make that."""
        self.publishing.write()
        raw = sign_page("keys.json", {}, self.oracle, at=self.now)
        for name in ("written_at", "counts_until"):
            page = json.loads(raw)
            del page[name]
            (self.place / "keys.json").write_text(json.dumps(page))
            with self.subTest(name=name):
                self.refused("keys.json: this has not the form")

    def test_the_wrong_authority(self):
        self.publishing.write()
        self.refused("another authority", authority="sha256:" + "0" * 64)

    def test_a_certificate_around_the_key_of_the_authority(self):
        """Everybody has its public key, and can write a certificate for it."""
        self.publishing.write()
        own = self.zone.authority.certificate
        forged = (
            x509.CertificateBuilder()
            .subject_name(own.subject)
            .issuer_name(own.subject)
            .public_key(own.public_key())
            .serial_number(1)
            .not_valid_before(own.not_valid_before_utc)
            .not_valid_after(own.not_valid_after_utc)
            .sign(ec.generate_private_key(ec.SECP256R1()), SHA256())
        )
        raw = forged.public_bytes(Encoding.PEM)
        (self.place / "authority.pem").write_bytes(raw)
        self.refused("authority.pem: this is no authority")

    def test_what_no_program_can_read(self):
        """Other packages have errors of their own for such files."""
        self.publishing.write()
        ec_key, version = (
            bytes.fromhex("06072a8648ce3d0201"),
            bytes.fromhex("a003020102"),
        )
        for name, kind, old, new in (
            ("authority.pem", "CERTIFICATE", ec_key, ec_key[:-1] + b"\x07"),
            ("authority.pem", "CERTIFICATE", version, version[:-1] + b"\x07"),
            ("revoked.pem", "X509 CRL", b"\x02\x01\x01\x30", b"\x02\x01\x07\x30"),
        ):
            path = self.place / name
            good = path.read_bytes()
            raw = ssl.PEM_cert_to_DER_cert(good.decode().replace(kind, "CERTIFICATE"))
            self.assertIn(old, raw)
            text = ssl.DER_cert_to_PEM_cert(raw.replace(old, new, 1))
            path.write_text(text.replace("CERTIFICATE", kind))
            with self.subTest(name=name, new=new):
                self.refused(name)
            path.write_bytes(good)

    def test_an_authority_that_does_not_count_now(self):
        self.publishing.write()
        own = self.zone.authority.certificate
        for text, moment in (
            ("has not begun", own.not_valid_before_utc - timedelta(seconds=1)),
            ("has ended", own.not_valid_after_utc),
        ):
            late = int(moment.timestamp() * 1000) - self.now
            with self.subTest(text):
                self.refused(f"authority.pem: this {text}", late=late)
        # The first second counts. Something else is wrong then: the files are later.
        late = int(own.not_valid_before_utc.timestamp() * 1000) - self.now
        with self.assertRaises(PublicationRefused) as caught:
            self.look(late=late)
        self.assertNotIn("authority.pem", str(caught.exception))

    def test_an_oracle_whose_certificate_is_revoked(self):
        self.zone.revoke(self.oracle)
        self.publishing.write()
        self.refused("ktp-zone: the certificate of oracle:.* is revoked")

    def test_an_old_list_hides_that_a_certificate_is_revoked(self):
        """Whoever has the key of an Oracle can sign new pages, and add the list from
        before. Only somebody who knows a newer list can notice that."""
        self.publishing.write()
        old = (self.place / "revoked.pem").read_bytes()
        self.assertEqual(self.look().revocations, 1)
        self.zone.revoke(self.oracle)
        newer = self.zone.home / "newer.pem"
        newer.write_bytes(self.oracle.revoked.read_bytes())
        self.now += 5 * 24 * HOUR
        self.publishing.write()
        (self.place / "revoked.pem").write_bytes(old)
        self.assertEqual(self.look().revocations, 1)
        self.refused("revoked.pem: .*older than number 2", known=newer)

    def test_a_list_from_before_helps(self):
        self.publishing.write()
        known = self.zone.home / "known.pem"
        known.write_bytes((self.place / "revoked.pem").read_bytes())
        self.look(known=known)
        self.zone.revoke(self.zone.issue("agent", "gone"))
        self.publishing.write()
        self.assertEqual(self.look(known=known).revocations, 2)
        # It has to be one.
        known.write_text("")
        self.refused("known.pem: ", known=known)
        self.refused("nowhere: ", known=self.zone.home / "nowhere")

    def test_a_key_that_counts_and_is_revoked(self):
        """One of the two files is older than the other."""
        self.pages["revoked-keys.json"]["revoked_keys"] = [{"key_id": "one"}]
        self.publishing.write()
        self.refused("keys.json: one is revoked by revoked-keys.json")

    def test_a_list_of_another_zone(self):
        self.publishing.write()
        other = Zone(self).directory / "revoked.pem"
        (self.place / "revoked.pem").write_bytes(other.read_bytes())
        self.refused("another authority signed this list")

    def test_only_an_oracle_speaks_for_the_zone(self):
        for kind in ("pep", "recorder", "operator"):
            signer = self.publisher(self.zone.issue(kind, f"{kind}-1"))
            # Before that, the certificate does not count yet.
            self.now = int(time.time() * 1000)
            signer.write()
            with self.subTest(kind=kind):
                self.refused(f"ktp-zone: {kind}:zone:test:{kind}-1 is no Oracle")

    def test_files_of_two_oracles(self):
        self.publishing.write()
        second = self.zone.issue("oracle", "oracle-2")
        # Before that, its certificate does not count yet.
        self.now = int(time.time() * 1000)
        raw = sign_page(
            "keys.json", self.pages["keys.json"], second.signer(), at=self.now
        )
        (self.place / "keys.json").write_bytes(raw)
        self.refused("keys.json: another Oracle has signed this")

    def test_a_certificate_that_ended_after_the_file_was_written(self):
        """The signature was good, but nobody can tell what happened since."""
        now = datetime.now(UTC) - timedelta(days=1)
        lifetime = timedelta(days=1, minutes=30)
        short = self.zone.issue("oracle", "oracle-1", now=now, lifetime=lifetime)
        self.publisher(short).write()
        self.look()
        self.refused("ktp-zone: .* has ended", late=HOUR // 2 + 1000)


class Writing(PublishedCase):
    def test_new_files_replace_the_old_ones(self):
        self.publishing.write()
        self.now += 60_000
        self.pages["repair.json"]["account"]["open"] = 2
        self.publishing.write()
        found = self.look()
        self.assertEqual(found.written_at, self.now)
        self.assertEqual(found.pages["repair.json"]["account"]["open"], 2)
        self.assertEqual(len(list(self.place.iterdir())), len(PAGES) + 2)

    def test_an_oracle_that_does_not_work_says_nothing(self):
        self.publishing.write()
        before = (self.place / "keys.json").read_bytes()
        self.now += 60_000
        self.pages = None
        self.publishing.write()
        self.assertEqual((self.place / "keys.json").read_bytes(), before)

    def test_a_place_that_is_away(self):
        """Nobody waits for these files, so the Oracle goes on."""
        self.place.rmdir()
        self.publishing.write()
        (found,) = self.publishing.warnings()
        self.assertRegex(found, "^the published files were not written: .*public: ")
        self.place.mkdir(mode=0o755)
        self.publishing.write()
        self.assertEqual(self.publishing.warnings(), [])

    def test_what_a_former_run_has_left(self):
        """Somebody has killed it while it wrote."""
        left = self.place / ".new-abc"
        left.write_text("half of it")
        self.publishing.write()
        self.assertFalse(left.exists())

    def test_a_place_with_other_files_of_the_zone(self):
        """Two names can lead to one directory."""
        inside = self.zone.directory / "public"
        inside.mkdir(mode=0o755)
        other = self.zone.home / "other"
        other.symlink_to(self.zone.directory)
        for place in (self.zone.directory, inside, self.zone.home, other):
            self.place = place
            place.chmod(0o755)
            publishing = self.publisher()
            with self.subTest(place=place):
                self.assertFalse(publishing.write())
                (found,) = publishing.warnings()
                self.assertRegex(found, "has other files of the zone")
        self.assertEqual(list(inside.iterdir()), [])

    def test_a_place_where_others_can_write(self):
        self.place.chmod(0o777)
        self.publishing.write()
        self.assertRegex(self.publishing.warnings()[0], "other users can write")
        self.assertEqual(list(self.place.iterdir()), [])

    def test_a_full_disk(self):
        failed = OSError(28, "No space left on device")
        with patch.object(publishing, "write_public", side_effect=failed):
            self.publishing.write()
        self.assertRegex(self.publishing.warnings()[0], "No space left on device$")

    def test_a_certificate_that_cannot_be_read(self):
        self.oracle.key.unlink()
        self.publishing.write()
        self.assertRegex(self.publishing.warnings()[0], "tls.key")

    def test_the_program_ends_meanwhile(self):
        """It does not wait for these files, and nothing is wrong with them."""
        with patch.object(self.publishing, "_pages", side_effect=StoreClosed("closed")):
            self.assertFalse(self.publishing.write())
        self.assertEqual(self.publishing.warnings(), [])

    def test_a_disk_that_does_not_answer(self):
        """The Oracle notices that nothing was written, and does not wait."""
        clock = [1000]
        self.enterContext(patch.object(publishing, "_steady", lambda: clock[0]))
        waiting = self.publisher()
        clock[0] += 180
        self.assertEqual(waiting.warnings(), [])
        clock[0] += 1
        self.assertEqual(
            waiting.warnings(), ["the published files were not written for 3 minutes"]
        )
        waiting.write()
        self.assertEqual(waiting.warnings(), [])

    def test_it_ends_although_the_disk_does_not_answer(self):
        blocked, free = threading.Event(), threading.Event()

        def end():
            free.set()
            for each in threading.enumerate():
                if each.name == "published":
                    each.join()

        self.addCleanup(end)

        def wait(*arguments, **more):
            blocked.set()
            free.wait(20)

        async def run():
            task = asyncio.ensure_future(self.publishing.keep())
            await asyncio.to_thread(blocked.wait, 10)
            task.cancel()
            began = time.monotonic()
            await asyncio.wait({task})
            return time.monotonic() - began

        with patch.object(publishing, "write_public", wait):
            self.assertLess(asyncio.run(run()), 5)

    def test_one_trouble_is_logged_once(self):
        self.place.rmdir()
        with self.assertLogs("kinetic_trust_service.server", "ERROR") as logged:
            self.publishing.write()
            self.publishing.write()
            self.place.mkdir()
            self.place.chmod(0o777)
            self.publishing.write()
        self.assertEqual(len(logged.output), 2)

    def test_the_same_trouble_with_another_file(self):
        """Each try has files with new names."""
        names = iter("abc")

        def write(*_, **more):
            raise OSError(28, "No space left on device", next(names))

        with (
            patch.object(publishing, "write_public", write),
            self.assertLogs("kinetic_trust_service.server", "ERROR") as logged,
        ):
            self.publishing.write()
            self.publishing.write()
        (line,) = logged.output
        self.assertTrue(line.endswith(": No space left on device"))

    def test_it_tries_again_soon_after_a_trouble(self):
        pauses = []

        async def sleep(seconds):
            pauses.append(seconds)
            if len(pauses) == 2:
                raise asyncio.CancelledError
            self.place.mkdir(mode=0o755)

        self.place.rmdir()
        with patch.object(publishing.asyncio, "sleep", sleep):
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(self.publishing.keep())
        self.assertEqual(pauses, [publishing._AGAIN, publishing._PAUSE])
        self.assertLess(*pauses)

    def test_the_command_about_a_zone_that_says_little(self):
        """Library refuses such an account, and there can be no key yet."""
        self.pages["keys.json"]["keys"] = []
        self.pages["revoked-keys.json"]["revoked_keys"] = [{"key_id": "two"}]
        self.pages["repair.json"]["account"] = None
        self.publishing.write()
        words = ("verify", str(self.place), "--authority", self.authority)
        with redirect_stdout(io.StringIO()) as printed:
            published.main(words)
        for line in ("keys: none", "revoked: two", "breaches to repair: unknown"):
            self.assertIn(line, printed.getvalue().splitlines())

    def test_it_writes_again_and_again(self):
        async def run():
            task = asyncio.ensure_future(self.publishing.keep())
            path = self.place / "revoked.pem"
            async with asyncio.timeout(10):
                for _ in range(2):
                    while not path.exists():
                        await asyncio.sleep(0.01)
                    path.unlink()
            task.cancel()

        with patch.object(publishing, "_PAUSE", 0.01):
            asyncio.run(run())


class Declaring(PublishedCase):
    def test_a_place_in_the_declaration(self):
        body = self.zone.declare()
        check_declaration({**body, "published": "/srv/public files"})
        for wrong in ("", 5, None, "public", "/srv/../public", "/srv/a\nb"):
            with (
                self.subTest(wrong=wrong),
                self.assertRaisesRegex(DeclarationRefused, "^published: "),
            ):
                check_declaration({**body, "published": wrong})

    def test_a_witness_is_not_for_everybody(self):
        body = self.zone.declare()
        body["programs"]["pep"]["witness"] = "/srv/Public/witness"
        for place in (
            "/srv/public",
            "/srv/public/witness",
            "/srv//public/witness/more",
            "/srv",
        ):
            with (
                self.subTest(place=place),
                self.assertRaisesRegex(DeclarationRefused, "^published: .*witness"),
            ):
                check_declaration({**body, "published": place})
        check_declaration({**body, "published": "/srv/publ"})


class Publishes(RepairingCase, Commands):
    """The real Oracle, with a Flight Recorder."""

    main = staticmethod(published.main)

    def setUp(self):
        super().setUp()
        self.addCleanup(self.no_more_files)
        self.place = self.zone.home / "public"
        self.place.mkdir(mode=0o755)
        for name in ("_PAUSE", "_AGAIN"):
            self.enterContext(patch.object(publishing, name, 0.1))
        self.authority = self.body["authority"]

    @staticmethod
    def no_more_files():
        """The Oracle does not wait for the last ones at its end, but their directory is
        about to go."""
        for thread in threading.enumerate():
            if thread.name == "published":
                thread.join(20)

    def declare(self, place):
        self.zone.declare(
            version=2,
            **{k: v for k, v in self.body.items() if k not in ("version", "zone")},
            published=str(place),
        )

    async def published(self, name="repair.json"):
        async with asyncio.timeout(20):
            while not (self.place / "revoked.pem").exists():
                await asyncio.sleep(0.02)
        return look(self.place, self.authority).pages[name]

    async def test_what_people_outside_can_read(self):
        self.declare(self.place)
        await self.begin()
        found = await self.published("ktp-zone")
        inside = await self.do("GET", "/.well-known/ktp-zone")
        self.assertEqual({**found, **inside}, found)
        self.assertEqual(
            found["published"],
            {
                "keys": "keys.json",
                "revoked_keys": "revoked-keys.json",
                "repair": "repair.json",
                "authority": "authority.pem",
                "revoked_certificates": "revoked.pem",
            },
        )
        keys = await self.do("GET", "/v1/keys")
        self.assertEqual(await self.published("keys.json"), keys)
        lists = await self.published("revoked-keys.json")
        self.assertEqual(lists["revoked_keys"], [])
        self.assertIn("signature", lists)

    async def test_how_to_repair_and_how_the_zone_stands(self):
        self.declare(self.place)
        await self.begin()
        found = await self.published()
        repair = self.body["rules"]["repair"]
        self.assertEqual(found["zone_id"], "zone:test")
        self.assertEqual(found["profile"], repair)
        self.assertIn("route", repair)
        inside = await self.do("GET", "/v1/breaches")
        self.assertEqual(found["account"], inside["account"])

    async def test_nobody_is_named(self):
        self.declare(self.place)
        await self.begin()
        await self.do("POST", "/v1/agents", registration(), status=201)
        body = {
            "agent_id": AGENT,
            "entry_class": "act-outside-decision",
            "breached_at": self.at(),
            "affected": ["zone:test"],
            "reason": "It deleted the reports of March",
        }
        await self.do("POST", "/v1/breaches", body, status=201)
        async with asyncio.timeout(20):
            while (await self.published())["account"]["open"] == 0:
                await asyncio.sleep(0.05)
        for path in self.place.iterdir():
            raw = path.read_text()
            for word in (AGENT, "agent:", "reports of March", "breach-", "operator"):
                with self.subTest(file=path.name, word=word):
                    self.assertNotIn(word, raw)

    async def test_a_revoked_key_is_known_outside(self):
        self.declare(self.place)
        await self.begin()
        await self.published()
        key = (await self.do("GET", "/v1/keys"))["keys"][0]["key_id"]
        body = {"key_id": key, "reason": "key_compromise"}
        await self.do("POST", "/v1/keys/revoke", body)
        async with asyncio.timeout(20):
            while not (await self.published("revoked-keys.json"))["revoked_keys"]:
                await asyncio.sleep(0.05)
        keys = (await self.published("keys.json"))["keys"]
        self.assertNotIn(key, [each["key_id"] for each in keys])

    async def test_an_oracle_that_cannot_work_yet(self):
        """Without the Flight Recorder, nobody would know what it did."""
        self.declare(self.place)
        await OracleCase.begin(self)
        await self.until(lambda: self.oracle._about_zone() is not None)
        self.assertIsNone(self.oracle._public_pages())
        self.assertEqual(list(self.place.iterdir()), [])
        # The first moment of a new Oracle is before its first key.
        with (
            patch.object(self.oracle, "_about_zone", return_value=None),
            patch.object(self.oracle.program, "problems", return_value=[]),
        ):
            self.assertIsNone(self.oracle._public_pages())
            page = "/.well-known/ktp-zone"
            await self.refused(503, "UNAVAILABLE", "GET", page)

    async def test_without_a_place_nothing_is_published(self):
        await self.begin()
        await self.until(lambda: self.oracle.program.keys.problem() is None)
        page = await self.do("GET", "/.well-known/ktp-zone")
        self.assertNotIn("published", page)
        self.assertEqual(list(self.place.iterdir()), [])

    async def test_a_place_with_the_files_of_the_oracle(self):
        """A web server would show its keys."""
        inside = self.home / "public"
        inside.mkdir()
        for place in (self.home, inside, self.zone.home, self.zone.directory):
            self.zone.declare(version=2, rules=self.body["rules"], published=str(place))
            with (
                self.subTest(place=place),
                self.assertRaisesRegex(
                    ProgramRefused, "published: .* has other files of the zone"
                ),
            ):
                Oracle(self.home, self.zone.directory, ask=self.fail)

    async def test_a_disk_that_does_not_answer_holds_up_no_start(self):
        self.declare(self.place)
        asked, look = [], os.stat

        def stat(path, *arguments, **more):
            if str(path).startswith(str(self.place)):
                asked.append(path)
            return look(path, *arguments, **more)

        with patch("os.stat", stat), patch("os.lstat", stat):
            Oracle(self.home, self.zone.directory, ask=self.fail).program.close()
        self.assertEqual(asked, [])

    async def test_the_operator_hears_that_nothing_is_written(self):
        self.declare(self.zone.home / "nowhere")
        await self.begin()

        async def warned():
            found = (await self.do("GET", "/v1/status"))["warnings"]
            return [text for text in found if "published" in text]

        async with asyncio.timeout(20):
            while not (found := await warned()):
                await asyncio.sleep(0.05)
        self.assertRegex(found[0], "nowhere: there is no such directory")

    async def test_the_command(self):
        self.declare(self.place)
        await self.begin()
        keys = (await self.published("keys.json"))["keys"]
        keys = [each["key_id"] for each in keys]
        words = ("verify", self.place, "--authority", self.authority)
        printed = await asyncio.to_thread(self.do_command, *words)
        for text in (
            "zone:test",
            "oracle:zone:test:oracle-1",
            f"keys: {', '.join(keys)}\n",
            "revoked: none",
            self.body["rules"]["repair"]["route"],
            "breaches to repair: 0",
            "The list of revoked certificates has the number 1.",
        ):
            with self.subTest(text=text):
                self.assertIn(text, printed)
        older = self.zone.home / "older.pem"
        older.write_bytes((self.place / "revoked.pem").read_bytes())
        await asyncio.to_thread(self.do_command, *words, "--revoked", older)
        (self.place / "keys.json").write_text("{}")
        self.stopping[0].set()
        await self.stopping[1]
        (self.place / "keys.json").write_text("{}")
        code, printed = await asyncio.to_thread(self.run_command, *words)
        self.assertEqual(code, 1)
        self.assertRegex(printed, r"\Aktp-zone: .*keys.json: ")

    def do_command(self, *words):
        return Commands.do(self, *words)


if __name__ == "__main__":
    unittest.main()
