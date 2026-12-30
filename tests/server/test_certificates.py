"""The zone's certificates: who can get one, and what one says."""

import dataclasses
import fcntl
import hashlib
import os
import ssl
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from kinetic_trust_service.server.common import certificates
from kinetic_trust_service.server.common.certificates import (
    Authority,
    CertificateRefused,
    Revocations,
    RevocationsUnavailable,
    create_request,
    read_authority,
    read_caller,
    revoked_at,
)
from kinetic_trust_service.server.common.files import (
    FileRefused,
    read_private,
    read_public,
)
from kinetic_trust_service.server.common.sealed import SealRefused

from .zone import AGENT, PASSPHRASE, SECRET, ZONE, Zone

MODULE = "kinetic_trust_service.server.common.certificates"
NOW = datetime(2026, 12, 28, 12, 0, 0, 500000, tzinfo=UTC)
YEAR = timedelta(days=365)


def load(identity):
    return x509.load_pem_x509_certificate(identity.certificate.read_bytes())


def der(identity):
    return load(identity).public_bytes(serialization.Encoding.DER)


def request(key=None, *, signed_with=None, name="chosen-by-the-applicant"):
    """A request that somebody made without our own function."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    built = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("oracle.example")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    raw = built.public_bytes(serialization.Encoding.DER)
    if signed_with:
        raw = raw[:-4] + bytes(4)
    pem = x509.load_der_x509_csr(raw).public_bytes(serialization.Encoding.PEM)
    return pem


class Profile(unittest.TestCase):
    def setUp(self):
        self.zone = Zone(self, now=NOW)

    def test_a_component_certificate_has_the_fields_of_the_rfc(self):
        certificate = load(self.zone.issue("oracle", "oracle-1", now=NOW))
        subject = {a.rfc4514_attribute_name: a.value for a in certificate.subject}
        self.assertEqual(subject, {"CN": "oracle-1", "O": ZONE, "OU": "oracle"})
        names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        self.assertEqual(names.get_values_for_type(x509.DNSName), ["localhost"])
        self.assertEqual(
            names.get_values_for_type(x509.UniformResourceIdentifier),
            [f"ktp:oracle:{ZONE}:oracle-1"],
        )
        self.assertIsInstance(certificate.public_key().curve, ec.SECP256R1)
        self.assertEqual(certificate.not_valid_before_utc, NOW.replace(microsecond=0))

    def test_only_a_server_can_be_a_server(self):
        for kind in (
            "oracle",
            "pep",
            "recorder",
            "agent",
            "sensor",
            "operator",
            "auditor",
            "attestor",
        ):
            certificate = load(self.zone.issue(kind, "one", now=NOW))
            usage = certificate.extensions.get_extension_for_class(
                x509.ExtendedKeyUsage
            ).value
            serves = kind in ("oracle", "pep", "recorder")
            with self.subTest(kind=kind):
                self.assertEqual(ExtendedKeyUsageOID.SERVER_AUTH in usage, serves)
                self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH, usage)
                constraints = certificate.extensions.get_extension_for_class(
                    x509.BasicConstraints
                )
                self.assertFalse(constraints.value.ca)
                self.assertTrue(constraints.critical)

    def test_no_certificate_lasts_longer_than_a_year_or_than_the_authority(self):
        whole = NOW.replace(microsecond=0)
        self.assertEqual(
            self.zone.authority.certificate.not_valid_after_utc, whole + YEAR
        )
        later = NOW + timedelta(days=100)
        certificate = load(self.zone.issue("agent", "one", now=later, lifetime=YEAR))
        self.assertEqual(certificate.not_valid_after_utc, whole + YEAR)
        for lifetime in (YEAR + timedelta(seconds=1), timedelta(0), -YEAR):
            with self.subTest(lifetime=lifetime), self.assertRaises(CertificateRefused):
                self.zone.issue("agent", "one", now=NOW, lifetime=lifetime)
        for now in (NOW + YEAR, NOW - timedelta(seconds=2)):
            with self.subTest(now=now), self.assertRaises(CertificateRefused):
                self.zone.issue("agent", "one", now=now)

    def test_the_applicant_chooses_only_the_key(self):
        key = ec.generate_private_key(ec.SECP256R1())
        raw = self.zone.authority.issue(
            request(key), kind="agent", name="one", identifier=AGENT, now=NOW
        )
        certificate = x509.load_pem_x509_certificate(raw)
        self.assertEqual(certificate.public_key(), key.public_key())
        self.assertNotIn(b"chosen-by-the-applicant", raw)
        self.assertNotIn("chosen", certificate.subject.rfc4514_string())
        constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        )
        self.assertFalse(constraints.value.ca)
        names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        self.assertEqual(names.get_values_for_type(x509.DNSName), [])

    def test_a_request_needs_the_right_kind_of_key_and_proof_of_it(self):
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for name, raw in {
            "rsa": request(rsa_key),
            "p384": request(ec.generate_private_key(ec.SECP384R1())),
            "bad signature": request(signed_with="nothing"),
            "no request": b"-----BEGIN CERTIFICATE REQUEST-----\n",
            "empty": b"",
        }.items():
            with self.subTest(name=name), self.assertRaises(CertificateRefused):
                self.zone.authority.issue(
                    raw, kind="agent", name="one", identifier=AGENT, now=NOW
                )

    def test_names_that_could_be_misread_are_refused(self):
        good = dict(kind="agent", name="one", identifier=AGENT, hosts=())
        for changed in (
            {"kind": "root"},
            {"kind": "root", "identifier": None},
            {"kind": "oracle", "hosts": ("localhost",)},
            {"kind": "Oracle"},
            {"name": ""},
            {"name": "one two"},
            {"name": "One"},
            {"name": "a:b"},
            {"name": "x" * 64},
            {"name": "caf\u00e9"},
            {"name": "-one"},
            {"identifier": None},
            {"identifier": "agent:one"},
            {"identifier": "oracle:zone:test:oracle-1"},
            {"hosts": ("localhost",)},
            {"kind": "oracle"},
            {"kind": "oracle", "identifier": None},
            {"kind": "oracle", "identifier": None, "hosts": ("*.example",)},
            {"kind": "oracle", "identifier": None, "hosts": ("two hosts",)},
        ):
            with self.subTest(**changed), self.assertRaises(CertificateRefused):
                self.zone.authority.issue(request(), now=NOW, **{**good, **changed})
        self.zone.authority.issue(request(), now=NOW, **good)

    def test_a_server_can_be_reached_by_name_and_by_address(self):
        raw = self.zone.authority.issue(
            request(),
            kind="oracle",
            name="oracle-1",
            hosts=("oracle.example", "127.0.0.1", "::1"),
            now=NOW,
        )
        names = (
            x509.load_pem_x509_certificate(raw)
            .extensions.get_extension_for_class(x509.SubjectAlternativeName)
            .value
        )
        self.assertEqual(names.get_values_for_type(x509.DNSName), ["oracle.example"])
        self.assertEqual(
            [str(a) for a in names.get_values_for_type(x509.IPAddress)],
            ["127.0.0.1", "::1"],
        )

    def test_a_zone_name_that_could_be_misread_is_refused(self):
        for zone in ("", "zone test", "z" * 65, "zone/test", "z\u00f6ne", None):
            with self.subTest(zone=zone), self.assertRaises(CertificateRefused):
                Zone(self, zone=zone, now=NOW)


class Callers(unittest.TestCase):
    def setUp(self):
        self.zone = Zone(self, now=NOW)

    def test_a_caller_is_read_from_the_certificate(self):
        identity = self.zone.issue("agent", "writer", now=NOW)
        caller = read_caller(der(identity), ZONE)
        self.assertEqual(
            (caller.kind, caller.name, caller.ktp_id), ("agent", "writer", AGENT)
        )
        self.assertEqual(
            caller.fingerprint, "sha256:" + hashlib.sha256(der(identity)).hexdigest()
        )
        self.assertEqual(caller.serial, load(identity).serial_number)
        self.assertEqual(
            caller.expires_at,
            int(load(identity).not_valid_after_utc.timestamp()),
        )
        caller = read_caller(der(self.zone.issue("pep", "pep-1", now=NOW)), ZONE)
        self.assertEqual(
            (caller.kind, caller.name, caller.ktp_id),
            ("pep", "pep-1", f"pep:{ZONE}:pep-1"),
        )

    def test_a_certificate_with_other_contents_is_refused(self):
        """The authority signs none of these. A mistake there must not open a door."""
        name = [
            x509.NameAttribute(NameOID.COMMON_NAME, "one"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, ZONE),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "pep"),
        ]
        uri = x509.UniformResourceIdentifier(f"ktp:pep:{ZONE}:one")

        def built(subject=name, names=(uri,), key=None):
            key = key or ec.generate_private_key(ec.SECP256R1())
            builder = (
                x509.CertificateBuilder()
                .subject_name(x509.Name(subject))
                .issuer_name(x509.Name(name))
                .public_key(key.public_key())
                .serial_number(5)
                .not_valid_before(NOW)
                .not_valid_after(NOW + YEAR)
            )
            if names:
                builder = builder.add_extension(
                    x509.SubjectAlternativeName(names), critical=False
                )
            return builder.sign(key, hashes.SHA256()).public_bytes(
                serialization.Encoding.DER
            )

        def replaced(index, value):
            oid = name[index].oid
            return [*name[:index], x509.NameAttribute(oid, value), *name[index + 1 :]]

        self.assertEqual(read_caller(built(), ZONE).name, "one")
        for label, raw in {
            "another zone": built(replaced(1, "zone:other")),
            "unknown kind": built(replaced(2, "root")),
            "odd name": built(replaced(0, "One Two")),
            "kind and identifier differ": built(replaced(2, "oracle")),
            "name and identifier differ": built(replaced(0, "two")),
            "no name": built(name[1:]),
            "two names": built([*name, name[0]]),
            "two kinds": built([*name, x509.NameAttribute(name[2].oid, "oracle")]),
            "one more field": built(
                [*name, x509.NameAttribute(NameOID.COUNTRY_NAME, "US")]
            ),
            "no identifier": built(names=()),
            "only a host": built(names=(x509.DNSName("one.example"),)),
            "two identifiers": built(
                names=(uri, x509.UniformResourceIdentifier(f"ktp:oracle:{ZONE}:one"))
            ),
            "another scheme": built(
                names=(x509.UniformResourceIdentifier(f"urn:pep:{ZONE}:one"),)
            ),
            "an agent without the scheme": built(
                replaced(2, "agent"), names=(x509.UniformResourceIdentifier(AGENT),)
            ),
            "an agent in another form": built(
                replaced(2, "agent"),
                names=(x509.UniformResourceIdentifier("ktp:agent:one"),),
            ),
            "unknown kind in both places": built(
                replaced(2, "root"),
                names=(x509.UniformResourceIdentifier(f"ktp:root:{ZONE}:one"),),
            ),
            "odd name in both places": built(
                replaced(0, "One"),
                names=(x509.UniformResourceIdentifier(f"ktp:pep:{ZONE}:One"),),
            ),
            "not a certificate": b"\x30\x00",
            "nothing": b"",
            "none": None,
        }.items():
            with self.subTest(label), self.assertRaises(CertificateRefused):
                read_caller(raw, ZONE)
        with self.assertRaises(CertificateRefused):
            read_caller(built(), "zone:other")


class Keeping(unittest.TestCase):
    def setUp(self):
        self.zone = Zone(self, now=NOW)

    def test_private_keys_are_encrypted_and_private(self):
        identity = self.zone.issue("oracle", "oracle-1", now=NOW)
        for path in (identity.key, self.zone.directory / "private" / "authority.key"):
            with self.subTest(path=path.name):
                raw = read_private(path)
                self.assertNotIn(b"BEGIN PRIVATE KEY", raw)
                self.assertNotIn(b"BEGIN EC PRIVATE KEY", raw)
        self.assertEqual(
            (self.zone.directory / "private").stat().st_mode & 0o777, 0o700
        )
        self.assertEqual(self.zone.directory.stat().st_mode & 0o777, 0o755)

    def test_the_authority_opens_only_with_its_passphrase(self):
        opened = Authority.open(self.zone.directory, PASSPHRASE)
        self.assertEqual(opened.zone, ZONE)
        opened.issue(request(), kind="sensor", name="one", now=NOW)
        with self.assertRaises(SealRefused):
            Authority.open(self.zone.directory, "another passphrase")

    def test_an_authority_is_never_replaced(self):
        before = (self.zone.directory / "authority.pem").read_bytes()
        with self.assertRaises(FileRefused):
            Authority.create(self.zone.directory, ZONE, PASSPHRASE, now=NOW)
        self.assertEqual((self.zone.directory / "authority.pem").read_bytes(), before)
        Authority.open(self.zone.directory, PASSPHRASE)

    def test_the_key_and_the_certificate_of_an_authority_belong_together(self):
        other = Zone(self, now=NOW)
        (self.zone.directory / "authority.pem").write_bytes(
            (other.directory / "authority.pem").read_bytes()
        )
        with self.assertRaises(CertificateRefused):
            Authority.open(self.zone.directory, PASSPHRASE)

    def test_a_copy_of_each_certificate_is_kept(self):
        identity = self.zone.issue("agent", "writer", now=NOW)
        kept = self.zone.directory / "private" / "issued"
        self.assertEqual(
            [path.read_bytes() for path in kept.iterdir()],
            [identity.certificate.read_bytes()],
        )

    def test_a_tls_context_needs_the_secret_and_the_matching_key(self):
        now = datetime.now(UTC)
        zone = Zone(self, now=now)
        identity = zone.issue("oracle", "oracle-1")
        identity.context(server=True)
        other = zone.issue("oracle", "oracle-2")
        for changed in (
            {"secret": bytes(32)},
            {"key": other.key},
            {"authority": Zone(self).authority.certificate},
            {"zone": "zone:other"},
        ):
            with (
                self.subTest(**changed),
                self.assertRaises((CertificateRefused, ssl.SSLError)),
            ):
                dataclasses.replace(identity, **changed).context(server=True)
        with self.assertRaises(CertificateRefused):
            read_authority(identity.key)
        with self.assertRaises(CertificateRefused):
            zone.issue("agent", "one").context(server=True)
        zone.issue("agent", "one").context(server=False)
        identity.key.chmod(0o640)
        with self.assertRaises(FileRefused):
            identity.context(server=True)

    def test_only_one_authority_is_trusted(self):
        """Whoever can write the zone's files must not add a second one."""
        other = Zone(self)
        zone = Zone(self)
        path = zone.directory / "authority.pem"
        path.write_bytes(
            path.read_bytes() + (other.directory / "authority.pem").read_bytes()
        )
        context = zone.issue("oracle", "oracle-1").context(server=True)
        self.assertEqual(
            context.get_ca_certs(binary_form=True),
            [zone.authority.certificate.public_bytes(serialization.Encoding.DER)],
        )

    def test_the_tls_settings_are_strict(self):
        zone = Zone(self)
        for server in (True, False):
            context = zone.issue("oracle", "oracle-1").context(server=server)
            with self.subTest(server=server):
                self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_3)
                self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                self.assertTrue(context.verify_flags & ssl.VERIFY_X509_STRICT)
                self.assertEqual(context.check_hostname, not server)
        # A ticket would open a connection without showing the certificate again.
        self.assertEqual(
            zone.issue("oracle", "oracle-1").context(server=True).num_tickets, 0
        )

    def test_the_authority_signs_the_same_content_the_same_way(self):
        """KTP-CRYPTO requires it: a repeated random number would show the key."""
        self.zone.revoke(self.zone.issue("agent", "a", now=NOW))
        path = self.zone.directory / "revoked.pem"
        entries, number = self.zone.authority._read_list()
        lists = []
        for _ in range(2):
            self.zone.authority._write_list(entries, number, NOW)
            lists.append(path.read_bytes())
        self.assertEqual(*lists)

    def test_a_renewed_authority_still_knows_its_certificates(self):
        identity = self.zone.issue("agent", "writer", now=NOW)
        lost = self.zone.issue("agent", "lost", now=NOW)
        self.zone.authority.revoke(lost.certificate.read_bytes(), now=NOW)
        old = self.zone.authority.certificate
        later = NOW + timedelta(days=300)
        self.zone.authority.renew(now=later)
        new = Authority.open(self.zone.directory, PASSPHRASE).certificate
        self.assertEqual(new.not_valid_after_utc, later.replace(microsecond=0) + YEAR)
        self.assertNotEqual(new.serial_number, old.serial_number)
        load(identity).verify_directly_issued_by(new)
        revoked = Revocations(self.zone.directory / "revoked.pem", new)
        at = int((NOW + timedelta(days=500)).timestamp())
        self.assertTrue(revoked.contains(load(lost).serial_number, at))
        self.assertFalse(revoked.contains(load(identity).serial_number, at))

    def test_since_when_a_certificate_is_revoked(self):
        """The list says that for as long as the authority counts."""
        zone = Zone(self)
        identity, other = (zone.issue("agent", name) for name in ("writer", "other"))
        serial, path = load(identity).serial_number, zone.directory / "revoked.pem"
        authority = zone.authority.certificate
        self.assertIsNone(revoked_at(path, authority, serial))
        now = datetime.now(UTC).replace(microsecond=0)
        zone.authority.revoke(identity.certificate.read_bytes(), now=now)
        self.assertEqual(revoked_at(path, authority, serial), int(now.timestamp()))
        self.assertIsNone(revoked_at(path, authority, load(other).serial_number))
        with self.assertRaisesRegex(CertificateRefused, "another authority"):
            revoked_at(path, Zone(self).authority.certificate, serial)
        old = Zone(self, now=now - YEAR)
        with self.assertRaisesRegex(CertificateRefused, "has ended"):
            path = old.directory / "revoked.pem"
            revoked_at(path, old.authority.certificate, serial)


class Revoked(unittest.TestCase):
    def setUp(self):
        self.zone = Zone(self, now=NOW)
        self.at = int(NOW.timestamp())
        self.path = self.zone.directory / "revoked.pem"

    def revocations(self, **more):
        return Revocations(self.path, self.zone.authority.certificate, **more)

    def test_a_revoked_certificate_is_known_at_once(self):
        first, second = (self.zone.issue("agent", n, now=NOW) for n in ("a", "b"))
        revoked = self.revocations()
        serials = [load(i).serial_number for i in (first, second)]
        self.assertEqual([revoked.contains(s, self.at) for s in serials], [False] * 2)
        self.assertEqual(revoked.floor[0], 1)
        self.zone.revoke(first)
        self.assertEqual([revoked.contains(s, self.at) for s in serials], [True, False])
        self.assertEqual(revoked.floor[0], 2)
        self.zone.revoke(first)
        self.zone.revoke(second)
        self.assertEqual([revoked.contains(s, self.at) for s in serials], [True, True])
        self.assertEqual(revoked.floor[0], 3)

    def test_whoever_asks_meanwhile_waits_for_the_new_list(self):
        """A thread can look while the web server does."""
        identity = self.zone.issue("agent", "a", now=NOW)
        serial, revoked = load(identity).serial_number, self.revocations()
        self.zone.revoke(identity)
        reading, go = threading.Event(), threading.Event()

        def slow(path, **more):
            reading.set()
            go.wait(5)
            return read_public(path, **more)

        with (
            patch.object(certificates, "read_public", slow),
            ThreadPoolExecutor(2) as pool,
        ):
            first = pool.submit(revoked.contains, serial, self.at)
            reading.wait(5)
            second = pool.submit(revoked.contains, serial, self.at)
            time.sleep(0.05)
            go.set()
            self.assertEqual((first.result(5), second.result(5)), (True, True))

    def test_an_unusable_list_answers_for_nobody(self):
        identity = self.zone.issue("agent", "a", now=NOW)
        serial = load(identity).serial_number
        good = self.path.read_bytes()
        foreign = (Zone(self, now=NOW).directory / "revoked.pem").read_bytes()
        for name, raw in {
            "empty": b"",
            "cut": good[:-60],
            "foreign": foreign,
            "certificate": identity.certificate.read_bytes(),
            "missing": None,
        }.items():
            with self.subTest(name):
                self.path.write_bytes(good)
                revoked = self.revocations()
                self.assertFalse(revoked.contains(serial, self.at))
                self.path.unlink()
                if raw is not None:
                    self.path.write_bytes(raw)
                for _ in range(2):
                    with self.assertRaises(RevocationsUnavailable):
                        revoked.contains(serial, self.at)
                self.path.unlink(missing_ok=True)
                self.path.write_bytes(good)
                self.assertFalse(revoked.contains(serial, self.at))

    def test_an_older_list_is_refused(self):
        identity = self.zone.issue("agent", "a", now=NOW)
        old = self.path.read_bytes()
        self.zone.revoke(identity)
        serial = load(identity).serial_number
        revoked = self.revocations()
        self.assertTrue(revoked.contains(serial, self.at))
        self.path.unlink()
        self.path.write_bytes(old)
        with self.assertRaisesRegex(RevocationsUnavailable, "older than number 2"):
            revoked.contains(serial, self.at)
        # A program that starts anew knows the number that it stored before.
        with self.assertRaises(RevocationsUnavailable):
            self.revocations(floor=revoked.floor).contains(serial, self.at)

    def test_another_list_with_the_same_number_is_refused(self):
        """It comes from a copy of the zone, and does not know what was revoked."""
        first, second = (self.zone.issue("agent", n, now=NOW) for n in ("a", "b"))
        old = self.path.read_bytes()
        self.zone.revoke(first)
        revoked = self.revocations()
        self.assertEqual(revoked.floor[0], 2)
        self.path.unlink()
        self.path.write_bytes(old)
        self.zone.revoke(second)
        for each in (revoked, self.revocations(floor=revoked.floor)):
            with self.assertRaisesRegex(RevocationsUnavailable, "another content"):
                each.contains(load(first).serial_number, self.at)
        # The operator revokes the first one once more, and all is well.
        self.zone.revoke(first)
        for identity in (first, second):
            self.assertTrue(revoked.contains(load(identity).serial_number, self.at))

    def test_a_momentary_error_does_not_last(self):
        identity = self.zone.issue("agent", "a", now=NOW)
        serial = load(identity).serial_number
        revoked = self.revocations()
        self.zone.revoke(identity)
        reads = []

        def fail(*arguments, **more):
            reads.append(arguments)
            raise FileRefused("too many open files")

        with (
            patch(f"{MODULE}.read_public", fail),
            patch(f"{MODULE}._TRY_AGAIN", 0.2),
        ):
            for _ in range(20):
                with self.assertRaises(RevocationsUnavailable):
                    revoked.contains(serial, self.at)
        # Reading it for every request would be too much work.
        self.assertEqual(len(reads), 1)
        time.sleep(0.2)
        self.assertTrue(revoked.contains(serial, self.at))

    def test_a_list_ends_with_its_authority(self):
        end = int((NOW.replace(microsecond=0) + YEAR).timestamp())
        revoked = self.revocations()
        self.assertFalse(revoked.contains(5, end - 1))
        with self.assertRaisesRegex(RevocationsUnavailable, "ended"):
            revoked.contains(5, end)

    def test_only_own_certificates_are_revoked(self):
        foreign = Zone(self, now=NOW).issue("agent", "a", now=NOW)
        for raw in (foreign.certificate.read_bytes(), b"", b"text"):
            with self.subTest(raw=raw[:9]), self.assertRaises(CertificateRefused):
                self.zone.authority.revoke(raw, now=NOW)
        self.assertEqual(self.revocations().floor[0], 1)

    def test_two_operators_at_once_lose_no_revocation(self):
        raw = self.zone.issue("agent", "a", now=NOW).certificate.read_bytes()
        other = threading.Thread(
            target=self.zone.authority.revoke, args=(raw,), kwargs={"now": NOW}
        )
        with open(self.zone.directory / "private" / "lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            other.start()
            other.join(0.2)
            self.assertTrue(other.is_alive())
            self.assertEqual(self.revocations().floor[0], 1)
        other.join(5)
        self.assertEqual(self.revocations().floor[0], 2)


class Requests(unittest.TestCase):
    def test_a_key_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "tls.key"
            create_request(path, SECRET)
            before = path.read_bytes()
            with self.assertRaises(FileRefused):
                create_request(path, SECRET)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(os.listdir(home), ["tls.key"])


if __name__ == "__main__":
    unittest.main()
