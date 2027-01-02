"""The zone's own certificates, as KTP-TRANSPORT describes them.

A component makes its key itself and asks for a certificate. The operator decides
what the certificate says. The request proves only that the applicant has the key.
"""

import fcntl
import hashlib
import ipaddress
import os
import re
import ssl
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from kinetic_trust_library.agent_identity import validate_agent_uri
from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.canonical_json import canonical_json

from .files import FileRefused, read_private, read_public, write_private, write_public
from .jws import segment
from .sealed import seal, unseal

__all__ = [
    "KINDS",
    "SERVERS",
    "UNREADABLE",
    "Authority",
    "Caller",
    "CertificateRefused",
    "Identity",
    "Revocations",
    "RevocationsUnavailable",
    "check_component",
    "component_id",
    "create_request",
    "describe_authority",
    "read_authority",
    "read_caller",
]

SERVERS = frozenset({"oracle", "pep", "recorder"})
KINDS = SERVERS | {
    *("agent", "sensor", "operator", "auditor", "attestor", "supervisor"),
}
# KTP-TRANSPORT: at most one year.
LONGEST = timedelta(days=365)

# What the package for certificates raises for one that it does not know or understand.
UNREADABLE = (ValueError, TypeError, UnsupportedAlgorithm, x509.InvalidVersion)

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
ZONE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._-]{0,63}")
_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
HOST = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(\.{_LABEL})*")
_PEM = serialization.Encoding.PEM
_DER = serialization.Encoding.DER
_PURPOSE = "zone-authority"
_TRY_AGAIN = 1  # second


class CertificateRefused(Exception):
    """A certificate, a request for one, or a key does not fit this zone."""


class RevocationsUnavailable(Exception):
    """Nobody can tell which certificates are revoked. The text says why."""

    def __init__(self, reason):
        super().__init__(f"the list of revoked certificates is unusable: {reason}")


@dataclass(frozen=True)
class Caller:
    """Who is at the other end of a connection."""

    kind: str
    name: str
    ktp_id: str
    fingerprint: str
    serial: int
    expires_at: int
    # The digest of the public key by RFC 7638. A new certificate can have the same key.
    key_id: str


def _name_key(key):
    """Return the name that RFC 7638 gives to a public key of P-256."""
    numbers = key.public_numbers()
    x, y = (segment(number.to_bytes(32, "big")) for number in (numbers.x, numbers.y))
    members = {"crv": "P-256", "kty": "EC", "x": x, "y": y}
    return segment(hashlib.sha256(canonical_json(members)).digest())


def component_id(kind, zone, name):
    return f"{kind}:{zone}:{name}"


def read_caller(raw, zone):
    """Return whom a certificate names, if it has exactly this zone's form.

    TLS has checked by then that the zone's authority signed it.
    """
    try:
        certificate = x509.load_der_x509_certificate(raw)
        subject = {a.oid: a.value for a in certificate.subject}
        fields = len(list(certificate.subject))
        names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.UniformResourceIdentifier)
        kind = subject.pop(NameOID.ORGANIZATIONAL_UNIT_NAME)
        name = subject.pop(NameOID.COMMON_NAME)
        organization = subject.pop(NameOID.ORGANIZATION_NAME)
        expires_at = int(certificate.not_valid_after_utc.timestamp())
        key_id = _name_key(certificate.public_key())
    except (
        *(*UNREADABLE, KeyError, AttributeError, OverflowError),
        x509.ExtensionNotFound,
    ) as error:
        raise CertificateRefused("the certificate has another form") from error
    if fields != 3 or len(names) != 1 or not names[0].startswith("ktp:"):
        raise CertificateRefused("the certificate has another form")
    if organization != zone:
        raise CertificateRefused("the certificate belongs to another zone")
    if kind not in KINDS or not NAME.fullmatch(name):
        raise CertificateRefused("the certificate names an unknown component")
    ktp_id = names[0].removeprefix("ktp:")
    if kind == "agent":
        _check_agent(ktp_id)
    elif ktp_id != component_id(kind, zone, name):
        raise CertificateRefused("the certificate names two components")
    return Caller(
        kind=kind,
        name=name,
        ktp_id=ktp_id,
        fingerprint="sha256:" + hashlib.sha256(raw).hexdigest(),
        serial=certificate.serial_number,
        expires_at=expires_at,
        key_id=key_id,
    )


def _check_agent(identifier):
    try:
        validate_agent_uri(identifier)
    except ValidationError as error:
        raise CertificateRefused(f"agent identifier: {error}") from None


def read_authority(path):
    """Return the certificate of the zone's authority."""
    try:
        return x509.load_pem_x509_certificate(read_public(path))
    except UNREADABLE:
        raise CertificateRefused(f"{path}: this is not a certificate") from None


def describe_authority(certificate):
    """Return the zone that this authority certifies, and the digest of its key.

    The digest stays the same when the authority is renewed.
    """
    (zone,) = certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    public = certificate.public_key().public_bytes(
        _DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return zone.value, "sha256:" + hashlib.sha256(public).hexdigest()


def _password(secret):
    """Return what encrypts a TLS key. Python opens such a key only from a file."""
    return HKDF(SHA256(), 32, None, b"ktp-tls-key-v1").derive(secret).hex().encode()


def create_request(path, secret):
    """Make a new key, keep it encrypted at ``path``, and return a request for it."""
    key = ec.generate_private_key(ec.SECP256R1())
    write_private(
        path,
        key.private_bytes(
            _PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(_password(secret)),
        ),
    )
    # The operator chooses the name, so the request has none.
    request = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
    return _signed(request, key).public_bytes(_PEM)


def _signed(builder, key):
    """Sign without random numbers, as KTP-CRYPTO requires for ECDSA."""
    return builder.sign(key, SHA256(), ecdsa_deterministic=True)


class Signer:
    """The key and the certificate of a component as they were at one moment."""

    def __init__(self, identity):
        self._certificate = identity.raw_certificate()
        self._key = identity.private_key()

    def raw_certificate(self):
        return self._certificate

    def private_key(self):
        return self._key


@dataclass(frozen=True)
class Identity:
    """With what one program shows who it is, and checks others."""

    zone: str
    certificate: Path
    key: Path
    secret: bytes = field(repr=False)
    authority: x509.Certificate
    revoked: Path

    def raw_certificate(self):
        """Return the bytes of the certificate, if the zone's authority issued it."""
        try:
            certificate = x509.load_pem_x509_certificate(read_public(self.certificate))
            certificate.verify_directly_issued_by(self.authority)
        except (*UNREADABLE, InvalidSignature):
            raise CertificateRefused(
                "the zone's authority did not issue this certificate"
            ) from None
        return certificate.public_bytes(_DER)

    def caller(self):
        """Return how other programs see this one."""
        return read_caller(self.raw_certificate(), self.zone)

    def private_key(self):
        """Return the key of the certificate, to sign something with it."""
        try:
            return serialization.load_pem_private_key(
                read_private(self.key), _password(self.secret)
            )
        except ValueError:
            raise CertificateRefused("the key does not open") from None

    def signer(self):
        """Return what signs with this key from now on, also if the files change."""
        return Signer(self)

    def context(self, *, server):
        """Return the TLS settings: version 1.3, and a certificate on both sides."""
        if server and self.caller().kind not in SERVERS:
            raise CertificateRefused("this certificate cannot belong to a server")
        self.caller()
        read_private(self.key)
        context = ssl.SSLContext(
            ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
        )
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        context.load_verify_locations(cadata=self.authority.public_bytes(_DER))
        context.set_alpn_protocols(["h2"])
        if server:
            # Without tickets, every connection shows its certificate anew.
            context.num_tickets = 0
        try:
            context.load_cert_chain(
                self.certificate, self.key, password=_password(self.secret)
            )
        except ssl.SSLError:
            raise CertificateRefused(
                "the key does not open, or belongs to another certificate"
            ) from None
        return context


def _read_list(raw, authority):
    """Return the number and the entries of a list that this authority signed."""
    try:
        found = x509.load_pem_x509_crl(raw)
        signed = found.issuer == authority.subject and found.is_signature_valid(
            authority.public_key()
        )
        number = found.extensions.get_extension_for_class(x509.CRLNumber)
    except (*UNREADABLE, x509.ExtensionNotFound):
        raise CertificateRefused("this is not a list of revoked certificates") from None
    if not signed or found.next_update_utc is None:
        raise CertificateRefused("another authority signed this list")
    return found, number.value.crl_number


def revoked_at(path, authority, serial):
    """Return the second since when a certificate is revoked, or None. Raise
    CertificateRefused if nobody can tell."""
    found, _ = _read_list(read_public(path, limit=2**26), authority)
    if datetime.now(UTC) >= found.next_update_utc:
        raise CertificateRefused("the list of revoked certificates has ended")
    entry = found.get_revoked_certificate_by_serial_number(serial)
    return entry and int(entry.revocation_date_utc.timestamp())


class Revocations:
    """Follow the zone's list of revoked certificates.

    The file is read again whenever it changes. A list with a lower number than one
    that was seen before is an old one that somebody put back. Another list with the
    same number comes from a copy of the zone, and may lack a certificate that is
    revoked. ``floor`` is the number and the digest of the newest list so far. The
    program remembers it from its last run.
    """

    def __init__(self, path, authority, *, floor=(0, "")):
        self._path = Path(path)
        self._authority = authority
        self._seen = None
        self._serials = None
        self._problem = None
        self._ends = 0
        self._again = 0
        # The web server looks for each request, and a thread before it does an action.
        self._lock = Lock()
        self.floor = floor
        self._refresh()

    def _refresh(self):
        try:
            now = os.stat(self._path)
            seen = now.st_ino, now.st_mtime_ns, now.st_ctime_ns, now.st_size
        except OSError:
            seen = None
        now = time.monotonic()
        # A file that could not be read may be all right now.
        if seen != self._seen or (self._serials is None and now >= self._again):
            self._seen = seen
            self._again = now + _TRY_AGAIN
            self._load()

    def _load(self):
        self._serials = None
        try:
            found, number = _read_list(
                read_public(self._path, limit=2**26), self._authority
            )
        except (FileRefused, CertificateRefused) as error:
            self._problem = str(error)
            return
        digest = "sha256:" + found.fingerprint(SHA256()).hex()
        newest, known = self.floor
        if number < newest:
            self._problem = f"it is older than number {newest}, which was used before"
        elif number == newest and digest != known:
            self._problem = f"number {number} had another content before"
        else:
            self.floor = number, digest
            self._ends = int(found.next_update_utc.timestamp())
            self._serials = frozenset(entry.serial_number for entry in found)

    def contains(self, serial, at):
        """Tell whether this certificate is revoked, or raise if nobody can tell."""
        with self._lock:
            self._refresh()
            if self._serials is None:
                raise RevocationsUnavailable(self._problem)
            if at >= self._ends:
                raise RevocationsUnavailable("it has ended")
            return serial in self._serials


def _whole_seconds(moment):
    return moment.astimezone(UTC).replace(microsecond=0)


def check_component(kind, name, *, kinds=KINDS):
    if kind not in kinds:
        raise CertificateRefused(f"kind: use one of {', '.join(sorted(kinds))}")
    if type(name) is not str or not NAME.fullmatch(name):
        raise CertificateRefused("name: use up to 63 of a-z, 0-9 and -")


def _alternative_names(kind, zone, name, hosts, identifier):
    """Check what the operator wants to certify, and return its names."""
    check_component(kind, name)
    if (kind == "agent") != (identifier is not None):
        raise CertificateRefused("identifier: an agent needs one, and nobody else")
    if (kind in SERVERS) != bool(hosts):
        raise CertificateRefused("host: a server needs one, and nobody else")
    if kind == "agent":
        _check_agent(identifier)
    names = [
        x509.UniformResourceIdentifier(
            "ktp:" + (identifier or component_id(kind, zone, name))
        )
    ]
    for host in hosts:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            if not HOST.fullmatch(host):
                raise CertificateRefused("host: use a plain name or address") from None
            names.append(x509.DNSName(host))
    return names


class Authority:
    """The zone's certificate authority. Only the operator can open it.

    ``authority.pem`` and ``revoked.pem`` are for everyone. The rest is in
    ``private``: the encrypted key, and a copy of each certificate.
    """

    def __init__(self, directory, zone, key, certificate):
        self.directory = Path(directory)
        self.zone = zone
        self.certificate = certificate
        self._key = key

    @classmethod
    def create(cls, directory, zone, passphrase, *, now=None):
        """Make the authority of a new zone."""
        if type(zone) is not str or not ZONE.fullmatch(zone):
            raise CertificateRefused("zone: use up to 64 of A-Z, a-z, 0-9 and :._-")
        directory = Path(directory)
        key = ec.generate_private_key(ec.SECP256R1())
        plain = key.private_bytes(
            _DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        sealed = seal(plain, passphrase, purpose=_PURPOSE)
        for path, mode in (
            (directory, 0o755),
            (directory / "private", 0o700),
            (directory / "private" / "issued", 0o700),
        ):
            try:
                path.mkdir()
            except FileExistsError:
                raise FileRefused(f"{path}: this directory exists already") from None
            path.chmod(mode)
        self = cls(directory, zone, key, None)
        write_private(directory / "private" / "authority.key", sealed)
        self.certificate = self._certify_itself(now or datetime.now(UTC))
        self._write_list([], 1, now or datetime.now(UTC), replace=False)
        write_public(directory / "authority.pem", self.certificate.public_bytes(_PEM))
        return self

    @classmethod
    def open(cls, directory, passphrase):
        directory = Path(directory)
        sealed = read_private(directory / "private" / "authority.key")
        plain = unseal(sealed, passphrase, purpose=_PURPOSE)
        key = serialization.load_der_private_key(plain, None)
        certificate = read_authority(directory / "authority.pem")
        if certificate.public_key() != key.public_key():
            raise CertificateRefused("the key belongs to another authority")
        (zone,) = certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return cls(directory, zone.value, key, certificate)

    @contextmanager
    def _locked(self):
        """Let one operator at a time change the list and the files."""
        with open(self.directory / "private" / "lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def _builder(self, subject, public_key, start, end):
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._subject())
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(end)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
            )
        )

    def _subject(self):
        return x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, "authority"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, self.zone),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "authority"),
            ]
        )

    def _certify_itself(self, now):
        start = _whole_seconds(now)
        public_key = self._key.public_key()
        return _signed(
            self._builder(self._subject(), public_key, start, start + LONGEST)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(_key_usage(signs_certificates=True), critical=True),
            self._key,
        )

    def issue(
        self,
        request,
        *,
        kind,
        name,
        hosts=(),
        identifier=None,
        lifetime=LONGEST,
        now=None,
    ):
        """Return a certificate for the key in ``request``.

        It ends with the authority's own certificate, if that comes first.
        """
        names = _alternative_names(kind, self.zone, name, hosts, identifier)
        try:
            asked = x509.load_pem_x509_csr(request)
            key = asked.public_key()
            proven = asked.is_signature_valid
        except UNREADABLE:
            raise CertificateRefused("this is not a certificate request") from None
        if type(getattr(key, "curve", None)) is not ec.SECP256R1 or not proven:
            raise CertificateRefused("the request does not prove a P-256 key")
        start = _whole_seconds(now or datetime.now(UTC))
        ends = self.certificate.not_valid_after_utc
        if not timedelta(0) < lifetime <= LONGEST:
            raise CertificateRefused("lifetime: use one year at most")
        if not self.certificate.not_valid_before_utc <= start < ends:
            raise CertificateRefused("the authority's certificate is not valid now")
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, name),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, self.zone),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, kind),
            ]
        )
        usages = [ExtendedKeyUsageOID.CLIENT_AUTH]
        if kind in SERVERS:
            usages.append(ExtendedKeyUsageOID.SERVER_AUTH)
        certificate = _signed(
            self._builder(subject, key, start, min(start + lifetime, ends))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(_key_usage(signs_certificates=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage(usages), critical=False)
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self._key.public_key()
                ),
                critical=False,
            ),
            self._key,
        )
        raw = certificate.public_bytes(_PEM)
        kept = self.directory / "private" / "issued"
        write_private(kept / f"{certificate.serial_number:040x}.pem", raw)
        return raw

    def _write_list(self, entries, number, now, *, replace=True):
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self._subject())
            .last_update(_whole_seconds(now))
            .next_update(self.certificate.not_valid_after_utc)
            .add_extension(x509.CRLNumber(number), critical=False)
        )
        for entry in entries:
            builder = builder.add_revoked_certificate(entry)
        raw = _signed(builder, self._key).public_bytes(_PEM)
        write_public(self.directory / "revoked.pem", raw, replace=replace)

    def _read_list(self):
        raw = read_public(self.directory / "revoked.pem", limit=2**26)
        return _read_list(raw, self.certificate)

    def revoke(self, certificate, *, now=None):
        """Add a certificate to the list of revoked ones."""
        now = now or datetime.now(UTC)
        try:
            found = x509.load_pem_x509_certificate(certificate)
            found.verify_directly_issued_by(self.certificate)
        except (*UNREADABLE, InvalidSignature):
            raise CertificateRefused(
                "this zone's authority did not issue this certificate"
            ) from None
        with self._locked():
            entries, number = self._read_list()
            if entries.get_revoked_certificate_by_serial_number(found.serial_number):
                return
            entry = (
                x509.RevokedCertificateBuilder()
                .serial_number(found.serial_number)
                .revocation_date(_whole_seconds(now))
                .build()
            )
            self._write_list([*entries, entry], number + 1, now)

    def renew(self, *, now=None):
        """Give the authority another year. Its certificates stay valid."""
        now = now or datetime.now(UTC)
        with self._locked():
            entries, number = self._read_list()
            self.certificate = self._certify_itself(now)
            write_public(
                self.directory / "authority.pem",
                self.certificate.public_bytes(_PEM),
                replace=True,
            )
            self._write_list(entries, number + 1, now)


def _key_usage(*, signs_certificates):
    return x509.KeyUsage(
        digital_signature=not signs_certificates,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=signs_certificates,
        crl_sign=signs_certificates,
        encipher_only=False,
        decipher_only=False,
    )
