"""The zone declaration: one signed file with everything the operator decided."""

import copy
import hashlib
import ipaddress
import re
from dataclasses import dataclass

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)

from .certificates import HOST, NAME, SERVERS, ZONE
from .documents import read_object
from .files import read_private, read_public, write_private, write_public
from .records import RECORD_TYPES
from .sealed import seal, unseal

__all__ = [
    "RECORDS",
    "DeclarationRefused",
    "ZoneDeclaration",
    "check_declaration",
    "create_operator_key",
    "load_declaration",
    "open_operator_key",
    "read_operator_key",
    "sign_declaration",
]

_FORMAT = "ktp-zone-declaration-v1"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_SIGNATURE = re.compile(r"[0-9a-f]{128}")
_PURPOSE = "zone-operator"
_WORDS = re.compile(r"\S(.{0,998}\S)?")

# What a first draft proposes. The RFC has no time that holds everywhere, so the
# operator has to say who is responsible, and by what right all of this is kept.
RECORDS = {
    "owner": "",
    "authority": "",
    "kept": {
        "authorization_decision": {
            "days": 365,
            "purpose": "Explain and check single decisions",
        },
        "trust_score_change": {"days": 365, "purpose": "Explain an agent's standing"},
        "tier_transition": {"days": 365, "purpose": "Explain an agent's standing"},
        # KTP-AUDIT asks for 7 years, or for what the jurisdiction requires.
        "soul_veto": {"days": 2557, "purpose": "Show that a Soul veto was obeyed"},
        "attestation": {"days": 365, "purpose": "Explain an agent's standing"},
        "reconciliation": {"days": 365, "purpose": "Explain differing records"},
        "system_event": {
            "days": 730,
            "purpose": "Show who changed keys and holds, and who read records",
        },
        "chain": {
            "days": 2922,
            "purpose": "Show that no record was changed or removed unnoticed",
        },
    },
}


class DeclarationRefused(Exception):
    """The declaration is not the operator's, not complete, or not the newest."""


def _object(value, where, *members):
    if type(value) is not dict:
        raise DeclarationRefused(f"{where}: needs an object")
    for name in sorted(set(members) - set(value)):
        raise DeclarationRefused(f"{where}: {name} is missing")
    for name in sorted(set(value) - set(members)):
        raise DeclarationRefused(f"{where}: {name} is unknown")


def _text(value, form, where):
    if type(value) is not str or not form.fullmatch(value):
        raise DeclarationRefused(f"{where}: {value!r} does not fit")


def _number(value, highest, where):
    if type(value) is not int or not 1 <= value <= highest:
        raise DeclarationRefused(f"{where}: needs a whole number from 1 to {highest}")


def _check_program(program, where):
    _object(program, where, "name", "listen", "host", "port")
    _text(program["name"], NAME, f"{where}.name")
    _text(program["host"], HOST, f"{where}.host")
    _number(program["port"], 65_535, f"{where}.port")
    try:
        # Without str(), it would take a number as well.
        ipaddress.ip_address(str(program["listen"]))
    except ValueError:
        raise DeclarationRefused(f"{where}.listen: needs an IP address") from None


def _check_records(records):
    """KTP-AUDIT, Retention Policies: every kind of record needs a policy."""
    _object(records, "records", "owner", "authority", "kept")
    for name, what in (
        ("owner", "who is responsible for the records"),
        ("authority", "by what right they are kept"),
    ):
        if type(records[name]) is not str or not _WORDS.fullmatch(records[name]):
            raise DeclarationRefused(f"records.{name}: say {what}")
    kept = records["kept"]
    _object(kept, "records.kept", *RECORDS["kept"])
    for name, rule in kept.items():
        _object(rule, f"records.kept.{name}", "days", "purpose")
        _number(rule["days"], 10_000, f"records.kept.{name}.days")
        _text(rule["purpose"], _WORDS, f"records.kept.{name}.purpose")
    longest = max(kept[name]["days"] for name in RECORD_TYPES)
    if kept["chain"]["days"] < longest:
        raise DeclarationRefused(
            f"records.kept.chain.days: a record is kept for {longest} days, and the "
            "chain has to be there as long"
        )


def check_declaration(body):
    """Raise DeclarationRefused if a member is missing, unknown or unusable."""
    _object(
        body,
        "zone declaration",
        "zone",
        "version",
        "authority",
        "programs",
        "time_servers",
        "limits",
        "records",
    )
    _text(body["zone"], ZONE, "zone")
    _number(body["version"], 2**53 - 1, "version")
    _text(body["authority"], _DIGEST, "authority")
    _object(body["programs"], "programs", *SERVERS)
    for kind, program in body["programs"].items():
        _check_program(program, f"programs.{kind}")
    addresses = {(p["listen"], p["port"]) for p in body["programs"].values()}
    if len(addresses) != len(SERVERS):
        raise DeclarationRefused("programs: two of them have one address")
    if type(body["time_servers"]) is not list:
        raise DeclarationRefused("time_servers: needs a list, which can be empty")
    for server in body["time_servers"]:
        _object(server, "time_servers", "host", "port")
        _text(server["host"], HOST, "time_servers.host")
        _number(server["port"], 65_535, "time_servers.port")
    if len({tuple(sorted(s.items())) for s in body["time_servers"]}) != len(
        body["time_servers"]
    ):
        raise DeclarationRefused("time_servers: one of them is listed twice")
    _object(body["limits"], "limits", "connections", "requests")
    for name, value in body["limits"].items():
        _number(value, 10_000, f"limits.{name}")
    _check_records(body["records"])


@dataclass(frozen=True)
class ZoneDeclaration:
    """A declaration that the operator signed. Each use gets its own copy."""

    digest: str
    _body: dict

    @property
    def body(self):
        return copy.deepcopy(self._body)

    @property
    def zone(self):
        return self._body["zone"]

    @property
    def version(self):
        return self._body["version"]

    @property
    def tag(self):
        """Name this declaration in a message. Programs with others refuse it."""
        return f"{self.version} {self.digest}"

    def program(self, kind):
        return self.body["programs"][kind]

    def check_floor(self, floor):
        """Refuse this declaration if the program has accepted a newer one.

        ``floor`` is the version and the digest that it accepted last. Another
        content under the same number is refused as well.
        """
        version, digest = floor
        if self.version < version:
            raise DeclarationRefused(
                f"version {self.version} is older than {version}, which was used before"
            )
        if self.version == version and self.digest != digest:
            raise DeclarationRefused(f"version {version} had another content before")


def create_operator_key(directory, passphrase):
    """Make the key that signs the zone's declarations. No program can open it."""
    key = Ed25519PrivateKey.generate()
    sealed = seal(key.private_bytes_raw(), passphrase, purpose=_PURPOSE)
    write_private(directory / "private" / "operator.key", sealed)
    public = key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )
    write_public(directory / "operator.pem", public)


def open_operator_key(directory, passphrase):
    sealed = read_private(directory / "private" / "operator.key")
    return Ed25519PrivateKey.from_private_bytes(
        unseal(sealed, passphrase, purpose=_PURPOSE)
    )


def read_operator_key(directory):
    """Return the operator's public key, and its digest."""
    path = directory / "operator.pem"
    try:
        key = load_pem_public_key(read_public(path))
    except ValueError:
        key = None
    if not isinstance(key, Ed25519PublicKey):
        raise DeclarationRefused(f"{path}: this is not an operator's key")
    return key, "sha256:" + hashlib.sha256(key.public_bytes_raw()).hexdigest()


def _signed_bytes(body):
    return rfc8785.dumps({"format": _FORMAT, "declaration": body})


def sign_declaration(body, key):
    """Return the file that every program reads."""
    check_declaration(body)
    signature = key.sign(_signed_bytes(body)).hex()
    return rfc8785.dumps(
        {"format": _FORMAT, "declaration": body, "signature": signature}
    )


def load_declaration(raw, key):
    """Return the declaration in ``raw`` if the operator's ``key`` signed it."""
    try:
        file = read_object(raw)
    except ValueError as error:
        raise DeclarationRefused(f"zone declaration: {error}") from None
    _object(file, "zone declaration", "format", "declaration", "signature")
    _text(file["format"], re.compile(_FORMAT), "format")
    _text(file["signature"], _SIGNATURE, "signature")
    content = _signed_bytes(file["declaration"])
    try:
        key.verify(bytes.fromhex(file["signature"]), content)
    except InvalidSignature:
        raise DeclarationRefused("the operator did not sign this declaration") from None
    check_declaration(file["declaration"])
    digest = "sha256:" + hashlib.sha256(content).hexdigest()
    return ZoneDeclaration(digest, file["declaration"])
