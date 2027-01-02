"""The zone declaration: one signed file with everything the operator decided."""

import copy
import hashlib
import ipaddress
import re
from dataclasses import dataclass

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
from kinetic_trust_library.v3.canonical_json import canonical_json

from .certificates import HOST, NAME, SERVERS, ZONE
from .documents import read_object
from .files import read_private, read_public, write_private, write_public
from .forms import (
    WORDS,
    DeclarationRefused,
    check_number,
    check_object,
    check_text,
)
from .people import People, read_people
from .profiles import ZoneRules
from .records import RECORD_TYPES
from .rules import digest
from .sealed import seal, unseal
from .supervisors import Supervisors, read_supervisors
from .versions import SOFTWARE

__all__ = [
    "RECORDS",
    "DeclarationRefused",
    "ZoneDeclaration",
    "check_declaration",
    "create_operator_key",
    "load_declaration",
    "open_declaration",
    "open_operator_key",
    "read_operator_key",
    "sign_declaration",
]

_FORMAT = "ktp-zone-declaration-v1"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_SIGNATURE = re.compile(r"[0-9a-f]{128}")
_PLACE = re.compile(r"/[^\x00-\x1f\x7f]{1,1000}")
_PURPOSE = "zone-operator"
# How many requests of one agent are recorded in a day, if the operator says nothing.
# That is enough for a proof every five seconds. With 25 KiB for each decision, it can
# fill half a gigabyte.
_DAILY = 20_000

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
        "reconciliation": {
            "days": 365,
            "purpose": "Show how a breach was repaired, and by whom",
        },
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


def _check_program(program, where, *more):
    check_object(
        program, where, "name", "listen", "host", "port", optional=("witness", *more)
    )
    check_text(program["name"], NAME, f"{where}.name")
    check_text(program["host"], HOST, f"{where}.host")
    check_number(program["port"], 65_535, f"{where}.port")
    try:
        # Without str(), it would take a number as well.
        ipaddress.ip_address(str(program["listen"]))
    except ValueError:
        raise DeclarationRefused(f"{where}.listen: needs an IP address") from None
    if "witness" in program:
        _check_directory(program["witness"], f"{where}.witness")


def _check_programs(programs):
    """Return all of them. An Oracle can have a standby, which is a program as well."""
    check_object(programs, "programs", *SERVERS)
    for kind, program in programs.items():
        more = ("standby",) if kind == "oracle" else ()
        _check_program(program, f"programs.{kind}", *more)
    found = list(programs.values())
    if "standby" in programs["oracle"]:
        standby = programs["oracle"]["standby"]
        _check_program(standby, "programs.oracle.standby")
        if standby["name"] == programs["oracle"]["name"]:
            raise DeclarationRefused("programs: both Oracles have one name")
        found.append(standby)
    if len({(each["listen"], each["port"]) for each in found}) != len(found):
        raise DeclarationRefused("programs: two of them have one address")
    return found


def _check_directory(place, where):
    check_text(place, _PLACE, where)
    if ".." in place.split("/"):
        raise DeclarationRefused(f"{where}: needs a path without ..")


def _parts(place):
    """Some disks do not tell large letters from small ones."""
    return [part for part in place.casefold().split("/") if part not in ("", ".")]


def _check_places(body, programs):
    """No two programs share a second place, and no web server shows one."""
    places = [_parts(each["witness"]) for each in programs if "witness" in each]
    if any(places.count(place) > 1 for place in places):
        raise DeclarationRefused("programs: two of them have one witness")
    if "published" not in body:
        return
    _check_directory(body["published"], "published")
    public = _parts(body["published"])
    for place in places:
        # One of them is inside of the other, or both are the same.
        if all(a == b for a, b in zip(public, place, strict=False)):
            raise DeclarationRefused("published: everybody could read a witness there")


def _check_records(records):
    """KTP-AUDIT, Retention Policies: every kind of record needs a policy."""
    check_object(records, "records", "owner", "authority", "kept")
    for name, what in (
        ("owner", "who is responsible for the records"),
        ("authority", "by what right they are kept"),
    ):
        if type(records[name]) is not str or not WORDS.fullmatch(records[name]):
            raise DeclarationRefused(f"records.{name}: say {what}")
    kept = records["kept"]
    check_object(kept, "records.kept", *RECORDS["kept"])
    for name, rule in kept.items():
        check_object(rule, f"records.kept.{name}", "days", "purpose")
        check_number(rule["days"], 10_000, f"records.kept.{name}.days")
        check_text(rule["purpose"], WORDS, f"records.kept.{name}.purpose")
    longest = max(kept[name]["days"] for name in RECORD_TYPES)
    if kept["chain"]["days"] < longest:
        raise DeclarationRefused(
            f"records.kept.chain.days: a record is kept for {longest} days, and the "
            "chain has to be there as long"
        )


def _check_contests(terms):
    """KTP-HUMAN wants the deadlines declared, and who is next after that."""
    check_object(terms, "contests", "answer_days", "escalation")
    check_number(terms["answer_days"], 365, "contests.answer_days")
    text = terms["escalation"]
    if type(text) is not str or not WORDS.fullmatch(text):
        raise DeclarationRefused(
            "contests.escalation: say to whom somebody can turn if there is no answer, "
            "or a wrong one"
        )


def check_declaration(body):
    """Return the zone's rules. Raise DeclarationRefused if anything is unusable."""
    check_object(
        body,
        "zone declaration",
        "zone",
        "version",
        "authority",
        "programs",
        "time_servers",
        "limits",
        "records",
        "replay_domain",
        "rules",
        optional=("contests", "people", "published", "supervision"),
    )
    check_text(body["zone"], ZONE, "zone")
    check_number(body["version"], 2**53 - 1, "version")
    check_text(body["authority"], _DIGEST, "authority")
    _check_places(body, _check_programs(body["programs"]))
    if type(body["time_servers"]) is not list:
        raise DeclarationRefused("time_servers: needs a list, which can be empty")
    for server in body["time_servers"]:
        check_object(server, "time_servers", "host", "port")
        check_text(server["host"], HOST, "time_servers.host")
        check_number(server["port"], 65_535, "time_servers.port")
    if len({tuple(sorted(s.items())) for s in body["time_servers"]}) != len(
        body["time_servers"]
    ):
        raise DeclarationRefused("time_servers: one of them is listed twice")
    limits = body["limits"]
    check_object(
        limits, "limits", "connections", "requests", optional=("daily_requests",)
    )
    for name, value in limits.items():
        most = 1_000_000 if name == "daily_requests" else 10_000
        check_number(value, most, f"limits.{name}")
    _check_records(body["records"])
    check_number(body["replay_domain"], 2**53 - 1, "replay_domain")
    _people(body)
    _supervisors(body)
    if "contests" in body:
        _check_contests(body["contests"])
    return ZoneRules(body)


def _people(body):
    return read_people(body.get("people", {}))


def _supervisors(body):
    if "supervision" not in body:
        return None
    return read_supervisors(body["supervision"], body["zone"])


@dataclass(frozen=True)
class SignedDeclaration:
    """What the operator signed, with this software or another one. Each use gets its
    own copy."""

    digest: str
    _body: dict

    @property
    def body(self):
        return copy.deepcopy(self._body)

    @property
    def version(self):
        return self._body["version"]

    @property
    def editions(self):
        """Return the version and the digest of the whole, and those of its rules.

        The rules have their own, because a readiness test counts for one version of
        them. Everything else can change without a new test.
        """
        rules = self._body["rules"]
        return {
            "declaration": (self.version, self.digest),
            "rules": (rules["version"], digest(rules)),
        }


@dataclass(frozen=True)
class ZoneDeclaration(SignedDeclaration):
    """A declaration that this software has checked."""

    rules: ZoneRules
    # Beside the rules, because a new key must not end the readiness tests.
    people: People
    # The same holds for who supervises. None if nobody has declared anything about it.
    supervisors: Supervisors | None

    @property
    def zone(self):
        return self._body["zone"]

    @property
    def tag(self):
        """Name this declaration in a message. Programs with others refuse it."""
        return f"{self.version} {self.digest}"

    @property
    def daily_requests(self):
        """Return how many requests of one agent each program records in a day."""
        return self._body["limits"].get("daily_requests", _DAILY)

    @property
    def contests(self):
        """Return until when there has to be an answer to an agent, or None."""
        return copy.deepcopy(self._body.get("contests"))

    @property
    def published(self):
        """Return where the files for people outside belong, or None."""
        return self._body.get("published")

    def program(self, kind):
        return self.body["programs"][kind]

    @property
    def standby(self):
        """Return the second Oracle, or None."""
        return self.program("oracle").get("standby")

    def programs(self, kind):
        """Return all programs of this kind that can be in charge, the main one first,
        and each as if it was the only one."""
        first = dict(self.program(kind))
        second = first.pop("standby", None)
        return [first] if second is None else [first, second]

    def url(self, kind):
        """Return where the others reach a program."""
        address = self.program(kind)
        return f"https://{address['host']}:{address['port']}"

    def check_floors(self, floor):
        """Refuse this declaration if a newer one, or newer rules, counted before.

        ``floor`` returns the version and the digest that counted last. Another
        content under the same number is refused as well.
        """
        for name, (version, now) in self.editions.items():
            last, known = floor(name)
            if version < last:
                raise DeclarationRefused(
                    f"{name}: version {version} is older than {last}, which was used "
                    "before"
                )
            if version == last and now != known:
                raise DeclarationRefused(
                    f"{name}: version {version} had another content before"
                )

    def check_software(self):
        """Refuse to run, or to sign, with other software than the rules name."""
        if (declared := self.rules.software) != SOFTWARE:
            raise DeclarationRefused(
                f"rules.software: declared is {_written(declared)}, but this is "
                f"{_written(SOFTWARE)}. A new draft names this one"
            )


def _written(software):
    return ", ".join(f"{name} {number}" for name, number in software.items())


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
    return canonical_json({"format": _FORMAT, "declaration": body})


def sign_declaration(body, key):
    """Return the file that every program reads."""
    check_declaration(body)
    signature = key.sign(_signed_bytes(body)).hex()
    return canonical_json(
        {"format": _FORMAT, "declaration": body, "signature": signature}
    )


def open_declaration(raw, key):
    """Return what is in ``raw`` if the operator's ``key`` signed it. Nothing else is
    checked, because other software can have other rules."""
    try:
        file = read_object(raw)
    except ValueError as error:
        raise DeclarationRefused(f"zone declaration: {error}") from None
    check_object(file, "zone declaration", "format", "declaration", "signature")
    check_text(file["format"], re.compile(_FORMAT), "format")
    check_text(file["signature"], _SIGNATURE, "signature")
    content = _signed_bytes(file["declaration"])
    try:
        key.verify(bytes.fromhex(file["signature"]), content)
    except InvalidSignature:
        raise DeclarationRefused("the operator did not sign this declaration") from None
    known_as = "sha256:" + hashlib.sha256(content).hexdigest()
    return SignedDeclaration(known_as, file["declaration"])


def load_declaration(raw, key):
    """Return the declaration in ``raw`` if the operator's ``key`` signed it, and if it
    is right."""
    signed = open_declaration(raw, key)
    body = signed.body
    rules = check_declaration(body)
    return ZoneDeclaration(
        signed.digest, body, rules, _people(body), _supervisors(body)
    )
