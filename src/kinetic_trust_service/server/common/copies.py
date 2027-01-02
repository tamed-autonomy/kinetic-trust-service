"""An encrypted copy of a program's database.

KTP-RECOVERY wants copies that are encrypted, with a key that is kept apart from them, and
that show if somebody has changed them. It names no form, so this one is this package's:

- one line of canonical JSON, the header,
- the database in parts, each encrypted with AES-256-GCM, and
- a statement about the digest of all that, signed with the key of the certificate of the
  program.

The key of the parts is new for each copy. It is in the header, encrypted to the recovery
key by RFC 9180 (HPKE) with ML-KEM-768 and X25519 together. KTP-CRYPTO recommends the first
for what has to stay secret for many years. The private half of the recovery key is not
needed for a copy, so it can be kept in another place.

A copy has no key of the program: neither that of its certificate nor its secret, without
which the signing keys in the database do not open.
"""

import base64
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import time
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from shutil import disk_usage

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hpke import (
    AEAD,
    KDF,
    KEM,
    MLKEM768X25519PrivateKey,
    MLKEM768X25519PublicKey,
    Suite,
)
from kinetic_trust_library.v3.canonical_json import canonical_json

from .certificates import SERVERS, CertificateRefused, revoked_at
from .documents import read_object
from .files import (
    LEAST_ROOM,
    FileRefused,
    check_new,
    check_place,
    check_private,
    read_private,
    read_public,
    sync,
    write_private,
    write_public,
)
from .records import read_time, write_time
from .sealed import SealRefused, seal, unseal
from .store import Store, StoreRefused
from .supervisors import StatementRefused, read_statement, sign_statement

__all__ = [
    "Copy",
    "CopyRefused",
    "check_whole",
    "create_recovery_key",
    "make_copy",
    "open_copy",
    "read_copy",
    "read_recovery_key",
]

_FORMAT = "ktp-copy-v1"
_KEY_FORMAT = "ktp-recovery-key-v1"
_PURPOSE = "recovery-key"
_MEMBERS = {"format", "program", "at", "number", "size", "recovery_key", "key"}
_PART, _TAG = 2**20, 16
_LARGEST_HEADER = _LARGEST_STATEMENT = 2**14
_SEED = 64  # ML-KEM-768 by FIPS 203. The other 32 bytes are the key of X25519.
_PUBLIC = 1184
_DAY = 24 * 60 * 60 * 1000
# This package's choice. If the Flight Recorder is there, it has everything long before
# this. If it is not, or if the program has ended, waiting does not help.
_LONGEST_WAIT = 10
_PAUSE = 0.05
_LONGEST_SILENCE = 60_000


class CopyRefused(StoreRefused):
    """There is no copy, or it is damaged, changed, or not from a program of the zone."""


@dataclass(frozen=True)
class Copy:
    """What everybody can read about a copy. ``at`` is the moment that it shows, in
    milliseconds, and ``number`` that of the newest record. ``digest`` is that of the
    whole copy, apart from its signature. ``certificate`` is that of the program."""

    path: Path
    program: str
    at: int
    number: int
    size: int
    recovery_key: str
    digest: str
    certificate: bytes


def _suite():
    return Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)


def _name_key(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def create_recovery_key(path, public, passphrase):
    """Make a pair of keys. Only ``path``, with the passphrase, opens a copy."""
    check_new(path, public)
    first, second = MLKEM768PrivateKey.generate(), X25519PrivateKey.generate()
    raw = first.private_bytes_raw() + second.private_bytes_raw()
    write_private(path, seal(raw, passphrase, purpose=_PURPOSE))
    raw = first.public_key().public_bytes_raw()
    raw += second.public_key().public_bytes_raw()
    body = {"format": _KEY_FORMAT, "key": base64.b64encode(raw).decode()}
    write_public(public, canonical_json(body))


@dataclass(frozen=True)
class _Private:
    name: str
    key: MLKEM768X25519PrivateKey


def read_recovery_key(path, passphrase):
    """Return the private key, or raise SealRefused."""
    raw = unseal(read_private(path), passphrase, purpose=_PURPOSE)
    if len(raw) != _SEED + 32:
        raise SealRefused("this is not a recovery key")
    first = MLKEM768PrivateKey.from_seed_bytes(raw[:_SEED])
    second = X25519PrivateKey.from_private_bytes(raw[_SEED:])
    public = first.public_key().public_bytes_raw()
    public += second.public_key().public_bytes_raw()
    return _Private(_name_key(public), MLKEM768X25519PrivateKey(first, second))


def _read_public(path):
    """Return the name of the public key, and the key."""
    try:
        match read_object(read_public(path)):
            case {"format": str(form), "key": str(text), **more} if (
                form == _KEY_FORMAT and not more
            ):
                raw = base64.b64decode(text, validate=True)
                first = MLKEM768PublicKey.from_public_bytes(raw[:_PUBLIC])
                second = X25519PublicKey.from_public_bytes(raw[_PUBLIC:])
                return _name_key(raw), MLKEM768X25519PublicKey(first, second)
    except ValueError:
        pass
    raise CopyRefused(f"{path}: this is no public recovery key")


@contextmanager
def _alone(directory):
    """Two copies of one program at the same time would use the same files."""
    handle = os.open(directory / "copying.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise CopyRefused(f"{directory}: a copy is being made already") from None
        yield
    finally:
        os.close(handle)


@contextmanager
def _new(path):
    """Open a new file for this user alone, instead of one that was left behind."""
    with suppress(FileNotFoundError):
        path.unlink()
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with open(os.open(path, flags, 0o600), "w+b") as stream:
        yield stream


def _check_owner(db, program):
    (found,) = db.execute("SELECT ktp_id FROM owner").fetchone()
    if found != program:
        raise CopyRefused(f"this database belongs to {found}, and not to {program}")


def _last_known(db, now):
    """Return since when something can be missing in this database.

    A program that runs notes the time every few seconds. If the last one is older, the
    program was stopped since then, or somebody has set its database back.
    """
    query = "SELECT value FROM floors WHERE name = 'clock'"
    found = db.execute(query).fetchone()
    known = found and found[0] * 1000
    return known if known and known < now - _LONGEST_SILENCE else now


def _until_when(db, at, program, up_to_date):
    """Return since when something can be missing in the database of a program that gets
    its changes from another one, if it runs ``at`` this time."""
    known, lasts = db.execute(up_to_date).fetchone() if up_to_date else (None, 0)
    if known is None:
        return at
    if not known:
        raise CopyRefused(
            f"{program} is a standby that never had everything. Copy the one that is in "
            "charge"
        )
    if not lasts:
        return min(at, known * 1000)
    if at < (known + lasts) * 1000:
        return max(at, known * 1000)
    # A time before that one shows whoever restores it that this was no longer sure.
    return known * 1000 - 1


def _take(source, target, *, program, newest, waiting, up_to_date, now):
    """Copy one moment of a database to ``target``, also while its program runs. Return
    this moment and the number of the newest record.

    If possible, nothing waits for the Flight Recorder at this moment. A restored program
    cannot know whether that has arrived, so it would send it once more.
    """
    until = time.monotonic() + _LONGEST_WAIT
    while True:
        # Everything with a later time can be missing in the copy, and nothing earlier.
        at = now()
        with Store.look(source) as db:
            _check_owner(db, program)
            at = _until_when(db, _last_known(db, at), program, up_to_date)
            if (
                waiting is None
                or time.monotonic() >= until
                or not db.execute(waiting).fetchone()[0]
            ):
                found = db.execute(newest).fetchone()
                with _new(target):
                    pass
                copy = sqlite3.connect(target, isolation_level=None)
                try:
                    copy.execute("PRAGMA journal_mode = OFF")
                    copy.execute("PRAGMA synchronous = OFF")
                    db.backup(copy)
                finally:
                    copy.close()
                return at, found and found[0] or 0
        time.sleep(_PAUSE)


def check_whole(path, where, what="the database"):
    """Look at everything in a database that nobody writes to. A program itself looks only
    at the form of the pages that it needs."""
    # So SQLite makes no other files beside it.
    name = f"{path.absolute().as_uri()}?immutable=1"
    try:
        with closing(sqlite3.connect(name, uri=True)) as db:
            whole = db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            missing = db.execute("PRAGMA foreign_key_check").fetchone()
    except sqlite3.DatabaseError:
        whole = False
    if not whole:
        raise CopyRefused(f"{where}: {what} is damaged")
    if missing is not None:
        raise CopyRefused(f"{where}: rows of the database are missing")


def _is_beside(directory, place):
    return directory.stat().st_dev == place.stat().st_dev


def _check_room(directory, place):
    """Without this room, the program would do no work for as long as a copy takes."""
    files = (directory / name for name in ("state.db", "state.db-wal"))
    size = sum(path.stat().st_size for path in files if path.exists())
    # The database is on this disk once more, and the copy can be, too.
    needed = size * (2 if _is_beside(directory, place) else 1) + LEAST_ROOM
    if (free := disk_usage(directory).free) < needed:
        short = -(-(needed - free) // 2**20)
        raise CopyRefused(f"{directory}: a copy needs {short} MiB more room there")


def _nonces(size):
    """Return how large each part is, and its nonce, which says whether it is the last."""
    count = max(1, -(-size // _PART))
    for number in range(count):
        last = number == count - 1
        length = size - number * _PART if last else _PART
        yield length, number.to_bytes(11, "big") + bytes([last])


def _read_all(stream, length):
    raw = stream.read(length)
    if len(raw) != length:
        raise CopyRefused("the copy is not complete")
    return raw


def _encrypt(source, target, key, size, header):
    """Write the parts, and return the digest of the header and of them."""
    whole, cipher = hashlib.sha256(header), AESGCM(key)
    about = whole.digest()
    for length, nonce in _nonces(size):
        part = cipher.encrypt(nonce, _read_all(source, length), about)
        whole.update(part)
        target.write(part)
    return "sha256:" + whole.hexdigest()


def _decrypt(source, key, size, header):
    """Return the parts again, one after the other, and at last the digest."""
    whole, cipher = hashlib.sha256(header), AESGCM(key)
    about = whole.digest()
    for length, nonce in _nonces(size):
        part = _read_all(source, length + _TAG)
        whole.update(part)
        try:
            yield cipher.decrypt(nonce, part, about)
        except InvalidTag:
            raise CopyRefused("the copy was changed, or belongs together with another")
    yield "sha256:" + whole.hexdigest()


def _digest(stream):
    whole = hashlib.sha256()
    while raw := stream.read(_PART):
        whole.update(raw)
    return whole.hexdigest()


def _check_again(path, key, size, digest, plain):
    """Read what the disk has now."""
    found = hashlib.sha256()
    try:
        with open(path, "rb") as stream:
            header = stream.readline(_LARGEST_HEADER)
            for part in _decrypt(stream, key, size, header):
                if type(part) is bytes:
                    found.update(part)
    except CopyRefused:
        part = None
    if part != digest or found.hexdigest() != plain:
        raise CopyRefused(f"{path}: this was not written as it should be")


def _is_revoked(path, authority):
    """Return a function that says whether a certificate was revoked at a moment."""

    def is_revoked(serial, moment):
        since = revoked_at(path, authority, serial)
        return since is not None and since <= moment

    return is_revoked


def _sign(digest, identity, at):
    signed = {"format": _FORMAT, "digest": digest}
    is_revoked = _is_revoked(identity.revoked, identity.authority)
    try:
        is_revoked(identity.caller().serial, at // 1000)
    except (CertificateRefused, OSError):
        # Whoever restores the copy needs a list that counts then, and can get one.
        def is_revoked(serial, moment):
            return False

    statement = sign_statement(signed, identity, kind=_FORMAT)
    try:
        read_statement(
            statement,
            authority=identity.authority,
            zone=identity.zone,
            at=at // 1000,
            revoked=is_revoked,
            kind=_FORMAT,
        )
    except (StatementRefused, CertificateRefused) as error:
        raise CopyRefused(
            f"this database is of {write_time(at)}, and nobody could check a copy of "
            f"it: {error}"
        ) from None
    return statement


def make_copy(
    directory,
    place,
    *,
    key,
    identity,
    newest,
    waiting=None,
    up_to_date=None,
    days=None,
    now=None,
):
    """Write a copy of the program in ``directory`` to ``place``, and return it.

    ``newest`` is a query for the number of its newest record, and ``waiting`` one for
    how many records the Flight Recorder does not have yet. ``up_to_date`` is one for the
    time until which it had everything, in seconds, or NULL if it misses nothing, and for
    how many seconds after that it is sure to have everything. After that, forget the
    copies of this program that are older than ``days``, apart from the newest of them.
    """
    if days is not None and days < 1:
        raise CopyRefused("copies have to be kept for at least one day")
    directory, place = Path(directory), Path(place)
    now = now or (lambda: time.time_ns() // 10**6)
    check_place(place, secret=False)
    check_private(directory / "state.db")
    name, public = _read_public(key)
    caller = identity.caller()
    # Programs of several zones can have their copies in one place.
    begins = caller.ktp_id.replace(":", ".") + "."
    plain, part = directory / "copying.db", place / f".{begins}part"
    with _alone(directory):
        _check_room(directory, place)
        try:
            at, number = _take(
                *(directory / "state.db", plain),
                program=caller.ktp_id,
                newest=newest,
                waiting=waiting,
                up_to_date=up_to_date,
                now=now,
            )
            # Damage would be in this copy, too, and the older ones would go in time.
            check_whole(plain, directory / "state.db")
            size, secret = plain.stat().st_size, os.urandom(32)
            header = {
                "format": _FORMAT,
                "program": caller.ktp_id,
                "at": write_time(at),
                "number": number,
                "size": size,
                "recovery_key": name,
                "key": base64.b64encode(
                    _suite().encrypt(secret, public, info=_FORMAT.encode())
                ).decode(),
            }
            header = canonical_json(header) + b"\n"
            with open(plain, "rb") as source, _new(part) as target:
                target.write(header)
                digest = _encrypt(source, target, secret, size, header)
                target.write(_sign(digest, identity, at).encode())
                target.flush()
                sync(target.fileno())
                source.seek(0)
                _check_again(part, secret, size, digest, _digest(source))
        except BaseException:
            with suppress(FileNotFoundError):
                part.unlink()
            raise
        finally:
            with suppress(FileNotFoundError):
                plain.unlink()
        path = _name(place, begins, at, number, part)
        found = {"at": write_time(at), "number": number, "digest": digest}
        write_private(directory / "copied.json", canonical_json(found), replace=True)
        if days is not None:
            _forget(place, begins, caller.ktp_id, at - days * _DAY)
    return Copy(
        *(path, caller.ktp_id, at, number, size, name, digest),
        certificate=identity.raw_certificate(),
    )


def _number_of(path):
    """Return the number of the newest record in a copy. A file that is none has less than
    any copy."""
    try:
        with open(path, "rb") as stream:
            return _read_header(stream.readline(_LARGEST_HEADER))["number"]
    except (OSError, ValueError):
        return -1


def _name(place, begins, at, number, part):
    """Give a copy its name. Now it counts."""
    name = begins + re.sub("[-:]", "", write_time(at))
    path = place / f"{name}.ktp-copy"
    # Only one copy of this program is made at a time, so nobody else makes this file now.
    if os.path.lexists(path):
        # A program that is stopped knows no newer time, but it can have more records.
        if max(map(_number_of, place.glob(f"{name}*.ktp-copy"))) >= number:
            part.unlink()
            raise FileRefused(
                f"{path}: this copy exists already, and nothing was recorded since"
            )
        path = place / f"{name}-{number}.ktp-copy"
    os.rename(part, path)
    handle = os.open(place, os.O_RDONLY)
    try:
        sync(handle)
    finally:
        os.close(handle)
    return path


def _forget(place, begins, program, until):
    """Delete the copies of this program from before ``until``, but not the newest of
    them. If the clock is ahead now, that is the best one that there is."""
    old = []
    for path in place.glob(f"{begins}*.ktp-copy"):
        try:
            with open(path, "rb") as stream:
                header = _read_header(stream.readline(_LARGEST_HEADER))
        except (OSError, ValueError):
            continue
        if header["program"] == program and header["at"] < until:
            old.append((header["at"], header["number"], path))
    for *_, path in sorted(old)[:-1]:
        path.unlink()


def _read_header(raw):
    """Return the members of a header, or raise ValueError."""
    header = read_object(raw.removesuffix(b"\n"))
    if set(header) != _MEMBERS or canonical_json(header) + b"\n" != raw:
        raise ValueError
    match header:
        case {
            "format": str(form),
            "program": str(),
            "at": str(at),
            "number": int(number),
            "size": int(size),
            "recovery_key": str(),
            "key": str(key),
        } if (
            form == _FORMAT
            and not {type(number), type(size)} - {int}
            and min(number, size) >= 0
        ):
            header["key"] = base64.b64decode(key, validate=True)
            header["at"] = read_time(at)
            return header
    raise ValueError


def read_copy(path, *, zone, authority, revoked):
    """Check a copy as far as this is possible without the recovery key: that a program
    of the zone has signed all of it, with a certificate that counted then.

    ``revoked`` is the file with the revoked certificates of the zone. After a loss that
    of the program is one of them, so what counts is since when. Whoever has stolen the
    key of a certificate can write an earlier date into a copy.
    """
    path = Path(path)
    whole = hashlib.sha256()
    try:
        with open(path, "rb") as stream:
            raw = stream.readline(_LARGEST_HEADER)
            header = _read_header(raw)
            whole.update(raw)
            for length, _ in _nonces(header["size"]):
                whole.update(_read_all(stream, length + _TAG))
            statement = stream.read(_LARGEST_STATEMENT + 1).decode("ascii")
        at = header["at"]
        signed = read_statement(
            statement,
            authority=authority,
            zone=zone,
            at=at // 1000,
            revoked=_is_revoked(revoked, authority),
            kind=_FORMAT,
        )
    except (CopyRefused, StatementRefused, CertificateRefused) as error:
        raise CopyRefused(f"{path}: {error}") from None
    except ValueError:
        raise CopyRefused(f"{path}: this is no copy of a program") from None
    digest = "sha256:" + whole.hexdigest()
    if json.loads(signed.payload) != {"format": _FORMAT, "digest": digest}:
        raise CopyRefused(f"{path}: the copy was changed after it was signed")
    signer = signed.signer
    if signer.kind not in SERVERS or signer.ktp_id != header["program"]:
        raise CopyRefused(f"{path}: another program has signed this copy")
    return Copy(
        path=path,
        program=header["program"],
        at=at,
        number=header["number"],
        size=header["size"],
        recovery_key=header["recovery_key"],
        digest=digest,
        certificate=signed.certificate,
    )


def open_copy(copy, private, target):
    """Write the database in ``copy`` to a new file, which only this user can open."""
    if copy.recovery_key != private.name:
        raise CopyRefused(f"{copy.path}: this is for another recovery key")
    target = Path(target)
    check_new(target)
    try:
        with open(copy.path, "rb") as stream, _new(target) as plain:
            raw = stream.readline(_LARGEST_HEADER)
            key = _suite().decrypt(
                _read_header(raw)["key"], private.key, info=_FORMAT.encode()
            )
            for part in _decrypt(stream, key, copy.size, raw):
                if type(part) is bytes:
                    plain.write(part)
            if part != copy.digest:
                raise CopyRefused("the copy has changed since it was checked")
            plain.flush()
            sync(plain.fileno())
    except BaseException as error:
        with suppress(FileNotFoundError):
            target.unlink()
        if isinstance(error, (CopyRefused, ValueError, InvalidTag)):
            text = str(error) or "this does not open"
            raise CopyRefused(f"{copy.path}: {text}") from None
        raise
