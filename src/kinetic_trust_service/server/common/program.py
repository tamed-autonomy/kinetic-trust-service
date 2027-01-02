"""What every program does when it starts, while it runs and when it stops.

A program has a directory of its own, which only its system user can open:
``secret``, ``tls.key``, ``tls.pem`` and ``state.db``. It reads the zone's public
files from the operator's directory: ``authority.pem``, ``revoked.pem``,
``operator.pem`` and ``declaration.json``.
"""

import asyncio
import logging
import os
import re
import time
from contextlib import closing, suppress
from dataclasses import replace
from functools import partial
from pathlib import Path
from shutil import disk_usage

from .calendar import Calendar
from .certificates import (
    SERVERS,
    Identity,
    Revocations,
    RevocationsUnavailable,
    check_component,
    component_id,
    create_request,
    describe_authority,
    read_authority,
)
from .client import Client
from .clock import TrustedClock, ask_time_server
from .declaration import DeclarationRefused, load_declaration, read_operator_key
from .documents import moment, read_object
from .entries import checked
from .files import (
    LEAST_ROOM,
    FileRefused,
    not_apart,
    read_private,
    read_public,
    write_public,
)
from .forms import WORDS, check_number, check_object, check_text
from .keys import KEY_TABLES, KeyRefused, Keys
from .outbox import OUTBOX_TABLES, Outbox
from .records import new_record, read_time, write_time
from .restored import Restored
from .sealed import create_secret, load_secret
from .store import NotShared, Store
from .versions import SOFTWARE
from .web import Limits, Refusal, Route, Server, json_response
from .witness import NEWEST_RECORD, Unwitnessed, Witness, note_change

__all__ = [
    "SIGNING_FORGET",
    "SIGNING_TABLES",
    "Program",
    "ProgramRefused",
    "after_in",
    "create_directory",
    "create_program",
]

# What the database of a program with ``purposes`` holds first.
SIGNING_TABLES = (KEY_TABLES, OUTBOX_TABLES)
# What of that a restored one begins again. It has another name, and the receipts are for
# the former one. With them, the Flight Recorder would think that it has lost something.
SIGNING_FORGET = ("DELETE FROM signing_keys", "DELETE FROM receipts")

_LOG = logging.getLogger("kinetic_trust_service.server")
_NUMBER = re.compile(r"[0-9]{1,15}")
_DIGEST = re.compile("sha256:[0-9a-f]{64}")
_LOOK_EVERY = 5
# This package's choice: with less room a program stops, or somebody should look.
_LITTLE_ROOM = 2**30
# This package's choice. By KTP-RECOVERY a zone of its lowest level loses an hour of some
# things and a day of others. After this long, no kind of copy was made in time.
_LONGEST_WITHOUT_COPY = 25 * 60 * 60 * 1000
# A copy from later than this was made while the clock was wrong. It says nothing.
_LONGEST_LEAD = 60 * 1000
_NO_STANDING = "this program's certificate is revoked or has ended"


def _read_note(raw):
    """Return when a copy was made, and what the Flight Recorder keeps about it."""
    found = read_object(raw)
    check_object(found, "note", "at", "number", "digest")
    at, number, digest = found["at"], found["number"], found["digest"]
    check_text(at, WORDS, "at")
    check_number(number, 2**53, "number", lowest=0)
    check_text(digest, _DIGEST, "digest")
    return read_time(at), {"at": at, "newest_record": number, "copy": digest}


class ProgramRefused(Exception):
    """This program is not the one that the zone declares."""


def _check_published(place, *others):
    """Refuse what the names tell already. The disk of ``place`` can be one that does not
    answer, and nobody waits for it at the start. The Oracle looks before it writes."""
    place = Path(os.path.abspath(place))
    for other in others:
        other = Path(os.path.abspath(other))
        if place.is_relative_to(other) or other.is_relative_to(place):
            raise ProgramRefused(f"published: {not_apart(place, other)}")


def after_in(query):
    """Return after which number a list goes on, from the query of a request."""
    query = dict(query)
    after = query.pop("after", "0")
    if query or not _NUMBER.fullmatch(after):
        raise Refusal(400, "BAD_REQUEST", "Only after can be given: a number")
    return int(after)


def create_program(directory, zone_directory, *, kind, name, upgrades, passphrase=None):
    """Make the files of a new program, and a request for its certificate.

    Its database remembers who the operator is, so that nobody can take the zone
    over by exchanging the operator's files.
    """
    check_component(kind, name, kinds=SERVERS)
    zone, _ = describe_authority(read_authority(zone_directory / "authority.pem"))
    _, operator = read_operator_key(zone_directory)
    directory = Path(directory)
    create_directory(directory, passphrase)
    owner = component_id(kind, zone, name)
    Store.create(directory / "state.db", owner=owner, upgrades=upgrades)
    store = Store(directory / "state.db", owner=owner, upgrades=upgrades)
    with closing(store):
        store.raise_floor("operator", 1, operator)


def create_directory(directory, passphrase=None):
    """Make the directory of a program, with everything but its database."""
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        raise FileRefused(f"{directory}: this directory exists already") from None
    create_secret(directory / "secret", passphrase)
    secret = load_secret(directory / "secret", lambda: passphrase)
    write_public(directory / "tls.csr", create_request(directory / "tls.key", secret))


class Program:
    """One running program: its identity, declaration, database and clock.

    Whatever is missing, damaged, older than before or meant for another program
    keeps it from starting. ``checks`` are functions that return a problem or None.
    ``advice`` are functions that return what an operator should look at.
    ``jobs`` are functions that get a turn every few seconds, one after the other.
    ``tasks`` are coroutine functions that run as long as the program does.
    A program that signs names its ``purposes``, the main one first. It also has an
    ``outbox`` for its records, and can do nothing without the Flight Recorder.
    ``newest`` is a query for the number of its newest record, for its ``witness``. Its
    ``upgrades`` make the tables for that, also if none is declared now. ``limits_for``
    has what differs from the usual limits of its server, for some kinds of callers.
    ``ends`` are functions that are called before the database is closed.
    """

    def __init__(
        self,
        directory,
        zone_directory,
        *,
        kind,
        upgrades,
        ask,
        purposes=(),
        newest=NEWEST_RECORD,
        limits_for=None,
    ):
        directory, zone_directory = Path(directory), Path(zone_directory)
        self._directory = directory
        self.ends = []
        key, operator = read_operator_key(zone_directory)
        raw = read_public(zone_directory / "declaration.json")
        self.declaration = load_declaration(raw, key)
        self.declaration.check_software()
        body = self.declaration.body
        if self.declaration.published is not None:
            _check_published(self.declaration.published, directory, zone_directory)
        authority = read_authority(zone_directory / "authority.pem")
        if describe_authority(authority) != (body["zone"], body["authority"]):
            raise ProgramRefused("the declaration names another certificate authority")
        self.identity = Identity(
            zone=body["zone"],
            certificate=directory / "tls.pem",
            key=directory / "tls.key",
            secret=load_secret(directory / "secret", ask),
            authority=authority,
            revoked=zone_directory / "revoked.pem",
        )
        # This also shows that the key and the certificate belong together.
        self.identity.context(server=True)
        self._certificate = self.identity.caller()
        self.ktp_id = self._certificate.ktp_id
        self._address = self._find_address(kind)
        self.store = Store(directory / "state.db", owner=self.ktp_id, upgrades=upgrades)
        try:
            known = self.store.floor("operator")
            if known == (0, ""):
                raise ProgramRefused(
                    f"{directory} is not complete: delete it, and make it again"
                )
            if known != (1, operator):
                raise ProgramRefused("the zone has another operator than before")
            self.declaration.check_floors(self.store.floor)
            self.revocations = Revocations(
                self.identity.revoked,
                self.identity.authority,
                floor=self.store.floor("revocations"),
            )
            self.clock = TrustedClock(
                body["time_servers"],
                floor=self.store.floor("clock")[0],
                ask=ask_time_server,
            )
            with suppress(RevocationsUnavailable):
                if not self._has_standing():
                    raise ProgramRefused(_NO_STANDING)
            self.restored = Restored(
                self.store, now=self.clock.milliseconds, record=self._note
            )
            if kind == "pep":
                self.restored.check_replay_domain(body["replay_domain"])
            # An old copy stays as it is, so nothing is written before this. Only its
            # tables have the newest form by now.
            self.witness = None
            kept = body["records"]["kept"]
            dates = {
                "days": {name: rule["days"] for name, rule in kept.items()},
                "clock": self.clock,
                "calendar": Calendar(
                    self.store,
                    now=self.clock.milliseconds,
                    sure=self.clock.confirmed,
                ),
            }
            if "witness" in self._address:
                self.witness = Witness(
                    *(self.store, self._address["witness"]),
                    newest=newest,
                    home=directory,
                    **dates,
                )
            for name, edition in self.declaration.editions.items():
                self.store.raise_floor(name, *edition)
            self.store.raise_floor("replay_domain", body["replay_domain"])
            self.keys = self.outbox = None
            if purposes:
                self.outbox = Outbox(
                    self.store,
                    recorder=self.component("recorder"),
                    connect=partial(self.client, "recorder"),
                    now=self.clock.milliseconds,
                )
                self.outbox.named = note_change
                self.keys = Keys(
                    self.store,
                    self.identity.secret,
                    zone=body["zone"],
                    owner=self.ktp_id,
                    purposes=purposes,
                    clock=self.clock,
                    record=self.outbox.put,
                )
        except BaseException:
            self.close()
            raise
        self.checks = [
            lambda: None if self.clock.read().healthy else "the clock is not trusted",
            self._check_standing,
            self._check_room,
            self.restored.problem,
        ]
        self.advice = [self._warn_of_little_room, self._warn_without_copies]
        self.jobs = [self._remember, self._look_for_copies, self.store.tidy]
        self.tasks = [self._look]
        if self.keys is not None:
            self.checks += [self.keys.problem, self.outbox.problem]
            self.advice.append(self.keys.warnings)
            self.jobs += [self._announce, self.keys.make_missing]
            self.tasks.append(self.outbox.deliver)
        if self.witness is not None:
            self.checks.append(self.witness.problem)
            self.advice += [self.witness.warnings, self.witness.warn_of_one_disk]
            self.tasks.append(self.witness.keep)
        else:
            self.jobs.append(Unwitnessed(self.store, **dates).forget)
        # Stores a record of what happens here, in a transaction. A program without an
        # outbox sets its own.
        self.record = self.outbox and self._put
        # One whose own chain is broken says here that it has to stay as it is.
        self.can_record = lambda: True
        # A program that others rely on tells them about a revoked key. This returns
        # headers for the answer to the operator.
        self.tell_revocation = None
        # One of two programs that do the same shows here which of them is in charge.
        self.charge = None
        self._purposes = purposes
        self.port = None
        usual = {name: body["limits"][name] for name in ("connections", "requests")}
        self._limits = Limits(**usual)
        self._limits_for = {
            caller: replace(self._limits, **own)
            for caller, own in (limits_for or {}).items()
        }
        self._started = time.monotonic()

    def _find_address(self, kind):
        """Return what the declaration says about this very program."""
        declared = {
            self.component(kind, address): address
            for address in self.declaration.programs(kind)
        }
        if self.ktp_id not in declared:
            names = " or ".join(declared)
            raise ProgramRefused(f"this is {self.ktp_id}, but declared is {names}")
        address = declared.pop(self.ktp_id)
        # The one that does the same as this one, or None.
        self.other = next(iter(declared), None)
        return address

    @property
    def url(self):
        """Return where the others reach this program."""
        return f"https://{self._address['host']}:{self._address['port']}"

    def problems(self, *, besides=None):
        """Say what keeps this program from doing its work, ``besides`` one check."""
        checks = [check for check in self.checks if check != besides]
        return [problem for check in checks if (problem := check()) is not None]

    def _room(self):
        return disk_usage(self._directory).free

    def _check_room(self):
        """Without this, every request would fail while the program looks healthy."""
        if self._room() < LEAST_ROOM:
            return "the disk is full"
        return None

    def _warn_of_little_room(self):
        if (free := self._room()) < _LITTLE_ROOM:
            return [f"the disk has only {free // 2**20} MiB left"]
        return []

    def _put(self, db, content):
        record = new_record(
            "system_event", at=self.clock.milliseconds(), content=content
        )
        self.outbox.put(db, record)

    def _note(self, db, content):
        self.record(db, content)

    def _look_for_copies(self):
        """The command that copies this program leaves a note about each copy."""
        path = self._directory / "copied.json"
        if not path.exists() or not self.clock.read().healthy or not self.can_record():
            return
        try:
            made_at, content = _read_note(read_private(path))
        except (DeclarationRefused, FileRefused, ValueError):
            _LOG.warning("%s cannot be read", path)
            return
        latest = self.clock.milliseconds() + _LONGEST_LEAD
        if not self.store.floor("copy")[0] < made_at <= latest:
            return
        with self.store.write() as db:
            Store.raise_in(db, "copy", made_at, content["copy"])
            self.record(db, {"event": "copy_made", **content})

    def _warn_without_copies(self):
        """Only somebody who makes copies hears that one is missing."""
        at, _ = self.store.floor("copy")
        if at and self.clock.milliseconds() - at > _LONGEST_WITHOUT_COPY:
            return [f"the last copy is of {write_time(at)}"]
        return []

    def _has_standing(self):
        now = self._latest_time()
        revoked = self.revocations.contains(self._certificate.serial, now)
        return not revoked and now < self._certificate.expires_at

    def _check_standing(self):
        try:
            return None if self._has_standing() else _NO_STANDING
        except RevocationsUnavailable as error:
            return str(error)

    async def run(self, routes, stop):
        """Serve until ``stop`` is set, or until the program cannot go on."""
        headers = {"X-KTP-Declaration": self.declaration.tag}
        if self._certificate.kind == "oracle":
            headers["X-KTP-Oracle-ID"] = self.ktp_id
        server = Server(
            [
                Route("GET", "/v1/health", self._health),
                *self._restore_routes(),
                Route(
                    "GET",
                    "/v1/status",
                    self._status,
                    callers=frozenset({"operator", "auditor"}),
                ),
                *(self._key_routes() if self.keys is not None else ()),
                *routes,
            ],
            identity=self.identity,
            revocations=self.revocations,
            limits=self._limits,
            limits_for=self._limits_for,
            headers=headers,
            now=self._latest_time,
            check=self._check_declaration,
        )
        await server.start(self._address["listen"], self._address["port"])
        stopping = asyncio.create_task(stop.wait())
        if self.witness is not None and not await self._begin(server, stopping):
            return
        self.port = server.port
        _LOG.info("%s listens on port %d", self.ktp_id, self.port)
        running = [asyncio.create_task(task()) for task in self.tasks]
        try:
            await asyncio.wait(
                {stopping, *running}, return_when=asyncio.FIRST_COMPLETED
            )
        finally:
            stopping.cancel()
            await server.stop()
            self.port = None
            ended = [task for task in running if task.done()]
            for task in running:
                task.cancel()
            await asyncio.wait(running)
        for task in ended:
            task.result()
        self._remember()
        if self.witness is not None:
            await self.witness.end()

    async def _begin(self, server, stopping):
        """Take the witness, and return whether that came before the end. A copy that
        cannot serve does not stop the program that does, so the server comes first."""
        taking = asyncio.create_task(self.witness.begin())
        try:
            await asyncio.wait({stopping, taking}, return_when=asyncio.FIRST_COMPLETED)
            if taking.done():
                taking.result()
                return True
        except BaseException:
            stopping.cancel()
            await server.stop()
            raise
        taking.cancel()
        await server.stop()
        return False

    def client(self, kind, *, address=None, **more):
        """Return a client for another program that the zone declares. With two of a
        ``kind``, ``address`` is what it says about the one that is meant."""
        address = address or self.declaration.program(kind)
        return Client(
            self.identity,
            (address["host"], address["port"]),
            self.component(kind, address),
            revocations=self.revocations,
            now=self._latest_time,
            declaration=self.declaration.tag,
            **more,
        )

    def component(self, kind, address=None):
        """Return the identifier of a declared program of this kind."""
        name = (address or self.declaration.program(kind))["name"]
        return component_id(kind, self.declaration.zone, name)

    def start_event(self):
        """Return what the Flight Recorder keeps about the start of a program."""
        return {
            "event": "program_started",
            "version": SOFTWARE["service"],
            "declaration": self._declared(),
            "witness": self.witness and self.witness.start,
            # A standby has only what the other one knows.
            "restored": self.restored.event() if self._is_in_charge() else None,
            **({"in_charge": self.charge()["in_charge"]} if self.charge else {}),
        }

    def _is_in_charge(self):
        return self.charge is None or self.charge()["in_charge"]

    def _declared(self):
        return {
            "version": self.declaration.version,
            "digest": self.declaration.digest,
        }

    def _announce(self):
        if self.clock.read().healthy:
            self.outbox.announce(self.start_event())
            if self.witness is not None:
                self.witness.announced()

    def _check_declaration(self, caller, headers):
        """Programs that follow different declarations must not work together."""
        if (
            caller.kind in SERVERS
            and headers.get("x-ktp-declaration") != self.declaration.tag
        ):
            raise Refusal(
                409, "DECLARATION_MISMATCH", "The programs use different declarations"
            )

    def _latest_time(self):
        """A clock that was set back must not make a certificate valid again."""
        return max(self.clock.read().time, self.clock.latest)

    async def _look(self):
        """Ask the time servers when it is time, and do the jobs."""
        while True:
            # Nobody would ever find what the program does from now on.
            await asyncio.to_thread(self.store.check)
            if self.clock.due:
                await self.clock.check()
            self.clock.read()
            for job in self.jobs:
                try:
                    await asyncio.to_thread(job)
                except NotShared:
                    # Its turn comes again.
                    _LOG.warning("a change has to wait, because nothing can be stored")
            await asyncio.sleep(_LOOK_EVERY)

    def _remember(self):
        self.store.raise_floor("clock", self.clock.latest)
        self.store.raise_floor("revocations", *self.revocations.floor)

    def close(self):
        while self.ends:
            self.ends.pop()()
        self.store.close()

    def _names(self):
        names = {"component_id": self.ktp_id, "zone_id": self.declaration.zone}
        if self._certificate.kind == "oracle":
            names["oracle_id"] = self.ktp_id
        return names

    async def _health(self, request):
        healthy = not self.problems()
        return json_response(
            {
                **self._names(),
                "status": "healthy" if healthy else "unhealthy",
                "timestamp": moment(self.clock.read().time),
            },
            200 if healthy else 503,
        )

    def _state(self):
        """Return what is wrong, and what could be better."""
        return self.problems(), [text for advice in self.advice for text in advice()]

    async def _status(self, request):
        # Some advice needs a calculation for every agent.
        problems, warnings = await asyncio.to_thread(self._state)
        return json_response(
            {
                **self._names(),
                "version": SOFTWARE["service"],
                "uptime_seconds": int(time.monotonic() - self._started),
                "declaration": self._declared(),
                "time_servers": {
                    "declared": len(self.declaration.body["time_servers"]),
                    "checked": self.clock.checked,
                },
                "revoked_certificates_list": self.revocations.floor[0],
                "witness": self.witness and self.witness.shown(),
                "last_copy": self._last_copy(),
                "charge": self.charge and self.charge(),
                "problems": problems,
                "warnings": warnings,
                **self._key_info(),
            }
        )

    def _last_copy(self):
        at, digest = self.store.floor("copy")
        return {"at": write_time(at), "copy": digest} if at else None

    def _restore_routes(self):
        operator = frozenset({"operator"})
        return (
            Route(
                "GET",
                "/v1/restored",
                self._show_restored,
                callers=operator | {"auditor"},
            ),
            Route(
                "POST",
                "/v1/restored/confirm",
                self._confirm_restored,
                callers=operator,
            ),
        )

    def _check_charge(self):
        if not self._is_in_charge():
            raise Refusal(503, "NOT_IN_CHARGE", "This program is not in charge")

    async def _show_restored(self, request):
        self._check_charge()
        return json_response({"restored": self.restored.shown(after_in(request.query))})

    async def _confirm_restored(self, request):
        """The clock has to be right, because this has a time, and a record."""
        self._check_charge()
        if not self.clock.read().healthy:
            raise Refusal(503, "UNAVAILABLE", "The clock is not trusted now")
        if not self.can_record():
            raise Refusal(503, "UNAVAILABLE", "This cannot be recorded now")
        body = request.json()
        with checked():
            check_object(body, "the confirmation", "reason")
            check_text(body["reason"], WORDS, "reason")
        by = request.caller.ktp_id
        await asyncio.to_thread(self.restored.confirm, body["reason"], by=by)
        return json_response({"restored": self.restored.shown()})

    def _key_routes(self):
        operator = frozenset({"operator"})
        return (
            Route("GET", "/v1/keys", self._list_keys),
            Route("GET", "/v1/revocations", self._list_revoked_keys),
            Route("POST", "/v1/keys/rotate", self._rotate_key, callers=operator),
            Route("POST", "/v1/keys/revoke", self._revoke_key, callers=operator),
        )

    def _key_info(self):
        """Describe the main key in the form of KTP-TRANSPORT."""
        key = self.keys and self.keys.current(self._purposes[0])
        if not key:
            return {}
        return {
            "key_info": {
                "current_key_id": key.kid,
                "key_expires_at": moment(key.not_after),
                "threshold": "1-of-1",
            }
        }

    async def _list_keys(self, request):
        return json_response(self.keys.public_list())

    async def _list_revoked_keys(self, request):
        try:
            return json_response(self.keys.revocation_list())
        except KeyRefused:
            raise Refusal(503, "UNAVAILABLE", "No key can sign the list now") from None

    async def _rotate_key(self, request):
        purpose = request.members(purpose=str)["purpose"]
        key = await self._change_key(
            self.keys.rotate, purpose, by=request.caller.ktp_id
        )
        return json_response({"key_id": key.kid})

    async def _revoke_key(self, request):
        body = request.members(key_id=str, reason=str)
        await self._change_key(
            self.keys.revoke, body["key_id"], body["reason"], by=request.caller.ktp_id
        )
        told = await self.tell_revocation() if self.tell_revocation else {}
        return json_response({}, headers=told)

    @staticmethod
    async def _change_key(change, *arguments, by):
        try:
            return await asyncio.to_thread(change, *arguments, by=by)
        except KeyRefused as error:
            # Only operators come here, and they need to know why.
            raise Refusal(409, "KEY_NOT_CHANGED", str(error)) from None
