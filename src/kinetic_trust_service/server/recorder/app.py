"""The Flight Recorder as a program: its pages, and who may use them."""

import asyncio
import re
import sys

from ..common.program import Program
from ..common.records import LARGEST_RECORD, RECORD_TYPES, read_time, write_time
from ..common.restored import RESTORED_TABLES
from ..common.start import start
from ..common.web import Refusal, Route, json_response
from ..common.witness import WITNESS_TABLES, note_change
from .chain import CHAIN_TABLES, Chain, RecordRefused, Search
from .retention import HOLD_TABLES, HoldRefused, Retention
from .signatures import SIGNATURE_TABLES

__all__ = ["UPGRADES", "Recorder", "main"]

UPGRADES = (
    CHAIN_TABLES,
    HOLD_TABLES,
    WITNESS_TABLES,
    RESTORED_TABLES,
    SIGNATURE_TABLES,
)

_NEWEST = "SELECT max(position) FROM chain"

_RECEIPT = re.compile(r"([1-9][0-9]{0,14}) (sha256:[0-9a-f]{64})")
_LIMIT = re.compile(r"[1-9][0-9]?|100")
_POSITION = re.compile(r"[0-9]{1,15}")
_LONGEST_FILTER = 1000
_STATUS = {
    "BAD_REQUEST": 400,
    "NOT_FOUND": 404,
    "RECORD_CONFLICT": 409,
    "SENDER_IS_BEHIND": 409,
    "RECORDER_IS_BEHIND": 409,
}


def _receipt(headers):
    """Return the position and the hash of the sender's newest receipt, or None."""
    text = headers.get("x-ktp-last-receipt")
    if text is None:
        return None
    if not (found := _RECEIPT.fullmatch(text)):
        raise Refusal(400, "BAD_REQUEST", "X-KTP-Last-Receipt cannot be read")
    return int(found[1]), found[2]


def _one_of(name, value, values):
    if value not in values:
        raise ValueError(f"{name} is one of: {', '.join(values)}")
    return value


def _text(value):
    if not value:
        raise ValueError("a filter without a value finds nothing")
    if len(value) > _LONGEST_FILTER:
        # Every search is recorded, so a long one would fill the disk.
        raise ValueError(f"a filter has at most {_LONGEST_FILTER} characters")
    return value


def _number(value):
    if not _LIMIT.fullmatch(value):
        raise ValueError("limit is a number from 1 to 100")
    return int(value)


def _position(value):
    if not _POSITION.fullmatch(value):
        raise ValueError("after is the number of a record")
    return int(value)


_FILTERS = {
    "after": _position,
    "start": read_time,
    "end": read_time,
    "record_id": _text,
    "agent_id": _text,
    "reason": _text,
    "cursor": _text,
    "limit": _number,
    "record_type": lambda value: _one_of("record_type", value, RECORD_TYPES),
    "result": lambda value: _one_of("result", value, ("allowed", "denied")),
}


def _search(query):
    """Read the filters. One with an unknown name must not be passed over."""
    try:
        if unknown := sorted(set(query) - set(_FILTERS)):
            raise ValueError(f"there is no filter {unknown[0]}")
        return Search(**{name: _FILTERS[name](query[name]) for name in query})
    except ValueError as error:
        raise Refusal(400, "BAD_REQUEST", str(error)) from None


class Recorder:
    """The program and its ``routes``."""

    def __init__(self, directory, zone_directory, *, ask):
        self.program = Program(
            *(directory, zone_directory),
            kind="recorder",
            upgrades=UPGRADES,
            ask=ask,
            newest=_NEWEST,
        )
        declaration = self.program.declaration
        kept = declaration.body["records"]["kept"]
        try:
            self.chain = Chain(
                self.program.store,
                owner=self.program.ktp_id,
                now=self.program.clock.milliseconds,
                authority=self.program.identity.authority,
                formers=self.program.restored.formers,
                gap=self.program.restored.newest or 0,
                describe_gap=(
                    self._describe_gap if self.program.restored.formers else None
                ),
            )
            self.program.record = self.chain.add
            self.program.can_record = self._can_record
            self.chain.named = note_change
            self.retention = Retention(
                self.program.store,
                self.chain,
                days={name: rule["days"] for name, rule in kept.items()},
                declaration=declaration.tag,
                now=self.program.clock.milliseconds,
                sure=lambda: self.program.clock.confirmed(),
            )
        except BaseException:
            self.program.close()
            raise
        self.program.checks.append(self.chain.problem)
        self.program.advice.append(self.retention.warnings)
        self.program.jobs += [self._announce, self.chain.look, self._keep]
        self._announced = False
        self._busy = set()
        readers = frozenset({"auditor", "operator"})
        operator = frozenset({"operator"})
        self.routes = (
            Route(
                "POST",
                "/v1/flight-recorder/records",
                self._store,
                callers=frozenset({"oracle", "pep"}),
                body=LARGEST_RECORD,
            ),
            Route("GET", "/v1/flight-recorder/records", self._find, callers=readers),
            Route("GET", "/v1/flight-recorder/chain", self._lines, callers=readers),
            Route("POST", "/v1/flight-recorder/verify", self._verify, callers=readers),
            Route("GET", "/v1/flight-recorder/holds", self._holds, callers=readers),
            Route("POST", "/v1/flight-recorder/holds", self._place, callers=operator),
            Route("POST", "/v1/flight-recorder/holds/end", self._end, callers=operator),
            Route("POST", "/v1/flight-recorder/date", self._confirm, callers=operator),
        )

    def _keep(self):
        """Delete what is due. A chain that is broken stays as it is, as evidence."""
        if self._announced and not self.program.problems():
            self.retention.look()

    def _announce(self):
        """Record the start of the recorder itself, once all is well.

        A restored one works again only when an operator says so, but this has a record,
        too.
        """
        if not self._announced and not self._problems():
            self.chain.note(self.program.start_event())
            self._announced = True
            if self.program.witness is not None:
                self.program.witness.announced()

    def _can_record(self):
        """The record of the start comes first, and a broken chain stays as it is."""
        return self._announced and self.chain.problem() is None

    def _describe_gap(self):
        """Return what KTP-RECOVERY wants to know. Its form has a record type of its own,
        but KTP-AUDIT does not know that."""
        found = self.program.restored.gap()
        return {
            "event": "chain_gap",
            "gap_start": found["copied_at"],
            "gap_end": write_time(self.program.clock.milliseconds()),
            "estimated_records_lost": found["records_lost"],
            "cause": "flight_recorder_failure",
            "recovery_action": "restored_from_backup",
            "from": found["from"],
        }

    def _problems(self):
        """Say what is wrong, apart from what an operator still has to confirm."""
        return self.program.problems(besides=self.program.restored.problem)

    def _check(self, *, restored=True):
        """Store nothing, and show nothing, while something is wrong.

        The recorder's own start comes first. So the chain shows which records belong
        to which start. Without ``restored``, an operator can work before confirming
        that everything is entered again.
        """
        problems = self.program.problems() if restored else self._problems()
        if problems or not self._announced:
            raise Refusal(503, "UNAVAILABLE", "The Flight Recorder cannot work now")

    @staticmethod
    async def _work(function, *arguments, **more):
        """Do the work beside the other requests."""
        try:
            return await asyncio.to_thread(function, *arguments, **more)
        except RecordRefused as error:
            raise Refusal(_STATUS[error.code], error.code, str(error)) from None
        except HoldRefused as error:
            raise Refusal(400, "BAD_REQUEST", str(error)) from None

    async def _answer(self, request, function, *arguments, **more):
        """Do the work for a reader or an operator, one thing after the other.

        Each check takes the whole processor for a while. Many at once from one caller
        would keep the records of the programs waiting, and that stops the zone.
        """
        caller = request.caller.ktp_id
        if caller in self._busy:
            raise Refusal(
                429,
                "RATE_LIMITED",
                "Wait for the answer to your last request",
                headers={"Retry-After": "1"},
            )
        self._busy.add(caller)
        try:
            return await self._work(function, *arguments, **more)
        finally:
            self._busy.remove(caller)

    async def _store(self, request):
        self._check()
        record = request.json()
        after = _receipt(request.headers)
        receipt = await self._work(
            self.chain.append, record, sender=request.caller.ktp_id, after=after
        )
        return json_response(
            {
                "record_id": receipt.record_id,
                "record_hash": receipt.record_hash,
                "chain_position": receipt.position,
                # The sender's receipt is the anchor, and it does not have it yet.
                "anchor_pending": True,
            },
            202,
        )

    async def _find(self, request):
        self._check(restored=False)
        search = _search(request.query)
        page = await self._answer(
            request, self.chain.search, search, by=request.caller.ktp_id
        )
        return json_response(
            {
                "query": search.shown(),
                "total_records": page.total,
                "returned_records": len(page.records),
                "deleted_records": page.deleted,
                "cursor": page.cursor,
                "records": page.records,
            }
        )

    async def _lines(self, request):
        self._check(restored=False)
        query = dict(request.query)
        cursor = query.pop("cursor", "0")
        if query or not _POSITION.fullmatch(cursor):
            raise Refusal(400, "BAD_REQUEST", "Only cursor can be given: a number")
        return json_response(
            await self._answer(
                request, self.chain.lines, int(cursor), by=request.caller.ktp_id
            )
        )

    async def _verify(self, request):
        """This also works while the chain is broken: then it is needed most."""
        body = request.members(start_record_id=str, end_record_id=str)
        part = body["start_record_id"], body["end_record_id"]
        report = await self._answer(request, self.chain.verify, *part, signatures=True)
        right, signed = report.problem is None, report.signatures
        valid = signed.problem is None
        return json_response(
            {
                # What is gone cannot be checked, so it does not count.
                "verified": right
                and valid
                and not (report.deleted or signed.unchecked),
                "records_checked": report.checked,
                "contents_deleted": report.deleted,
                "chain_unbroken": right,
                # Without any, or without a key for each, nobody can say this.
                "signatures_valid": (
                    None
                    if valid and (signed.unchecked or not signed.checked)
                    else valid
                ),
                "signatures_checked": signed.checked,
                "signatures_unchecked": signed.unchecked,
                "first_unchecked": signed.first_unchecked,
                "decisions_unsigned": signed.unsigned,
                "anchors_verified": 0,
                "problem": report.problem or signed.problem,
            }
        )

    async def _holds(self, request):
        return json_response(
            {"holds": await self._answer(request, self.retention.holds)}
        )

    async def _place(self, request):
        self._check(restored=False)
        by = request.caller.ktp_id
        return json_response(
            await self._answer(request, self.retention.place, request.json(), by=by)
        )

    async def _end(self, request):
        self._check(restored=False)
        body = request.members(hold_id=str, reason=str)
        name, by = body["hold_id"], request.caller.ktp_id
        await self._answer(request, self.retention.end, name, body["reason"], by=by)
        return json_response({"hold_id": name, "status": "ended"})

    async def _confirm(self, request):
        self._check()
        body = request.members(date=str)
        by = request.caller.ktp_id
        await self._answer(request, self.retention.confirm, body["date"], by=by)
        return json_response(body)


def main(arguments=None):
    return start("ktp-recorder", "recorder", Recorder, UPGRADES, arguments)


if __name__ == "__main__":
    sys.exit(main())
