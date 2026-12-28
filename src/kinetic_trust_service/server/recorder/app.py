"""The Flight Recorder as a program: its pages, and who may use them."""

import asyncio
import re
import sys

from ..common.program import Program
from ..common.records import LARGEST_RECORD, RECORD_TYPES, read_time
from ..common.start import start
from ..common.web import Refusal, Route, json_response
from .chain import CHAIN_TABLES, Chain, RecordRefused, Search

__all__ = ["Recorder", "main"]

UPGRADES = (CHAIN_TABLES,)

_RECEIPT = re.compile(r"([1-9][0-9]{0,14}) (sha256:[0-9a-f]{64})")
_LIMIT = re.compile(r"[1-9][0-9]?|100")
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
    return value


def _number(value):
    if not _LIMIT.fullmatch(value):
        raise ValueError("limit is a number from 1 to 100")
    return int(value)


_FILTERS = {
    "start": read_time,
    "end": read_time,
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
            directory, zone_directory, kind="recorder", upgrades=UPGRADES, ask=ask
        )
        try:
            self.chain = Chain(
                self.program.store,
                owner=self.program.ktp_id,
                now=self.program.clock.milliseconds,
            )
        except BaseException:
            self.program.close()
            raise
        self.program.checks.append(self.chain.problem)
        self.program.jobs += [self._announce, self.chain.look]
        self._announced = False
        readers = frozenset({"auditor", "operator"})
        self.routes = (
            Route(
                "POST",
                "/v1/flight-recorder/records",
                self._store,
                callers=frozenset({"oracle", "pep"}),
                body=LARGEST_RECORD,
            ),
            Route("GET", "/v1/flight-recorder/records", self._find, callers=readers),
            Route("POST", "/v1/flight-recorder/verify", self._verify, callers=readers),
        )

    def _announce(self):
        """Record the start of the recorder itself, once all is well."""
        if not self._announced and not self.program.problems():
            self.chain.note(self.program.start_event())
            self._announced = True

    def _check(self):
        """Store nothing, and show nothing, while something is wrong.

        The recorder's own start comes first. So the chain shows which records belong
        to which start.
        """
        if self.program.problems() or not self._announced:
            raise Refusal(503, "UNAVAILABLE", "The Flight Recorder cannot work now")

    @staticmethod
    async def _work(function, *arguments, **more):
        """Do the work beside the other requests."""
        try:
            return await asyncio.to_thread(function, *arguments, **more)
        except RecordRefused as error:
            raise Refusal(_STATUS[error.code], error.code, str(error)) from None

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
        self._check()
        search = _search(request.query)
        page = await self._work(self.chain.search, search, by=request.caller.ktp_id)
        return json_response(
            {
                "query": search.shown(),
                "total_records": page.total,
                "returned_records": len(page.records),
                "cursor": page.cursor,
                "records": page.records,
            }
        )

    async def _verify(self, request):
        """This also works while the chain is broken: then it is needed most."""
        body = request.members(start_record_id=str, end_record_id=str)
        report = await self._work(
            self.chain.verify, body["start_record_id"], body["end_record_id"]
        )
        right = report.problem is None
        return json_response(
            {
                "verified": right,
                "records_checked": report.checked,
                "chain_unbroken": right,
                "signatures_valid": None,
                "anchors_verified": 0,
                "problem": report.problem,
            }
        )


def main(arguments=None):
    return start("ktp-recorder", "recorder", Recorder, UPGRADES, arguments)


if __name__ == "__main__":
    sys.exit(main())
