"""Whatever is in the protected data without a decision that permitted it.

Every way to the data leads through this program. If the data shows something else,
somebody has gone around it. KTP-CORE 7.6 wants that recorded as a failure, and nothing
more is permitted here until somebody has said what it was. Who can write to the data
can write to the list of the decisions as well. Then only the audit chain shows it.
"""

import asyncio
import logging
from contextlib import contextmanager

from kinetic_trust_library.v3.canonical_json import canonical_json

from ..common.client import CallFailed
from ..common.documents import read_object
from ..common.entries import checked, conflict, unknown
from ..common.forms import WORDS, check_text
from ..common.records import new_name, new_record, write_time
from ..common.refusal import Refusal
from ..common.rules import ALGORITHM
from ..common.sources import digest_of
from .observing import classify, scope_of
from .target import reports_after

__all__ = ["BYPASS_TABLES", "Bypasses"]

_LOG = logging.getLogger("kinetic_trust_service.server")

BYPASS_TABLES = (
    # ``record_id`` is the name of the record that says that it was found. ``report`` is
    # the number of the report and ``found`` its digest, or empty if there is none.
    # ``refused`` says that the Oracle does not take it. ``over`` says that it is closed
    # and the data does not show it any more. If it comes again, it is something new.
    """CREATE TABLE bypasses (
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        record_id TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL,
        decision_id TEXT NOT NULL,
        report INTEGER,
        found TEXT NOT NULL,
        found_at INTEGER NOT NULL,
        body TEXT NOT NULL,
        refused INTEGER NOT NULL DEFAULT 0,
        closed_at INTEGER,
        over INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE UNIQUE INDEX shown_bypasses ON bypasses (decision_id, found)
       WHERE NOT over""",
    "CREATE INDEX open_bypasses ON bypasses (number) WHERE closed_at IS NULL",
)

UNDECIDED, REFUSED, CHANGED, DELETED = "undecided", "refused", "changed", "deleted"

_TABLES = "reports", "decisions", "bypasses"
_ALTERED = "somebody has changed the form of the tables with the protected data"
_PAGE = "/v1/bypasses"
_FIRST, _LAST = -(2**63), 2**63 - 1
_DAY = 86_400_000
# This package's choice: how much one turn looks at, and how many can be open.
_AT_ONCE = 500
_BYTES_AT_ONCE = 2**20
_MOST_OPEN = 100
_PAUSE = 5
_LONGEST_TEXT = 200
_COLUMNS = (
    *("number", "decision_id", "agent_id", "decided_at", "permitted"),
    *("supervision", "request_digest", "report_digest", "record_hash"),
)


class _Altered(Refusal):
    """Nobody knows what a row in these tables can be, so nothing in them counts."""

    def __init__(self):
        super().__init__(503, "UNAVAILABLE", f"Nothing is known here now: {_ALTERED}")


def _cut(text):
    """Return what a record can hold of a text that somebody else wrote."""
    if text is None:
        return None
    raw = text.encode("utf-8", "surrogateescape")
    return raw.decode("utf-8", "replace")[:_LONGEST_TEXT]


def _is_there(db, name):
    """Say whether a report names this decision, also if it is not as a text."""
    query = "SELECT 1 FROM reports WHERE decision_id IN (?1, CAST(?1 AS BLOB)) LIMIT 1"
    return db.execute(query, (name,)).fetchone() is not None


def _waits(db, name):
    """Say whether the Flight Recorder does not have this record yet."""
    query = "SELECT 1 FROM outbox WHERE instr(CAST(raw AS BLOB), CAST(? AS BLOB))"
    return db.execute(query, (name,)).fetchone() is not None


def _is_still_so(db, name, number, digest):
    """Say whether the data still shows what was found, and how much was read."""
    if number is None:
        return not _is_there(db, name), 0
    report = next(reports_after(db, number, 1), None)
    if report is None:
        return False, 0
    return report.digest == digest, report.size


def _shown(report):
    """Return what a record says about a report. What it says itself can be private."""
    names = "agent_id", "request_id", "operation", "resource", "written_at"
    return {
        # It can be larger than any number that JSON takes.
        "row": str(report.number),
        **{name: _cut(report.values[name]) for name in names},
        "digest": report.digest,
    }


class Bypasses:
    """``boundary`` is the identifier of this program. ``put`` stores a record.
    ``kept_days`` is for how long the Flight Recorder keeps a decision."""

    def __init__(self, rules, store, *, boundary, put, clock, kept_days):
        self._rules = rules
        self._store = store
        self._boundary = boundary
        self._put = put
        self._clock = clock
        self.kept_days = kept_days
        # From where on the next turn looks.
        self._report = self._decision = self._closed = _FIRST
        self._has_said = False

    @contextmanager
    def _tables(self, lend):
        """Lend the tables with ``lend``, or raise if they are not as this program
        made them. One transaction sees them in one form, whatever others do."""
        with lend() as db:
            if self._store.is_altered(db, *_TABLES):
                raise _Altered
            yield db

    def altered(self):
        """Say that the tables are not those of this program, or return None."""
        try:
            with self._tables(self._store.read):
                return None
        except _Altered:
            return _ALTERED

    def is_open(self, db):
        """Say whether nothing may be permitted, also to whoever waits already."""
        return self._store.is_altered(db, *_TABLES) or self._open(db) > 0

    def problem(self):
        """Say that something waits for its explanation, or return None."""
        with self._store.read() as db:
            count = 0 if self._store.is_altered(db, *_TABLES) else self._open(db)
        if not count:
            return None
        return (
            "the protected data shows something that no decision permitted. "
            f"Open cases, as ktp-admin bypass list shows them: {count}"
        )

    @staticmethod
    def _open(db):
        query = "SELECT count(*) FROM bypasses WHERE closed_at IS NULL"
        return db.execute(query).fetchone()[0]

    def look(self):
        """Look at some reports and some decisions, and record what does not agree."""
        try:
            self._look_at_closed()
            self._look_for_new()
        except _Altered:
            self._say_altered()
        else:
            self._has_said = False

    def _look_for_new(self):
        with self._tables(self._store.read) as db:
            room = _MOST_OPEN - self._open(db)
            if room <= 0:
                return
            found = [*self._look_at_reports(db), *self._look_at_decisions(db)]
            query = """SELECT 1 FROM bypasses
                       WHERE decision_id = ? AND found = ? AND NOT over"""
            new = [
                (kind, name, report, decision)
                for kind, name, report, decision in found
                if not db.execute(query, (name, _digest_of(report))).fetchone()
            ]
        if new:
            with self._tables(self._store.write) as db:
                # The others are still there in the next round.
                for each in new[:room]:
                    self._add(db, *each)

    def _say_altered(self):
        """Record it, until the tables are right again only once."""
        if self._has_said:
            return
        self._has_said = True
        _LOG.error("%s", _ALTERED)
        content = {
            "event": "protected_tables_altered",
            "boundary_id": self._boundary,
            "conformance_failure": True,
        }
        now = self._clock.milliseconds()
        with self._store.write() as db:
            self._put(db, new_record("system_event", at=now, content=content))

    def _look_at_closed(self):
        """Look which closed cases the data does not show any more."""
        over, size, seen = [], 0, []
        with self._tables(self._store.read) as db:
            rows = db.execute(
                """SELECT number, decision_id, report, found FROM bypasses
                   WHERE closed_at IS NOT NULL AND NOT over AND number >= ?
                   ORDER BY number LIMIT ?""",
                (self._closed, _AT_ONCE),
            )
            for number, *what in rows:
                is_so, length = _is_still_so(db, *what)
                size += length
                seen.append(number)
                if not is_so:
                    over.append((number,))
                if size > _BYTES_AT_ONCE:
                    break
        self._closed = _after(seen, is_all=size <= _BYTES_AT_ONCE)
        if over:
            with self._tables(self._store.write) as db:
                db.executemany("UPDATE bypasses SET over = 1 WHERE number = ?", over)

    @staticmethod
    def _decided(db, name):
        found = db.execute(
            f"SELECT {', '.join(_COLUMNS)} FROM decisions WHERE decision_id = ?",
            (name,),
        ).fetchone()
        return found and dict(zip(_COLUMNS, found, strict=True))

    def _look_at_reports(self, db):
        found, size, seen = [], 0, []
        for report in reports_after(db, self._report, _AT_ONCE):
            size += report.size
            seen.append(report.number)
            name = _cut(report.values["decision_id"]) or ""
            decision = self._decided(db, name)
            if decision and not (decision["permitted"] or decision["record_hash"]):
                if not _waits(db, name):
                    # Nobody noted its place in the chain, and it never comes again.
                    decision = None
            if (kind := self._kind(report, decision)) is not None:
                found.append((kind, name, report, decision))
            if size > _BYTES_AT_ONCE:
                break
        self._report = _after(seen, is_all=size <= _BYTES_AT_ONCE)
        return found

    @staticmethod
    def _kind(report, decision):
        if decision is None:
            return UNDECIDED
        if not decision["permitted"]:
            # Library needs the place of the refusal in the chain. It comes soon.
            return REFUSED if decision["record_hash"] else None
        return None if decision["report_digest"] == report.digest else CHANGED

    def _look_at_decisions(self, db):
        """Look for permitted ones whose report is not there any more."""
        rows = db.execute(
            # There can be many more refusals, and those have no report.
            f"""SELECT {", ".join(_COLUMNS)} FROM decisions INDEXED BY permissions
                WHERE permitted AND number >= ? ORDER BY number LIMIT ?""",
            (self._decision, _AT_ONCE),
        )
        found, seen = [], []
        for row in rows:
            decision = dict(zip(_COLUMNS, row, strict=True))
            seen.append(decision["number"])
            if not _is_there(db, decision["decision_id"]):
                found.append((DELETED, decision["decision_id"], None, decision))
        self._decision = _after(seen)
        return found

    def _add(self, db, kind, name, report, decision):
        now, digest = self._clock.milliseconds(), _digest_of(report)
        shown = None if report is None else _shown(report)
        # Only a refusal says who has done it. Everything else can be anybody's work.
        refused = decision if kind == REFUSED else None
        agent = refused and refused["agent_id"]
        about = (
            (refused and refused["request_digest"])
            or digest
            or digest_of(name.encode(), ALGORITHM)
        )
        result = classify(
            scope_of(self._rules, agent or self._boundary, about),
            refused,
            boundary=self._boundary,
            now=now,
        )
        body = {
            "agent_id": decision and decision["agent_id"],
            "decided_at": decision and write_time(decision["decided_at"]),
            "report": shown,
        }
        record_id = new_name("system_event")
        added = db.execute(
            """INSERT INTO bypasses (record_id, kind, decision_id, report, found,
                                     found_at, body) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                *(record_id, kind, name, None if report is None else report.number),
                *(digest, now, canonical_json(body).decode()),
            ),
        )
        content = {
            "event": "bypass_found",
            "number": added.lastrowid,
            "kind": kind,
            "decision_id": name,
            "decision_hash": decision and decision["record_hash"],
            "boundary_id": self._boundary,
            "evidence_state": result.evidence_state,
            "reason": result.reason,
            "bypass": result.bypass,
            "conformance_failure": result.conformance_failure_record_required,
            "breach_record_required": result.breach_record_required,
            "report": shown,
        }
        self._put(
            db,
            new_record(
                "system_event", name=record_id, at=now, agent_id=agent, content=content
            ),
        )
        _LOG.error("the protected data shows what no decision permitted: %s", kind)

    def _listed(self, db, which="", *values):
        rows = db.execute(
            f"""SELECT number, record_id, kind, decision_id, found_at, body, refused
                FROM bypasses WHERE closed_at IS NULL {which} ORDER BY number""",
            values,
        )
        return [
            {
                "number": number,
                "record_id": record_id,
                "kind": kind,
                "decision_id": name,
                "found_at": write_time(found_at),
                **read_object(body.encode()),
                "waits_for": _waits_for(kind, refused),
            }
            for number, record_id, kind, name, found_at, body, refused in rows
        ]

    def listed(self):
        """Return what is open, as the operator sees it."""
        with self._tables(self._store.read) as db:
            return self._listed(db)

    def close(self, number, reason, *, by, breach=None):
        """Say what one was. ``breach`` is the name of the one that the Oracle has for
        it, if there is one.

        KTP-CORE 7.6 wants a breach for what was done after a refusal. So nobody can
        close such a case before the Oracle has answered.
        """
        with checked():
            check_text(reason, WORDS, "reason")
        now = self._clock.milliseconds()
        with self._tables(self._store.write) as db:
            found = None
            if type(number) is int and number <= _LAST:
                found = db.execute(
                    """SELECT kind, refused, decision_id, report, found FROM bypasses
                       WHERE number = ? AND closed_at IS NULL""",
                    (number,),
                ).fetchone()
            if found is None:
                raise unknown("open case")
            kind, refused, *what = found
            if breach is None and _waits_for(kind, refused) == "oracle":
                raise conflict("The Oracle enters a breach, and that closes the case")
            db.execute(
                "UPDATE bypasses SET closed_at = ?, over = ? WHERE number = ?",
                (now, not _is_still_so(db, *what)[0], number),
            )
            content = {
                "event": "bypass_closed",
                "number": number,
                "by": by,
                "breach_id": breach,
            }
            self._put(
                db, new_record("system_event", at=now, reason=reason, content=content)
            )

    async def tell(self, ask):
        """Tell the Oracle again and again. ``ask`` sends it one question."""
        while True:
            await self.tell_once(ask)
            await asyncio.sleep(_PAUSE)

    async def tell_once(self, ask):
        """KTP-CORE 7.6: what was done after a refusal is a breach of the agent."""
        try:
            await self._tell(ask)
        except _Altered:
            # If they are right again, the Oracle hears of everything that is open.
            return

    async def _tell(self, ask):
        for case in await asyncio.to_thread(self._untold):
            names = "decision_id", "agent_id", "decided_at"
            body = {"bypass_id": case["record_id"]}
            body.update((name, case[name]) for name in names)
            try:
                # To ask twice after a lost connection changes nothing.
                reply = await ask("POST", _PAGE, body, again=True)
                breach = self._breach_in(reply)
            except CallFailed as error:
                _LOG.warning("the Oracle has not entered a breach: %s", error)
                return
            await asyncio.to_thread(self._heard, case["number"], breach)

    @staticmethod
    def _breach_in(reply):
        """Return the name of the breach, or None if the Oracle never enters one."""
        if reply.status == 400:
            # It cannot read what stands in the decision.
            return None
        if reply.status == 404 and reply.code() == "TRUST_AGENT_UNKNOWN":
            return None
        if reply.status == 201:
            match reply.json():
                case {"breach_id": str() as name}:
                    return name
        raise CallFailed(f"it answers {reply.status}")

    def _untold(self):
        with self._tables(self._store.read) as db:
            return self._listed(db, "AND kind = ? AND NOT refused", REFUSED)

    def _heard(self, number, breach):
        if breach is not None:
            reason = "The Oracle has entered a breach"
            self.close(number, reason, by=self._boundary, breach=breach)
            return
        with self._tables(self._store.write) as db:
            db.execute("UPDATE bypasses SET refused = 1 WHERE number = ?", (number,))

    def forget(self):
        """Forget each refusal whose record the Flight Recorder has deleted.

        A report that names it later is still found, as one that nobody decided about.
        """
        reading = self._clock.read()
        if not reading.healthy:
            return
        until = self._clock.milliseconds() - self.kept_days * _DAY
        which = "FROM decisions WHERE NOT permitted AND decided_at <= ?"
        try:
            with self._tables(self._store.read) as db:
                if db.execute(f"SELECT 1 {which} LIMIT 1", (until,)).fetchone() is None:
                    return
            with self._tables(self._store.write) as db:
                db.execute(f"DELETE {which}", (until,))
        except _Altered:
            return


def _digest_of(report):
    return "" if report is None else report.digest


def _waits_for(kind, refused):
    """Say who has to do something before a case can be closed."""
    return "oracle" if kind == REFUSED and not refused else "operator"


def _after(seen, *, is_all=True):
    """Return where the next turn begins. After the last one, this is the beginning."""
    if (is_all and len(seen) < _AT_ONCE) or seen[-1] == _LAST:
        return _FIRST
    return seen[-1] + 1
