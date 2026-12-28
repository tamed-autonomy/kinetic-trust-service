"""Local SQLite adapters. Share one replay ledger across all targets and domains."""

import json
import logging
import sqlite3
from contextlib import closing, nullcontext

from .clock import ClockReading
from .decision import VALID
from .flight_recorder import REPORT_TABLE, WAIT, find_issuance, ledger_file

__all__ = ["ReplayLedger", "ReportTarget"]

_LOG = logging.getLogger("kinetic_trust_service.v3")
_RESERVATIONS = """
    CREATE TABLE IF NOT EXISTS reservations (
        domain TEXT NOT NULL,
        request_id TEXT NOT NULL,
        request_digest TEXT NOT NULL,
        proof_digest TEXT NOT NULL,
        issuer TEXT NOT NULL,
        jti TEXT NOT NULL,
        PRIMARY KEY (domain, request_id)
    )
"""
_PROOF_INDEX = """
    CREATE INDEX IF NOT EXISTS reserved_proofs
    ON reservations (issuer, jti, proof_digest)
"""
_CONFLICT = """
    SELECT 1 FROM reservations
    GROUP BY issuer, jti HAVING COUNT(DISTINCT proof_digest) > 1
"""
# Two ranges, because != would read every reservation that shares the proof.
_OTHER_PROOF = """
    SELECT EXISTS (SELECT 1 FROM reservations
                   WHERE issuer={issuer} AND jti={jti} AND proof_digest<{proof})
        OR EXISTS (SELECT 1 FROM reservations
                   WHERE issuer={issuer} AND jti={jti} AND proof_digest>{proof})
"""
_OTHER_PROOF_QUERY = _OTHER_PROOF.format(issuer="?1", jti="?2", proof="?3")
# An earlier release looks for another proof in one domain only. Once the file is
# upgraded, this holds its insertions to the same rule.
_GUARD = f"""
    CREATE TRIGGER one_proof_per_id BEFORE INSERT ON reservations
    WHEN ({_OTHER_PROOF.format(issuer="NEW.issuer", jti="NEW.jti", proof="NEW.proof_digest")})
    BEGIN SELECT RAISE(ABORT, 'one proof ID names two proofs'); END
"""


class _UnusableLedger(Exception):
    """The file cannot show which requests were used, or which proof was valid."""


class ReplayLedger:
    """Reserve each request once, and hold each proof ID to one complete proof.

    KTP request binding, sections 4 and 6: several requests may share a valid
    proof. One issuer's proof ID must name the same proof in every replay domain.

    ``holds_issuances`` says that the same file journals each proof before it is
    released. The file must then exist and hold the journal of the proof that is
    used. If not, the file was lost or replaced, and its reservations with it.
    """

    def __init__(self, database, *, holds_issuances=False):
        self.database = database
        self.holds_issuances = holds_issuances

    def _connect(self):
        mode = "rw" if self.holds_issuances else "rwc"
        uri = f"{ledger_file(self.database).as_uri()}?mode={mode}"
        return sqlite3.connect(uri, uri=True, timeout=WAIT)

    def reserve(
        self,
        *,
        replay_domain,
        request_id,
        request_digest,
        proof_digest,
        issuer,
        proof_jti,
    ):
        try:
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                self._install(db)
                if self.holds_issuances:
                    record = find_issuance(db, issuer, proof_jti)
                    if record is None or record["reservation_digest"] != proof_digest:
                        raise _UnusableLedger("the proof was not issued with this file")
                previous = db.execute(
                    "SELECT request_digest, proof_digest FROM reservations WHERE domain=? AND request_id=?",
                    (replay_domain, request_id),
                ).fetchone()
                if previous is not None:
                    return (
                        "RB_REPLAY"
                        if previous == (request_digest, proof_digest)
                        else "RB_COLLISION"
                    )
                if db.execute(
                    _OTHER_PROOF_QUERY, (issuer, proof_jti, proof_digest)
                ).fetchone()[0]:
                    return "RB_JTI_COLLISION"
                db.execute(
                    "INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        replay_domain,
                        request_id,
                        request_digest,
                        proof_digest,
                        issuer,
                        proof_jti,
                    ),
                )
            return "RB_BOUND"
        except _UnusableLedger as error:
            _LOG.error("replay ledger is unusable: %s", error)
            return "RB_REPLAY_STATE"
        except (sqlite3.Error, RuntimeError, ValueError, KeyError, TypeError) as error:
            _LOG.error("replay ledger is unusable: %s", type(error).__name__)
            return "RB_REPLAY_STATE"

    @staticmethod
    def _install(db):
        """Create the table, or upgrade it, inside the caller's transaction."""
        names = {name for (name,) in db.execute("SELECT name FROM sqlite_master")}
        guarded = "one_proof_per_id" in names
        if "reservations" in names and not guarded and db.execute(_CONFLICT).fetchone():
            raise _UnusableLedger("one proof ID names two proofs")
        indexes = db.execute("PRAGMA index_list(reservations)").fetchall()
        # Earlier releases allowed one request for each proof ID in a domain.
        earlier = any(origin == "u" for _, _, _, origin, _ in indexes)
        if earlier:
            db.execute("ALTER TABLE reservations RENAME TO earlier_reservations")
        db.execute(_RESERVATIONS)
        if earlier:
            db.execute("INSERT INTO reservations SELECT * FROM earlier_reservations")
            db.execute("DROP TABLE earlier_reservations")
        db.execute(_PROOF_INDEX)
        if not guarded:
            db.execute(_GUARD)


def _is_current(result, now):
    """Allow time to pass between the check and the write, up to the expiry."""
    return result.expires_at is not None and (
        result.checked_at <= now < result.expires_at
    )


# The example's target enforces one ceiling, and nobody here can supervise.
_CONSTRAINTS = {
    "profile": "urn:ktp:profile:geometry-v1-draft",
    "ceilings": [{"magnitude": "max_calls", "max": 8}],
}


def unmet_condition(result):
    """Name what a valid result requires that this deployment cannot provide."""
    if result.supervision != "stable":
        return "SUPERVISION_UNAVAILABLE"
    raw = result.tightened_constraints_bytes
    if raw is None or json.loads(raw) != _CONSTRAINTS:
        return "CONSTRAINTS_UNSUPPORTED"
    return None


class ReportTarget:
    """Local report target with durable, atomic duplicate admission."""

    def __init__(
        self,
        database,
        allowed_request,
        recorder=None,
        *,
        keys_held=nullcontext(),
        revoked=lambda: False,
        joining=nullcontext,
    ):
        self.database = database
        self.allowed_request = allowed_request
        self.recorder = recorder
        self.keys_held = keys_held
        self.revoked = revoked
        self.joining = joining
        with closing(self._connect()) as connection, connection:
            connection.execute(REPORT_TABLE)
            if self.recorder is not None:
                self.recorder.install(connection)

    def _connect(self):
        if self.recorder is None:
            return sqlite3.connect(self.database, timeout=WAIT)
        return self.recorder.connect(self.database)

    @property
    def entries(self):
        with closing(sqlite3.connect(self.database)) as connection:
            return [
                row[0] for row in connection.execute("SELECT request_id FROM report")
            ]

    def _refusal(self, result, reading):
        """Return why a valid result does not permit the write now, or None."""
        if not reading.healthy:
            return "CLOCK_UNTRUSTED"
        if not _is_current(result, reading.time):
            return "NATIVE_EVALUATION_EXPIRED"
        if result.association.canonical_request_bytes != self.allowed_request:
            return "RB_CONTEXT"
        return unmet_condition(result)

    @staticmethod
    def _read(clock, records):
        """Distrust a clock that is behind the history: it was set back."""
        reading = clock.read()
        known = (r["recorded_at"] for r in records if r.get("clock_healthy"))
        if reading.time < max(known, default=0):
            return ClockReading(reading.time, False)
        return reading

    def _check(self, result, clock, records):
        """Return ``result``, refused if it permits no write now, and the reading."""
        reading = self._read(clock, records)
        reason = self._refusal(result, reading) if result.reason == VALID else None
        return (result if reason is None else result.refuse(reason)), reading

    def dispatch(self, result, *, clock, check_again):
        """Write once, if ``result`` still holds when the write can happen.

        ``check_again`` evaluates the same action anew. Its keys, sources and
        vetoes may have changed while this waited for the lock. Both databases stay
        locked until the write is done, so it can use them only through this
        connection, which ``joining`` lends to it for that time. ``joining`` ends
        normally only after the commit.

        ``keys_held`` is entered after that evaluation until the commit, so no key
        is revoked during the write. It is not held while this waits for a lock or
        evaluates, because a revocation must not wait for either. If this proof or its
        key was ``revoked`` during the evaluation, the action is evaluated once more,
        only to name the reason.

        Return whether it wrote, and the decision it recorded.
        """
        with closing(self._connect()) as connection, connection:
            # Wait for other readers here too. They would delay the commit.
            connection.execute("BEGIN EXCLUSIVE")
            with self.joining(connection):
                return self._dispatch(connection, result, clock, check_again)

    def _dispatch(self, connection, result, clock, check_again):
        records = [] if self.recorder is None else self.recorder.recover(connection)
        result, reading = self._check(result, clock, records)
        if result.reason != VALID:
            return self._write(connection, result, reading), result
        result = check_again()
        if result.reason == VALID and self.revoked():
            result = check_again()
        with self.keys_held:
            if result.reason == VALID and self.revoked():
                result = result.refuse("RB_PROOF")
            # Nothing slow may follow the last reading. The check takes time,
            # as the wait did, and all of it counts against the expiry.
            result, reading = self._check(result, clock, records)
            return self._write(connection, result, reading), result

    def _write(self, connection, result, reading):
        """Commit the effect of a valid result, and the record of any result."""
        request = json.loads(self.allowed_request)
        outcome = "denied"
        if result.reason == VALID:
            inserted = connection.execute(
                """INSERT INTO report (replay_domain, request_id) VALUES (?, ?)
                   ON CONFLICT (replay_domain, request_id) DO NOTHING""",
                (request["replay_domain"], request["request_id"]),
            )
            outcome = "appended" if inserted.rowcount == 1 else "duplicate"
        if self.recorder is not None:
            self.recorder.record(
                connection,
                result,
                operation=request,
                reading=reading,
                outcome=outcome,
            )
        connection.commit()
        return outcome == "appended"
