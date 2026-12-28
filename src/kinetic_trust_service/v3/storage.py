"""Local SQLite adapters. Share one replay ledger across all targets and domains."""

import json
import logging
import sqlite3
from contextlib import closing

from .clock import ClockReading
from .flight_recorder import REPORT_TABLE, WAIT
from .refusal import VALID, refuse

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


class _ConflictingProofs(Exception):
    """The file cannot show which of two proofs with one ID was valid."""


class _NoFile(Exception):
    """SQLite would start this database empty on every connection."""


class ReplayLedger:
    """Reserve each request once, and hold each proof ID to one complete proof.

    KTP request binding, sections 4 and 6: several requests may share a valid
    proof. One issuer's proof ID must name the same proof in every replay domain.
    """

    def __init__(self, database):
        self.database = database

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
            with closing(sqlite3.connect(self.database, timeout=WAIT)) as db, db:
                if not db.execute("PRAGMA database_list").fetchone()[2]:
                    raise _NoFile
                db.execute("BEGIN IMMEDIATE")
                self._install(db)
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
        except (sqlite3.Error, _ConflictingProofs, _NoFile) as error:
            _LOG.error("replay ledger is unusable: %s", type(error).__name__)
            return "RB_REPLAY_STATE"

    @staticmethod
    def _install(db):
        """Create the table, or upgrade it, inside the caller's transaction."""
        names = {name for (name,) in db.execute("SELECT name FROM sqlite_master")}
        guarded = "one_proof_per_id" in names
        if "reservations" in names and not guarded and db.execute(_CONFLICT).fetchone():
            raise _ConflictingProofs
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


class ReportTarget:
    """Local report target with durable, atomic duplicate admission."""

    def __init__(self, database, allowed_request, recorder=None):
        self.database = database
        self.allowed_request = allowed_request
        self.recorder = recorder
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

    def _permits(self, result, now):
        if (
            result.reason != VALID
            or result.supervision != "stable"
            or not _is_current(result, now)
            or result.association.canonical_request_bytes != self.allowed_request
        ):
            return False

        # This target implements only the example's max_calls ceiling.
        expected_constraints = {
            "profile": "urn:ktp:profile:geometry-v1-draft",
            "ceilings": [{"magnitude": "max_calls", "max": 8}],
        }
        raw = result.tightened_constraints_bytes
        return raw is not None and json.loads(raw) == expected_constraints

    @staticmethod
    def _read(clock, records):
        """Distrust a clock that is behind the history: it was set back."""
        reading = clock.read()
        known = (r["recorded_at"] for r in records if r.get("clock_healthy"))
        if reading.time < max(known, default=0):
            return ClockReading(reading.time, False)
        return reading

    def _check_time(self, result, clock, records):
        """Return ``result``, refused if its time is over, and the reading."""
        reading = self._read(clock, records)
        if result.reason == VALID:
            if not reading.healthy:
                result = refuse(result, "CLOCK_UNTRUSTED")
            elif not _is_current(result, reading.time):
                result = refuse(result, "NATIVE_EVALUATION_EXPIRED")
        return result, reading

    def dispatch(self, result, *, clock, check_again):
        """Write once, if ``result`` still holds when the write can happen.

        ``check_again`` evaluates the same action anew. Its keys, sources and
        vetoes may have changed while this waited for the lock. It must not use
        either database, because both stay locked until the write is done.

        Return whether it wrote, and the decision it recorded.
        """
        request = json.loads(self.allowed_request)
        with closing(self._connect()) as connection, connection:
            # Wait for other readers here too. They would delay the commit.
            connection.execute("BEGIN EXCLUSIVE")
            records = [] if self.recorder is None else self.recorder.recover(connection)
            result, reading = self._check_time(result, clock, records)
            if result.reason == VALID:
                # Nothing slow may follow the last reading. The check takes time,
                # as the wait did, and all of it counts against the expiry.
                result, reading = self._check_time(check_again(), clock, records)
            outcome = "denied"
            if self._permits(result, reading.time):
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
            return outcome == "appended", result
