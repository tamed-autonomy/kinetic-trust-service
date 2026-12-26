"""Local SQLite adapters. Share one replay ledger across all targets in a domain."""

import json
import sqlite3
from contextlib import closing

__all__ = ["ReplayLedger", "ReportTarget"]


class ReplayLedger:
    def __init__(self, database):
        self.database = database
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS reservations (
                domain TEXT NOT NULL, request_id TEXT NOT NULL,
                request_digest TEXT NOT NULL, proof_digest TEXT NOT NULL,
                issuer TEXT NOT NULL, jti TEXT NOT NULL,
                PRIMARY KEY(domain, request_id), UNIQUE(domain, issuer, jti))""")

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
            with closing(sqlite3.connect(self.database)) as db, db:
                db.execute("BEGIN IMMEDIATE")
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
                    "SELECT 1 FROM reservations WHERE domain=? AND issuer=? AND jti=?",
                    (replay_domain, issuer, proof_jti),
                ).fetchone():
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
        except sqlite3.Error:
            return "RB_REPLAY_STATE"


class ReportTarget:
    """Local report target with durable, atomic duplicate admission."""

    def __init__(self, database, allowed_request, recorder=None):
        self.database = database
        self.allowed_request = allowed_request
        self.recorder = recorder
        with closing(self._connect()) as connection, connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS report (
                    replay_domain TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    PRIMARY KEY (replay_domain, request_id)
                )
            """)

            if self.recorder is not None:
                self.recorder.install(connection)

    def _connect(self):
        if self.recorder is None:
            return sqlite3.connect(self.database)
        return self.recorder.connect(self.database)

    @property
    def entries(self):
        with closing(sqlite3.connect(self.database)) as connection:
            return [
                row[0] for row in connection.execute("SELECT request_id FROM report")
            ]

    def _permits(self, result, now):
        if (
            result.reason != "NATIVE_PREREQUISITES_VALID"
            or result.supervision != "stable"
            or result.checked_at != now
            or result.expires_at is None
            or now >= result.expires_at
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

    def dispatch(self, result, *, now):
        allowed = self._permits(result, now)
        if not allowed and self.recorder is None:
            return False
        request = json.loads(self.allowed_request)
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            if self.recorder is not None:
                self.recorder.recover(connection)
            outcome = "denied"
            if allowed:
                inserted = connection.execute(
                    """INSERT INTO report (replay_domain, request_id) VALUES (?, ?)
                       ON CONFLICT (replay_domain, request_id) DO NOTHING""",
                    (request["replay_domain"], request["request_id"]),
                )
                outcome = "appended" if inserted.rowcount == 1 else "duplicate"
            if self.recorder is not None:
                self.recorder.record(
                    connection, result, operation=request, now=now, outcome=outcome
                )
            return outcome == "appended"
