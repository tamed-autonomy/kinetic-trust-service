"""Product-owned SQLite Flight Recorder for the reference deployment."""

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from kinetic_trust_library.v3.canonical_json import canonical_json

from kinetic_trust_service.server.common.account import known

# How many seconds to wait for a locked database. A dispatch holds both of its
# databases while it checks the action again, so others can wait for a while.
WAIT = 30

REPORT_TABLE = """
    CREATE TABLE IF NOT EXISTS report (
        replay_domain TEXT NOT NULL,
        request_id TEXT NOT NULL,
        PRIMARY KEY (replay_domain, request_id)
    )
"""
_RECORD_TABLE = """
    CREATE TABLE IF NOT EXISTS flight_record (
        sequence INTEGER PRIMARY KEY,
        previous_digest TEXT,
        record_digest TEXT NOT NULL,
        record_bytes BLOB NOT NULL
    )
"""
_ISSUANCE_TABLE = _RECORD_TABLE.replace("flight_record", "issuance_record")
# Finds the record of an issued proof without reading the whole journal.
_ISSUED_PROOFS = """
    CREATE TABLE IF NOT EXISTS issued_proofs (
        issuer TEXT NOT NULL,
        proof_id TEXT NOT NULL,
        sequence INTEGER NOT NULL,
        PRIMARY KEY (issuer, proof_id)
    )
"""
_SCHEMA = "SELECT type, name, tbl_name, sql FROM main.sqlite_master ORDER BY name"


def ledger_file(database):
    """Return the path of a replay database, which must be a file.

    SQLite would start any other database empty on each connection.
    """
    if str(database) in ("", ".", ":memory:"):
        raise ValueError("the replay database must be a file")
    return Path(database).resolve()


def _append(connection, table, fields):
    """Add one record to a chain and return its sequence and digest."""
    previous = connection.execute(
        f"SELECT sequence, record_digest FROM {table} ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    sequence, previous_digest = (
        (1, None) if previous is None else (previous[0] + 1, previous[1])
    )
    raw = canonical_json(
        {"sequence": sequence, "previous_digest": previous_digest, **fields}
    )
    digest = _digest(raw)
    connection.execute(
        f"INSERT INTO {table} VALUES (?, ?, ?, ?)",
        (sequence, previous_digest, digest, raw),
    )
    return sequence, digest


def _read_chain(connection, table, name):
    """Return every record and the newest digest, or raise if the chain is broken."""
    records, previous = [], None
    for sequence, previous_digest, digest, raw in connection.execute(
        f"SELECT sequence, previous_digest, record_digest, record_bytes FROM {table} ORDER BY sequence"
    ):
        record = json.loads(raw)
        if (
            sequence != len(records) + 1
            or previous_digest != previous
            or record["sequence"] != sequence
            or record["previous_digest"] != previous
            or digest != _digest(raw)
            or canonical_json(record) != raw
        ):
            raise RuntimeError(f"{name} integrity check failed")
        records.append(record)
        previous = digest
    return records, previous


def _digest(raw):
    return None if raw is None else "sha256:" + hashlib.sha256(raw).hexdigest()


def _proof_digest(proof):
    """A substitute can hold text that is no compact proof and has no digest."""
    if type(proof) is not str or not proof or not proof.isascii():
        return None
    return _digest(proof.encode("ascii"))


def _facts(account, *, denied):
    """Repeat what is known about the action. An unknown value stays null."""
    return {
        "agent": account.agent,
        "action": account.action,
        "resource": account.resource,
        "action_risk": account.action_risk,
        "e_trust": account.e_trust,
        "live_e_trust": account.live_e_trust,
        # KTP-ENFORCE, Tier Transitions: entering and leaving it is logged.
        "hibernating": account.hibernating,
        "soul_constraints": account.soul_constraints,
        # KTP deployment profile, Boundary: a denial records the declared route.
        "review_routes": account.review_routes if denied else [],
    }


class ProofIdReused(ValueError):
    """The issuer already issued another proof with this ID."""


def find_issuance(connection, issuer, proof_id):
    """Return the record of the proof that was issued with this ID, or None.

    This checks that one record only, however long the journal is, because it runs
    while the shared ledger is locked. ``IssuanceJournal.recover`` checks them all.
    """
    found = connection.execute(
        """SELECT record_digest, record_bytes
           FROM issued_proofs JOIN issuance_record USING (sequence)
           WHERE issuer=? AND proof_id=?""",
        (issuer, proof_id),
    ).fetchone()
    if found is None:
        return None
    digest, raw = found
    record = json.loads(raw)
    if digest != _digest(raw) or _issued_proof(record) != (issuer, proof_id):
        raise RuntimeError("Issuance journal integrity check failed")
    return record


def _issued_proof(record):
    """Name the proof that a record shows as issued, or None if it was refused."""
    if record["outcome"] != "issued":
        return None
    return record["issuer"], record["proof_id"]


class IssuanceJournal:
    """Record every proof that was issued or refused, in the replay database.

    The chain shows edits and gaps. It cannot show that the newest records were
    removed, so the replay database needs the same separate custody as an anchor.

    An issuance or a reservation reads one record, so it stays fast in a long
    journal. Only ``recover`` checks the whole chain. Run it regularly.
    """

    def __init__(self, database):
        self.database = ledger_file(database)

    def record(
        self,
        account,
        *,
        operation,
        reading,
        outcome,
        reason,
        issuer,
        proof_id,
        compact_proof,
        reservation_digest,
        expires_at,
    ):
        """Commit one record. Release a proof only after this returns.

        ``reservation_digest`` is the digest of an issued proof as the request
        binding computes it. The replay ledger reserves the proof under it.

        KTP request binding, section 4: one issuer's proof ID names one proof. A
        second proof with an ID that was issued raises, and is not recorded.
        """
        with (
            closing(sqlite3.connect(self.database, timeout=WAIT)) as connection,
            connection,
        ):
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(_ISSUANCE_TABLE)
            connection.execute(_ISSUED_PROOFS)
            issued = outcome == "issued"
            if issued and find_issuance(connection, issuer, proof_id) is not None:
                raise ProofIdReused("this proof ID already names another proof")
            sequence, _ = _append(
                connection,
                "issuance_record",
                {
                    "request_id": operation["request_id"],
                    "replay_domain": known(operation.get("replay_domain")),
                    "recorded_at": reading.time,
                    "clock_healthy": reading.healthy,
                    "outcome": outcome,
                    "reason": reason,
                    "issuer": issuer,
                    "proof_id": proof_id,
                    "expires_at": expires_at,
                    "proof_digest": _proof_digest(compact_proof),
                    "reservation_digest": reservation_digest,
                    **_facts(account, denied=not issued),
                },
            )
            if issued:
                connection.execute(
                    "INSERT INTO issued_proofs VALUES (?, ?, ?)",
                    (issuer, proof_id, sequence),
                )

    def recover(self):
        """Return every record, or raise if the journal was altered."""
        uri = self.database.as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True, timeout=WAIT)) as connection:
            # Both tables are created with the first record.
            tables = connection.execute(
                """SELECT name FROM sqlite_master
                   WHERE name IN ('issuance_record', 'issued_proofs')"""
            ).fetchall()
            if not tables:
                return []
            if len(tables) == 1:
                raise RuntimeError(
                    "Issuance journal integrity check failed on a missing table"
                )
            try:
                return self._recover(connection)
            except (ValueError, KeyError, TypeError) as error:
                raise RuntimeError(
                    "Issuance journal integrity check failed on an unreadable record"
                ) from error

    @staticmethod
    def _recover(connection):
        connection.execute("BEGIN")
        records, _ = _read_chain(connection, "issuance_record", "Issuance journal")
        expected = [
            (*proof, record["sequence"])
            for record in records
            if (proof := _issued_proof(record)) is not None
        ]
        indexed = connection.execute("SELECT * FROM issued_proofs ORDER BY sequence")
        if list(indexed) != expected:
            raise RuntimeError("Issuance journal integrity check failed on its index")
        return records


class _Connection(sqlite3.Connection):
    """A connection that remembers which target the caller asked for."""

    target: str


class FlightRecorder:
    """Record decisions and local effects in the target's transaction.

    The digest chain shows edits and gaps. It cannot show a shortened or rebuilt
    history, because whoever can write the target can recompute the chain. So
    each target's newest sequence and digest also go to ``anchor``, a database
    that the target's writers must not control. SQLite commits both files
    together while neither uses WAL mode, so WAL is refused.

    Every dispatch checks the whole history first. That suits this example. A
    long-lived recorder needs verified checkpoints instead.
    """

    def __init__(self, anchor):
        self.anchor = ledger_file(anchor)

    def connect(self, database, *, create=True):
        """Open the target with its anchor attached to the same transactions."""
        named = Path(database)
        database = named.resolve()
        if database == self.anchor:
            raise ValueError("Flight Recorder needs an anchor outside its target")
        mode = "?mode=rwc" if create else "?mode=rw"
        connection = sqlite3.connect(
            database.as_uri() + mode, uri=True, factory=_Connection, timeout=WAIT
        )
        # Key the anchor by the caller's path. The target's writers control its
        # contents and could replace the file itself with a link.
        connection.target = str(named.parent.resolve() / named.name)
        try:
            connection.execute(
                "ATTACH DATABASE ? AS anchor", (self.anchor.as_uri() + mode,)
            )
            for name in ("main", "anchor"):
                ((journal,),) = connection.execute(f"PRAGMA {name}.journal_mode")
                if journal == "wal":
                    raise RuntimeError(
                        "Flight Recorder cannot commit both files together in WAL mode"
                    )
        except (sqlite3.Error, RuntimeError):
            connection.close()
            raise
        return connection

    def install(self, connection):
        connection.execute("""
            CREATE TABLE IF NOT EXISTS anchor.flight_head (
                target TEXT PRIMARY KEY,
                sequence INTEGER NOT NULL,
                record_digest TEXT NOT NULL
            )
        """)
        connection.execute(_RECORD_TABLE)

    def record(self, connection, result, *, operation, reading, outcome):
        """Append one decision. Call ``recover`` first, in the same transaction."""
        association = result.association
        carrier = association.carrier_binding
        head = _append(
            connection,
            "flight_record",
            {
                "request_id": operation["request_id"],
                "replay_domain": operation["replay_domain"],
                "recorded_at": reading.time,
                "clock_healthy": reading.healthy,
                "reason": result.reason,
                "proof_reason": association.proof_reason,
                "supervision": result.supervision,
                "expires_at": result.expires_at,
                "outcome": outcome,
                "checks_not_installed": (
                    None
                    if result.checks_not_installed is None
                    else list(result.checks_not_installed)
                ),
                "settings_missing": (
                    None
                    if result.settings_missing is None
                    else list(result.settings_missing)
                ),
                "request_digest": _digest(association.canonical_request_bytes),
                "proof_digest": _proof_digest(association.compact_proof),
                "geometry": self._text(result.canonical_geometry_bytes),
                "constraints": self._text(result.tightened_constraints_bytes),
                "live_reading": self._text(result.live_reading_bytes),
                "carrier": None if carrier is None else carrier.compact_carrier,
                **_facts(result.account, denied=outcome != "appended"),
            },
        )
        connection.execute(
            """INSERT INTO anchor.flight_head VALUES (?, ?, ?)
               ON CONFLICT (target) DO UPDATE SET
               sequence=excluded.sequence, record_digest=excluded.record_digest""",
            (connection.target, *head),
        )

    def recover(self, connection):
        """Rebuild the local effect view and require it to match persisted rows."""
        try:
            return self._recover(connection)
        except (ValueError, KeyError, TypeError) as error:
            raise RuntimeError("Flight Recorder holds an unreadable record") from error

    def _recover(self, connection):
        self._check_schema(connection)
        records, newest = _read_chain(connection, "flight_record", "Flight Recorder")
        committed = set()
        for record in records:
            if record["outcome"] == "appended":
                key = (record["replay_domain"], record["request_id"])
                if key in committed:
                    raise RuntimeError("Flight Recorder contains duplicate effects")
                committed.add(key)
        self._check_anchor(connection, (len(records), newest) if records else None)
        actual = list(
            connection.execute("SELECT replay_domain, request_id FROM report")
        )
        if len(actual) != len(committed) or set(actual) != committed:
            raise RuntimeError("Flight Recorder does not match the target")
        return records

    @staticmethod
    def _check_schema(connection):
        """Refuse views, triggers or other tables that could disguise a change."""
        with closing(sqlite3.connect(":memory:")) as expected:
            expected.execute(REPORT_TABLE)
            expected.execute(_RECORD_TABLE)
            if list(connection.execute(_SCHEMA)) != list(expected.execute(_SCHEMA)):
                raise RuntimeError("Flight Recorder target has an unexpected schema")

    def _check_anchor(self, connection, head):
        anchored = connection.execute(
            "SELECT sequence, record_digest FROM anchor.flight_head WHERE target=?",
            (connection.target,),
        ).fetchone()
        if anchored != head:
            raise RuntimeError("Flight Recorder history does not match its anchor")

    @staticmethod
    def _text(raw):
        return None if raw is None else raw.decode("utf-8")
