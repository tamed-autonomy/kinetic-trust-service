"""Product-owned SQLite Flight Recorder for the reference deployment."""

import hashlib
import json

import rfc8785


class FlightRecorder:
    """Record decisions and local effects in the target's transaction."""

    def install(self, connection):
        connection.execute("""
            CREATE TABLE IF NOT EXISTS flight_record (
                sequence INTEGER PRIMARY KEY,
                previous_digest TEXT,
                record_digest TEXT NOT NULL,
                record_bytes BLOB NOT NULL
            )
        """)

    def record(self, connection, result, *, operation, now, outcome):
        previous = connection.execute(
            "SELECT sequence, record_digest FROM flight_record ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        sequence, previous_digest = (
            (1, None) if previous is None else (previous[0] + 1, previous[1])
        )
        association = result.association
        carrier = association.carrier_binding
        raw = rfc8785.dumps(
            {
                "sequence": sequence,
                "previous_digest": previous_digest,
                "request_id": operation["request_id"],
                "replay_domain": operation["replay_domain"],
                "recorded_at": now,
                "reason": result.reason,
                "supervision": result.supervision,
                "expires_at": result.expires_at,
                "outcome": outcome,
                "request_digest": self._digest(association.canonical_request_bytes),
                "proof_digest": self._digest(
                    association.compact_proof.encode("ascii")
                    if association.compact_proof
                    else None
                ),
                "geometry": self._text(result.canonical_geometry_bytes),
                "constraints": self._text(result.tightened_constraints_bytes),
                "carrier": None if carrier is None else carrier.compact_carrier,
            }
        )
        connection.execute(
            "INSERT INTO flight_record VALUES (?, ?, ?, ?)",
            (sequence, previous_digest, self._digest(raw), raw),
        )

    def recover(self, connection):
        """Rebuild the local effect view and require it to match persisted rows."""
        previous = None
        records, committed = [], set()
        for sequence, previous_digest, digest, raw in connection.execute(
            "SELECT sequence, previous_digest, record_digest, record_bytes FROM flight_record ORDER BY sequence"
        ):
            record = json.loads(raw)
            if (
                sequence != len(records) + 1
                or previous_digest != previous
                or record["sequence"] != sequence
                or record["previous_digest"] != previous
                or digest != self._digest(raw)
                or rfc8785.dumps(record) != raw
            ):
                raise RuntimeError("Flight Recorder integrity check failed")
            if record["outcome"] == "appended":
                key = (record["replay_domain"], record["request_id"])
                if key in committed:
                    raise RuntimeError("Flight Recorder contains duplicate effects")
                committed.add(key)
            records.append(record)
            previous = digest
        actual = set(connection.execute("SELECT replay_domain, request_id FROM report"))
        if actual != committed:
            raise RuntimeError("Flight Recorder does not match the target")
        return records

    @staticmethod
    def _text(raw):
        return None if raw is None else raw.decode("utf-8")

    @staticmethod
    def _digest(raw):
        return None if raw is None else "sha256:" + hashlib.sha256(raw).hexdigest()
