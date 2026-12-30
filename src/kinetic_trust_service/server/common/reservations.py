"""Which requests were used, and which proof each proof ID names.

KTP request binding, sections 4 and 6: a request ID counts once in its replay domain.
Several requests may share a valid proof. One issuer's proof ID must name the same
proof in every replay domain.

The enforcement point uses this in its own database, and the simulation in ``v3`` in
its ledger.
"""

__all__ = [
    "CONFLICT",
    "GUARD",
    "PROOF_INDEX",
    "RESERVATIONS",
    "RESERVATION_TABLES",
    "is_used",
    "reserve",
]

RESERVATIONS = """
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
PROOF_INDEX = """
    CREATE INDEX IF NOT EXISTS reserved_proofs
    ON reservations (issuer, jti, proof_digest)
"""
# Finds a proof ID that names two proofs already.
CONFLICT = """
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
GUARD = f"""
    CREATE TRIGGER one_proof_per_id BEFORE INSERT ON reservations
    WHEN ({_OTHER_PROOF.format(issuer="NEW.issuer", jti="NEW.jti", proof="NEW.proof_digest")})
    BEGIN SELECT RAISE(ABORT, 'one proof ID names two proofs'); END
"""

RESERVATION_TABLES = (RESERVATIONS, PROOF_INDEX, GUARD)


def is_used(db, *, replay_domain, request_id):
    """Say whether a request ID has counted already."""
    query = "SELECT 1 FROM reservations WHERE domain = ? AND request_id = ?"
    return db.execute(query, (replay_domain, request_id)).fetchone() is not None


def reserve(
    db, *, replay_domain, request_id, request_digest, proof_digest, issuer, proof_jti
):
    """Use up a request in the caller's transaction, and return Library's reason."""
    previous = db.execute(
        "SELECT request_digest, proof_digest FROM reservations WHERE domain=? AND request_id=?",
        (replay_domain, request_id),
    ).fetchone()
    if previous is not None:
        same = previous == (request_digest, proof_digest)
        return "RB_REPLAY" if same else "RB_COLLISION"
    others = db.execute(_OTHER_PROOF_QUERY, (issuer, proof_jti, proof_digest))
    if others.fetchone()[0]:
        return "RB_JTI_COLLISION"
    db.execute(
        "INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?)",
        (replay_domain, request_id, request_digest, proof_digest, issuer, proof_jti),
    )
    return "RB_BOUND"
