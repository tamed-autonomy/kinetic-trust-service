"""The way back from a copy.

This makes a new program from the copy of a former one. What ``restored`` says about the
new program begins here.
"""

import json
import os
import shutil
import sqlite3
import ssl
import time
from contextlib import closing
from pathlib import Path

from .certificates import SERVERS, check_component, component_id
from .copies import check_whole, open_copy
from .declaration import read_operator_key
from .documents import moment
from .files import sync, write_public
from .geometry import GEOMETRY
from .records import new_record, pack_record
from .restored import RestoreRefused, add_copy
from .store import Store
from .witness import read_since

__all__ = ["forget", "restore"]


def _look_at(witness, db, copy):
    """Compare the copy with the ``witness`` of the former program. Return what is known
    of the missing records then."""
    if witness is None:
        return {"lost": None, "at_most": False, "missing": [], "forgotten": False}
    # The former one noted there how far it had told the witness. If it has gone on without
    # that, for example as an old copy, the number of its newest record says nothing.
    name, noted = db.execute("SELECT id, number FROM witness").fetchone() or (None, 0)
    own = [json.loads(line) for (line,) in db.execute("SELECT line FROM unnamed")]
    since = read_since(
        witness,
        name=name,
        owner=copy.program,
        number=noted,
        newest=copy.number,
        own=own,
    )
    for floor, (value, digest) in since.floors.items():
        Store.raise_in(db, floor, value, digest)
    return {
        "lost": since.lost,
        "at_most": since.at_most,
        "missing": since.missing,
        "forgotten": since.forgotten,
    }


def _hand_over(db, former, owner, *, now):
    """Let a restored program send what the ``former`` one could not, in the transaction
    ``db`` that makes it. Return the names of these records.

    Nobody knows whether the Flight Recorder has got them. It takes the same record also
    from the next program of this kind, and gives it the first receipt again.
    """
    raws = [raw for (raw,) in db.execute("SELECT raw FROM outbox ORDER BY number")]
    records = [json.loads(raw) for raw in raws]
    if any(record["carrier"] for record in records):
        before, after = _hand_over_keys(db, former, owner, now=now)
        raws = [*before, *raws, *after]
    db.execute("DELETE FROM outbox")
    query = "INSERT INTO outbox (at, raw) VALUES (?, ?)"
    db.executemany(query, [(now, raw) for raw in raws])
    return [record["record_id"] for record in records]


def _hand_over_keys(db, former, owner, *, now):
    """Return what the Flight Recorder needs to check the decisions that wait: records with
    the public keys that go before them, and others that end these keys after them."""
    before, after = [], []
    for kid, jwk, *dates in db.execute(
        """SELECT kid, jwk, not_before, not_after FROM signing_keys WHERE purpose = ?
           ORDER BY number""",
        (GEOMETRY,),
    ):
        shown = {"purpose": GEOMETRY, "public_key": json.loads(jwk)}
        shown |= dict(zip(("not_before", "not_after"), map(moment, dates), strict=True))
        for records, content in (
            (before, {"event": "key_handed_over", "from": former, **shown}),
            (after, {"event": "key_retired", "by": owner}),
        ):
            content["key_id"] = kid
            _, raw = pack_record(new_record("system_event", at=now, content=content))
            records.append(raw)
    return before, after


def forget(db, statements, *, zone):
    """Take away what must not count in a restored program of this ``zone``, in the
    transaction ``db``."""
    for statement in statements:
        db.execute(statement, {"zone": zone})


def _become(
    db, copy, owner, operator, *, zone, taken, replay_domain, outbox, alone, losses, witness
):  # fmt: skip
    """Make the database of a former program that of a new one."""
    former = [name for (name,) in db.execute("SELECT was FROM restored")]
    if owner in (*former, *taken):
        raise _another_name(owner)
    if alone is not None and alone(db, copy.at):
        # Its receipts can be newer than what it had from the other one.
        if witness is not None:
            raise RestoreRefused(
                "this is the copy of a standby, or of one that was perhaps not in charge "
                "any more. Its witness does not know what the other one did. Leave "
                "--witness out"
            )
        db.execute("DELETE FROM receipts")
    # Whoever restores knows which one was declared last.
    Store.raise_in(db, "replay_domain", replay_domain)
    known = db.execute("SELECT value, digest FROM floors WHERE name = 'operator'")
    if known.fetchone() != (1, operator):
        raise RestoreRefused("the copy is from a zone with another operator")
    known = _look_at(witness, db, copy)
    query = "SELECT value FROM floors WHERE name = 'replay_domain'"
    (domain,) = db.execute(query).fetchone()
    receipts, waiting = [], []
    if outbox:
        query = "SELECT position, record_hash FROM receipts ORDER BY position DESC"
        receipts = db.execute(query).fetchall()
        waiting = _hand_over(db, copy.program, owner, now=time.time_ns() // 10**6)
    forget(db, (*losses, "DELETE FROM witness", "DELETE FROM unnamed"), zone=zone)
    db.execute("UPDATE owner SET ktp_id = ?", (owner,))
    add_copy(
        db,
        was=copy.program,
        copied_at=copy.at,
        newest=copy.number,
        digest=copy.digest,
        replay_domain=domain,
        receipts=receipts,
        waiting=waiting,
        **known,
    )


def _another_name(owner):
    return RestoreRefused(
        f"use another name than {owner.rpartition(':')[2]}. A former program can still "
        "run under it, and the others would not know which of the two they hear"
    )


def restore(
    copy, private, directory, *, prepare, zone_directory, zone, name, replay_domain,
    upgrades, taken=(), outbox=False, alone=None, losses=(), witness=None,
):  # fmt: skip
    """Make a new program from a copy, in a new ``directory``. The certificate of the
    former one is beside it, because somebody has to revoke that.

    ``prepare`` makes the directory with everything but the database. ``replay_domain`` is
    the one that the zone declares now, or did before the loss. ``taken`` are more names
    that programs of this kind had. With an ``outbox``, the program has records that can
    still wait for the Flight Recorder. ``alone`` makes the database of one of two
    programs that of a single one, and says whether the other one could have been in
    charge by then. ``losses`` are the statements that take away what must not count
    without being entered again, and ``witness`` is the second place of the former
    program, if somebody still has it.
    """
    kind = copy.program.partition(":")[0]
    check_component(kind, name, kinds=SERVERS)
    owner = component_id(kind, zone, name)
    if owner == copy.program:
        raise _another_name(owner)
    _, operator = read_operator_key(zone_directory)
    directory = Path(directory)
    prepare(directory)
    try:
        former = ssl.DER_cert_to_PEM_cert(copy.certificate).encode()
        write_public(directory / "former.pem", former)
        # Without its database, a program does not start. So it gets it at the end.
        path = directory / "restoring.db"
        open_copy(copy, private, path)
        check_whole(path, copy.path, "the database in the copy")
        Store(path, owner=copy.program, upgrades=upgrades).close()
        with Store.alone(path) as db:
            _become(
                *(db, copy, owner, operator),
                zone=zone,
                taken=[component_id(kind, zone, each) for each in taken],
                replay_domain=replay_domain,
                outbox=outbox,
                alone=alone,
                losses=losses,
                witness=witness,
            )
        with closing(sqlite3.connect(path, isolation_level=None)) as db:
            # What was deleted must not stay in the log beside the file.
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            db.execute("PRAGMA journal_mode = DELETE")
        path.with_name("restoring.db.lock").unlink()
        os.rename(path, directory / "state.db")
        handle = os.open(directory, os.O_RDONLY)
        try:
            sync(handle)
        finally:
            os.close(handle)
    except BaseException:
        # Everything in there is from this call.
        shutil.rmtree(directory, ignore_errors=True)
        raise
    return owner
