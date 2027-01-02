"""An enforcement point that ends without any goodbye, at a moment that a test names.

    python -m tests.server.crashing FILE MOMENT

``FILE`` holds the request, the Oracle's answers and the time.
"""

import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import rfc8785

from kinetic_trust_service.server.common.certificates import read_authority
from kinetic_trust_service.server.common.client import Reply
from kinetic_trust_service.server.common.daily import Daily
from kinetic_trust_service.server.common.execution import SoftwareProfile
from kinetic_trust_service.server.common.geometry import GEOMETRY
from kinetic_trust_service.server.common.keys import Keys
from kinetic_trust_service.server.common.profiles import ZoneRules
from kinetic_trust_service.server.common.records import pack_record
from kinetic_trust_service.server.common.store import Store
from kinetic_trust_service.server.common.supervisors import read_supervisors
from kinetic_trust_service.server.common.web import Request
from kinetic_trust_service.server.enforcement import case, gate
from kinetic_trust_service.server.enforcement.acts import Acts
from kinetic_trust_service.server.enforcement.app import UPGRADES
from kinetic_trust_service.server.enforcement.drafts import Drafts
from kinetic_trust_service.server.enforcement.observing import Observing
from kinetic_trust_service.server.enforcement.questions import Questions
from kinetic_trust_service.server.enforcement.reached import Reached

from .zone import SECRET

__all__ = ["ENDED", "MOMENTS"]

ENDED = 42
# Whether the action is done if the program ends just after this.
MOMENTS = {
    "evidence": False,
    "facts": False,
    "reservation": False,
    "effect": False,
    "record": False,
    "commit": True,
}


def _end_after(moment, wanted, function):
    """Return ``function``, or one after which the program is gone."""
    if moment != wanted:
        return function

    def last(*arguments, **more):
        function(*arguments, **more)
        os._exit(ENDED)

    return last


def _main(file, wanted):
    given = json.loads(Path(file).read_text())
    now = given["now"]

    def put(db, record):
        raw = pack_record(record)[1]
        db.execute("INSERT INTO outbox (at, raw) VALUES (0, ?)", (raw,))

    async def ask(method, path, value=None, **more):
        what = "facts" if path == "/v1/facts" else "evidence"
        reply = Reply(200, {}, rfc8785.dumps(given[what]))
        if wanted == what:
            os._exit(ENDED)
        return reply

    case.reserve = _end_after("reservation", wanted, case.reserve)
    gate.write_report = _end_after("effect", wanted, gate.write_report)
    # A slow computer must not change what this is about.
    gate._FRESH_SECONDS = 60
    store = Store(Path(given["store"]), owner=given["owner"], upgrades=UPGRADES)
    rules = ZoneRules(given["rules"])
    clock = SimpleNamespace(
        read=lambda: SimpleNamespace(time=now, healthy=True),
        milliseconds=lambda: now * 1000,
        latest=now,
    )
    keys = Keys(
        store,
        SECRET,
        zone=rules.zone,
        owner=given["owner"],
        purposes=(GEOMETRY,),
        clock=clock,
        record=put,
    )
    acts, declared = Acts(store), given["supervision"]
    supervisors = declared and read_supervisors(declared, rules.zone)
    observing = Observing(
        rules, store, boundary=given["owner"], put=put, clock=clock, acts=acts
    )
    found = gate.Gate(
        rules,
        store,
        put=_end_after("record", wanted, put),
        clock=clock,
        keys=keys,
        oracle=ask,
        questions=Questions(
            rules,
            store,
            supervisors=supervisors,
            put=put,
            clock=clock,
            authority=declared and read_authority(Path(given["authority"])),
            revoked=lambda serial, at: False,
        ),
        observing=observing,
        drafts=Drafts(rules, store, put=put, clock=clock),
        daily=Daily(store, 1000, put=put, clock=clock),
        software=SoftwareProfile(rules, supervisors),
        reached=Reached(store, leader=lambda: given["oracle"], put=put, now=lambda: 0),
        there=lambda: given["there"],
    )
    found._settle = _end_after("commit", wanted, found._settle)
    asked = given["request"]
    request = Request(
        caller=SimpleNamespace(**asked["caller"]),
        method=asked["method"],
        path=asked["path"],
        parts={},
        query={},
        headers=asked["headers"],
        body=rfc8785.dumps(asked["body"]),
        request_id=asked["headers"]["x-ktp-request-id"],
        received_at=0,
    )
    asyncio.run(found.enforce(request))


if __name__ == "__main__":
    _main(*sys.argv[1:])
