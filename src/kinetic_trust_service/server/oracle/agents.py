"""The agents of the zone, as the operator describes them.

The Oracle cannot look into an agent. What an agent runs, how often it has acted and
how it did under stress are the word of the operator, which the Flight Recorder keeps.
"""

import re

import rfc8785
from kinetic_trust_library import KTPError
from kinetic_trust_library.agent_identity import agent_uri_allows, validate_agent_uri
from kinetic_trust_library.v3.software_por import score_software_resilience

from ..common.documents import read_object
from ..common.forms import WORDS, check_number, check_object, check_text
from ..common.records import new_record, write_time
from ..common.refusal import Refusal
from .entries import bad, checked, unknown_agent

__all__ = ["AGENT_TABLES", "Agents", "draft"]

AGENT_TABLES = (
    """CREATE TABLE agents (
        agent_id TEXT PRIMARY KEY,
        registered_at INTEGER NOT NULL,
        body TEXT NOT NULL
    )""",
)

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_NAME = re.compile(r"[A-Za-z0-9._:-]{1,200}")
_METADATA = ("name", "purpose", "owner")
_SOFTWARE = (
    "software_digest",
    "model_digest",
    "configuration_digest",
    "toolchain_digest",
    "permissions_digest",
)
_LARGEST = 2**53 - 1
# Every trust calculation reads all of it.
_LONGEST_HISTORY = 500


def _check_metadata(value):
    check_object(value, "metadata", *_METADATA)
    for name, text in value.items():
        check_text(text, WORDS, f"metadata.{name}")


def _check_software(value):
    check_object(value, "software", *_SOFTWARE)
    for name, text in value.items():
        check_text(text, _DIGEST, f"software.{name}")


def _check_history(value):
    if type(value) is list and len(value) > _LONGEST_HISTORY:
        raise bad(f"resilience_history: has at most {_LONGEST_HISTORY} entries")
    try:
        score_software_resilience(value)
    except KTPError as error:
        raise bad(f"resilience_history: {error}") from None


def _check_level(value):
    # KTP-IDENTITY has three levels of identity assurance.
    check_number(value, 3, "assurance_level")


def _check_count(value):
    check_number(value, _LARGEST, "transaction_count", lowest=0)


# What can change later. The rest says who the agent is.
_CHANGING = {
    "metadata": _check_metadata,
    "assurance_level": _check_level,
    "software": _check_software,
    "transaction_count": _check_count,
    "resilience_history": _check_history,
}


def _check_lineage(agent, lineage):
    check_object(lineage, "lineage", "type", "generation")
    if lineage["type"] == "sponsored":
        raise bad(
            "lineage: an agent of the first generations needs the bond of a sponsor, "
            "and these programs keep no bonds"
        )
    try:
        fits = agent_uri_allows(
            agent, lineage=lineage["type"], generation=lineage["generation"]
        )
    except KTPError as error:
        raise bad(f"agent_id: {error}") from None
    if not fits:
        raise bad("lineage: agent_id is of another lineage or generation")
    if "%" in agent:
        raise bad("agent_id: a name with % has no page of its own here")


def _check_registration(body):
    check_object(body, "the agent", "agent_id", "lineage", "lineage_id", *_CHANGING)
    _check_lineage(body["agent_id"], body["lineage"])
    check_text(body["lineage_id"], _NAME, "lineage_id")
    for name, check in _CHANGING.items():
        check(body[name])


def draft(agent):
    """Return what an operator has to say about ``agent``, or raise KTPError.

    The empty places are what nobody else can know.
    """
    _, lineage, generation, *_ = validate_agent_uri(agent).split(":")
    generation = int(generation.removesuffix("gen")) if lineage != "sponsored" else 0
    return {
        "agent_id": agent,
        "lineage": {"type": lineage, "generation": generation},
        "lineage_id": "",
        "metadata": dict.fromkeys(_METADATA, ""),
        "assurance_level": 1,
        "software": dict.fromkeys(_SOFTWARE, ""),
        "transaction_count": 0,
        "resilience_history": [],
    }


class Agents:
    """The registry. ``ended`` hears of each agent whose tests stop counting, and
    each function in ``changed`` of one that is not what it was."""

    def __init__(self, store, *, put, now, ended):
        self._store = store
        self._put = put
        self._now = now
        self._ended = ended
        self.changed = []

    @staticmethod
    def find(db, agent):
        """Return what the operator said about an agent, or None."""
        query = "SELECT body FROM agents WHERE agent_id = ?"
        found = db.execute(query, (agent,)).fetchone()
        return found and read_object(found[0].encode())

    @staticmethod
    def owners(db):
        """Return everybody who answers for an agent."""
        rows = db.execute("SELECT body FROM agents").fetchall()
        return {read_object(raw.encode())["metadata"]["owner"] for (raw,) in rows}

    @staticmethod
    def _shown(raw, registered_at):
        return {**read_object(raw.encode()), "registered_at": write_time(registered_at)}

    def shown(self, agent):
        with self._store.read() as db:
            query = "SELECT body, registered_at FROM agents WHERE agent_id = ?"
            found = db.execute(query, (agent,)).fetchone()
        return found and self._shown(*found)

    def listed(self):
        with self._store.read() as db:
            query = "SELECT body, registered_at FROM agents ORDER BY agent_id"
            rows = db.execute(query).fetchall()
        return [self._shown(*row) for row in rows]

    def _record(self, db, agent, **content):
        self._put(
            db,
            new_record("system_event", at=self._now(), agent_id=agent, content=content),
        )

    def _tell(self, db, agent):
        for hear in self.changed:
            hear(db, agent)

    def register(self, body, *, by):
        """Add an agent. One that is known already keeps what it has."""
        with checked():
            _check_registration(body)
        agent = body["agent_id"]
        with self._store.write() as db:
            if self.find(db, agent) is not None:
                raise Refusal(409, "CONFLICT", "This agent is registered already")
            db.execute(
                "INSERT INTO agents VALUES (?, ?, ?)",
                (agent, self._now(), rfc8785.dumps(body).decode()),
            )
            self._record(db, agent, event="agent_registered", by=by, registration=body)

    def change(self, agent, changes, *, by):
        """Replace what ``changes`` names. Metadata can be changed in parts."""
        with checked():
            check_object(changes, "the change", optional=tuple(_CHANGING))
        if not changes:
            raise bad("there is nothing to change")
        with self._store.write() as db:
            before = self.find(db, agent)
            if before is None:
                raise unknown_agent()
            after = {**before, **changes}
            if type(changes.get("metadata")) is dict:
                after["metadata"] = {**before["metadata"], **changes["metadata"]}
            with checked():
                for name in changes:
                    _CHANGING[name](after[name])
            db.execute(
                "UPDATE agents SET body = ? WHERE agent_id = ?",
                (rfc8785.dumps(after).decode(), agent),
            )
            if after["software"] != before["software"]:
                self._ended(db, agent)
            self._tell(db, agent)
            self._record(db, agent, event="agent_changed", by=by, changes=changes)

    def remove(self, agent, *, by):
        """Forget an agent. Its breaches stay, and hold for the same name later."""
        with self._store.write() as db:
            if self.find(db, agent) is None:
                raise unknown_agent()
            db.execute("DELETE FROM agents WHERE agent_id = ?", (agent,))
            self._ended(db, agent)
            self._tell(db, agent)
            self._record(db, agent, event="agent_removed", by=by)
