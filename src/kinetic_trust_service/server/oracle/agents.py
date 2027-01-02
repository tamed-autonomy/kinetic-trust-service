"""The agents of the zone, as the operator describes them.

The Oracle cannot look into an agent. What an agent runs, how often it has acted and
how it did under stress are the word of the operator, which the Flight Recorder keeps.
"""

import json
import re

from kinetic_trust_library import KTPError
from kinetic_trust_library.agent_identity import agent_uri_allows, validate_agent_uri
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.software_por import score_software_resilience

from ..common.documents import read_object
from ..common.entries import bad, checked, unknown_agent
from ..common.forms import WORDS, check_number, check_object, check_text
from ..common.records import new_record, write_time
from ..common.refusal import Refusal
from ..common.sources import lineage_of
from . import histories

__all__ = ["AGENT_ENDS", "AGENT_TABLES", "AGENT_VERSIONS", "Agents", "draft"]

AGENT_TABLES = (
    """CREATE TABLE agents (
        agent_id TEXT PRIMARY KEY,
        registered_at INTEGER NOT NULL,
        owner TEXT NOT NULL,
        body TEXT NOT NULL
    )""",
    # A breach can show after the operator has changed or removed the agent. It still
    # belongs to the registration of its time.
    """CREATE TABLE former_agents (
        agent_id TEXT NOT NULL,
        registered_at INTEGER NOT NULL,
        body TEXT NOT NULL,
        PRIMARY KEY (agent_id, registered_at)
    )""",
)

# Since when the registration is as it is now. Each one before stands among the former
# ones, with its own first moment. Without a value nothing has changed.
AGENT_VERSIONS = ("ALTER TABLE agents ADD COLUMN since INTEGER",)

# Until when a former registration counted. Without a value nobody knows.
AGENT_ENDS = ("ALTER TABLE former_agents ADD COLUMN until INTEGER",)

_KEEP = """INSERT OR REPLACE INTO former_agents (agent_id, registered_at, body, until,
                                                 history, told, most)
           SELECT agent_id, coalesce(since, registered_at), body, ?, history, told, most
           FROM agents WHERE agent_id = ?"""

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
    if value["owner"].startswith("agent:"):
        # In a breach such a name stands for an agent, and its owner takes part.
        raise bad("metadata.owner: is a person or an organization, and no agent")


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

    def __init__(self, store, *, put, now, ended, entitled):
        self._store = store
        self._entitled = entitled
        self._put = put
        self._now = now
        self._ended = ended
        self.changed = []
        self.registered = []

    @staticmethod
    def find(db, agent):
        """Return what the operator said about an agent, or None."""
        query = "SELECT body FROM agents WHERE agent_id = ?"
        found = db.execute(query, (agent,)).fetchone()
        return found and read_object(found[0].encode())

    @staticmethod
    def find_then(db, agent, moment, *, owner=None, lineage=None):
        """Return the registration that an agent had at a moment, or the closest one.
        The operator can have changed or removed it since.

        One with this ``owner`` and this ``lineage`` comes first, if somebody knows them.
        """
        found = db.execute(
            """SELECT body FROM (
                   SELECT agent_id, coalesce(since, registered_at) AS start, body,
                          0 AS former
                   FROM agents
                   UNION ALL SELECT agent_id, registered_at, body, 1
                   FROM former_agents
               ) WHERE agent_id = :agent
               ORDER BY json_extract(body, '$.lineage_id') = :lineage
                   AND json_extract(body, '$.metadata.owner') = ifnull(
                       :owner, json_extract(body, '$.metadata.owner')) DESC,
                   start <= :moment DESC, abs(start - :moment), former LIMIT 1""",
            {"agent": agent, "moment": moment, "owner": owner, "lineage": lineage},
        ).fetchone()
        return found and read_object(found[0].encode())

    @staticmethod
    def same_since(db, agent, of):
        """Return since when an agent has been registered without a break in which
        ``of`` its registration was not what it is now, and whether it was anything
        else before."""
        query = """SELECT body, coalesce(since, registered_at) FROM agents
                   WHERE agent_id = ?"""
        raw, start = db.execute(query, (agent,)).fetchone()
        now = of(read_object(raw.encode()))
        before = db.execute(
            """SELECT body, registered_at, until FROM former_agents
               WHERE agent_id = ? ORDER BY registered_at DESC""",
            (agent,),
        )
        for raw, first, until in before.fetchall():
            if until != start or of(read_object(raw.encode())) != now:
                return start, True
            start = first
        return start, False

    @staticmethod
    def ended(db, agent, moment, of, what):
        """Return when an agent stopped to be ``what`` it was at a moment, or None.

        A break in its registration counts, and also a change that was undone. ``of``
        says what of a registration matters.
        """
        rows = db.execute(
            """SELECT registered_at, until, body FROM former_agents
               WHERE agent_id = :agent AND until > :moment
               UNION ALL
               SELECT coalesce(since, registered_at), NULL, body FROM agents
               WHERE agent_id = :agent ORDER BY 1""",
            {"agent": agent, "moment": moment},
        )
        end = moment
        for start, until, raw in rows:
            if start > end or of(read_object(raw.encode())) != what:
                return end
            end = until
        return end

    @staticmethod
    def during(db, start, end):
        """Return the name, the owner and the lineage of each agent that was registered
        at some moment from ``start`` to before ``end``, and when that began."""
        members = """agent_id, json_extract(body, '$.metadata.owner'),
                     json_extract(body, '$.lineage_id')"""
        return db.execute(
            f"""SELECT {members}, coalesce(since, registered_at) FROM agents
                WHERE coalesce(since, registered_at) < :end
                UNION ALL
                SELECT {members}, registered_at FROM former_agents
                WHERE registered_at < :end AND until > :start
                ORDER BY 1, 4""",
            {"start": start, "end": end},
        ).fetchall()

    @staticmethod
    def owners(db):
        """Return everybody who answers for an agent."""
        return {owner for (owner,) in db.execute("SELECT DISTINCT owner FROM agents")}

    @staticmethod
    def in_lineage(db, lineage):
        """Return the agents that belong to a lineage now."""
        query = """SELECT agent_id FROM agents
                   WHERE json_extract(body, '$.lineage_id') = ?"""
        return [agent for (agent,) in db.execute(query, (lineage,))]

    @staticmethod
    def owners_of(db, agents, lineage):
        """Return who answers now for one of ``agents``, or for one of a lineage."""
        rows = db.execute(
            """SELECT DISTINCT owner FROM agents
               WHERE agent_id IN (SELECT value FROM json_each(?))
                   OR json_extract(body, '$.lineage_id') = ?""",
            (json.dumps(agents), lineage),
        )
        return {owner for (owner,) in rows}

    @staticmethod
    def raw(db):
        """Return every registration as it is stored, by the name of the agent."""
        query = "SELECT agent_id, body FROM agents ORDER BY agent_id"
        return dict(db.execute(query).fetchall())

    def not_entitled(self, agent):
        """Say why the rules let an agent do nothing at all, or return None."""
        if lineage_of(agent) in self._entitled:
            return None
        return f"only agents of: {', '.join(self._entitled)}"

    @staticmethod
    def _shown(raw, registered_at):
        return {**read_object(raw.encode()), "registered_at": write_time(registered_at)}

    def shown(self, agent):
        with self._store.read() as db:
            query = "SELECT body, registered_at FROM agents WHERE agent_id = ?"
            found = db.execute(query, (agent,)).fetchone()
        return found and self._shown(*found)

    def listed(self):
        """Return all agents, without what they have done. That can be a lot."""
        with self._store.read() as db:
            query = """SELECT json_remove(body, '$.resilience_history'), registered_at
                       FROM agents ORDER BY agent_id"""
            rows = db.execute(query).fetchall()
        return [self._shown(*row) for row in rows]

    def _moment(self, db, agent):
        """Return the date for something that happens to an agent now. If a clock goes
        back a little, no registration ends before it began or takes the place of
        another one."""
        query = """SELECT max(coalesce(since, registered_at)) FROM agents
                   WHERE agent_id = :agent
                   UNION ALL SELECT max(max(registered_at, coalesce(until, 0)))
                   FROM former_agents WHERE agent_id = :agent"""
        found = db.execute(query, {"agent": agent}).fetchall()
        now, last = self._now(), max(at or 0 for (at,) in found)
        return now if last <= now else last + 1

    def _record(self, db, agent, **content):
        self._put(
            db,
            new_record("system_event", at=self._now(), agent_id=agent, content=content),
        )

    def tell(self, db, agent):
        """Let everybody know that what they know about an agent is old."""
        for hear in self.changed:
            hear(db, agent)

    def register(self, body, *, by):
        """Add an agent. One that is known already keeps what it has."""
        with checked():
            _check_registration(body)
        agent = body["agent_id"]
        if (why := self.not_entitled(agent)) is not None:
            raise bad(f"lineage: the rules entitle {why}")
        with self._store.write() as db:
            if self.find(db, agent) is not None:
                raise Refusal(409, "CONFLICT", "This agent is registered already")
            db.execute(
                """INSERT INTO agents (agent_id, registered_at, owner, body, history,
                                       told, most)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    *(agent, self._moment(db, agent), body["metadata"]["owner"]),
                    canonical_json(body).decode(),
                    *histories.begin(db, body, anew=True),
                ),
            )
            for hear in self.registered:
                hear(db, agent)
            self._record(db, agent, event="agent_registered", by=by, registration=body)

    def change(self, agent, changes, *, by):
        """Replace what ``changes`` names. Metadata can be changed in parts.

        What was before stays, for a breach of that time that shows later.
        """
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
            # One moment for both, so that there is no gap in between.
            now = self._moment(db, agent)
            counts = histories.begin(db, after, anew=False)
            db.execute(_KEEP, (now, agent))
            db.execute(
                """UPDATE agents SET body = ?, owner = ?, since = ?, history = ?,
                       told = ?, most = ? WHERE agent_id = ?""",
                (
                    canonical_json(after).decode(),
                    *(after["metadata"]["owner"], now, *counts, agent),
                ),
            )
            if after["software"] != before["software"]:
                self._ended(db, agent)
            self.tell(db, agent)
            self._record(db, agent, event="agent_changed", by=by, changes=changes)

    def remove(self, agent, *, by):
        """Let an agent do nothing any more. Its breaches stay, and hold for the same
        name later. Its registration stays too, for a breach that shows later."""
        with self._store.write() as db:
            if self.find(db, agent) is None:
                raise unknown_agent()
            db.execute(_KEEP, (self._moment(db, agent), agent))
            db.execute("DELETE FROM agents WHERE agent_id = ?", (agent,))
            self._ended(db, agent)
            self.tell(db, agent)
            self._record(db, agent, event="agent_removed", by=by)
