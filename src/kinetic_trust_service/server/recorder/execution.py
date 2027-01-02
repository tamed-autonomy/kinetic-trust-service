"""Whether the Oracle signed that the system could take an action.

The record of a permitted action has this decision of the Oracle, as the enforcement
point got it. The rules of that time are not here, so nobody can make the decision again.
But everybody can see that the Oracle signed it, for this action and this moment, and that
it permitted what the record says. Whoever has only the key of the enforcement point cannot
make another one.

They can still say that an action was done that the enforcement point has refused, if the
Oracle had signed its decision by then. Nothing that the Oracle signs could show that.
"""

import json
from base64 import urlsafe_b64decode

from kinetic_trust_library import KTPError
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.software_decision_signature import (
    InstalledSoftwareDecisionSignatureVerifier,
)

from ..common.execution import KIND, LASTS
from ..common.keys import stand_in
from ..common.proof_check import EXECUTION, SIGNED_WITH
from ..common.records import read_time
from ..common.restricted import check_restrictions, level_with, limits_with
from ..common.rules import digest
from ..common.supervisors import is_level, is_stricter

__all__ = ["MARGIN", "ORACLE", "KeyMissing", "what_is_wrong"]

# How the name of every Oracle begins.
ORACLE = "oracle:"

# How long an Oracle can go on with a key that it has just given up, until this is on its
# disk. And how far the time of a record can be from that of the last look, which is on
# the same computer but not in the same moment. Both by a wide margin, in seconds.
MARGIN = 60

_NOT_SIGNED = "its decision about the system is not signed by the Oracle"


class KeyMissing(LookupError):
    """The chain does not have the key for a signature, or not any more. Or nobody can
    say whether the key still counted."""


def _read(decision, zone):
    """Return the name of the key of a decision. Nobody has checked it."""
    head, _, _ = decision["signature"].split(".")
    kid = json.loads(urlsafe_b64decode(head + "=="))["kid"]
    of_zone, _, name = decision["issuer_id"].rpartition(":")
    if type(kid) is not str or of_zone != f"{ORACLE}{zone}" or not name:
        raise ValueError("no Oracle of this zone signs like this")
    return kid


def _is_after(decision, ended_at):
    """Say whether this is from after the end of its key. An Oracle wrote both times."""
    return ended_at is not None and ended_at + MARGIN < decision["evaluated_at"]


def _is_signed(decision, zone, key, *, revoked=False):
    """Say whether the Oracle has signed this with ``key``."""
    at, issuer = decision["evaluated_at"], decision["issuer_id"]
    entry = {
        "kid": key.kid,
        **key.jwk,
        "subject": issuer,
        "zone_id": zone,
        "purpose": KIND,
        "not_before": key.not_before,
        "not_after": key.not_after,
        "revoked": revoked,
    }
    bound = decision["request_binding"]
    profile = {
        "id": f"urn:ktp:profile:{zone}:archived-execution-signature",
        "version": 1,
        "zone": zone,
        "formula": "software-decision-es256-ed25519-v1",
        "execution_profile_digest": bound["execution_profile_digest"],
        "policy_digest": bound["policy_digest"],
        "issuer_ids": [issuer],
        "algorithms": [SIGNED_WITH],
    }
    verifier = InstalledSoftwareDecisionSignatureVerifier(
        canonical_json({key.kid: entry}), canonical_json(profile)
    )
    raw = canonical_json(decision)
    return verifier.verify(raw, now=at, clock_healthy=True).verified


def _is_about(decision, record):
    """Say whether the decision and the rest of the record are about the same."""
    content, bound = record["content"], decision["request_binding"]
    asked = content["execution"]
    expected = {
        "request_id": content["request_id"],
        "actor_id": record["agent_id"],
        "workload_id": record["agent_id"],
        "operation_id": record["action"],
        "resource_id": record["resource"],
        "parameters_digest": asked["parameters_digest"],
        "identity_session_digest": asked["session_digest"],
    }
    return (
        {name: bound[name] for name in expected} == expected
        and decision["request_digest"] == digest(bound)
        and decision["proof_digest"] == content["proof_digest"]
        and decision["prerequisite_digests"]
        == [digest(content["readiness"]["decision"])]
        and decision["result"]["autonomyDemand"] == content["action_risk"]
    )


def _is_enough(result):
    """Say whether a result that permits something fits its own numbers.

    The Oracle never signs another one. But nobody knows who has signed it if the key is
    not there.
    """
    return (
        result["autonomyDemand"] < result["environmentalCapacity"]
        and result["repairPathVerified"]
        and "policyCode" not in result
    )


def _permits(decision, record):
    """Say whether the decision permits what the record says, which has a level. What the
    record says of the operator's restrictions counts as well."""
    content, result = record["content"], decision["result"]
    restrictions = content["execution"].get("restrictions", [])
    check_restrictions(restrictions, "restrictions")
    level = record["supervision"]
    needed = level_with(restrictions, result["supervision"])
    trust = [content["e_trust"], content["live_e_trust"]]
    if trust[1] is None and result["capacityKnown"] is False:
        # Nobody knew the trust of then, and the Oracle says so too.
        del trust[1]
    sizes = content["execution"]["sizes"]
    ceilings = result["tightenedConstraints"]["ceilings"]
    most = {each["magnitude"]: each["max"] for each in ceilings}
    most = limits_with(restrictions, most)
    return (
        is_level(needed)
        and _is_enough(result)
        and not is_stricter(needed, level)
        and None not in trust
        and result["environmentalCapacity"] <= min(trust)
        and sizes.keys() == most.keys()
        and all(size <= most[name] for name, size in sizes.items())
    )


def what_is_wrong(record, keys, used, *, zone, received_at):
    """Say what is wrong with the Oracle's decision about the system, in the record of an
    action that was permitted, or return None.

    ``keys`` has every key that an Oracle has announced for this, by name, with the second
    in which an Oracle gave it up, or None. ``used`` gets every decision that was right,
    with the name of its record.

    Raise KeyMissing if the right key is not there, and nothing else is wrong. And also if
    nobody can say whether the key counted then: the decision is from after the end of the
    key, but it came before its own time. So the clock was ahead, and the decision can have
    waited while somebody put the clock right and replaced the key.
    """
    content = record["content"]
    decision = (content.get("execution") or {}).get("decision")
    if decision is None:
        return "nobody can see that the system could take the action"
    unknown = False
    try:
        kid = _read(decision, zone)
        if kid in keys:
            key, ended_at = keys[kid]
            late = _is_after(decision, ended_at)
            unknown = late and received_at // 1000 < decision["evaluated_at"]
            signed = _is_signed(decision, zone, key, revoked=late and not unknown)
        else:
            unknown = True
            key, compact = stand_in(EXECUTION, kid, decision["signature"])
            signed = _is_signed({**decision, "signature": compact}, zone, key)
    except (AttributeError, KTPError, LookupError, TypeError, ValueError):
        signed = False
    if not signed:
        return _NOT_SIGNED
    if not _is_about(decision, record):
        return "the Oracle has decided about something else"
    at = content["live_reading"]["evaluated_at"]
    begins, ends = decision["evaluated_at"], decision["expires_at"]
    written = read_time(record["timestamp"]) // 1000
    if not begins <= at < ends <= begins + LASTS or abs(written - at) > MARGIN:
        return "the decision of the Oracle did not count at that moment"
    if not _permits(decision, record):
        return "the Oracle did not permit this"
    # Not its signature: what nobody can check can have any.
    said = digest({name: decision[name] for name in decision if name != "signature"})
    if said in used:
        return f"the decision of the Oracle was used before, in {used[said]}"
    used[said] = record["record_id"]
    if unknown:
        raise KeyMissing(kid)
    return None
