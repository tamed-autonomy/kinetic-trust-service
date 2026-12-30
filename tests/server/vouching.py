"""People outside the zone who stand behind an agent, and who judges that."""

from kinetic_trust_service.server.common.attestations import (
    STATEMENT,
    make_attestation,
    make_statement,
)

from kinetic_trust_service.server.common.jws import sign_over

from .oracle import AGENT, NOW
from .zone import person_key, zone_rules

ATTESTOR, SECOND, JUDGE = "person:dana", "person:kim", "Review Board"
DAY = 86_400
END = NOW + 100 * DAY

KEYS, ENTRIES = {}, {}
for _number, _person in enumerate((ATTESTOR, SECOND, JUDGE), 21):
    KEYS[_person], ENTRIES[f"key-{_number}"] = person_key(_person, _number)
KIDS = {entry["person"]: kid for kid, entry in ENTRIES.items()}

DRAFT = {
    "draft_version": "ktp-attestation-draft-v1",
    "zone_id": "zone:test",
    "agent": {
        "agent_id": AGENT,
        "lineage_id": "lineage-1",
        "name": "Reporter",
        "purpose": "Writes the weekly report",
        "owner": "team-reports",
    },
    "adjudicator": JUDGE,
    "hop_bound": 3,
}
INSTITUTION = {"kind": "employer", "reference": "https://example.com/about"}
EXPOSURE = {
    "class": "professional or legal liability of a named person",
    "amount": 25,
    "capacity": 100,
    "unit": "EUR",
}
JUDGED = zone_rules()
JUDGED["external_root"]["adjudicator"] = JUDGE
CAUSE = {"reason": "It sent a report to a stranger", "happened_at": NOW + 5}


def attested(draft=DRAFT, person=ATTESTOR, *, at=NOW, key=None, kid=None, **more):
    """Return a signed attestation about the agent of a draft."""
    said = {
        "name": "attestation-1",
        "institution": INSTITUTION,
        "exposure": EXPOSURE,
        "end_time": END,
        **more,
    }
    return make_attestation(
        draft,
        person=person,
        key=key or KEYS[person],
        kid=kid or KIDS[person],
        now=at,
        **said,
    )


def stated(attestation, kind, person=None, *, at=NOW + 10, key=None, kid=None, **more):
    """Return a signed statement about an attestation."""
    person = person or (JUDGE if kind == "finding" else attestation["person"])
    said = CAUSE if kind == "withdraw-for-cause" else {}
    return make_statement(
        attestation,
        kind,
        person=person,
        key=key or KEYS[person],
        kid=kid or KIDS[person],
        now=at,
        **{**said, **more},
    )


def found(attestation, finding, claim=None, *, at=NOW + 20, **more):
    """Return what the judge decides about a withdrawal, or about the attestation."""
    said = {"finding": finding, "reason": "The board heard both sides", **more}
    return stated(attestation, "finding", at=at, claim=claim, **said)


def judged_by(person, attestation):
    """Return a finding with a right signature, which ``ktp-vouch`` would not make."""
    body = found(attestation, "misattestation")
    del body["signature"]
    body |= {"person": person, "key_id": KIDS[person]}
    sign = KEYS[person].sign
    return sign_over(
        body, algorithm="EdDSA", kid=KIDS[person], kind=STATEMENT, sign=sign
    )
