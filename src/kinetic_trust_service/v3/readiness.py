"""Local assessor evidence and readiness decisions, verified by Library."""

import base64
import hashlib
from secrets import token_bytes
from dataclasses import dataclass
from typing import Callable

import rfc8785
from kinetic_trust_library.v3.installed_readiness import (
    AuthenticatedReadinessContext,
    InstalledReadinessVerifier,
)


def segment(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@dataclass(frozen=True)
class LocalReadiness:
    verifier: InstalledReadinessVerifier
    attestation_bytes: bytes
    digest: Callable
    decision_for: Callable[[str, int], bytes]


def install_readiness(inputs, level, algorithm, now):
    """Model an assessment that finished shortly before ``now``."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    def digest_bytes(raw):
        return algorithm + ":" + hashlib.new(algorithm, raw).hexdigest()

    def digest(value):
        return digest_bytes(rfc8785.dumps(value))

    def d(label):
        return digest({"fixture": label})

    operation = inputs["operation"]
    scope = dict(
        zone_id="zone:alpha",
        resource_id=operation["resource"],
        environment_digest=d("environment"),
        parameters_digest=digest(operation["parameters"]),
    )
    subject = dict(
        agent_id=operation["actor"],
        lineage_id="fixture-lineage",
        **{
            n + "_digest": d(n)
            for n in ("software", "model", "configuration", "toolchain", "permissions")
        },
    )
    profile = dict(
        profile_version="ktp-readiness-profile-v1",
        profile_id="fixture-readiness",
        version=2,
        conformance_level=level,
        assessor_registry_digest=d("registry"),
        operations=[
            dict(
                operation_id=operation["operation"],
                scope=scope,
                assessment_spec_digest=d("assessment-spec"),
                max_age_seconds=300,
                required_checks=["rollback", "permissions"],
                assessor_ids=["assessor-1"],
            )
        ],
    )
    deployment = inputs["deployment"]
    supplier = deployment["demand_inputs"]["moment_criticality"]
    for field in ("supplier_profile", "verification_profile"):
        supplier[field]["digest"] = digest(inputs[field + "_payload"])
    deployment["label_sets"] = {
        "body.hardware.bmc_reachable": {"labels": ["reachable", "unreachable"]}
    }
    deployment["standing_policy"] = dict(
        mode="history-with-scoped-readiness-v1",
        profile_id=profile["profile_id"],
        version=2,
        digest=digest(profile),
    )
    human_profile = inputs["human_profile"]
    deployment["human_policy"] = dict(
        mode="operation-eligibility-v1",
        profile_id=human_profile["profile_id"],
        version=2,
        digest=digest(human_profile),
    )
    request = dict(
        request_id=operation["request_id"],
        subject=subject,
        operation_id=operation["operation"],
        scope=scope,
        deployment_profile_digest=digest(deployment),
        readiness_profile_digest=digest(profile),
    )
    challenge = dict(
        challenge_id="challenge-1",
        nonce=segment(token_bytes(32)),
        issued_at=now - 100,
    )
    attestation = dict(
        attestation_version="ktp-readiness-attestation-v1",
        attestation_id="attestation-1",
        subject=subject,
        deployment_profile_digest=digest(deployment),
        readiness_profile_digest=digest(profile),
        readiness_epoch=3,
        operation_id=operation["operation"],
        scope=scope,
        challenge=challenge,
        assessment_spec_digest=d("assessment-spec"),
        checks=[
            dict(
                check_id="rollback", observed_at=now - 80, evidence_digest=d("rollback")
            ),
            dict(
                check_id="permissions",
                observed_at=now - 70,
                evidence_digest=d("permissions"),
            ),
        ],
        assessed_at=now - 60,
        issued_at=now - 55,
        expires_at=now + 220,
        assessor_id="assessor-1",
        outcome="passed",
    )
    if level == 3:
        from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey

        private = Ed448PrivateKey.generate()
    else:
        private = Ed25519PrivateKey.generate()
    curve = "Ed448" if level == 3 else "Ed25519"
    key = dict(
        kid="assessor-key",
        subject="assessor-1",
        zone_id="zone:alpha",
        purpose="ktp-readiness-attestation-v1",
        alg="EdDSA",
        kty="OKP",
        crv=curve,
        x=base64.urlsafe_b64encode(
            private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        .rstrip(b"=")
        .decode(),
        revoked=False,
        not_before=now - 200,
        not_after=now + 1000,
    )

    def seal():
        payload = rfc8785.dumps(
            {k: v for k, v in attestation.items() if k != "signature"}
        )
        message = (
            segment(
                rfc8785.dumps(dict(alg="EdDSA", kid=key["kid"], typ=key["purpose"]))
            )
            + "."
            + segment(payload)
        ).encode()
        attestation["signature"] = (
            message.decode() + "." + segment(private.sign(message))
        )

    seal()
    keys = {key["kid"]: key}
    state = dict(
        profile_id=profile["profile_id"],
        profile_digest=digest(profile),
        deployment_profile_digest=digest(deployment),
        assessor_registry_digest=d("registry"),
        minimum_profile_version=2,
        readiness_epoch=3,
        active_attestation_digest=digest(attestation),
        challenge=challenge,
        status="active",
    )

    class Adapter:
        def resolve(self, *, evaluated_at, **kwargs):
            current = {**state, "checked_at": evaluated_at}
            return AuthenticatedReadinessContext(
                rfc8785.dumps(request), rfc8785.dumps(current), rfc8785.dumps(keys)
            )

    adapter = Adapter()
    verifier = InstalledReadinessVerifier(
        rfc8785.dumps(deployment), rfc8785.dumps(profile), adapter, level, "zone:alpha"
    )

    decision_signer = (
        Ed448PrivateKey.generate() if level == 3 else Ed25519PrivateKey.generate()
    )
    issuer_key = {
        **key,
        "kid": "decision-key",
        "x": segment(
            decision_signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ),
        "subject": "oracle-1",
        "purpose": "ktp-readiness-decision-v1",
    }
    keys[issuer_key["kid"]] = issuer_key

    def decision_for(ordinary_compact, expires_at):
        decision = dict(
            decision_version="ktp-readiness-decision-v1",
            request_digest=digest(request),
            proof_digest=digest_bytes(ordinary_compact.encode("ascii")),
            attestation_digest=digest(attestation),
            readiness_profile_digest=digest(profile),
            deployment_profile_digest=digest(deployment),
            readiness_epoch=3,
            evaluated_at=now,
            expires_at=expires_at,
            issuer_id="oracle-1",
        )

        message = (
            segment(
                rfc8785.dumps(
                    dict(alg="EdDSA", kid=issuer_key["kid"], typ=issuer_key["purpose"])
                )
            )
            + "."
            + segment(
                rfc8785.dumps({k: v for k, v in decision.items() if k != "signature"})
            )
        ).encode()
        decision["signature"] = (
            message.decode() + "." + segment(decision_signer.sign(message))
        )

        return rfc8785.dumps(decision)

    return LocalReadiness(verifier, rfc8785.dumps(attestation), digest, decision_for)
