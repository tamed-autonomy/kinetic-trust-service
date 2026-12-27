# Native v3 invocation composition

Use this entry point with the staged Library v3 checkout. The installed
evaluator is built once from independently configured Library proof,
request-association, readiness, geometry and applicable boundary policies.
The product supplies the actual invocation evidence and trusted clock state.

```python
from kinetic_trust_service import Invocation, evaluate_invocation

result = evaluate_invocation(
    installed_verifier,
    Invocation(
        request_bytes=actual_request,
        association_bytes=signed_association,
        compact_proof=proof,
        decision_bytes=readiness_decision,
        attestation_bytes=readiness_attestation,
        invocation_evidence=authenticated_invocation,
        geometry_body_bytes=local_geometry,
    ),
    now=trusted_now,
    clock_healthy=trusted_clock_healthy,
)
```

Supply `geometry_body_bytes` for local geometry. For a crossing that
requires protected carriage, the installed association policy verifies the
carrier. Preserve the result's reason, supervision, constraints and expiry.
A valid prerequisite result is conditional. The product still applies its
authorization and commit conditions on the protected path before dispatch.

For continuing use, call `revalidate_invocation` with the original evaluation
result, the installed reservation verifier, fresh authenticated invocation
evidence and the trusted clock. Pass refreshed readiness or adjudication
artifacts when applicable. Library checks the original reservation and
preserves the original deadlines. The product consumes the resulting conditions
at the protected effect boundary.

## Local product integration

The executable report example and its integration tests live in the separate
`kinetic-trust-reference` repository. Its only application dependency is Service.
The public offline adapter surface is `kinetic_trust_service.v3.local`.

* `prepare_action(configuration, read=..., ledger=...)` takes the product profile,
  a callback returning an `Observation` with raw action history, and one durable
  SQLite replay database shared by every receiver in a replay domain.
* Service composes Library standing, classification, boundary, proof issuance,
  geometry, readiness and optional threshold verification. Library creates the
  Trust Proof and signed geometry carrier. Local assessor and decision adapters
  sign separate readiness evidence. `LocalOracle.rotate()` replaces the active
  signing key and revokes its predecessor.
* `PendingAction.dispatch(target, now=...)` evaluates again with the current
  source. Only a stable, current, request-bound result with the supported
  constraints can write. `Outcome.dispatched` reports the actual effect.
  `recover_reports(target, ledger=...)` checks the journal against the stored
  effects and against its newest digest, which the replay database holds. It
  raises when records are missing, changed, rebuilt or taken from another target.
  Each dispatch runs the same check first, so an altered history also stops new
  writes. Someone who can change or replace both databases can still rewrite
  both. A target's writers usually need access to its directory, so keep the
  replay database in a directory that they cannot change. Production needs an
  anchor in separate custody.
  The anchor belongs to the target's path. A target that was moved, opened through
  another link or letter case, given extra tables or triggers, or written before
  the anchor existed is refused. Use a new target path with the same replay
  database. A new replay database would forget which requests were already used.
  Neither file may use SQLite's WAL mode, because a crash could then commit one
  without the other.
  A reservation survives a failed effect. Retry requires fresh identifiers.
* These tools simulate a single-zone product with a clock at 1000, generated
  keys, modeled credentials, a fixed local report grant and optional loopback
  mTLS. They are for integration testing. Real products supply authenticated
  sources, policy, clock, key custody and target enforcement.

The local profile refuses declared enclosures because it lacks authenticated
parent evidence. Library compares the live margin with the signed decision and
returns `SOFTWARE_SUPERVISION_RAISED` when conditions have worsened. It returns
`SOFTWARE_SOURCE_UNAVAILABLE` when the live source fails. Every denial at
dispatch is recorded, unless the recorder itself refuses its history. A veto or
outage during `prepare_action` raises `IssuanceFailure` and leaves no record. No
fallback proof is issued.

[Who owns each duty](duties.md) lists what your application must supply.
