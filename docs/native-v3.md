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

## Run the signed invocation example

From this Service checkout, install the paired prerelease and run the example:

```sh
python -m venv .venv
.venv/bin/python -m pip install \
  'kinetic-trust-library[v3-proofs] @ git+https://github.com/tamed-autonomy/kinetic-trust-library.git@1b82ec8499bed963c75ec2658f283e2e4cefb493' \
  .
.venv/bin/python examples/native_v3_invocation.py
```

The example constructs signed proof and readiness artifacts, binds them to a
software invocation, and calls Service's package-root API. Library verifies
the proof, association, readiness, geometry and boundary. The healthy clock
produces stable supervision and a conditional result expiring at 1006. The
unhealthy clock produces a silent veto. The example uses public test keys,
a fixed clock and modeled product sources.

A product-owned guard checks the verified request, supervision, evaluation time,
expiry, and supported constraint before appending to a temporary SQLite report.
The example reassesses the same bound request under higher environmental
stress. When demand exceeds current capacity, Library returns a silent veto
and the report stays empty. Under the baseline conditions, the valid result
appends one entry. Reopening the database still blocks a duplicate. The
report row and duplicate admission share one transaction and a unique key on
replay domain and request ID. This applies to the local database effect. External
dispatch needs target idempotency and reconciliation.

The example installs an authenticated-history source using deterministic
fixture attestations. Library derives software standing and the measured tier
from that history. The product fixture first classifies the bound append as
a log write, then models a stricter classification that requires Admin.
The healthy-clock tier denial leaves SQLite empty. The valid result appends
one entry, and reopening SQLite still blocks a duplicate.

## Run with Standard threshold assurance

Build Library's FROST tools from the same commit pinned above, then run
the installed Service example with the tools directory:

```sh
git clone https://github.com/tamed-autonomy/kinetic-trust-library.git ../library-frost
git -C ../library-frost checkout --detach 1b82ec8499bed963c75ec2658f283e2e4cefb493
cargo build --locked --manifest-path ../library-frost/tools/frost-ed25519-verifier/Cargo.toml --bins --examples
.venv/bin/python -I examples/native_v3_invocation.py \
  --frost-tools ../library-frost/tools/frost-ed25519-verifier/target/debug
```

The fixture enrolls three ephemeral signers and produces two FROST shares
for the exact request, proof, attestation, and decision. Library verifies the
shares against the installed signer mapping and limits readiness to the
threshold evidence expiry. One share and two shares with swapped signer
labels each leave SQLite empty. Two valid shares allow one guarded append.
This run demonstrates threshold participation for the fixture. Operational
enrollment, independent key custody, and the other Standard requirements
need their own deployment evidence.

## Run with Level 3 readiness and key rotation

Use the same installed packages and built Library tools:

```sh
.venv/bin/python -I examples/native_v3_invocation.py --level3 \
  --frost-tools ../library-frost/tools/frost-ed25519-verifier/target/debug
```

This path uses SHA-384 request and readiness bindings, an Ed448 proof with
a detached ML-DSA-65 companion, and real 3-of-5 FROST participation. An old
proof key verifies during overlap. The example revokes it, verifies that
it is denied, then generates a fresh proof and sidecar for the replacement
key. Insufficient shares, swapped signer labels, and the revoked key leave
the target empty. The replacement key permits one guarded append. The
example uses ephemeral keys and modeled provider state, so the run covers
the installed assurance path and leaves deployment Full conformance open.

## Exercise authenticated JSON/JWS transport

With OpenSSL on PATH, rerun the installed example over loopback mTLS:

```sh
.venv/bin/python -E examples/native_v3_invocation.py --level3 --transport \
  --frost-tools ../library-frost/tools/frost-ed25519-verifier/target/debug
```

The product adapter sets up a TLS 1.3 HTTP endpoint with ephemeral server
and client certificates and pins the peer certificates for the run. Its
installed `ktp-json-jws-v1` mapping binds RFC v3.0.0 and the expected artifact
contracts. The wrapper carries the canonical artifacts and compact proof as
exact strings. The endpoint obtains invocation evidence from its local
authenticated fixture context. It forwards the received artifacts to Service
and returns supervision, constraints, expiry and local geometry.

The example rejects an anonymous client at TLS and an unknown profile
before evaluation. The authenticated request passes Library evaluation and
reaches one guarded SQLite append. This is a same-boundary HTTP reference
binding. Cross-zone signed carriers and deployed certificate lifecycle
management remain separate qualification work.

## Exercise a signed decision carrier across zones

Use the same installed packages and tools:

```sh
.venv/bin/python -E examples/native_v3_invocation.py --cross-zone \
  --frost-tools ../library-frost/tools/frost-ed25519-verifier/target/debug
```

The fixture models a producer and a receiving zone with a pinned transport
binding. The producer signs the complete Decision Geometry with a separate
evaluator key. The exact compact carrier travels over mTLS. The receiving
product installs the evaluator key and expected request, proof and audience,
then passes the received carrier into Library's association verifier through
the existing Service API. Service receives no unsigned geometry in this mode.

The example rejects an unsigned geometry substitution at the HTTP boundary
and a valid JWS with the wrong signing purpose at the carrier verifier. Both
leave the receiving target empty. The valid carrier preserves geometry and
expiry and allows one guarded append under the receiving product's policy.
The HTTP response acknowledges receipt. The verified result stays with the
receiving product. This fixture exercises signed carriage with Standard
readiness and modeled zone and provider state.

## Exercise durable audit and recovery

Add `--flight-recorder` to the cross-zone command:

```sh
.venv/bin/python -E examples/native_v3_invocation.py --cross-zone --flight-recorder \
  --frost-tools ../library-frost/tools/frost-ed25519-verifier/target/debug
```

The product adapter records dispatch attempts in SQLite, retaining the exact
verified geometry and carrier when available, request and proof digests,
supervision, constraints, expiry, and observed local outcome. The report
entry and its audit record commit in one transaction. The example injects
an audit write failure after the report insert, reopens the database, and
checks that no effect committed. It then retries successfully, reopens
again, rejects a duplicate, validates the record chain, and reconciles
recorded effects with the report table.

The hash chain checks local consistency. The fixture uses temporary storage
and provides no external audit anchor or retention and erasure workflow.
Those remain deployment obligations for a production Flight Recorder role.
