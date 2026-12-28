# Kinetic Trust Service

Synchronous Python helpers for composing
[Kinetic Trust Library](https://github.com/tamed-autonomy/kinetic-trust-library).
This checkout is the prerelease `3.0.0.dev0`. It implements against
[KTP v3.0.0](https://github.com/nmcitra/ktp-rfc/tree/v3.0.0) and requires the
matching `kinetic-trust-library[v3-proofs]==3.0.0.dev0` build. Every Library build
before the release declares that version, so install the commit that Service's
[CI workflow](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/.github/workflows/ci.yml)
names. The local example refuses to import with an older one.

Despite its name, Service is not a server or daemon. Library owns the KTP
semantics, and you can call it directly without losing any. This is an
independently maintained package. It is not an official KTP SDK and is not
certified, maintained, or endorsed by NMCITRA.

| Module | Use it for |
|---|---|
| `kinetic_trust_service` | `Invocation`, `evaluate_invocation` and `revalidate_invocation`: evaluate one v3 request with your installed Library policy. See the [native wiring guide](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/docs/native-v3.md). |
| `kinetic_trust_service.v3.local` | Offline adapters for integration tests, used by the separate `kinetic-trust-reference` project. Evidence and credentials are simulated. The clock is real unless a test installs its own. Do not use them in production. |
| `kinetic_trust_service.evidence`, `kinetic_trust_service.issuance` | The [version 2.1 helpers](#version-21-helpers). |

## Who does what

Library decides. Your application supplies the evidence and acts on the
decision. Service only joins the two. It provides no network server, background
process, discovery, configuration system, persistence, retry loop or action
execution. The offline adapters use local SQLite files to show what a real
application must provide.

[Who owns each duty](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/docs/duties.md) lists the main duties that the v3
documents leave outside Library. See also the
[project terminology](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/CONTEXT.md).

## Building a conforming KTP application

Basic, Standard and Full name whole deployments. A calculation library or
composition package cannot claim one, and neither this package nor Library does.
[KTP-Conformance v3.0.0](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfcs-md/ktp-conformance.md)
defines the requirements. This table is orientation, not a checklist.

| Target | What the deployment must add |
|---|---|
| **Basic** | A Trust Oracle that computes trust and signs proofs that last at most 10 seconds, all five weighted Risk Factors, a Soul query for every action, an enforcement point that checks every protected request, and decision logging with a declared retention policy. |
| **Standard** | Basic, plus an Oracle mesh of at least four members, 2-of-3 threshold signatures, a chained Flight Recorder with audit queries, full trajectory chains, and federation. |
| **Full** | Standard, plus at least five geographically distributed Oracle nodes, 3-of-5 threshold signatures, external anchoring and multi-region replication of records, a formal security review, and penetration testing. |

Passing tests are evidence about the behavior they exercise. A Trust Proof is
not permission to act.

## Install

Python 3.11 or newer is required. The routinely tested support set is
CPython 3.11 through 3.15. Use sibling checkouts of both projects and run from
the Service checkout:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install '../kinetic-trust-library[v3-proofs]' .
```

Library and Service share a `major.minor` series that follows the KTP release
they implement. Patch versions advance independently.

## Test a checkout

```bash
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -t . -v
```

The suite issues, evaluates and records real v3 requests through the installed
Library. Its evidence sources are fixtures, and most tests move the clock by hand.
The tests of levels 2 and 3 are skipped unless `KTP_FROST_TOOLS` names the
directory of Library's built FROST tools.

Maintainers preparing a package publication must follow the
[PyPI release procedure](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/docs/releasing.md).

## Version 2.1 helpers

These modules compose Library's KTP v2.1.0 evaluation. They do not evaluate v3
requests. Import them from their own modules: the package root no longer exports
them. The published 2.1 packages stay pinned to the immutable KTP v2.1.0 tag.

### Direct evidence injection

The product supplies `product_declarations`: a tuple of complete, product- or
adapter-owned Library `ObservationDeclaration` values. These include source
identity, sequence, class-specific measurement facts, domain, and times; see
[Library's declaration documentation](https://github.com/tamed-autonomy/kinetic-trust-library/blob/main/CONTEXT.md)
and the
[declaration model](https://github.com/tamed-autonomy/kinetic-trust-library/blob/main/src/kinetic_trust_library/models/evidence.py).
The product owns external clients, configuration, credentials, and source
authenticity and completeness. Service neither creates nor repairs semantic
evidence.

```python
from datetime import datetime, timezone

from kinetic_trust_library.models.evidence import ObservationDeclaration
from kinetic_trust_service.evidence import EvidenceHost, EvidenceQuery


class ProductEvidenceAdapter:
    def __init__(
        self,
        declarations: tuple[ObservationDeclaration, ...],
    ) -> None:
        self._declarations = declarations

    @property
    def adapter_id(self) -> str:
        return "adapter:product-evidence"

    def collect(
        self,
        query: EvidenceQuery,
        /,
    ) -> tuple[ObservationDeclaration, ...]:
        return self._declarations


host = EvidenceHost((ProductEvidenceAdapter(product_declarations),))
observations = host.collect(
    EvidenceQuery(
        operation_id="operation:example:1",
        subject="urn:agent:example",
        cutoff=datetime(2026, 10, 7, 12, 0, tzinfo=timezone.utc),
    )
)
```

This is an integration skeleton: `product_declarations` must already exist.
`EvidenceQuery` carries an operational request, not evidence. `adapter_id`
identifies an integration and is never inferred as a declaration's `source_id`.
`EvidenceHost` calls adapters in registration order and stops at the first
failure, raising `EvidenceAdapterError` with that adapter's ID. It provides no
retry, evidence repair, or source-health inference.

### One-evaluation issuance

The product assembles a complete Library `EvaluationRequest` as `request`, a
`ProofIntent` as `proof_intent`, and a configured Library `TrustProofs` facade as
`proofs` with a caller-owned `ProofSigner` as `signer`. See
[Library's evaluation and proof examples](https://github.com/tamed-autonomy/kinetic-trust-library/blob/main/README.md).
`ProofIntent` supplies proof ID, resource, context hash, trajectory ID, and
requested lifetime; Library derives decision identity and issuance time from the
evaluation and bounds expiry.

```python
from kinetic_trust_service.issuance import (
    EvaluatedWithoutProof,
    IssuedProof,
    Issuer,
    RejectedIssuance,
)

outcome = Issuer(proofs).issue(
    request,
    proof=proof_intent,
    signer=signer,
)

if type(outcome) is RejectedIssuance:
    rejection = outcome.rejection
elif type(outcome) is EvaluatedWithoutProof:
    evaluation = outcome.evaluation
    core_capacity = evaluation.core_capacity
    envelope = evaluation.envelope
    record = outcome.record
else:
    assert type(outcome) is IssuedProof
    evaluation = outcome.evaluation
    core_capacity = evaluation.core_capacity
    envelope = evaluation.envelope
    record = outcome.record
    proof_token = outcome.proof
```

`Issuer` evaluates once. A rejected request returns `RejectedIssuance` without
a record or proof. A valid evaluation produces Library's deterministic
`DecisionRecord`; non-clear Soul assessments return `EvaluatedWithoutProof`,
while Soul-clear evaluations proceed to proof issuance and return `IssuedProof`.
Operational errors propagate to the caller, which owns recovery and
retry/reconciliation.

`evaluation.core_capacity` (Core Capacity Result) and `evaluation.envelope`
(Kinetic Envelope Result) are separate returned facts, not one combined decision.
On the Soul short path, `record.core_capacity_digest` and
`record.capacity_relation` are `None`.

A Soul-clear evaluation can receive a proof even when Envelope supervision is
`SILENT_VETO`. Proof is not permission. These outcomes and
returned records do not establish storage, acceptance, execution, or
enforcement. The product decides whether and how to store results, recover
from operational errors, enforce policy, or execute actions.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md). Community participation follows
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md), never in a public issue. Protocol
questions belong in the
[official KTP Discussions area](https://github.com/nmcitra/ktp-rfc/discussions).
