# Kinetic Trust Service

Synchronous Python helpers for composing
[Kinetic Trust Library](https://github.com/tamed-autonomy/kinetic-trust-library).
This checkout is the prerelease `3.0.0.dev0`. It implements against
[KTP v3.0.0](https://github.com/nmcitra/ktp-rfc/tree/v3.0.0) and requires the
matching `kinetic-trust-library[v3-proofs]==3.0.0.dev0` build. Every Library build
before the release declares that version, so install the commit that Service's
[CI workflow](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/.github/workflows/ci.yml)
names. The local example refuses to import with an older one.

Service is not a complete server yet. Its first parts are in
`kinetic_trust_service.server`. Library owns the KTP semantics, and you can call
it directly without losing any. This is an independently maintained package. It is
not an official KTP SDK and is not certified, maintained, or endorsed by NMCITRA.

| Module | Use it for |
|---|---|
| `kinetic_trust_service` | `Invocation`, `evaluate_invocation` and `revalidate_invocation`: evaluate one v3 request with your installed Library policy. See the [native wiring guide](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/docs/native-v3.md). |
| `kinetic_trust_service.v3.local` | Offline adapters for integration tests, used by the separate `kinetic-trust-reference` project. Evidence and credentials are simulated. The clock is real unless a test installs its own. Do not use them in production. |
| `kinetic_trust_service.server` | The first real server, in progress. It has the Oracle, the enforcement point and the Flight Recorder. So far they protect a small store of reports. `examples/one_report.py` sets up a whole zone and shows them at work, `examples/one_repair.py` what happens after a breach, `examples/one_attestation.py` how a person outside the zone stands behind an agent, `examples/one_agreement.py` how supervisors agree to an action, `examples/one_restore.py` how a zone comes back from copies, and `examples/one_standby.py` how a second Oracle takes over. See the [server guide](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/docs/server.md). |

The version 2.1 modules `evidence` and `issuance` are gone, because Library 3.0.0
has no version 2.1 code to compose. For KTP v2.1.0, stay on the published 2.1
packages.

## Who does what

Library decides. Your application supplies the evidence and acts on the
decision. Service only joins the two. Outside
`kinetic_trust_service.server`, it provides no network server, background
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

The server needs more packages: install `'.[server]'` instead of `.`. To run all
tests, install `'httpx[http2]'` as well.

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

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md). Community participation follows
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md), never in a public issue. Protocol
questions belong in the
[official KTP Discussions area](https://github.com/nmcitra/ktp-rfc/discussions).
