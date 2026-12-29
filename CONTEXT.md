# Service vocabulary and ownership

The routinely tested support set is CPython 3.11 through 3.15.

**KTP Library**: The umbrella artifact, packaged as `kinetic-trust-library` and
imported as `kinetic_trust_library`. The current `3.0.0.dev0` build implements
against KTP v3.0.0.

**KTP-Core**: The formal protocol semantics and Library's internal core module,
not the umbrella artifact or a separate Service dependency.

**Service**: Packaged as `kinetic-trust-service` and imported as
`kinetic_trust_service`. It has two parts: synchronous helpers that compose Library
for a product, and the server programs below, which are a product themselves. Neither
is a semantic authority. Consumers can replace Service or call Library directly
without losing KTP semantics.

**Compatibility series**: Library and Service package `major.minor` versions
track the implemented KTP RFC series, with independent patch versions. Service
`3.0.0.dev0` depends on `kinetic-trust-library[v3-proofs]==3.0.0.dev0`. A package
patch release does not imply a new KTP specification version.

**Product**: The consuming system that owns source authenticity/completeness,
configuration, credentials, storage, retention, transport, retries,
reconciliation, observability, deployment, execution, enforcement, and human
interaction. The v3 Library documents sometimes call it "the Service", "the
host" or "the caller". See [who owns each duty](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/docs/duties.md).

**Invocation**: One v3 request with its proof, readiness and geometry artifacts
and the trusted invocation evidence that the product supplies.

**Server programs**: `kinetic_trust_service.server`. An Oracle, an enforcement point
and a Flight Recorder as separate programs on one computer, with commands for the
operator, the assessor and the agent. They are a product in the sense above, built on
the same Library. They are unfinished, and protect only a small store of reports. Among
other things, they cannot reconcile a breach, check a root outside the zone, hold a
sponsor's bond, collect a supervisor's signature, stop work that has begun, or run a
second Oracle. See the
[server guide](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/docs/server.md).

**Local adapters**: `kinetic_trust_service.v3.local`, an offline simulation of a
product's sources, Oracle, replay ledger, target and Flight Recorder for
integration tests. It is not a product.

**Flight Recorder anchor**: The newest record sequence and digest of a target,
kept in a database that the target's writers do not control. A shortened or
rebuilt history no longer matches it.

**Agent memory**: What the zone keeps about one agent between two readings: its recent
readings, from which its Hibernation state follows, and the score in its last proof.
The local adapters keep it in the replay database. An agent that nobody remembers
does not act.

If Service convenience conflicts with RFC-faithful Library semantics, Library wins and Service must change.
