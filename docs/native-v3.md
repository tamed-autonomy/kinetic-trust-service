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

An action above `stable` also needs evidence that somebody supervises it. Work out
the level from the geometry, collect the supervisors' signed statements, and only
then call `evaluate_invocation` with them in `supervision_statements`: the call uses
up the request ID, even if a statement is missing. A person who
supervises also needs a claim in `supervision_human_claims`, and a person who asks
for the action needs one in `human_claims_bytes`. Pass `minimum_supervision` to
require a higher level than Library does. It cannot lower the level.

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
  SQLite replay database. Every receiver and every replay domain under one
  authority must share that database, because a proof ID may name only one proof
  across all of them. Several requests may use one valid proof. The database must
  be a file: one that SQLite keeps only for a connection, such as `:memory:`, is
  refused.
  A database from an earlier release is upgraded in place on first use, and then
  holds receivers of that release to the same rule. If it already holds two
  proofs with one ID, every action is refused as `RB_REPLAY_STATE`. Its
  reservations stay as they were, but the record of the refusal still adds the
  target's newest digest to that database.
  An upgraded database does not know which agents hibernate. Each one starts awake at
  its next issuance.
  An action whose proof was issued with another replay database is refused the same
  way: the file was then lost or replaced, and nothing shows which requests were
  used.
  The upgrade covers one file. Earlier releases asked for one database per replay
  domain, so an authority may have several. Stop every receiver and move all the
  reservations and all the `flight_head` rows into one file before you start them
  again. Choosing one file forgets the requests that the others reserved, and
  upgrading each file by itself keeps proof IDs apart that must agree.
* `Observation.soul` holds each declared sovereignty framework's own answer. One
  veto stops the action. So does one framework that does not answer or is left
  out. `Observation.veto` is the simple form: it answers for every framework.
  Any value of it but `True` or `False` counts as unknown, and nothing is then clear.
* `Observation.open_breach` tells whether the zone's audit holds a breach by this
  agent that nobody has reconciled. Any value but `True` or `False` means that the
  audit cannot tell. That refuses as `REPAIR_UNAVAILABLE`. Library asks at issuance
  and again at dispatch, and refuses as `REPAIR_UNRECONCILED`. The local audit is a
  model of a zone that has no other breaches and a declared repair capacity. The
  sovereignty frameworks are asked first, so neither a breach nor unusable evidence
  hides a veto.
* The product profile must declare a feed for every signal in `risk_factors`. A
  signal without one is unknown, so no proof supports an action. A Risk Factor for
  which no signal has a feed is refused as `UNSUPPORTED_DEPLOYMENT`.
  `Observation.stress` is what every modeled sensor reports, from 0 to 1. Each feed
  gives it as a raw value on its declared `source_range`, and Library normalizes it.
  A label, or a rule other than min-max, comes from the source already normalized. A
  signal may have several feeds. They back each other up in the order in which
  `feeds` declares them.
* `zone_mass_ceiling` in the product profile is the Mass Ceiling that KTP-ENFORCE
  requires of every zone. No agent's standing passes it, and every proof names it.
  Without it, each record lists `zone_mass_ceiling` in `settings_missing`.
* `Observation.obligations` holds every bond that the agent answers for as a sponsor,
  each as Library's `InstalledSponsorObligationsVerifier` reads it. An adjudicated
  violation lowers the agent's standing. Anything but a tuple means that the registry
  cannot tell. That refuses the proof as `SPONSOR_OBLIGATIONS_UNAVAILABLE`, and at
  dispatch the action as `SOFTWARE_SOURCE_UNAVAILABLE`.
* An agent whose score fell below 22 hibernates. It acts again after its score has
  been 24 or more for a whole minute without a veto, and until then every other action is
  refused as `SOFTWARE_HIBERNATING`. Each issuance and each evaluation is a reading. A
  reading speaks for ten seconds, so a longer silence starts the minute again. Times
  are whole seconds, so the minute can last up to a second longer. The agent still
  receives proofs, because a heartbeat needs one.
  The replay database holds the readings of each agent and zone, so that every
  receiver knows them. Actions of one agent may overlap, so a reading may be stored
  after a later one. The readings count in the order in which they were made. A low
  score or a veto counts however late it is stored, and can put an agent back to sleep
  that a later reading had woken. A good score counts only if it is stored within six
  seconds of a later one. An issuance whose clock is further behind the agent's last
  reading is refused as `CLOCK_UNTRUSTED`, and an action as `HIBERNATION_UNAVAILABLE`.
  An action is refused with that reason too if the database holds no readings of its
  agent. If the whole file was lost or replaced, the reason is `RB_REPLAY_STATE`. The
  next issuance then starts the agent anew, awake. So whoever can change or replace
  the replay database can wake an agent.
* `software_requesters` in the product profile names each requester that the
  product has authenticated as software. Library treats every other requester as a
  person and refuses the action as `HUMAN_POLICY_REQUIRED`, because this
  deployment has no human eligibility check.
* Service composes Library standing, classification, boundary, proof issuance,
  geometry, readiness and optional threshold verification. Library creates the
  Trust Proof and signed geometry carrier. Local assessor and decision adapters
  sign separate readiness evidence.
* `LocalOracle()` works at conformance level 1, Basic: ES256 proofs, SHA-256 and
  no threshold. `LocalOracle(2)` for Standard and `LocalOracle(3)` for Full also
  need `frost_tools`, which `prepare_action` uses for 2-of-3 or 3-of-5 FROST
  participation. Without those tools they raise `UnsupportedDeployment`. The level
  selects algorithms and checks. It does not make this example a conformant
  deployment.
* A signing key lasts one year. Nothing replaces it on its own, so call
  `LocalOracle.rotate()` at least seven days before the year ends. After the year,
  `prepare_action` raises `IssuanceFailure` with the reason `TP_TIME` until you do.
  A key never outlives its year, so a later rotation gets a shorter overlap and
  logs a warning. `rotate()` returns the time when the former key ends.
* `LocalOracle.rotate()` replaces the signing key as planned. This Oracle
  stops signing with the former key, and proofs that it signed stay valid. The key
  itself is valid for seven days of overlap, then only verifies old signatures for
  thirty more. If a key may be compromised, `LocalOracle.revoke()` stops it and
  its proofs at once and installs a new one. Pass a key ID to revoke a key that
  was already replaced. An ID that the Oracle does not know is refused. A key that
  is made while the clock is unhealthy starts its year at the first healthy reading
  of the shared clock, by an issuance or by a dispatch.
* `LocalOracle.revoke_proof(proof_id)` stops one proof at once, and leaves the key and
  every other proof alone. The action is refused as `RB_PROOF` with the proof's own
  reason `TP_PROOF_REVOKED`. This Oracle remembers the ID only while it exists. A
  product keeps it at least until the proof expires, where every receiver reads it.
* `PendingAction.dispatch(target)` evaluates again with the current
  source. Only a stable, current, request-bound result with the supported
  constraints can write. Nobody supervises this example, so an action that needs
  supervision is refused as `SUPERVISION_POLICY_REQUIRED`. Its recorded geometry names
  the level. Any limit other than its one
  ceiling is refused as `CONSTRAINTS_UNSUPPORTED`. `Outcome.dispatched` reports the
  actual effect.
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
* Each record names the agent, the action and its risk, the reason, the proof's own
  failure reason, and the frameworks behind a Soul stop. A denial also names the
  review route owed to the parties outside the zone whom it affects. `e_trust` is
  the score in the proof, if the receiver verified who signed it. `live_e_trust`
  is the score computed from live evidence. `hibernating` tells whether the agent
  hibernates after this reading, so the records show when it entered and left. That
  includes the records of issuances. `live_reading` holds the risk and
  capacity that Library compared at dispatch. A value that was not established is
  null. That includes a live score for which a measurement was missing.
* `recover_issuances(ledger)` returns a record of every proof that was issued or
  refused, including refusals for a veto, an outage, an unhealthy clock, an
  unsupported deployment or a mistake in the profile. Only a profile without a
  readable request ID leaves no record. Any other value that the profile lacks is
  null in the record. A proof is not released until
  its record is committed. A second proof with an ID that was
  already issued is refused as `PROOF_ID_REUSED`. This history is a digest chain in
  the replay database. Nothing outside that database shows when its newest records
  are missing, so the database itself needs separate custody. An issuance or a
  dispatch checks only the record of its own proof, because it holds the database
  that every receiver shares. Only `recover_issuances` checks the whole chain, and
  raises when a record is missing, changed or unreadable. Call it regularly.
* Over transport, a refusal has the status, `X-KTP-Veto` header and body that
  KTP-ENFORCE and KTP-CORE describe: an error code, the action's risk, the current
  trust score and tier, and what the caller can do next. It answers the request
  that was sent, while the record names the operation that was prepared. The status
  is 401 for a proof that was found missing, invalid or expired, even if something
  else was wrong as well, and 403 for every other refusal. If the evaluation itself
  fails, nothing was found out about the proof. The action's risk is null unless the
  request is exactly the one that was classified. The score and tier are null when
  the live score is unknown: the score in the proof is not a current one. A Soul
  stop comes before any measurement, so it shows the score in the proof. A
  Soul stop names its source. `de_dt` is how fast trust changes, in points per second,
  from the score in the proof to the live one. If both were read in the same second, it
  is what the proof says, which is the change since the agent's last proof under the
  same declaration. It is null when no two scores show it. The RFC has no code for
  missing evidence, a request that does not match, closer supervision or an open
  breach, so those use `POLICY_VIOLATION`. An agent that hibernates gets the tier
  `hibernation`, even while its score is higher, whatever refused its action. The code is
  `TIER_RESTRICTION` when Hibernation itself refused it. The tier is null when nobody knows whether
  the agent hibernates. A deployment that declares the hand-back gets no numbers in the
  reply. It also gets no reference to its hand-back, which this example does not
  deliver. The internal reason stays in the record. The reply describes the evaluation:
  the target can still refuse the write afterwards if time runs out or something
  changes.
* The receiver accepts only the exact artifacts that were issued. It refuses and
  records a substitute, over transport as well, without using up the real
  request's reservation. If the evaluation itself fails, the action is refused as
  `EVALUATION_ERROR`. If transport cannot deliver the action or its reply, it is
  refused as `TRANSPORT_ERROR`. The log then shows the error's type and place but
  not its message, which can quote private evidence.
* Every deadline follows one clock, which the Oracle and its receivers share. It
  is `SystemClock` unless you pass `clock=` to `prepare_action` or `LocalOracle`.
  Tests pass a `SimulatedClock` and move it. `dispatch` takes no time from its
  caller. An action works from issuance until its earliest deadline: the local
  evaluation lasts six seconds and the proof eight. After that it is refused and
  recorded.
* The target first waits until nobody else reads or writes its database or the
  replay database. Then it evaluates the action once more, so a revoked key, a
  veto or a lost source that arrived during the wait still stops the write. Last,
  it reads the clock, so time spent evaluating or waiting counts against the
  deadline. If the action's own key or proof is revoked during that evaluation, the
  target evaluates once more, so that the record names the reason. `revoke()` waits only
  for a write that already passed its last check. It refuses a late write as
  `NATIVE_EVALUATION_EXPIRED`. It refuses as `CLOCK_UNTRUSTED` if the clock is unhealthy
  or reads earlier than the newest record made with a healthy clock.
* Both databases stay locked during that last evaluation, so `read` must not use
  either of them. The agent's readings are read and kept through the target's own
  connection. `read` also needs a time limit of its own: other actions with the same
  target or replay database wait for it. A dispatch that cannot lock both within 30
  seconds raises `sqlite3.OperationalError`. It has then written nothing and
  recorded nothing. It still stores a low score that it had read, if it can lock the
  replay database within 30 more seconds. If not, only the error remains, so treat
  the error as a low score.
* These tools simulate a single-zone product with generated keys, modeled
  credentials, a fixed local report grant and optional loopback mTLS. They are
  for integration testing. Real products supply authenticated sources, policy,
  clock, key custody and target enforcement.

The local profile refuses declared enclosures because it lacks authenticated
parent evidence. When conditions have worsened since issuance, Library returns
`TRUST_INSUFFICIENT` if the action's risk no longer fits the live capacity,
`SOFTWARE_TIER_RESTRICTED` if the tier no longer permits it, and
`SOFTWARE_SUPERVISION_RAISED` if it now needs closer supervision. When `read`
fails, the breach check is the first to miss its answer, so the reason is
`REPAIR_UNAVAILABLE`. Every denial at dispatch is recorded, unless the recorder
itself refuses its history or cannot lock its databases. A veto, an open breach or
an outage during `prepare_action` is recorded and raises `IssuanceFailure`. No
fallback proof is issued.

[Who owns each duty](duties.md) lists what your application must supply.
