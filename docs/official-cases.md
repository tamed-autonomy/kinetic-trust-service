# The official KTP cases and the server

KTP v3.0.0 comes with
[35 files of cases](https://github.com/nmcitra/ktp-rfc/tree/v3.0.0/specifications/conformance).
Kinetic Trust Library [runs most of them](https://github.com/tamed-autonomy/kinetic-trust-library/blob/main/docs/traceability/ktp-v3-suite-inventory.md)
against its own functions. This page is about the [server programs](server.md). It
covers eight files that say what a running server has to do with a request, with a
breach, with somebody who stands behind an agent, or with what was done in the end.

`tests/server/test_official_cases.py` starts a real Oracle, enforcement point and
Flight Recorder, connects as an agent, and does what a case describes.
`tests/server/test_official_repairs.py` does it for the repair of breaches. Such a repair
takes days, so nearly all of its tests use the Oracle's own parts with a clock that the
test sets, and not the running programs. `tests/server/test_official_roots.py` does the
same for those who stand behind an agent. The cases are the released files, byte for byte.
Of their 316 cases, 163 are run in one of these ways. **This is not a claim of
conformance**, and nobody outside this project has checked it.

- Where a case gives numbers that cannot be made in a running zone, such as a trust of
  exactly 50, the test brings about the same situation with other numbers.
- Where a case is about a proof that this Oracle never signs, the test signs it with
  the Oracle's own key, and looks at the reason of the refusal. Such a proof is also
  refused if nothing is wrong with its content, but then for another reason.
- "Not run" means that no test sends it to the server. It says nothing about Library.

The other 27 files are not run against the server. Most are about what it
[does not do](duties.md#what-the-server-programs-do), such as hand-backs,
federation and sponsors. But `trust-proof-v3`, `readiness-lifecycle-v1` and
`zone-boundary-v1` also say something about a running server. So far only Library runs
them, and not every case of the second.

KTP-Conformance names five tests of its level Basic that these files specify:

| Test | File | Against the server |
|---|---|---|
| TO-B-005, how a proof ends | `outage-safety-v1` | In part: the end, the longest life, a connection from before, and no trusted time. Not a smaller quorum (`O14`), and no action that goes on when its proof has ended |
| CT-B-005, the five inputs and Soul | `core-levels-v1` | A missing input, and an unknown or vetoing Soul |
| PEP-B-002, trust against demand | `capacity-gate-v1` | In part: above, below and exactly at the limit. Not an earlier veto (`C15`), and nothing about estimates |
| PEP-B-005, Soul, an earlier veto, the tiers, supervision and tightened constraints | `core-levels-v1` | In part: Soul, Hibernation, Observer and Analyst. Not an earlier veto, the higher tiers or tightened constraints, and of supervision only `stable` and `silent_veto` |
| FAIL-001, the Oracle is away | `outage-safety-v1` | Nothing is done, also if somebody calls it an emergency |

KTP-Conformance also wants every level to pass all of `core-levels-v1`, and the cases
about capacity and proofs that belong to it. As this page shows, the server does not run
all of them. The RFC proposes more tests for Basic, but does not specify them yet.

## `native-transport-v1`

### Run

- `base-proof-exact-bytes`, `api-v1-with-native-selection`:
  A proof counts with exactly its bytes, and permits nothing by itself.
- `base-boundary-carrier`:
  The Flight Recorder accepts a decision that the enforcement point signed.
- `unsigned-boundary-geometry`:
  A permission that came without its signature is an error for the Flight Recorder. It
  keeps refusals without one, and counts them.
- `retired-factor-object`, `conflicting-artifact-version`:
  Claims in an older form do not count, even if the Oracle signed them.
- `enum-only-authorization`, `denied-enum-is-not-geometry`, `renamed-protobuf-not-migration`:
  An answer of the Oracle that only says "allowed" permits nothing.
- `flat-proof-disagrees-with-jws`, `flat-proof-even-with-matching-summary`:
  An envelope around a proof is no proof.
- `reserialized-proof-is-not-signed-bytes`, `failed-native-cannot-activate-legacy`:
  A proof that was written again does not count, and nothing older takes its place.
- `api-route-does-not-select-semantics`:
  A path such as `/api/v1/authorize` means nothing by itself.
- `missing-authenticated-api-mapping`:
  A text that describes a request is not that request.
- `unsupported-protobuf-request`, `unsupported-protobuf-response-only`:
  Other media types get 415 and 406.
- `legacy-websocket-subprotocol`:
  No WebSocket is opened, whatever its subprotocol is.

### Not run

- `base-request-json`:
  An agent sends no request in the form of `request-binding-v1`. The server makes it
  from the connection.
- `bare-v1-ambiguous`, `legacy-capability-list`, `unknown-transport-profile`:
  A caller cannot choose a version, a capability or a profile. There is one.
- `future-protobuf-name-without-artifacts`:
  About how a profile is published.
- `heartbeat-does-not-renew-proof`:
  There are no heartbeats.
- `legacy-route-isolated`, `migration-requires-fresh-evaluation`:
  The server has no older route and takes over no older permission.

## `request-binding-v1`

### Run

- `valid`, `reordered-parameters`, `whitespace`, `unicode-valid`:
  Another spelling of the same JSON is the same request, also with other letters than
  those of ASCII.
- `omitted-default`, `changed-parameter`, `unicode-distinct`, `array-order-is-significant`:
  Without a declared range, other parameters are another action.
- `resource-substitution`, `operation-substitution`:
  A proof is for one action, with one path and one method.
- `actor-substitution`, `proof-must-identify-executor`:
  A proof is for one agent, and the certificate says which one asks.
- `wrong-proof-issuer`, `wrong-proof-audience`:
  A proof of another Oracle or for another zone does not count.
- `invalid-proof`, `expired-proof`:
  A proof with a wrong signature or after its end does not count.
- `replay`, `same-id-changed-content`, `same-id-changed-proof`:
  A request ID counts once, also if the content or the proof is another one.
- `domain-separation`, `same-id-new-profile`:
  After a change of the replay domain it counts again, but not after one of the rules.
  This test starts the parts of the programs again, without a connection between them.
- `proof-jti-reused-new-request`, `jti-collision`:
  A proof can serve several requests, also with other parameters if the rules declare a
  range for them. But two proofs cannot share a name.
- `duplicate-parameter`, `lone-surrogate`, `invalid-utf8`:
  A body that is not exact JSON is refused.
- `oversized-request`, `oversized-id`:
  So is what is too long.
- `unavailable-state`:
  If the used request IDs cannot be read, nothing is done.
- `unavailable-carrier`:
  Nor if the decision cannot be signed.

### Not run

- `reordered-top-level`, `unknown-member`, `duplicate-top-level`, `missing-actor`, `unsupported-version`:
  About the outer form of the request, which the server makes itself.
- `nonfinite-number`, `unsafe-integer`, `boolean-demand`, `demand-substitution`, `unit-substitution`:
  About the demand. It comes from the signed rules, not from the agent.
- `profile-change`, `unknown-profile-member`, `classifier-boolean-is-not-number`:
  About the profile that classifies the action. This also comes from the rules.
- `veto-proof`, `undetermined-proof`:
  This Oracle signs no proof unless the Soul gate is clear. Such a proof would be refused
  before anybody reads its gate, because it does not say what its evidence says.
- `subject-substitution`, `audience-substitution`, `invented-domain`:
  The subject comes from the certificate, and the rest from the declaration of the zone.
- `request-digest-mismatch`, `proof-digest-mismatch`, `proof-jti-mismatch`, `undomained-proof-hash`, `undomained-request-hash`, `proof-bytes-substitution`, `unicode-digest-substitution`, `unknown-association-member`, `unsupported-association-version`:
  The server computes these digests itself, from what it got.
- `delegation-confirmed`, `delegation-missing`:
  An agent acts only for itself.
- `sha384-selected`, `hash-downgrade`, `profile-algorithm-downgrade`:
  The server uses SHA-256 only, and nobody can choose.
- `claimed-carrier-flag-is-not-signature`:
  A request has no such flag.

## `outage-safety-v1`

### Run

- `O01-expiration-equality`, `O02-expired-existing-session`, `O13-reforwarded-expired-proof`:
  A proof ends at its time, also on a connection where it worked before.
- `O03-long-operation-crosses-expiration`:
  A proof that ends while its request is decided does not count any more. An action here
  is one short write, so there is nothing to pause after that.
- `O04-unusable-proof-expiration`:
  A proof without a usable end does not count.
- `O05-trusted-time-unavailable`:
  Without a trusted clock nothing is done.
- `O06-risk-calculation-fails`:
  If a sensor is silent, there is no risk to compare, and nothing is done.
- `O07-standing-unknown`:
  An agent that the Oracle does not know gets nothing.
- `O08-emergency-label-without-policy`:
  To call something an emergency changes nothing.
- `O27-future-issued-ordinary-proof`, `O29-ordinary-proof-lifetime-over-ten-seconds`:
  A proof from the future does not count, nor one that lasts too long.

### Not run

- `O09-valid-preinstalled-activation`, `O10-emergency-cannot-override-capacity`, `O11-emergency-cannot-override-soul`, `O12-single-administrator-activation`, `O15-policy-introduced-during-incident`, `O16-candidate-roster-cannot-approve-itself`, `O17-policy-edited-in-place`, `O18-activation-replay`, `O19-policy-rollback`, `O20-revoked-emergency-authority`, `O21-durable-receipt-unavailable`, `O22-automatic-emergency-renewal`, `O23-incident-duration-cannot-reset`, `O24-incident-execution-count-cannot-reset`, `O25-action-scope-must-match-exactly`, `O26-review-and-ratification-cannot-be-forged`, `O28-continuing-emergency-action-loses-authorization`, `O30-level-three-digest-downgrade`:
  There are no emergency powers here, so nobody can activate, change or extend them.
- `O14-reduced-oracle-quorum`:
  There is one Oracle.

## `capacity-gate-v1`

### Run

- `C01-over-capacity-valid-profile`, `C05-above-equality-default`:
  An action that demands more than the trust bears is refused.
- `C04-at-equality-default`:
  So is one that demands exactly as much.
- `C03-below-equality-default`:
  One that demands less is done.
- `C06-zero-capacity-positive-demand`:
  Without any trust nothing is done.
- `C09-missing-capacity`:
  Nor if the trust cannot be measured.
- `C02-negative-profile-counterexample`, `C07-zero-capacity-zero-demand`, `C08-missing-demand`, `C10-negative-demand`, `C12-nonfinite-demand`:
  Nobody can declare such margins or such a demand. The programs refuse the rules.

### Not run

- `C11-negative-capacity`, `C13-nonfinite-capacity`:
  The server calculates the trust with Library, and gives it no such number.
- `C14-positive-conservative-estimate`, `C16-unknown-capacity-over-demand`, `C17-unknown-capacity-existing-regulated`:
  The server never estimates. Trust is measured or missing.
- `C15-preexisting-veto`:
  There is no earlier decision that a new one would start from.

## `core-levels-v1`

### Run

- `C01-over-capacity-valid-profile`, `C02-negative-profile-counterexample`, `C03-below-equality-default`, `C04-at-equality-default`, `C05-above-equality-default`, `C06-zero-capacity-positive-demand`, `C07-zero-capacity-zero-demand`, `C08-missing-demand`, `C09-missing-capacity`, `C10-negative-demand`, `C12-nonfinite-demand`:
  The same tests as for `capacity-gate-v1`. The server has only one level.
- `soul-veto`, `soul-unknown`:
  A veto or a missing answer of a framework ends the decision before any number counts.
- `missing-factor`:
  Without one of the five factors nothing is done.
- `soul-not-weighted`, `legacy-identity`, `renamed-legacy`:
  Nobody can declare Soul as a factor with a weight. The rules have no member for the name
  of a profile or for an older model, and an unknown member is refused.
- `proof-at-expiry`, `proof-over-lifetime`:
  A proof ends at its time, and does not count if it lasts too long.
- `tier-0`, `tier-21.999`:
  An agent without any trust hibernates, and also one that is just below 22.
- `tier-22`, `tier-57.999`, `tier-58`:
  From 22 on it is an Observer, also just below 58, and from 58 on an Analyst. A Mass
  Ceiling makes the trust exactly such a number. For the last two, a person stands behind
  the agent.

### Not run

- `C11-negative-capacity`, `C13-nonfinite-capacity`, `C14-positive-conservative-estimate`, `C15-preexisting-veto`, `C16-unknown-capacity-over-demand`, `C17-unknown-capacity-existing-regulated`:
  For the reasons under `capacity-gate-v1`.
- `prior-veto`:
  For the same reason as `C15-preexisting-veto`.
- `tier-71.999`, `tier-72`, `tier-84.999`, `tier-85`, `tier-100`:
  No agent of this server can be trusted with so much.
- `constraint-tighten`, `constraint-equal`, `constraint-relax`:
  The rules of this server cannot tighten the limits of a decision.

## `breach-reconciliation-v1`

The numbers of a case are those of its own zone. The tests compare how much a breach
takes from the standing that an agent has here, and use the capacity and the number of
breaches of a case where it gives them.

### Run

- `BR01-breach-no-record-readiness-refused`, `BR06-reissue-on-silence`, `BR39-ceiling-holds-before-the-record`, `BR11-post-breach-descendant-seeks-readiness`:
  Without a repair, no agent of the lineage can act again, however much time passes.
- `BR02-complete-record-permit-at-ceiling`, `BR07-anchored-record-silence-is-not-amendment`, `BR14-tier-cap-with-standing-untouched`, `BR15-pre-record-acts-offered-to-lift-ceiling`:
  After a whole repair it can act below its new ceiling. No silence, no time and no older
  act changes that ceiling.
- `BR09-record-unanchored`:
  A repair counts when the Flight Recorder has confirmed its record.
- `BR05a-readiness-from-pre-breach-evidence`, `BR05b-readiness-fresh-after-record`:
  Only a readiness test from after the repair counts.
- `BR12-ended-actor-sponsor-and-terminator-anchor`:
  Who answered for an agent that is gone repairs its breach. There are no sponsors here,
  so the owner does that alone.
- `BR13-repeat-breach-smaller-delta`:
  The next breach costs at least as much as the one before, also if the rules ask for
  less by then.
- `BR40-zone-containment-is-not-an-entry`:
  What the zone does to an agent is no breach of the agent.
- `BR03-verifier-is-breaching-party`, `BR18-zone-affected-authority-absent-or-verifier-not-independent`:
  Nobody verifies a repair in which they take part, and the authority of the zone is one
  of the parties if a breach affected only the zone.
- `BR04a-residual-harm-omitted`, `BR17-route-not-published-or-not-followed`:
  Without an answer of everybody whom the breach affected, a repair counts only if the
  verifier confirms that they were asked on the published way.
- `BR36-record-without-acknowledgment-incomplete`:
  Who answers for the agent has to acknowledge the breach.
- `BR04b-residual-harm-unrepairable`, `BR35-affected-party-declares-unrepaired-raises-delta`, `BR35b-affected-party-declaration-never-lowers-delta`:
  Harm that remains can only make a breach more expensive.
- `BR16-affected-party-declines-after-route`, `BR19-affected-party-attends-later-and-amends`:
  Who does not take part stops no repair, and can still come later.
- `BR20-seek-and-not-attend`:
  Who asks for a repair and does not come owes another breach. The operator enters it,
  and until then the repair does not go on.
- `BR37-affected-agent-terminator-declines`:
  Who answers for an affected agent has to come, or their own lineage has a breach.
- `BR22-stock-falls-only-on-record-index-falls-with-arrivals`, `BR27b-above-one-stock-falls-on-interval-records`:
  Only repairs make the number of open breaches smaller, also those that prove no
  capacity. The numbers of the first case are those of a zone that keeps its capacity
  without any repair. Here it gets smaller, so in the second window the index is higher
  than there. It also is in the third, because the breaches of the window before still
  count. After that nothing comes, and it is 0 as in the case.
- `BR27-crisis-landmark-stock-outruns-capacity`:
  Where twice as many breaches come as the zone can repair, its debt grows. It is a crisis
  only if that goes on in every window that counts.
- `BR28-one-lineage-barrage-capped-in-arrival`:
  One lineage cannot drive the whole zone with many breaches.
- `BR29-declared-capacity-not-demonstrated-revised-down`, `BR34-record-within-repairer-interval-not-demonstrated-capacity`:
  What the zone has shown counts, and not what it declares. Repairs of somebody who has
  not rested show nothing.
- `BR33-crossing-back-below-threshold-is-not-recovery`:
  Fewer breaches alone end no tier. The case has windows with 0.95 and 0.85 of the
  capacity. The test has 0.75 and 0.5, because breaches are whole here, and more than half
  would be an excess again. It also needs one window more: the one that pays for the
  excess does not count yet.
- `BR26-declared-criticality-invalid-against-measured-reproduction`:
  If repairs cause more breaches than the declared criticality allows, nothing goes on.
- `BR08-theater-delta-zero-on-hard-entry`, `BR23-repair-capacity-undeclared`, `BR41-profile-declares-zone-act-as-entry`:
  No program starts with a breach that costs nothing, without a capacity, or with a class
  of breaches that is an act of the zone.
- `BR25-silent-veto-storm-arrival-unchanged`:
  Refusals are no breaches, however many there are. The test sends 20 of them to the
  running server, and not 10,000. They come before the breach of the case, because with an
  open one no agent of this zone gets as far as such a refusal. The numbers of the case
  are compared without the programs.

### Not run

- `BR10-anchor-verifies-signature-algorithm-retired`:
  There is only one algorithm here, so none is retired.
- `BR21-root-above-unreconciled-count-opens-bond`, `BR21b-zero-count-reconciliation-reopens-sponsorship`:
  There are no sponsors.
- `BR24-index-heard-inward-not-outward`:
  A zone of this server is in no other zone.
- `BR30-crisis-declared-by-governing-authority-alone`, `BR31-tier-touches-the-precondition`:
  Nobody can declare an emergency or a contingency.
- `BR32-mutual-aid-verifier-not-independent`:
  There is no federation. Every verifier is checked in the same way.
- `BR38-operator-without-power-to-stop-is-not-the-party`:
  The declaration names an owner for every agent, and nobody who directs one for them.

## `external-root-v1`

People sign with keys of this zone, and with the names that it uses. So the tests compare
everything that a proof says about the root except the name of the person and the digest
over what they signed.

### Run

- `missing-instrument`:
  With nobody behind it, an agent gets no points for that.
- `attestation-current`, `attestation-expired`:
  An attestation counts until its end, and not in the second of its end.
- `attestation-without-cause-before-end`, `attestation-without-cause-at-end`:
  After a withdrawal without a cause it counts until the same end, as `non_renewable`.
- `attestation-pending-cause`, `attestation-sustained-cause`, `attestation-rejected-cause`, `attestation-misattestation`:
  After one for a cause it counts no more, whatever the judge decides.
- `attestation-unresolved-at-end`, `rejected-does-not-revive-at-expiry`:
  The end of the attestation does not change that.
- `attestation-without-cause-cannot-erase-cause`:
  Whoever has named a cause cannot replace it with a withdrawal without one. The Oracle
  refuses that, and it would not count either.
- `attestation-event-not-yet-effective`, `attestation-future-start`:
  The Oracle refuses what is dated later than now. In its database it would not count
  either.
- `attestation-over-installed-hop`, `invalid-deployment-hop`:
  The rules cannot allow a chain of more than 12. If they allow less than a chain has, it
  does not count, also if somebody signed it before.
- `attestation-signature-substitution`, `attestation-issuer-substitution`, `attestation-unknown-status`:
  Another signature, the key of somebody else, or a statement of an unknown kind gives no
  points.
- `zero-exposure`, `attestation-terminator-not-outside`:
  The Oracle does not take an attestation of somebody who can lose nothing, or whose
  institution is an agent.
- `attestation-sponsored-software`:
  An agent of an early generation gets nothing from an attestation. None can be registered
  here.
- `strongest-single`, `reordered-candidates`, `equal-strength-tie`, `withdrawn-strongest-use-backup`:
  Of several only the strongest counts, in whatever order they come. If it is withdrawn, the
  next one does. If two are equally strong, the smaller digest decides. That is not the
  one of the case, because people sign with other keys here.
- `proof-exp-equals-root-end`, `proof-outlives-root`, `attestation-projection-mismatch`:
  A proof can last until the end of the attestation, and no longer. What it says about the
  attestation has to be true.

### Not run

- `bond-current`, `bond-without-cause-before-end`, `bond-without-cause-at-end`, `bond-expired`, `bond-pending-cause`, `bond-rejected-cause`, `bond-sustained-cause`, `bond-unresolved-at-end`, `bond-over-installed-hop`, `bond-future-start`, `bond-unknown-status`, `bond-signature-substitution`, `bond-issuer-substitution`, `bond-projection-mismatch`, `bond-wrong-lineage`, `bond-wrong-sponsor`, `bond-event-not-yet-effective`, `bond-without-cause-cannot-erase-cause`, `bond-cycle`, `bond-terminator-not-outside`:
  They are about the bond of a sponsor. No agent of this server can have one.
- `attestation-cycle`:
  A chain has exactly two members here, the person and the institution, so it cannot come
  back to itself.
- `none`, `bond`, `bond-missing-kind`, `bond-missing-status`, `bond-missing-end_time`, `bond-missing-terminator`, `bond-missing-root_person`, `bond-missing-chain_length`, `bond-missing-bond_id`, `bond-missing-bond_digest`, `bond-missing-sponsor_id`, `bond-missing-bond_inputs`, `bond-non-renewable`, `attestation`, `attestation-missing-kind`, `attestation-missing-status`, `attestation-missing-end_time`, `attestation-missing-terminator`, `attestation-missing-root_person`, `attestation-missing-chain_length`, `attestation-missing-attestation_id`, `attestation-missing-attestation_digest`, `attestation-missing-attestor_id`, `attestation-missing-exposure_class`, `attestation-missing-declared_exposure`, `attestation-missing-anchored_capacity`, `attestation-non-renewable`, `none-missing-reason`, `none-with-declared_exposure`, `none-with-anchored_capacity`, `none-with-end_time`, `zero-capacity`, `negative-capacity`, `null-capacity`, `negative-exposure`, `null-terminator`, `zero-chain`, `above-maximum-chain`, `mixed-bond-claim`, `reject-active-zero-exposure`, `unknown-kind`, `named-human-is-not-institution-terminator`:
  They are about the form of one member of a proof. This Oracle makes that member with
  Library, and takes it from nobody.

## `execution-observation-v1`

A decision does not say whether its action was done. Only somebody who looks at the place
where actions are done can say that.

### Run

- `EO01-denial-with-dispatch-observed-is-a-bypass`:
  A report that is there after a refusal is recorded as a failure, and is a breach of the
  agent.
- `EO02-denial-with-no-observation-is-unverified-not-did-not-run`:
  A refusal has no observation, and no record says that its action was not done.

### Not run

- `EO03-permit-with-non-dispatch-is-recorded-as-not-executed`:
  This enforcement point permits an action and does it in one transaction. So there is
  never a permission without its action.
