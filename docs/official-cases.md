# The official KTP cases and the server

KTP v3.0.0 comes with
[35 files of cases](https://github.com/nmcitra/ktp-rfc/tree/v3.0.0/specifications/conformance).
Kinetic Trust Library [runs most of them](https://github.com/tamed-autonomy/kinetic-trust-library/blob/main/docs/traceability/ktp-v3-suite-inventory.md)
against its own functions. This page is about the [server programs](server.md). It
covers five files that say what a running server has to do with a request.

`tests/server/test_official_cases.py` starts a real Oracle, enforcement point and
Flight Recorder, connects as an agent, and does what a case describes. The cases are
the released files, byte for byte. Of their 175 cases, 91 are run this way. **This is not
a claim of conformance**, and nobody outside this project has checked it.

- Where a case gives numbers that cannot be made in a running zone, such as a trust of
  exactly 50, the test brings about the same situation with other numbers.
- Where a case is about a proof that this Oracle never signs, the test signs it with
  the Oracle's own key, and looks at the reason of the refusal. Such a proof is also
  refused if nothing is wrong with its content, but then for another reason.
- "Not run" means that no test sends it to the server. It says nothing about Library.

The other 30 files are not run against the server. Most are about what it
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
| PEP-B-005, Soul, an earlier veto, the tiers, supervision and tightened constraints | `core-levels-v1` | In part: Soul, Hibernation and Observer. Not an earlier veto, the higher tiers or tightened constraints, and of supervision only `stable` and `silent_veto` |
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
  Other parameters are another action.
- `resource-substitution`, `operation-substitution`:
  A proof is for one action, with one path and one method.
- `actor-substitution`, `proof-must-identify-executor`:
  A proof is for one agent, and the certificate says which one asks.
- `wrong-proof-issuer`, `wrong-proof-audience`:
  A proof of another Oracle or for another zone does not count.
- `invalid-proof`, `expired-proof`:
  A proof with a wrong signature or after its end does not count.
- `replay`, `same-id-changed-content`, `same-id-changed-proof`:
  A request ID counts once. Here other content is another action, so it also comes with
  another proof.
- `domain-separation`, `same-id-new-profile`:
  After a change of the replay domain it counts again, but not after one of the rules.
  This test starts the parts of the programs again, without a connection between them.
- `jti-collision`:
  Two proofs cannot share a name.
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
- `proof-jti-reused-new-request`:
  The second request has other parameters. Here that is another action, and it needs its
  own proof. For the same action, one proof does serve several requests.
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
- `tier-22`:
  From 22 on it is an Observer. A Mass Ceiling makes the trust exactly such a number.

### Not run

- `C11-negative-capacity`, `C13-nonfinite-capacity`, `C14-positive-conservative-estimate`, `C15-preexisting-veto`, `C16-unknown-capacity-over-demand`, `C17-unknown-capacity-existing-regulated`:
  For the reasons under `capacity-gate-v1`.
- `prior-veto`:
  For the same reason as `C15-preexisting-veto`.
- `tier-57.999`, `tier-58`, `tier-71.999`, `tier-72`, `tier-84.999`, `tier-85`, `tier-100`:
  No agent of this server can be trusted with so much.
- `constraint-tighten`, `constraint-equal`, `constraint-relax`:
  The rules of this server cannot tighten the limits of a decision.
