# Who owns each v3 duty

Library's v3 documents leave work to "the Service", "the host", "the caller" or
"the consuming product". All four mean **the application that adopts these
packages**. None of them means the `kinetic-trust-service` package.

- **Library** computes and verifies. It returns decisions and never stores,
  sends, schedules or executes anything.
- **This package** passes one request to your installed Library policy. Its
  `v3.local` module also simulates several duties below so that integration tests
  can run offline. A simulation is an example, not something to deploy.
- **Your application** owns everything in the table. The table lists the main
  duties. The document for each policy you install may add more.

| Duty | Library document | What `v3.local` shows |
|---|---|---|
| Authenticate every source, key, registry and measurement before returning it as `Authenticated…` | [usage: Installed graph][usage] | Fixtures only. Nothing is authenticated. |
| Supply a trusted clock and its health | [evaluation: Flow][evaluation] | `SystemClock`, which notices being set back but does not check that the time is right. Tests install `SimulatedClock`. |
| Hold signing keys, rotate them and revoke old ones | [usage: Live proof keys and rotation][usage] | `LocalOracle`, with keys in memory. `rotate()` keeps the KTP-CRYPTO overlap and grace periods, and `revoke()` is immediate. |
| Revoke a single proof, and let every receiver see that at once | [usage: Revoked proofs][usage] | `LocalOracle.revoke_proof()`, in memory. The ID is forgotten with the Oracle. |
| Reserve each request once, and hold each proof ID to one proof, in durable state shared by every receiver | [evaluation: Flow, step 7][evaluation] | `ReplayLedger`, one SQLite file for every replay domain that one authority covers |
| Intercept every protected request and refuse it unless a current decision allows it | [usage: Installed graph][usage] | `ReportTarget` checks one kind of write |
| Commit the effect only while its grant, constraints and deadline still hold | [usage: release checks][usage] | `ReportTarget` locks its database, evaluates the action again, reads the clock, checks supervision, constraints and deadline, and writes in the same SQLite transaction. The grant is a fixture. |
| Keep each agent's Hibernation state from one reading to the next, in durable state shared by every receiver, and count a low score however late it is stored | [usage: Hibernation][usage] | `AgentMemory`, in the replay database. A lost file wakes the agent. |
| Keep the score of each agent's last proof | [usage: Trust velocity][usage] | `AgentMemory`, for the next proof under the same declaration. Here a declaration covers one operation, so proofs for others are not compared. |
| Configure every sensor feed, and authenticate and date each of its readings | [usage: Sensors][usage] | Modeled feeds that all answer now and report one level of stress |
| Set the zone's Mass Ceiling | [usage: The zone's Mass Ceiling][usage] | `zone_mass_ceiling` in the profile |
| Record every decision, including refusals and source outages | [evaluation: Source outages][evaluation] | `FlightRecorder`, for decisions at dispatch. `IssuanceJournal`, for every proof that was issued or refused. |
| Vouch for each software requester, and check the eligibility of every person | [evaluation: Human-origin eligibility][evaluation] | `software_requesters` in the profile. The human check is not shown, so a person's request is refused. |
| Collect the signed statements of whoever supervises an action | [evaluation: Evidence that supervision took place][evaluation] | Not shown, so an action above `stable` is refused. `Invocation` carries the statements. |
| Name the optional checks that were not installed | [evaluation: Checks that were not installed][evaluation] | `checks_not_installed` in each flight record |
| Keep the newest record digest where the recorded system cannot change it | [KTP-AUDIT, Tamper Detection][audit] | An anchor in the replay database. Production needs separate custody. |
| Retain, query and lawfully erase records | [KTP-AUDIT][audit] | Not shown |
| Store evidence data keys durably, and append signed evidence to the archive | [evaluation: Producing encrypted evidence][evaluation] | Not shown |
| Reserve sponsor capital across every zone, and supply each sponsor's identity level and other commitments | [usage: Person Root clarification][usage], [evaluation: Sponsorship admission][evaluation] | Not shown. The example agent has no sponsor. |
| Answer for every bond of an agent that sponsors others: its adjudicated violations, and the penalty rate that was signed | [usage: What a violation costs the sponsor][usage] | `Observation.obligations`. The bonds and violations are fixtures. |
| Store each agent's signed history records and resilience attestations, and have them signed | [evaluation: Signed trajectory history][evaluation] | Not shown. The history is a fixture. |
| Open, persist and close breach and reconciliation records, and supply the zone's current ones to both breach policies | [evaluation: Repair and re-entry records][evaluation] | A modeled audit with one possible breach. Opening, storing and reconciling breaches is not shown. |
| Serve the review routes for affected parties | [evaluation: boundary][evaluation] | Each denial records the declared route. Serving it is not shown. |
| Deliver hand-backs: escrow, retry, escalation, acknowledgment, and recording failures | [evaluation: Registered hand-back records][evaluation] | Not shown |
| Consume single-use grants and fence leases when committing | [evaluation: Conditional Clear][evaluation] | Not shown |
| Reserve and reconcile effect budgets, and record what the target observed | [usage: effect budget][usage] | Not shown |
| Authorize an exit from an enclosure, and limit what it discloses | [evaluation: Fresh enclosure-measured egress][evaluation] | Not shown |
| Deliver exposure records under a federation agreement | [evaluation][evaluation] | Not shown |
| Schedule, interrupt and recover running work | [usage: release checks][usage] | Not shown |

A row marked "Not shown" has no example in this package or in
`kinetic-trust-reference`. An application that selects the matching Library
policy must build that part itself.

[usage]: https://github.com/tamed-autonomy/kinetic-trust-library/blob/main/docs/native-v3-usage.md
[evaluation]: https://github.com/tamed-autonomy/kinetic-trust-library/blob/main/docs/native-v3-evaluation.md
[audit]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfcs-md/ktp-audit.md
