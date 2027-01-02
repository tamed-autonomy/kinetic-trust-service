# Who owns each v3 duty

Library's v3 documents leave work to "the Service", "the host", "the caller" or
"the consuming product". All four mean **the application that adopts these
packages**. None of them means the composition helpers of `kinetic-trust-service`.

- **Library** computes and verifies. It returns decisions and never stores,
  sends, schedules or executes anything.
- **The helpers of this package** pass one request to your installed Library policy.
  The `v3.local` module also simulates several duties below so that integration tests
  can run offline. A simulation is an example, not something to deploy.
- **The server programs** of this package are such an application. They do
  [some of the duties](#what-the-server-programs-do), and are not finished.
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

A row marked "Not shown" has no example in `v3.local` or in
`kinetic-trust-reference`. An application that selects the matching Library
policy must build that part itself.

## What the server programs do

`kinetic_trust_service.server` does these duties for real, on one computer and for its
own store of reports. The [server guide][server] has the details and the limits.

| Duty | What the server does |
|---|---|
| Authenticate every source | Each program, sensor, operator and agent has a certificate of the zone. An assessor signs each readiness test. What an operator enters about an agent is the operator's word, and nobody checks it. |
| Supply a trusted clock | Compares the computer's clock with the declared time servers. Without any, nobody notices a clock that is wrong from the start. |
| Hold, rotate and revoke keys | Encrypted key files, with the overlap of KTP-CRYPTO |
| Revoke a proof | At once, for the one enforcement point |
| Reserve each request once | In the database of the enforcement point |
| Intercept every request, and commit only while everything still holds | For its own store. It does not protect any other system. |
| Keep the Hibernation state and the last score | In the database of the Oracle |
| Configure and date sensor feeds | The declared rules name each feed. A silent one is noticed. |
| Set the Mass Ceiling | Must be in the declared rules |
| Record every decision | In a chain of its own program. A decision has a signature if it came as far as a Decision Geometry. The guide says which attempts leave no record. |
| Keep each agent's history, and have it signed | What was done before the registration is the operator's word. After that the Oracle counts what the enforcement point has seen, with the stress that it measured itself, and signs an attestation for each act that earns something. The history is no signed chain that an agent can take along. |
| Observe what was done | The enforcement point reads each report again and records what it found. It also looks for reports that no decision permitted, and then permits nothing more until that is explained. Nobody else checks it. |
| Know whether the system can take an action now | The declared rules say how much of the trust the load, a slow stop and absent supervisors take away. The Oracle signs the result, and the enforcement point makes it again. A sensor reports the load. A supervisor counts as there if they asked for questions a short time ago. |
| Collect the statements of supervisors | The enforcement point asks the programs that the declaration names, and the agent itself. Each signs with the key of its certificate, and the record of the decision keeps that. Nobody checks that a supervisor is independent, or that it really looks. |
| Name the checks that were not installed | `checks_not_installed` in each record |
| Keep the newest record digest elsewhere | In part: each sender keeps its newest receipt and names it with the next record. There are no anchors in another system. |
| Notice that a database was set back to an old copy | If the operator declares a second place for a program: it writes there how far it has come, and compares both at each start. It then names what has to be entered again. If both places are set back together, nothing notices. The enforcement point also remembers how far the Oracle was, and permits nothing more if that has less than before. |
| Make copies, and restore them without bringing back what was taken away | Commands make encrypted copies, check them, and make a new program from one. It has another name, forgets what must not count, names what is missing, and does no work until the operator says that this is entered again. Nobody checks that word. Somebody has to run the commands, and to keep the copies and their key elsewhere. |
| Go on if the Oracle is lost | If the operator declares a second Oracle: it gets each change before that counts, and the enforcement point lets it take over after half a minute. There is no second enforcement point and no second Flight Recorder, and all of it is for one computer. |
| Retain, query and erase records | As declared, with holds |
| Breaches and their repair | An operator enters one, and orders its repair. Everybody signs on a computer of their own, and a verifier checks it. The record in the Flight Recorder closes the breach. The Oracle follows the tier of the zone, and enters by itself that the rules are broken if breaches recur. Nobody checks what a verifier says about their independence, except that they are no party and not the Oracle. The operator publishes the reproduction. |
| Hear what an agent contests | It can file against a breach or a decision about it, also while it is stopped. An operator answers within the declared days, and the status page says what is late. Who comes after the operator is only named. |
| Tell people outside how to ask for a repair, and which keys count | If the operator declares a directory, the Oracle writes signed files there every minute, and a command checks them. Showing them on a web server is left to the operator. |
| Somebody accountable behind an agent | A person outside the zone signs an attestation, and can withdraw it without the operator. The judge whom the rules name decides whether it was false. Nobody checks that the person, the institution and what they can lose are real, except the operator who enters it. |

**It does none of the rest**: people as requesters or supervisors, sponsors and their
bonds, encrypted evidence archives, review routes for anybody but agents, hand-backs,
single-use grants and leases, effect budgets, enclosures, federation, and work that takes time. It
refuses what would need them, or its rules cannot say it.

[usage]: https://github.com/tamed-autonomy/kinetic-trust-library/blob/main/docs/native-v3-usage.md
[evaluation]: https://github.com/tamed-autonomy/kinetic-trust-library/blob/main/docs/native-v3-evaluation.md
[server]: https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/docs/server.md
[audit]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfcs-md/ktp-audit.md
