# The KTP server

This is a guide to `kinetic_trust_service.server`. It is three programs on one
computer: the Oracle, the enforcement point and the Flight Recorder. Each has its own
files and its own system user.

**What it protects so far** is a small store of reports, to show the whole path from a
proof to an action. It is tested against
[some of the official cases of KTP](official-cases.md). Do not use it in production.
[One script](#the-agents-side) shows all of it at work.

It runs on Linux and macOS. Install it with its extra packages:

```bash
python -m pip install 'kinetic-trust-service[server]'
```

## Make a zone

The operator makes the zone once. The directory must not exist yet.

```bash
ktp-admin zone create /srv/ktp/zone --zone zone:example
```

`authority.pem`, `revoked.pem` and `operator.pem` in that directory are for every
program. The rest is in `private`: the encrypted keys of the authority and of the
operator, and a copy of each certificate. Only the passphrase opens the keys, and
nobody can recover it.

## Declare what holds in the zone

One signed file tells every program what the operator decided.

```bash
ktp-admin declaration draft /srv/ktp/zone > draft.json
ktp-admin declaration sign /srv/ktp/zone draft.json
```

`draft` prints the next version: the first one with default values, or the present
one with a higher number. Edit it before you sign it. The first one also has empty
places for answers that only you have. `sign` names the next one that is missing.

| Member | Content |
|---|---|
| `zone`, `version`, `authority` | The zone, a number that must rise, and the digest of the authority's key |
| `programs` | For each program its name, the address it listens on, its host name and its port. `witness` is a directory in [a second place](#a-second-place), and can be left out. The Oracle can have a [`standby`](#a-second-oracle). |
| `time_servers` | Host and port of each time server. The list can be empty. |
| `limits` | Connections, and requests in a second, that one caller may use. `daily_requests` is [how much of one agent is recorded in a day](#what-one-agent-can-have-recorded). Without it, that is 20,000. |
| `records` | How long the Flight Recorder keeps what, and why. See [below](#how-long-records-are-kept). |
| `replay_domain` | A number that goes into every Trust Proof. Proofs from before a change of it count no more. |
| `people` | The public keys of those who answer for agents, who verify a repair, who [stand behind an agent](#who-stands-behind-an-agent), and who judge that. It can be empty. |
| `supervision` | Who has to [agree to an action](#who-has-to-agree) that needs supervision. The lists can be empty. |
| `contests` | Within how many days there has to be [an answer to an agent](#what-an-agent-can-contest), and to whom somebody can turn if there is none or a wrong one. It can be left out. |
| `published` | A directory for [what people outside can read](#what-people-outside-can-read). It can be left out. |
| `rules` | What agents can ask for, and how trust is measured. See [below](#the-rules). |

Restart the programs after signing. A program refuses a declaration that is older
than the one it used last, or that has another content under the same number. The
same holds for the `rules`, which have a number of their own. Every reply names the
declaration in `X-KTP-Declaration`.

### The rules

You write each decision once. The programs make KTP's profiles and their digests from
it. `sign` also lets the Library check them, so rules that it would refuse later are
never signed. **The numbers in the draft are proposals.** They make the programs work
together. Nobody has tested whether they fit your zone.

| Member | Content |
|---|---|
| `version` | A number that must rise with each change of the rules |
| `software` | The versions of this package and of the Library. A program with other versions does not start. |
| `risk_factors` | For each of KTP's five factors its signals, how they are combined, and its weight. The weights add up to 1. |
| `sensors` | For each signal what is `calm`, what is `alarm`, and the `feeds` that report it |
| `soul_veto` | The frameworks that are asked before every action, and can forbid it, for example a law. At least one. |
| `external_root` | Who decides whether somebody attested something false, and how far away the root outside the zone can be |
| `boundary` | The resources, which classes of agents may act, and who outside can be affected |
| `mass_ceiling` | The most trust that anybody can have here |
| `margins` | How much room an action needs to be allowed, and what happens with less |
| `execution` | What the store and the zone have to be able to take before an action is done |
| `repair` | What a breach costs, how fast it is repaired, and how many the zone can bear |
| `assessors` | The public keys of those who test agents |
| `actions` | Everything that an agent can ask for |

**Empty places.** These you have to fill in: `soul_veto.frameworks`,
`external_root.adjudicator`, `boundary.jurisdictions` and `.authority_limits`,
`boundary.affected_outside`, `repair.route`, `assessors`, and for each action
`affected_outside` and the digest of the document that says how it is tested. Nobody
is affected outside? Then say so with an empty list.

**Sensors.** A signal is a number between `calm` and `alarm`, or one of the `labels`
that you give a stress from 0 to 1. `alarm` can be the lower number. The name in
`sensor` is the one in the certificate. The first feed counts. The others are its
backups, in that order, and each needs another sensor, another `group` and `evidence`
that it is independent.

**Actions.** An action is one method, one path and one content, and nothing else is
the same action. The method is `PATCH`, `POST` or `PUT`. The paths `/v1/…` and
`/.well-known/…` belong to the programs. `class` and `demand` say how risky it is, and
`limits.effectBytes` how large the content of a request can be. What counts is its
canonical JSON, without the spaces around it. A line feed counts two there, and a letter
beyond ASCII two to four. The store also keeps who sent it, when, and under which name.
These notes belong to this package, and do not count. The other two limits say how many
objects an action can change, and how many receivers it can reach. KTP wants all three.
An action here writes one report into one store, so write 1 for both. A higher number
permits nothing more.

Two more members say what happens if an action was wrong:

- `irreversibility` is a number from 0, easy to undo, to 1, which nobody can undo. It is
  part of the readiness test, so the assessor signs it.
- `consequence` is the kind of consequence in the words of KTP's hand-back
  specification. `Logistics` is for example a draft or a schedule, and `Coordination` an
  agreement between agents. The third kind, `Relational`, needs somebody who hands the
  action back. Nobody can do that here, so the rules refuse it.

The `checks` of each action need `rollback`: somebody has tried to undo it. Without a
way back that was tried, nobody can do the action.

**Before an action is done.** More trust does not help if the store is full or a stop
would come too late. KTP's software profile names six such conditions, and `execution`
says how this zone judges them:

| Member | Content |
|---|---|
| `load` | The signal that says how busy the store is. It needs a sensor in `sensors`, and can be one that a Risk Factor uses as well. Its feeds have an `interval_ms` of 1000 at least. |
| `longest_stop_ms` | How long a stop may take until the enforcement point has confirmed it, in milliseconds. 2000 at most. If it takes longer, nobody can do anything. |
| `max_age_seconds` | For how many seconds counts what was seen: `stop` is for the time that a stop has taken, and `supervision` for a supervisor who was there. At least 5 each. |
| `shares` | How much of the trust value each condition takes away if it is as bad as can be, from 0 to 1 |

The trust value for an action is multiplied with 1 − share × condition for each of the
four `shares`. With a share of 0.2 for `load`, a store that is half full leaves 90 percent.
The other two conditions have no share: an action that is new, or that nobody has tried to
undo, is refused. What is left can need [more supervision](#who-has-to-agree) than the trust
itself, or be too little for the action. [Below](#the-state-of-the-system) is how both
programs find that out.

**Free text.** One content means that every other text is another action with another
readiness test. With `parameter_range`, an action takes any content inside of the
bounds that you declare. The draft has none, because only you can say what an agent
may write:

```json
"parameters": {"text": "All programs are running."},
"parameter_range": {
  "version": "parameter-range-v1",
  "parameters": {
    "text": {
      "kind": "text",
      "min_length": 1,
      "max_length": 500,
      "characters": ["A-Z", "a-z", "0-9", " ", ".", ",", ":", "-", "\n"]
    }
  }
}
```

- `parameters` is then one example, and has to be inside too.
- Three characters with a hyphen in the middle are a first and a last one, with all
  between them. So `" -."` is not a space, a hyphen and a dot, but everything from the
  space to the dot, `$` and `&` too.
- `limits.effectBytes` has to be large enough. The draft allows 1000, and 500 line feeds
  need 1011 here.
- **One readiness test, one answer of each framework and one `demand` hold for all of
  it.** So they have to be right for the worst text that these characters allow. Nothing
  here reads a text before it is written.
- No other action can have the same method and path.
- Another range is another version of the rules, and needs new tests and answers.

Ranges are a rule of the Library and no part of KTP. [Its
specification](https://github.com/tamed-autonomy/kinetic-trust-library/blob/main/docs/parameter-ranges.md)
says what else can be declared, how the content is compared, and where this is our own
reading of the RFC.

**A report that comes in parts.** With `parts` beside the range, an agent can send a report
piece by piece, and [each piece is decided anew](#a-report-in-parts). The range needs three
more members then:

```json
"parameters": {"report": "r-1", "part": 1, "last": true, "text": "All programs are running."},
"parameter_range": {
  "version": "parameter-range-v1",
  "parameters": {
    "report": {
      "kind": "text", "min_length": 1, "max_length": 20, "characters": ["a-z", "0-9", "-"]
    },
    "part": {"kind": "integer", "minimum": 1, "maximum": 20},
    "last": {"kind": "choice", "values": [false, true]},
    "text": {
      "kind": "text", "min_length": 1, "max_length": 500, "characters": ["A-Z", "a-z", " ", "."]
    }
  }
},
"parts": {"longest_pause_seconds": 60}
```

- `report` is the name of the report, and has to have one letter at least. `part` counts from
  1, and its maximum is the most parts that a report can have: 2 to 100. `last` says whether
  this is the last one.
- `longest_pause_seconds` is how long the next part can take, 3600 at most. Then the report
  is thrown away. If [somebody has to agree](#who-has-to-agree) to a part, that takes its time
  as well, and nobody takes the question back when the report is over. So allow more than
  your supervisors need.
- **`limits.effectBytes` is for the whole report:** each part counts together with all that
  came before it. The draft allows 1000, and that is not enough for two long parts of this
  example. Twenty of them need about 11,000.
- `parts` belongs to what the assessor tests and the frameworks are asked about. So it needs
  new tests and answers if you change it.

**When a readiness test has to be repeated.** It counts for one version of the rules.
So every change of the rules ends it, and so does new software. After an upgrade
`draft` prints the new versions, and you sign again. If the new software needs to know
more than the old one, `sign` names what is missing. Two builds with the same version
number look alike, so give your own builds their own numbers. Changes outside `rules`,
such as another port, do not end a test.

**What the rules cannot say yet.** KTP knows more than this package does here: an
enclosure for agents, a policy about people, handing control back, an emergency
policy, demand that depends on inputs, and several Oracles that agree. `sign` refuses
members that it does not know.

## Give a component its certificate

A component makes its own key, so that no private key travels. Run these two
commands as the system user that will run the component:

```bash
ktp-admin secret create /srv/ktp/oracle/secret
ktp-admin certificate request --key /srv/ktp/oracle/tls.key \
  --secret /srv/ktp/oracle/secret --out /srv/ktp/oracle/tls.csr
```

The operator then decides what the certificate says. Whatever the request says about
a name is ignored.

```bash
ktp-admin certificate issue /srv/ktp/zone --request /srv/ktp/oracle/tls.csr \
  --kind oracle --name oracle-1 --host localhost --out oracle-1.pem
```

The kinds are `oracle`, `pep` (the enforcement point), `recorder`, `agent`, `sensor`,
`operator`, `auditor`, `supervisor` ([a program that agrees](#who-has-to-agree) to what
agents want to do) and `attestor` ([somebody outside](#who-stands-behind-an-agent)
who hands in a withdrawal without the operator). Only the first three can be servers,
and they need a `--host`. An agent needs its KTP identifier in `--agent-id`.

| Certificate field | Content |
|---|---|
| Subject CN, O, OU | Name, zone, kind |
| Alternative name, URI | `ktp:` and the KTP identifier. For all but agents that is `kind:zone:name`. |
| Alternative name, DNS or IP | The hosts of a server |
| Extended key usage | Client, and for the three servers also server |

These are the fields of KTP-TRANSPORT, with one restriction that this package
adds: an agent's certificate cannot belong to a server.

## What each program keeps

A program has a directory that only its own system user can open: `secret`,
`tls.key`, `tls.pem` and `state.db`. The database belongs to one program with one
name. It remembers the operator, and the highest number of the declaration, of its
rules, of the list of revoked certificates and of the clock that the program has seen.

- A program does not start if a file is missing, damaged or open to other users. It
  never makes a new database by itself, because an empty one would have forgotten
  everything.
- Only one program can use a database at a time.
- **Stop a program before you put a database back.** If another file takes the place of
  the database, or of one of the two files that SQLite keeps beside it, a program that
  runs does nothing more that needs its database, and ends within seconds. It would go on
  with the old file otherwise, which nobody finds any more. It gives SQLite's two files
  another name then, such as `state.db.former-1-wal`, because SQLite would mix them into
  the new database. If only these two are replaced, the other ones get a name such as
  `state.db.other-1-wal`, because SQLite would delete them. If you write into the old
  file instead of replacing it, as `cp` does, the program may not notice.
- SQLite's two files are `state.db-wal` and `state.db-shm`. A program that somebody has
  killed leaves them there, and they can have its newest changes. They belong to that one
  database, but nothing in them says so, and no program can notice it. So move them away
  before you put another `state.db` beside them. If you copy them, only the program's own
  user may have access to the copies, as with the database.
- A program refuses a zone whose operator's key has changed. There is no way yet to
  change that key.
- A program does not start with a certificate that is revoked or has ended. If that
  happens while it runs, its health page says 503.

**The clock.** A program trusts the computer's clock while it keeps step with a clock
that nobody can set, and does not run behind the newest time that the program has
stored. If the zone declares time servers, most of those that answer must agree with
it to a second. They are asked every five minutes. After an hour without an answer,
the clock is no longer trusted. The answers are not signed, so a network attacker can
stop a program this way. These numbers are this package's choice.

Declare time servers if you can. Without them, nobody notices a clock that is wrong
when a program starts. Also, a clock that was set by more than a second while a
program runs is not trusted again until you restart the program.

A program that ran with a clock in the future has stored that time, and will not
trust the right one. Set the computer's clock right, stop the program, and run this
as its system user:

```bash
ktp-admin clock reset /srv/ktp/oracle
```

Do this only after such a mistake. The stored time is what keeps expired rights from
becoming valid again. If the program has made a signing key in the meantime, replace
it. If the clocks of more than one program were ahead, two things decide
[what `verify` says later](#the-flight-recorder), and nobody can change that afterwards:

- **Begin with the Flight Recorder.** As long as its own clock is ahead, the next honest
  actions look as if somebody had entered old ones afterwards.
- **Let the enforcement point send its records** before you replace a key of the Oracle.
  Wait a minute, until its status page names no problem. Otherwise `verify` can hear of the
  end of the key before it sees a decision from before that.

When the Oracle starts again and trusts its clock, it brings back to now every date
in the future that it has stored for a breach, a repair, an agent, an act, the rules or
somebody who stands behind an agent. They keep their order. So each breach still belongs
to the rules and to the owner of its time. What was longer than a second becomes a second
or two, because nobody knows how long it really was. To make room, a date from just before
now can move a little too. The Flight Recorder hears which breaches, agents, acts and
attestations had a date in the future: how many, and the names of 500 of each.

What somebody has signed keeps its date, and so does the order of a repair. If a repair was
ordered and closed while the clock was ahead, nobody can say that harm remains before that
date.

To see what a program needs, ask it. `--as` names your own directory with `secret`,
`tls.key` and `tls.pem`:

```bash
ktp-admin program status /srv/ktp/zone --as ~/ktp recorder
```

**Room on the disk.** With less than 1 GiB, the status page warns. With less than
64 MiB, a program does no more work and its health page says 503.

**Two pages.** `GET /v1/health` is for everyone in the zone. It answers 200, or 503
when the program cannot work. `GET /v1/status` is for operators and auditors, and
names the problems. KTP-TRANSPORT also shows `mesh_status` on the health page. It is
left out, because one Oracle is no mesh.

### A second place

If the disk of a program is set back to an old copy, everything in that copy fits
together. The program would have forgotten which requests were used, which proofs and keys
were revoked and what an operator took away, and nothing on that disk would tell. So give
each program a small directory in another place, such as another disk, and name it in the
declaration:

```json
"oracle": {
  "name": "oracle-1", "listen": "127.0.0.1", "host": "localhost", "port": 8701,
  "witness": "/Volumes/second/ktp/oracle"
}
```

Each program needs a directory of its own that belongs to its system user and that nobody
else can open (mode 700). A symbolic link to one does not count. The program writes two
files there, within about a second after anything new:

| File | Content |
|---|---|
| `newest.json` | Which database this is, which run of its program writes here, and the number of its newest record |
| `changes.json` | Every change that can take something away from somebody: its time, its event, the agent, and what its record says of the action, the resource, the reason and all the rest, if that is not too long. A change goes when the Flight Recorder may forget its record, too, but after a pause of more than 31 days only if a time server confirms the date. Above 16 MiB the oldest ones go. |

Each file shows whether the other one belongs to it. The program also notes in its database
how far it has told the witness, before it does so. So the witness is only ever ahead of a
database that was set back. That stays so if such a copy works for a while without its
witness, and records more than is missing.

At each start the program compares them with its database. If the database is older, the
program does not start. It says how many records are missing, and which of those changes
have to be entered again. Both files and what the database holds stay as they are. Only its
tables get the form that the program needs, if an older version of it made the copy. If the
last second before a power cut did not get there, that is no mistake: then the database is
newer.

- **The place is not there.** The program does not start, because it cannot know whether
  anything is missing. While it runs, it looks there every ten seconds, and writes at least
  once a minute. The status page warns when that fails, or when the disk has not answered
  for a minute. After an hour the program does no more work. Nothing else waits for that
  disk. A program that ends gives it five seconds, and the next start does the rest.
- **Nobody will ever find it again.** If you are sure that the database is the newest one,
  stop the program and run this as its system user. The Flight Recorder hears of it.

  ```bash
  ktp-admin witness renew /srv/ktp/oracle
  ```

- **You move the witness.** Stop the program, move both files to the new directory, and
  declare it.
- **You move a program to another disk.** Stop it, move its directory, and start it. The
  witness stays where it is.
- **Somebody starts a copy while the program runs.** If the copy can serve, the program that
  was there first does no more work, and only the copy can start again. A copy that cannot
  serve, for example because the port is in use, changes nothing.
- **Somebody sets the database back while the program runs.** If another file takes its
  place, the program ends. If somebody writes into the same file, the program can notice
  that before it writes to the witness the next time. Then it does no more work, and the
  files stay as they are. It does not notice if SQLite still has newer changes beside it.
- **You take `witness` out of the declaration.** The program still notes what has to be
  named, for as long as the Flight Recorder keeps such records, and writes it when the
  witness is declared again. If you put back an old copy meanwhile, nothing can notice what
  is lost since the last time that the witness was written.

#### After a loss

The program says that its database is older than its witness, that another copy has used
the witness, or that the witness belongs to another database. The last one also comes if the
copy is from before the first start with this witness. First keep a copy of both files and
of what the program has printed. Then:

1. Look for the newest database, for example on the old disk. If you find it, use that one.
   Nothing else has to be done.
2. If it is gone for good, do not go on with the old database, also not with
   `witness renew`. It has forgotten which requests were used, so somebody could use them
   again. Make a new program from an [encrypted copy](#copies-and-the-way-back). The old
   database itself is a good source for one: put the files of the witness away, and run
   `ktp-admin backup make` for its directory before anything starts there again.
3. Enter again what was taken away. The program lists it, up to twenty changes with the
   names of their records, and `changes.json` has all of them. If it says that there can be
   older ones, or others that the witness never heard of, look in the Flight Recorder.

**What it cannot do.** If both places are set back together, for example as one virtual
machine, nothing notices. So the second place must not be part of the same snapshot. The
status page warns if both are on the same disk, as far as the computer tells. Somebody who
can write in both places can also deceive the program: the witness is there for mistakes
and for a restored disk, and not against the owner of the computer. The program looks at both
files again right before it replaces one, but it cannot notice somebody who writes in that
same moment. If the computer's clock is ahead by up to 31 days and nobody confirms the
time, changes can go that much too early, [as in the Flight
Recorder](#how-long-records-are-kept). After a power cut the
Flight Recorder can hear twice that a witness was renewed. All times and sizes here, and
the list of what is named, are this package's choice. KTP-RECOVERY only says that an old
copy must not bring back what was taken away.

A witness is not declared in the draft. Without one, `witness` on the status page is `null`,
and so it is in the record of each start.

### Copies, and the way back

The witness says that something is lost. It cannot bring it back. For that you need copies
on another disk. They are encrypted. Whoever keeps them sees only of which program and time
each one is, how many records there were, and how large it is.

**The key.** Make it on a computer of your own, once for the zone:

```bash
ktp-admin backup key recovery.key recovery.pub
```

Only `recovery.key`, with its passphrase, opens a copy. Keep it away from the programs and
from the copies, and in more than one place: without it, every copy is worthless. A program
needs only `recovery.pub`. The key is for X25519 and ML-KEM-768 together, by RFC 9180.

**A copy.** Run this as the system user of the program, while it runs, for each of the three
programs. By KTP-RECOVERY, even a zone of the lowest level loses at most an hour of the
Flight Recorder and of the trust scores. So let the scheduler of your system do it every
hour.

```bash
ktp-admin backup make /srv/ktp/oracle --zone /srv/ktp/zone \
  --key recovery.pub --to /Volumes/copies/ktp --days 30
```

- The copy shows the database at one moment. The command waits up to ten seconds until the
  Flight Recorder has confirmed everything. If it does not, the copy has the records that
  still wait. The program signs the copy with its certificate, and the command reads all of
  it again before it gets its name. The name has the whole identifier of the program, so
  several zones can use one place.
- The command reads the whole database first. If something in it is damaged, there is no
  copy, and the older ones stay. The program itself may not have noticed that yet, because it
  reads only what it needs. So let somebody see it when this command fails.
- With `--days`, at least 1, it deletes copies of the same program that are older, apart from
  the newest of them. So if the clock is ahead by years, the last good copy stays. A restored
  program has a new name, so it never deletes the copies of the former one: do that yourself.
  A copy still holds what the [retention rules](#how-long-records-are-kept) have deleted
  since, so do not keep copies longer than you need them.
- While it works, it writes the file `copying.db` in the directory of the program. That one is
  not encrypted, like the database beside it, and as large. It is deleted at the end, and at
  the latest by the next copy. If the program would have too little room beside it, the
  command makes no copy and says how much is missing.
- The program looks for its newest copy every few seconds, and tells the Flight Recorder of
  it. Once there was one, the status page warns if none was made for 25 hours.
- A copy has neither the secret of the program nor the key of its certificate. The keys with
  which it signs are in the database, but only that secret opens them. The certificate itself
  is in the copy, and is no secret.
- If the program does not run, the copy has the last time that its database knew. So an old
  database never makes a copy that looks new.
- The directory of the zone is no program. Copy it with ordinary tools whenever something in
  it changes, and keep it as secret as it is. Without the key of its authority you have to
  begin the whole zone again.

`ktp-admin backup check COPY --zone /srv/ktp/zone` shows of which program and time a copy
is, and that nobody has changed it. If that time is later than now, it says so: one of the
two clocks was wrong, and nobody knows how old the copy is. The command does not need the
recovery key. Only a restore shows that the key still opens it, so try that from time to
time, in a directory that you delete afterwards.

**The way back.** A restored program is a new one, with a new name, key and certificate.
Otherwise the former one could come back beside it, and nobody could tell them apart.

1. Restore the copy, as the system user of the new program. `--witness` is the second place
   of the former one, if you still have it:

   ```bash
   ktp-admin backup restore COPY --zone /srv/ktp/zone --key recovery.key \
     --to /srv/ktp/oracle-2 --name oracle-2 --witness /Volumes/second/ktp/oracle
   ```

   Never use a name twice. The command refuses the declared one and all that the copy knows,
   but it cannot know of a program that was restored after the copy and then lost. Add
   `--with-passphrase` if the files need [a passphrase](#signing-keys), also if the
   former program had one.
2. Revoke the certificate of the former program. `former.pem` in the new directory is the
   one from the copy. If you have issued a newer one since then, revoke that as well. Issue a
   certificate for `tls.csr` there.
3. Declare the new name. After a restore of the enforcement point, also declare a higher
   `replay_domain`: nobody knows which requests were used since the copy, and in a new
   domain they do not count. It does not start without that. If the program has a witness,
   give it a new directory, or put the old files away.
4. Start every program again. The restored one does no work for agents or other programs yet.
5. See what is missing, and enter it again. An operator can do that now:

   ```bash
   ktp-admin restored show /srv/ktp/zone --as ~/ktp oracle
   ```

   The copy knows the place of its newest record in the chain. So the Flight Recorder names
   all that it got after that, whatever the clocks said. If you gave a witness, its list comes
   as well. The command says when more can be missing than it names:

   - The Flight Recorder does not have that record, because it is a new one or was restored
     itself. Then it names all from two minutes before the copy.
   - It has already deleted what some of the records say.
   - The witness began after the copy, or had no room for more names.

   For the Flight Recorder itself there is only the witness. The list shortens long changes.
   This shows all of one:

   ```bash
   ktp-admin record show /srv/ktp/zone --as ~/ktp RECORD-ID
   ```

6. Say that this is done. The Flight Recorder keeps who said it and why. Now the program
   works:

   ```bash
   ktp-admin restored confirm /srv/ktp/zone --as ~/ktp oracle --reason "Entered one veto again"
   ```

If the new program is lost before that, restore it the same way. It then shows what is missing
since both copies. `examples/one_restore.py` does all this with three programs that are lost
at once.

What is different in a program that came back:

| Program | After the restore |
|---|---|
| Oracle | It has new signing keys, and no proof of the former one counts. What the operator had stopped or limited in the copy still is. Each framework has to answer again, and each agent needs a new readiness test. Every agent sleeps, because nobody knows whether it had to since the copy. It wakes up once it has asked for proofs for a good minute, at least every ten seconds, and was well each time. |
| Enforcement point | It has new signing keys. All open questions to supervisors are gone. [Reports in parts](#a-report-in-parts) that were not finished in the copy take no more, because the zone needs a new `replay_domain`. They are thrown away after you have confirmed the restore and their time is over. |
| Flight Recorder | It goes on with the old chain. Its next record is a `chain_gap` as in KTP-RECOVERY, and the other programs go on after that. How many records it lost is known only with a witness, and is a little too high if the former program had not told it of the newest ones in the copy. |

Records that waited for the Flight Recorder in the copy are not lost. The new program sends
them again as they are. If the former one had sent them after the copy, the Flight Recorder
knows them by their names, and the chain has them only once. If decisions are among them, the
new program first shows the public keys that the former one had for them, in records
`key_handed_over`, and retires these keys afterwards.

**What is lost.** Everything between the copy and the loss that nobody enters again:

- Acts that the Oracle had counted since then. The standing of an agent can only be lower
  for that, because its breaches are on the list.
- Agents that were registered since then. Register them again. They sleep at first, like all
  the others.
- How many requests each agent has made today. The [limit for
  a day](#what-one-agent-can-have-recorded) counts again from what the copy knew.
- Reports in the small store of the enforcement point. The Flight Recorder has their
  decisions, but not their text.
- Whatever a program had told neither the Flight Recorder nor its witness when it was lost.
  Usually these are the last two seconds.
- Records in the Flight Recorder. The other programs have deleted theirs once it had
  confirmed them.

**What it cannot do.** Nobody checks what you enter again, or that it is all. Somebody who
has stolen the key of a program's certificate can sign a copy with an earlier date, also
after you have revoked it. So look at the time of a copy, and take only copies from a place
that you trust. If you restore the Flight Recorder, replace the signing keys of the other
programs before you confirm, with the commands that the restore prints: it may have lost the
records that show such a key, or when one was revoked. A decision from between the loss and
the new key can stay without anybody who can check its signature, if the record with its key
is among the lost ones. Only one computer is supported. A [second Oracle](#a-second-oracle)
can take over by itself, but there is only one enforcement point and one Flight Recorder.

A record type for a gap exists in KTP-RECOVERY, but not in KTP-AUDIT. So `chain_gap` is an
event in a `system_event` here. KTP-RECOVERY wants it signed by the Oracle and kept for good.
Here nobody signs it, the chain holds it, and its content is kept for as long as you declare
for `system_event`. The form of a copy, all times here, and that a confirmation of the
operator is enough, are this package's choice.

## How programs call each other

A program checks the other one's certificate before it sends anything. The
certificate must name exactly the program that the declaration names, because
programs on one computer share a host name. It must also be valid at the latest time
that the caller ever trusted, and not be on the list of revoked ones.

Programs with different declarations refuse each other. So after you sign a new one,
restart all of them. Operators, auditors, agents and sensors are not refused.

## Signing keys

The Oracle has one key for Trust Proofs and one for readiness decisions, and the
enforcement point has one for its [decisions](#the-signature-of-a-decision). All of
them are P-256 keys and sign with ES256, which KTP-CRYPTO requires at Level 1. A
program makes its keys itself when it first runs with a trusted clock.

The operator changes keys while the program runs. This needs a certificate of the
kind `operator`. Keep its files in one directory, named `secret`, `tls.key` and
`tls.pem`, here `~/ktp-operator`:

```bash
ktp-admin key list /srv/ktp/zone --as ~/ktp-operator oracle
ktp-admin key rotate /srv/ktp/zone --as ~/ktp-operator oracle trust-proof
ktp-admin key revoke /srv/ktp/zone --as ~/ktp-operator oracle KEY --reason key_compromise
```

If the zone has [two Oracles](#a-second-oracle), each has keys of its own. `list` shows both,
`rotate` needs the name of one of them, like `--at oracle-2`, and `revoke` finds the one that
has the key, also if that one is not in charge.

- **Rotate** at least 7 days before a key's year ends. The status page warns 30 days
  before. The new key signs at once. The former one stays valid for 7 days, but not
  beyond its own year, and is listed for 30 more.
- **Revoke** a key as soon as it may be known to others. It stops at once, and the
  program makes a new one. Signatures of a revoked key fail for good.

After a new key of the enforcement point, a Trust Proof from before it does not count
any more, because the key was not yet valid when the Oracle issued that proof. Agents
get the next one within seconds.

If the computer's clock was ahead when a key was made, that key is not valid yet. The
program reports this as a problem. Set the clock right and rotate the key.

Every program with keys serves `GET /v1/keys` and `GET /v1/revocations` to everyone in
the zone. The second is the list of KTP-CRYPTO. The RFC does not say how that list is
signed. Here, the program's main key signs it as a compact JWS of the type
`ktp-key-revocation-list-v1`.

**Differences from KTP-CRYPTO.** It derives the key that encrypts other keys from
hardware identifiers and the boot time. A key like that could not be opened after a
restart, so a random secret file or a passphrase is used. It also asks for private
keys that are locked in memory and wiped after use. Python cannot promise that.
The private half of a key is deleted when its successor starts to sign. If something
reads the database just then, such as a backup, the program overwrites the deleted
content as soon as it can, and its log says so.

## The Flight Recorder

It keeps what the other programs decided, in an order that nobody can change without
being noticed. Make it as its own system user, get its certificate from the operator
as described above, and run it:

```bash
ktp-recorder create /srv/ktp/recorder --zone /srv/ktp/zone
ktp-recorder run /srv/ktp/recorder --zone /srv/ktp/zone
```

`run` stays in the foreground and ends cleanly on SIGTERM or Ctrl-C. With
`--with-passphrase`, `create` protects the files with a passphrase. Then somebody has
to type it at each start.

| Page | For | What it does |
|---|---|---|
| `POST /v1/flight-recorder/records` | Oracle, enforcement point | Stores one record and answers 202 with a receipt |
| `GET /v1/flight-recorder/records` | Operators, auditors | Searches, the oldest record first |
| `GET /v1/flight-recorder/chain` | Operators, auditors | Shows the chain without the contents, 1,000 records on a page |
| `POST /v1/flight-recorder/verify` | Operators, auditors | Checks the chain from `start_record_id` to `end_record_id`, at most 10,000 records |
| `GET /v1/flight-recorder/holds` | Operators, auditors | Shows the holds that count now |
| `POST /v1/flight-recorder/holds` | Operators | Places a hold |
| `POST /v1/flight-recorder/holds/end` | Operators | Ends the hold `hold_id` for a `reason` |
| `POST /v1/flight-recorder/date` | Operators | Confirms the `date` after a long pause |

An operator or auditor gets one answer after the other. Whoever asks for a second
thing meanwhile gets 429. Many large checks at once would keep the records of the
other programs waiting, and that stops the zone.

**A record** has exactly the members `record_id`, `record_type`, `timestamp`,
`agent_id`, `action`, `resource`, `supervision`, `reason`, `carrier` and `content`.
All can be null except the first three and `content`, which is an object for whatever
else belongs to the record. An `authorization_decision` also needs `agent_id`,
`action` and `supervision`. Numbers from 2^53 on are refused, because not every
reader of canonical JSON takes them. `carrier` holds a [signed
decision](#the-signature-of-a-decision) exactly as it was signed. The types and the
identifiers are those of KTP-AUDIT. It has no schema for the rest, so that is this
package's choice.

**The chain.** A search also returns what binds each record to the one before it, so
an auditor can compute everything again without this package:

- `content_hash` is the SHA-256 of the 32 bytes in `salt`, followed by the record as
  canonical JSON (RFC 8785).
- `record_hash` is the SHA-256 of this object as canonical JSON: `format` with the
  value `ktp-flight-recorder-chain-v1`, `sequence_number`, `record_id`,
  `record_type`, `sender`, `received_at`, `previous_hash` and `content_hash`.

KTP-AUDIT hashes the content itself. Here the chain covers only the content's hash,
so that a content can be deleted one day while the chain still holds. The random salt
keeps anyone from finding out what a deleted content was.

A search shows only records that still have their content. To follow the chain across
the others, read `GET /v1/flight-recorder/chain`. It has the members of `record_hash`
for every record, and in `deleted_by` the number of the record that says why a content
was deleted. `begins_after` names the last record that was cut off. `cursor` gives the
next page. This is recorded like a search.

`verify` counts the records whose place in the chain is right (`records_checked`), and
how many of them have no content any more (`contents_deleted`). `chain_unbroken` is
about the first, and `verified` is true only if no content is missing. KTP-AUDIT asks
that evidence which is gone never counts as verified.

**Signatures.** `verify` also checks the `carrier` of each record that has one. The key
for it comes from the chain itself: the same program must have announced it in a record
before that one, and not given it up in between. So this still works years later, when
the program has forgotten the key. The recorder [keeps the key](#how-long-records-are-kept)
as long as a decision that needs it. The signed part must also name the same decision,
agent and proof as the rest of the record. If the record says that the action was
permitted, the signed part has to say so too, and a missing signature is wrong.

Then the record also needs [what the Oracle signed](#the-state-of-the-system) about the
system:

- An Oracle of the zone must have announced the key for it, and no Oracle of the zone may
  have given that up by then. `ktp-admin key revoke` does this while the Oracle with the key
  still runs. There is no command yet for the key of an Oracle that is lost or stolen: it
  counts here until its year ends.
- It must name the same request, agent, session, action, resource, parameters, risk, proof
  and readiness test.
- It must have counted at the moment that the record names, and no longer than an Oracle
  lets one count. The record must be from about that moment, to a minute.
- It must permit what was done: the supervision, the sizes, and no more trust than the
  record has. What the record says of [the operator's restrictions](#stop-or-limit-something)
  must permit it as well.
- It counts for one record. And no action may be more than a minute older than an earlier one
  of the same program in the chain. `verify` notices both only if the two records are in the
  part that you ask for. It does not notice the second if it could not check the earlier
  action, or if the clock of the recorder was put back by more than a minute between them.
  If the clock of the program was ahead of the recorder's for the earlier one, the time
  when the recorder got that counts instead.

Two things cannot be seen here. Whether the Oracle has calculated it right needs the rules
of that time. And the Oracle signs before the enforcement point looks at everything again,
so some refusals also have such a decision. Whoever can sign for the enforcement point can
use it to say that the action was done, as long as the chain has no action of that program
from more than two minutes later. If the clocks of the Oracle and of that program were ahead
of the recorder's when it refused, this works for as much longer as they were ahead. So if
you suspect that, look for refusals with the same `request_id` as an action, and compare the
actions with what the target system shows.

Records of permitted actions from before the Oracle signed this are wrong here, because
they do not have it.

`signatures_checked` counts the right ones. `signatures_unchecked` counts those whose key
is not in the chain, or not any more, and in which nothing else is wrong. If the key was
deleted with the last decision of its time, a signature that it did not make is among them
too. And so is an action that the Oracle signed after the end of its key, if the recorder
got it before the time that it names: then a clock was ahead, and nobody can say what came
first.
`first_unchecked` names the first of these records. Whoever can sign for the enforcement
point can also name a key that never existed, so find out where such a key has gone.
`decisions_unsigned` counts the refusals that have no signature. A record of another type is
wrong if it has such a signature, or says that an action was permitted. `signatures_valid`
is false if one is wrong or missing, and `problem` says which is the first. It is null if
there is none to check, or if a key is missing, because then nobody can say it. `verified`
is true only if every one of them is right.

[Only a part of a decision is signed](#the-signature-of-a-decision). For all the rest,
such as the reason, the chain shows that nobody changed it since it came, and the
certificate of the sender shows who sent it.

A key that was revoked later still counts for the records from before that. For a key of the
enforcement point, before means the order in the chain. For one of the Oracle, it means
that or the time in the record, to a minute: the records of two programs come in any order,
and if a clock was ahead, a key can have signed at a time that came after its end. If it was
revoked because others may know it, decide yourself since when you do not trust it.

A wrong signature does not break the chain, and the recorder goes on: it stored what it
got. Look at the program that sent it. The recorder does not check signatures on its
own, only when somebody asks. One takes about 2 milliseconds.

**When something is wrong.** At each start the recorder checks its newest 100,000
records before it does anything else. If there are more, it then checks the whole
chain while it already works, and does so again every hour. It takes 100,000 records
every few seconds, so a chain with a hundred million takes more than an hour. If a
record was changed or is missing, it takes no new records and answers no searches, and
its health page says 503. As KTP-AUDIT asks, it repairs nothing. `verify` still works
then, and says which record is the first wrong one.

A chain cannot show that its newest records were cut off, for example because an old
copy of the database was restored. So a sender names its newest receipt with each new
record: `X-KTP-Last-Receipt: <chain_position> <record_hash>`. If the recorder does not
have it, it answers 409 `RECORDER_IS_BEHIND`, records which sender showed which
receipt, and stops working until its next start. A program with a wrong receipt can
stop it this way as well. The record `receipt_unknown` then shows which one it was.
If it has newer ones of the same sender, it answers `SENDER_IS_BEHIND`. The same
record sent again gets the same receipt.

**How records get there.** A program that decides writes each record into its own
database, in the same transaction as the work itself. It sends the oldest one first,
again and again until the recorder confirms it, and then deletes it. So a crash or a
lost connection loses nothing, and stores nothing twice. Such a program does no work

- until the recorder has confirmed the record of its start,
- while a record has waited for more than 60 seconds, or
- after `RECORDER_IS_BEHIND`, `SENDER_IS_BEHIND` or `RECORD_CONFLICT`.

Its health page then says 503 and its status page says why. The RFC asks that every
decision is recorded, but gives no time for it. The 60 seconds are this package's
choice. The start of each program and each change of a signing key are records too. The
record of a new key holds its public half, so old signatures can be checked long after
the program has forgotten the key.

**After a loss.** Never put back an older copy of a database. With [a second
place](#a-second-place) the program notices it.

- *A database is lost or old.* It would have forgotten which requests were used and which
  keys were revoked. [Restore an encrypted copy](#copies-and-the-way-back). If there is
  none, revoke the program's certificate, declare a program with a new name, and make that
  one with `create`.
- *The recorder's chain is broken.* Keep its directory as evidence, and restore a copy from
  before that. Without one, declare a recorder with a new name, and make it with `create`.
  The other programs begin a new chain there with the record of their next start. It knows
  no holds, so place yours again.

An old copy of the recorder's database can also have lost holds, searches and
deletions without a sign, if no other program has sent a record since. `hold place`
prints the identifier and the number of its record. Keep them. If `verify` does not
know that identifier, the hold was lost.

**Searching.** The filters are `agent_id`, `record_type`, `reason`, `result`
(`denied` for the supervision level `silent_veto`, `allowed` for the others), `record_id`,
`start`, and `end`, which is not included. `after` is the number of a record, and finds only
those that follow it in the chain. A text has at most 1,000 characters. A page has at most 100 records (`limit`) and about
512 KiB. `cursor` of one page gives the next one. A filter that does not exist is an
error, so that a mistyped one does not look like a complete result. Each search is
itself recorded, with who searched and which records they got.

**Still missing:** `anchors_verified` is 0: KTP-AUDIT also wants anchors in another
system, which KTP-CONFORMANCE requires only at its highest level. The records in the
database are not encrypted, so use a computer with an encrypted disk. KTP-TRANSPORT
also shows a page for many records at once and a filter for the environment. Neither
exists here. KTP-AUDIT also asks for exports for compliance reports, for queries about
what would have happened otherwise, and for one that reconstructs a decision. These
do not exist yet either.

### How long records are kept

KTP-AUDIT asks for a policy for each purpose, and KTP-PRIVACY knows no time that holds
everywhere. So the signed declaration has to say it, in `records`:

| Member | Content |
|---|---|
| `owner` | Who is responsible |
| `authority` | By what right the records are kept |
| `kept` | For each type of record, and for `chain`, the number of `days` and the `purpose` |

The draft proposes a year for most types, two years for the recorder's and the
programs' own events, and seven years for `soul_veto`, which is what KTP-AUDIT names
unless the law says otherwise. `sign` tells you if you declare less for them. **These are proposals and not legal advice.** Change
them to what holds for you.

- The time begins with the event, not with its arrival.
- Every hour, the recorder deletes the contents that are due. It first records which ones, by what declaration and why, in the same
  transaction. After a crash, both have happened or neither.
- What stays of a record is its line in the chain: the number, the identifier, the
  type, the sender, the time of arrival and the hashes. After the days of `chain`, the
  oldest of these lines go as well, and a record names the last one. `chain` needs at
  least as many days as the longest type.
- SQLite overwrites what it deletes, but can leave copies between the records that
  stay. So after deletions the recorder writes its whole file anew, once a day and
  after each start. Until then, whoever can open the file can still find remains. This
  takes a few seconds for each GiB, and the other programs keep their records
  meanwhile. It needs as much free room as the file has, there and in the system's
  directory for temporary files. Without that room, the status page says so.
- Free blocks of the disk can hold remains for longer. An encrypted disk helps there.
- The records about a key that signs decisions stay as long as one of its decisions
  still has its content, whether by the declared days or by a hold. They stay as well
  while the key can still sign. Those about a key with which an Oracle signs what it says
  about the system stay while there is a decision of any program from the time of that
  key, or from a day before or after it.
- The record of a deletion stays as long as a line that it explains. A content that is
  gone without such a record breaks the chain.
- While the chain is broken or the clock is not trusted, nothing is deleted.
- A new declaration counts from the next start on, also for the records that are there.

**Holds.** A hold keeps records longer than declared, for example during a dispute. It
covers the records that a search with the same filters finds, and those that still
come. It needs a scope, an authority, a reason, a reviewer, a date for the review and
an end, at most 366 days away. It ends by itself after the day in `--until`. If you still need it then, place a
new one, with a new reason.

```bash
ktp-admin hold place /srv/ktp/zone --as ~/ktp --agent-id agent:example:writer \
  --authority 'Court order 12' --reason 'A dispute about one payment' \
  --reviewer 'The head of audit' --review 2027-02-01 --until 2027-04-01
ktp-admin hold list /srv/ktp/zone --as ~/ktp
ktp-admin hold end /srv/ktp/zone --as ~/ktp hold-… --reason 'The case is closed'
```

Every hold and every end is recorded. When a review is due, the status page says so.

**After a long pause.** A clock that is a year ahead when the recorder starts would
delete everything of a whole year. So if the recorder has not worked for more than 31
days, it deletes nothing until a time server agrees with its clock, or until you
say what date it is. Look at a calendar, not at this computer:

```bash
ktp-admin clock confirm /srv/ktp/zone --as ~/ktp 2027-01-15
```

A clock that is wrong by less than that can still delete records too early by as many
days. Time servers prevent this too.

The Oracle forgets who took part in old repairs by the same rule. It needs the same
command with `--program oracle`.

**What this does not do.** Copies of the database that you make yourself keep what was
deleted here. Nobody can ask yet for the deletion of single records before their time,
which KTP-PRIVACY describes for personal data, and its encrypted form for such
evidence does not exist here either. So keep personal data out of the records:
identifiers, and nothing else about a person.

## The Oracle

It knows the agents of the zone and what the sensors report. From that it signs Trust
Proofs, and tells the enforcement point what it needs for each request. Make it as its
own system user, get its certificate, and run it:

```bash
ktp-oracle create /srv/ktp/oracle --zone /srv/ktp/zone
ktp-oracle run /srv/ktp/oracle --zone /srv/ktp/zone
```

| Page | For | What it does |
|---|---|---|
| `GET /.well-known/ktp-zone` | Everyone in the zone | Shows the zone, the address and key of the Oracle, and the transport profile |
| `POST /v1/trust-proofs`, `POST /v1/trust-proofs/{proof_id}/refresh` | Agents, for themselves | Signs a Trust Proof |
| `DELETE /v1/trust-proofs/{proof_id}` | The agent of the proof, operators | Revokes it |
| `GET /v1/trust-proofs/{proof_id}/evidence` | The enforcement point | Shows what a proof rests on, with the keys to check it |
| `POST /v1/facts` | The enforcement point | Measures again for one request |
| `GET /v1/agents` | Operators, auditors | Shows all agents, without their history |
| `GET /v1/agents/{agent_id}` | Operators, auditors, the agent itself | Shows one, with its present standing |
| `POST /v1/agents`, `PATCH` and `DELETE /v1/agents/{agent_id}` | Operators | Registers, changes and removes an agent |
| `POST /v1/sensors/{sensor_id}/readings` and `…/readings/batch` | The sensor of this feed | Takes one reading, or up to 1,000 |
| `GET /v1/sensors` | Operators, auditors | Shows who reports each feed, and who is silent |
| `GET` and `POST /v1/soul` | Operators, `GET` also auditors | Shows and enters the answers of the sovereignty frameworks |
| `GET` and `POST /v1/breaches`, `POST /v1/breaches/withdraw` | Operators, `GET` also auditors | Shows, enters and withdraws breaches |
| `GET` and `POST /v1/attestations`, `POST /v1/attestations/draft`, `…/case` | Operators, `GET` also auditors | Shows and takes attestations of people outside the zone, and writes down what such a person or the judge has to know |
| `POST /v1/attestations/statement` | Operators, attestors | Takes a signed withdrawal, or what the judge has decided |
| `POST /v1/breaches/key`, `…/order`, `…/statement`, `…/review` | Operators | Takes the key of somebody who was affected, orders a repair, takes what people signed about it, and gives the verifier all of that |
| `GET` and `POST /v1/assessments`, `POST /v1/assessments/enter`, `…/suspend` | Operators, `GET` also auditors | Shows and orders readiness tests, takes signed ones, and stops trusting one |
| `GET` and `POST /v1/restrictions`, `POST /v1/restrictions/lift` | Operators, `GET` also auditors | Shows, enters and ends [what you have stopped or limited](#stop-or-limit-something) |
| `POST /v1/contests`, `GET /v1/agents/{agent_id}/contests` | Agents, for themselves, `GET` also operators and auditors | Takes [what an agent says](#what-an-agent-can-contest) against a breach or a decision, and shows it with the answers |
| `GET /v1/contests`, `POST /v1/contests/answer` | Operators, `GET` also auditors | Shows all of them, 100 at a time, and answers one |
| `POST /v1/date` | Operators | Says what date it is, so that the Oracle forgets again what is due after a long pause |

Whatever the operator enters goes to the Flight Recorder, together with who entered
it. This also works while the Flight Recorder is away: the record waits. With a clock
that is not trusted, the Oracle takes nothing.

The commands below need the directory of a certificate of the kind `operator`, as for
the [signing keys](#signing-keys). `ktp-admin program status /srv/ktp/zone --as
~/ktp-operator oracle` warns about silent sensors, missing answers, open breaches,
actions that no agent can do, and agents that the rules do not entitle.

### Agents

```bash
ktp-admin agent draft agent:guarantor:7gen:optimized:a1b2c3d4 > agent.json
ktp-admin agent register /srv/ktp/zone --as ~/ktp-operator agent.json
```

Fill in the empty places of the draft first.

| Member | Content |
|---|---|
| `lineage_id` | Your name for the lineage. A breach holds for everything with the same one, so an agent that replaces another keeps it. |
| `metadata` | The `name`, the `purpose` and the `owner`. The owners are also who can answer for repairs in the zone. |
| `assurance_level` | 1 to 3, as KTP-IDENTITY defines them. The standing is at most 40 with level 1, 80 with level 2 and 95 with level 3. |
| `software` | The SHA-256 digests of the software, the model, the configuration, the tools and the permissions |
| `transaction_count` | How often the agent had acted before you registered it |
| `resilience_history` | How it did under stress before that. This is what earns it standing. |

**All of this is your word.** The Oracle cannot look into an agent. What it does here
[adds to that](#what-an-agent-earns). `agent list`,
`agent show`, `agent change` and `agent remove` do the rest. `change` takes a file
with only the members that change. The registration of a removed agent stays in the
database, because a breach can show later.

The class of the agent has to be in `rules.boundary.entitled_subjects`. An agent of the generations 0 to 2 needs the bond of a sponsor. Nothing here keeps
such bonds yet, so these agents are refused. The answer to a registration also leaves
out the tier, the bond and the credential that the example of KTP-TRANSPORT shows. A
tier follows from each measurement, and the credential is the certificate.

**By itself, no agent can do more here than an Observer:** read what is public, and
write logs. This follows from the formula of KTP-CORE. Stress that an agent has
survived gives 70 points at most, and it takes ten times as much for every 10 points
more. The Oracle takes 500 events from you for one agent. If all of them are crises of the
highest risk, that gives a standing of about 37. An Analyst needs 58, and an Operator
72. KTP gives up to 30 more points for [somebody outside the
zone](#who-stands-behind-an-agent) who stands behind the agent. With both, an agent can be
an Analyst, and never an Operator. The status page names the actions that no agent can do.
If you register an agent with a history that did not happen, all of its proofs say
something false.

| Crises of risk 0.9 | 0 | 2 | 20 | 50 | 100 | 200 | 500 |
|---|---|---|---|---|---|---|---|
| Standing | 0 | 12.8 | 22.6 | 26.5 | 29.5 | 32.6 | 36.5 |
| With the most that somebody behind it can add | 30 | 42.8 | 52.6 | 56.5 | 59.5 | 62.6 | 66.5 |

What the sensors report takes something off for each action. Below 22 an agent hibernates,
and can send heartbeats only.

#### What an agent earns

Each report that an agent has written here counts as a transaction. If the zone was under
stress, it also earns the agent something, which KTP-IDENTITY calls Proof of Resilience:

1. Right before the enforcement point permits an action, the Oracle measures the stress of
   the zone and the risk of the action. It keeps both.
2. The enforcement point does the action, sees the report again, and records
   [that it was done](#what-was-really-done).
3. Once the Flight Recorder has that record, the enforcement point tells the Oracle. It
   says nothing about the stress, because the Oracle has its own measurement.
4. If the stress was above 0.3, the Oracle signs an attestation. The Flight Recorder gets
   it as a record of the type `attestation`.
5. With the receipt for that, the act counts.

This takes some seconds. No stop of a program loses an act or counts one twice. If the
Oracle does not take what it is told, the status page of the enforcement point says how
many acts wait and why.

| Stress of the zone | Above 0.3 | From 0.5 | From 0.7 | From 0.9 |
|---|---|---|---|---|
| What an act adds to the score | Its risk | Twice its risk | 5 times | 10 times |

A score gives `10 · log10(1 + score)` points, 70 at most. So a single act means much to a
new agent and little to an old one. Time takes nothing away. KTP-IDENTITY also wants 1,000
transactions for a standing above 50, and 10,000 for one above 70.

- **Only what was seen counts.** A refusal is no transaction. Neither is a report that was
  gone or different when the enforcement point looked again.
- A [report in parts](#a-report-in-parts) is one act. It counts when its last part was
  seen, with the stress at that moment.
- An act without a measurement is a transaction and earns nothing. That happens if the
  Oracle hears of it more than seven days later, or if the power failed right after the
  measurement. If the agent was registered more than once, such an act does not count at
  all, because nobody knows which registration it belongs to.
- A request earns once, however often it was measured before it was permitted.
- The Flight Recorder can have an attestation that never counted. An agent that ends its
  own proofs at the wrong moment leaves one, and a second one follows that counts.
- The Oracle keeps every act for as long as it has its database, about half a kilobyte
  each. The standing at any earlier time follows from them.
- KTP-IDENTITY also names good behavior in Adaptive Dormancy, and a recovery. Neither earns
  anything here. An agent could ask for something dangerous only to be refused.
- An agent that you remove and register again begins with what you say then. An act that
  was measured before does not count for the new registration. The breaches of the agent
  stay, because they belong to the lineage.

```bash
ktp-admin agent acts /srv/ktp/zone --as ~/ktp-operator agent:guarantor:7gen:optimized:a1b2c3d4
```

shows what you said and, apart from that, what was seen here, with the newest 100 acts. An
agent can ask for its own at `GET /v1/agents/{agent_id}/acts`.

**If an act was none,** take it back. Its name is the one in that list:

```bash
ktp-admin agent correct /srv/ktp/zone --as ~/ktp-operator DECISION --reason 'How you know that'
```

The agent then has what it would have without that act, and its proofs end. If it broke a
rule after that act, that [breach can cost more](#what-a-repaired-breach-costs) now,
because the standing at that time was lower. It never costs less, and no correction gives
an agent more after a repair than its acts since then. Library also reads the greatest
stress that the agent ever had. After a correction that is the first act of the worst kind
that is left, so the number can be lower than it was, but it means the same. The Flight
Recorder gets a record with your name and the reason, and the attestation stays there as it
was. You cannot undo a correction, and **nobody can add an act**.

### Who stands behind an agent

A person outside the zone can say that they lose something of their own if this agent is
not what they say it is. KTP-CORE calls that an external attestation. It needs an institution
that can call the person to account, such as an employer. It gives the agent points for as
long as it lasts, a year at most.

Before that, the declaration needs two things. The keys of these people and of the judge
belong in `people`, and `rules.external_root.adjudicator` names the judge. That is whoever
decides whether something attested was false. The judge cannot stand behind an agent, and
nobody can stand behind an agent for which the judge answers. The name of somebody who
stands behind an agent starts with `person:`, such as `person:dana`. These people and the
judge make their keys themselves, as for [a repair](#the-repair-of-a-breach), but with
`ktp-vouch key`.

**What you change in the declaration later can end the points at once.** An attestation
counts only as long as the key that signed it stands in `people`, and lasts until the end
of the attestation at least. Who signs also signs the name of the judge. If you name
another judge, everybody has to sign again. As long as an attestation does not count for
one of these reasons, the Oracle takes no withdrawal and no decision about it either. The
status page says so. **So do not change the judge or a key while somebody has withdrawn
for a cause.** That person cannot sign again before the first judge has decided, or before
the attestation has ended.

1. You write down for the person what they stand behind:

   ```bash
   ktp-admin attestation draft /srv/ktp/zone --as ~/ktp-operator AGENT_ID \
     --out draft.json
   ```

2. The person signs it on a computer of their own:

   ```bash
   ktp-vouch attest draft.json --key dana.key --out signed.json \
     --institution licensing_body https://example.com/board \
     --exposure 'A license to practise' --loses 1 --of 1 --unit license \
     --until 2027-06-30
   ```

   The points are 30 times the part of it that they can lose, `--loses` divided by `--of`.
   KTP counts only what really ends for this person if they lose it, and what nobody can
   take over, insure or pay back. So money seldom counts, and a license does.
3. **Before you enter it, make sure that the person, the institution and the loss are
   real**, and that the person knows what they signed. The Oracle cannot do that. It
   checks the signature, the names and the times.

   ```bash
   ktp-admin attestation enter /srv/ktp/zone --as ~/ktp-operator signed.json
   ```

If several people stand behind an agent, only the one with the most points counts, and they
are never added up. A new attestation of the same person replaces their last one. It has
to be signed after everything that they and the judge have said about the others. After a
withdrawal, it has to be signed after the end of the withdrawn one, or after the judge has
decided about the cause.

**Enter these files in the order of their dates.** In another order, something can end that
did not have to. A withdrawal for a cause ends every newer attestation
of the same person, and a decision of the judge ends those that were signed before it. The
person then has to sign again. A withdrawal without a cause is refused if there is a newer
attestation, because then that is the one to withdraw. If somebody signs two attestations in
the same second, the one that you enter last counts.

If the lineage, the name, the purpose or the owner of the agent changes, or if you remove
the agent, all of its attestations end, because these people have signed for something
else. What was signed before that does not count for the agent afterwards, even if you
change it back. That is a choice of this package.

`attestation list` shows them, with `--all` also those that are over. The status page warns
two weeks before nobody stands behind an agent any more. A Trust Proof never lasts longer
than the attestation behind it, and its record says what became of each one.

The Oracle deletes an attestation, with all that was said about it, after the days of
`reconciliation` in `records.kept`. It waits at least 366 days after the last signature,
and until the breach for a cause is repaired and its names are deleted. The Flight Recorder
keeps its records of them for as long as any `system_event`.

**How it ends.** Only the person can withdraw it, and that needs no consent:

```bash
ktp-vouch withdraw signed.json --key dana.key --out withdrawal.json --without-cause
ktp-vouch withdraw signed.json --key dana.key --out withdrawal.json \
  --cause 'It wrote about people who had not agreed' --happened 2027-02-03T08:00:00Z
```

- **Without a cause**, it counts until its end, and that is the notice. The same person
  cannot stand behind this agent again before.
- **For a cause**, it ends at once. For KTP-REPAIR the cause is a breach of the agent, so
  the Oracle enters one, of the class `withdrawal-for-cause`. **As with
  [every breach](#breaches), that can stop the whole zone.** The person was harmed by it,
  and takes part in the repair. A cause also counts if a newer attestation has replaced
  this one, but not if it happened after the agent had changed. The agent can read the cause.

You cannot take that breach back with `ktp-admin breach withdraw`, because somebody else
has signed it. Only the judge can find that there was no cause.

You enter the file with `attestation statement`. If the person has a certificate of the
kind `attestor`, they do that themselves, with `ktp-vouch send`. So nobody has to trust you
to pass it on. Such a person can stop the zone, just as you can.

**What the judge decides.** `attestation case` writes down all that was signed. The judge
answers with `ktp-vouch decide case.json --key judge.key --out decision.json`, with a
`--reason` and one of these in `--finding`. You enter that as well:

| Finding | What it means |
|---|---|
| `sustained` | The cause was real. The breach stays until its repair. |
| `rejected` | There was no cause. The Oracle takes the breach back. |
| `misattestation` | Something in the attestation was false. If this answers a withdrawal, the breach is taken back too. |

The judge cannot decide about a breach if they answered for the agent when it happened, or
if they do now. It then stays until its repair. None of the findings brings the attestation
back. The judge can also find a `misattestation` if nobody has withdrawn anything, or if a
newer attestation has replaced this one. After the end of the attestation KTP takes no
decision any more. If a cause is still open then, the Oracle records that, and the breach
stays until its repair.

KTP lowers the standing of whoever attests something false, and calls it a breach. People
have no standing in this version, so the status page tells you to take their keys out of
`people`. Then nothing that they signed counts any more.

### Sensors

A sensor sends `{"timestamp": "2027-01-15T08:00:00Z", "value": 12}` to the feed that
the rules give it. The time is when it looked. `confidence` can only be 1, because
KTP does not say what a lower one would change. Only the newest reading of a feed
counts, and none is stored on the disk. After five reports that did not come, a feed
is silent. If a signal has no reading at all, nobody gets a Trust Proof.

**Report something.** `ktp-sensor` reads a number, or a word that the rules declare, and
sends it. Your directory needs `secret`, `tls.key` and `tls.pem` with a certificate for a
sensor:

```bash
ktp-sensor report /srv/ktp/zone --as /srv/ktp/monitor anomaly --value 12
ktp-sensor report /srv/ktp/zone --as /srv/ktp/monitor anomaly --every --file /srv/monitor/anomaly
ktp-sensor report /srv/ktp/zone --as /srv/ktp/monitor anomaly --every --run measure-anomaly --short
```

With `--every`, it goes on as often as the rules declare for this feed, until a signal ends
it. Let your system start it. An old number never becomes a new one:

- **A file** counts from when it was written. So write it again for each measurement, also
  if the number is the same. Write another file beside it and rename that, so that nobody
  reads half of it. Other users must not be able to write it.
- **A command** counts from when it began. Its standard output is the reading, and it has to
  end with 0. After the time in which the feed falls silent, it is killed with everything
  that it has started. If the system shows a value in a file, such as below `/sys`, use
  `--run cat`.
- **Both can name the time themselves:** `{"value": 12, "timestamp": "2027-01-15T08:00:00.000Z"}`.
  Do that on a disk that keeps only the second of a file, if there can be two in one.

It says each trouble once, with the time, and also when it is over. After each trouble it
reads the files of the zone and its certificate again. So it goes on by itself once there is
a declaration that knows the feed, or a word that the source says.
A program of your own can use `Sensor` in `kinetic_trust_service.server.sense`.

**A silent sensor.** A second feed for the same signal can stand in for the first one. Then
every decision goes on as before, and nobody would notice that the next silence stops the
zone, or lets each action go on only if somebody agrees to it. So the Oracle records when a
feed falls silent (`feed_silent`) and when it reports again (`feed_reports`), with the feed
that counts then. The status page warns as long as it lasts. After a start, and after the
clock was not trusted for a while, each feed has its usual time for the first report.
KTP-AUDIT has no record type for this, so these are events in a `system_event`.

### Answers of the sovereignty frameworks

Until each framework of the rules has answered about an action, nobody can do it.

`ktp-admin soul list` shows which answers are missing, and what an agent could send. Give
that to whoever answers for the framework, and enter the answer:

```bash
ktp-admin soul answer /srv/ktp/zone --as ~/ktp-operator \
  FRAMEWORK OPERATION clear --until 2027-02-01 --reason 'Who answered, and how'
```

An answer counts to the end of the day that you name, for 31 days at most, and only for
the action as the rules describe it now. If that has a range, the answer is about
everything inside of it, and a framework that would forbid some of it has to answer `veto`.
`veto` in place of `clear` forbids the action. It also needs `--type`, and in
`--authority` the web address of whoever forbids it.

### Breaches

```bash
ktp-admin breach enter /srv/ktp/zone --as ~/ktp-operator AGENT_ID act-outside-decision \
  --at 2027-01-15T08:00:00Z --affected zone:example --reason 'What happened'
```

The agent [can read the reason](#what-an-agent-can-contest), but not whom it affected. So
name nobody in the reason who has to stay unknown.

The Oracle also enters one by itself, if the enforcement point finds
[something that was done after a refusal](#what-was-really-done).

**An open breach stops every agent of its lineage. It stops the whole zone too, as long
as the zone has not repaired any breach in the time that counts.** That time is
`windows` times `window_seconds` in `rules.repair`, a week in the draft. A breach ends
with [its repair](#the-repair-of-a-breach). `ktp-admin breach withdraw` is only for
something that never happened. A breach that follows from
[a withdrawal for a cause](#who-stands-behind-an-agent) is up to the judge.

To stop one agent without stopping the zone, remove it or suspend its readiness tests.
If you find out later that it was a breach, you can still enter it. It then belongs to
the lineage that the agent had at the time of `--at`.

`standing_at_breach` in the record is calculated when you enter the breach, from the
registration that held when it happened, and from who stood behind the agent then. An
attestation of then counts only if the declaration of now still has its key and its judge.

`--affected` names somebody who was harmed. If that is an agent, use its KTP
identifier: its owner at the time of `--at` then takes part in its place, whatever you
have changed since. If only the zone was harmed, name the authority of the zone. One
breach can name 100 of them, with 64 KiB for all of the names.

#### What breaches mean for the whole zone

KTP-REPAIR lets a zone act only as long as it can repair what happens in it. `ktp-admin
breach list` shows the open breaches, and `--all` the closed ones as well. Above them it
shows the account of the zone, which never names a person:

- the [tier](#the-tiers-of-a-zone-that-does-not-keep-up) of the zone
- how many breaches there are to repair, and how that has changed in one window. That is
  the running one or the one before it, whichever had more breaches for what the zone can
  repair.
- the capacity: how many the zone can repair in one window. That is
  `rules.repair.capacity`, or less if the zone had open breaches and repaired fewer. With
  an open breach and no repair it is 0, and the whole zone stops. What the same person
  repairs within `rest_seconds` closes the breach, and does not count here.
- the breach index: the breaches that came in one window, divided by the capacity, times
  `rules.repair.criticality`. One lineage counts for at most the `lineage_share` of the
  capacity. With the draft, the breaches of a single lineage therefore never bring the
  index above 1. What is above 1 is the excess, and adds pressure to every decision
  about every agent. **Time does not remove it, only more repairs do.** Another
  declaration does not remove it either. But each window counts by the rules that hold
  when it ends. So a new `criticality` also counts for the breaches of the same window.
- the reproduction: how many breaches come from repairs. That is each
  `seeking-without-attendance`, each repair after which somebody says that harm remains,
  and each time that [the rules were broken](#rules-that-are-broken), divided by all
  breaches of that time. KTP-REPAIR has no formula for it, so this one is ours. We divide
  by at least ten, so that one such case does not stop a zone with few breaches. With more
  than `rules.repair.criticality` permits, no agent can act. With the draft that is a
  quarter.

The status page warns when more breaches come than the zone can repair, and tells how
the number of open ones has changed. KTP-REPAIR asks you to publish the reproduction. No
program does that for you.

This is what you declare for it in `rules.repair`. A window ends at a multiple of its
length since 1970, so with the draft at midnight UTC:

| Member | Content | Draft |
|---|---|---|
| `route` | Where a breach is reconciled, for example a web address. Whoever was harmed has to find it. | empty |
| `window_seconds` | How long one window is | a day |
| `windows` | How many windows count together: 60 at most, and no more than 40 years | 7 |
| `capacity` | How many breaches the zone can repair in one window | 4 |
| `criticality` | How bad a breach is here: the zone wants to be able to repair this many times what comes | 2 |
| `lineage_share` | How much of the capacity the breaches of one lineage can use up | 0.5 |
| `rest_seconds` | How long one person rests after a repair before the next one shows a capacity | 0 |
| `recurrence` | How many breaches of one class [break the rules](#rules-that-are-broken) | 3 |
| `recovery` | When a zone has recovered from a tier. See below. | |
| `classes` | For each class of breaches what it costs. See [below](#what-a-repaired-breach-costs). | |

#### The tiers of a zone that does not keep up

KTP-REPAIR has three of them. They compare the breaches that come in one window with the
capacity, where one lineage counts for at most its `lineage_share`:

| Tier | It begins with |
|---|---|
| `reserve-gone` | more than the capacity divided by `criticality`. With the draft that is half of it. |
| `debt-growth` | more than the capacity |
| `crisis` | twice the capacity or more, in each of the last `windows` windows |

**Fewer breaches alone end no tier.** The zone has to recover, and shows that over
`windows` whole windows, a week in the draft. `rules.repair.recovery` says what each of
them has to show:

| Member | Content | Draft |
|---|---|---|
| `margin` | The breaches are below what begins the tier by this part of the capacity | 0.1 |
| `open` | At most this many breaches are open at its end | 0 |
| `raised` | Fewer repairs than this were amended in it, because harm remained | 1 |
| `away` | Fewer breaches than this were a `seeking-without-attendance` | 1 |

There may also be no excess left: only repairs make it smaller, and not that no more
breaches come. So a tier begins at once, and ends at the end of a window. The zone is then
in the next lower tier, unless the same windows end that too.

New rules end none. The windows from before them do not count for it, and the excess stays.

A zone that has repaired nothing yet has a capacity of 0. **With the draft, open breaches
of two lineages are then enough for `reserve-gone`**, and those of three for
`debt-growth`. KTP-REPAIR has no number for such a zone, so this is a choice of Library.

A tier forbids no agent anything. The breaches do that already. But it breaks the rules.

#### Rules that are broken

For KTP-REPAIR, rules under which breaches recur are a breach themselves, of whoever made
them. The Oracle enters that without being asked, as a breach of the zone of the class
`broken-rule`:

- with the third breach of one class in the time that counts, if `recurrence` is 3
- when the zone gets into a tier, or into a higher one, unless a tier has broken the same
  rules already

It keeps which breaches led to this. Each breach counts for the rules under which it
happened, whatever you declare later. So breaches under two sets of rules do not add up,
and the same breaches do not break the next rules as well. If some show only after a
change, they still break the rules of their time. A new breach under rules that are broken
already belongs to that. How many it takes follows from the rules of their time, as
KTP-REPAIR says, and the time that counts from the rules of now. KTP-REPAIR does not say
what counts if the rules change in between, so this is a choice of these programs. Rules
count from the moment in which the Oracle has started with them and trusts its clock.

A tier is different: one that begins or rises after a change counts against the new rules,
with all breaches behind it.

A breach of the rules lowers the standing of no agent. But it counts in the
[reproduction](#what-breaches-mean-for-the-whole-zone), and **too many of them stop every
agent of the zone**. With the draft, a quarter of at least ten breaches is too much, so
the third such case is. With a `criticality` near 1 a single one can be enough. A higher
`criticality` ends that at once: it says that this zone needs more reserve, and is another
rule at the same time.

Nobody can withdraw a breach of the rules while the breaches that led to it still stand.
If some of those never happened, withdraw them first. For a class, fewer than `recurrence`
must be left. The rules were never broken then, and nobody can order a repair of them any
more: withdraw this breach too. For a tier it must be none, because nobody can say which
of them made the difference, and while the tier goes on those that came later count as
well. That the pattern is over, or the tier, repairs nothing.

The status page warns until the rules are repaired. That takes other rules, and
[a repair](#the-repair-of-a-breach) with these differences:

1. Repair at least one of the breaches that led to it. The order names those repairs, the
   newest 1,000 at most, because KTP-REPAIR wants a change of the rules to say what it
   comes from.
2. Declare other rules, and restart the programs. If you have changed them since they were
   broken, this is done. A higher `version` alone is no other rule, and neither are rules
   that are broken in the same way themselves before the verifier has signed. As with every
   change of the rules, all agents need new readiness tests.
3. Say in the order what you have changed, and why it helps:

   ```bash
   ktp-admin breach order /srv/ktp/zone --as ~/ktp-operator BREACH_ID \
     --verifier 'Example Audit Ltd' --out order.json \
     --amendment 'An agent may write one report a day, and not every minute'
   ```

4. You answer for the rules. So your own key belongs in `people` too, and its `person` is
   the name of the zone. Make it with `ktp-repair key … --person zone:example`.
5. Everybody is asked whom the broken rules bound: the owner of each agent that was
   registered at some time between the breach of the rules and their change, or whose
   breach led to it. Rules are broken with the last breach that it takes, even if the
   Oracle hears of that much later, and by a tier when the Oracle sees that. If you go
   back to rules after their repair, they are broken again from that moment. It does not
   matter if that agent is gone since, or has another owner.
   Who came only after the change is not asked. As with every agent that was harmed, **an
   owner who does not answer commits a breach**, once the verifier confirms that the route
   was followed. That is a breach of the lineage for which they answered at that time.

The order names one agent for each owner and lineage, and not all of them. Nobody loses
standing with it. The breaches from before the change do not count again, unless you go
back to the old rules. If the rules change once more before the verifier has signed, or if
the broken ones have bound somebody else since, you need another order. This version cannot
repair rules that bound the agents of more than 100 people, or so many lineages that their
names need more than 64 KiB. There is also no contingency and no emergency of KTP-REPAIR,
which a zone could declare in a crisis.

### The repair of a breach

Everybody signs on a computer of their own, with a key that no program of the zone has.
The Oracle only collects that.

1. Whoever takes part makes a key, and gives you the second file:

   ```bash
   ktp-repair key repair.key --person team-reports --out team-reports.json
   ```

   `--person` is the name that the zone uses: for the owner of an agent the `owner` in
   its registration. Make sure that the file comes from this person. The keys of owners
   and of verifiers belong in `people` in the declaration. For somebody who may
   verify a repair, set `verifies` to `true`. You enter the key of anybody else for one
   breach only:

   ```bash
   ktp-admin breach key /srv/ktp/zone --as ~/ktp-operator BREACH_ID customer.json
   ```

   Another key replaces that one, and ends what was signed with it. The first one never
   counts again for this breach. An entered key also ends when the declaration names
   this person, or gives the key to somebody else. A key is that of one person.
2. You order the repair, and send the file to everybody in it. The verifier has to be
   independent of all the others, and never is one of them. The Oracle refuses whoever
   takes part or answers now for an agent in it, but it cannot know who works for whom:

   ```bash
   ktp-admin breach order /srv/ktp/zone --as ~/ktp-operator BREACH_ID \
     --verifier 'Example Audit Ltd' --out order.json
   ```

   If the file gets lost, the same command writes the same order again. `--replace`
   makes a new one, and ends the one before with all its statements.
3. Who answers for the agent asks for the repair, and says until when they will take
   part. They then follow the route in the order, and acknowledge the breach:

   ```bash
   ktp-repair seek order.json --key repair.key --until 2027-02-01 --out seek.json
   ktp-repair acknowledge order.json --key repair.key --out acknowledge.json
   ```

   **Whoever asks and does not take part in time commits another breach.** You cannot
   order this repair again before you have entered it, as `seeking-without-attendance`.
   What counts is the time in the signed statement, not when you enter it. So look at
   both if one comes late. The Flight Recorder has both too.
4. Whoever was affected says which harm remains, or that they do not take part. No person
   has to. **Whoever answers for an agent that was harmed does**, once the route was
   followed. If they decline, the status page says so, because KTP-REPAIR counts that
   as another breach, of the lineage of that agent:

   ```bash
   ktp-repair harm order.json --key repair.key --remains 'One report is lost' \
     --out harm.json
   ktp-repair decline order.json --key repair.key --out decline.json
   ```

   `--unrepairable` stands for harm that nobody can repair. `--unrepaired` says that the
   harm is not repaired. The breach then costs more, and nothing that they say makes it
   cost less. They can answer again, and the latest answer counts.
5. You enter each signed file with `ktp-admin breach statement`. `breach list` shows
   what is missing.
6. You write down for the verifier what everybody signed, and the verifier signs it.
   That is possible as soon as the owner has acknowledged the breach:

   ```bash
   ktp-admin breach review /srv/ktp/zone --as ~/ktp-operator BREACH_ID --out review.json
   ktp-repair verify review.json --key repair.key --out verified.json
   ```

   The command shows everything, and checks every signature again. If somebody affected
   did not say which harm remains, the verifier also has to confirm that the route was
   followed, with `--route-followed`. **For each agent whose owner did not take part,
   that enters another breach**, as KTP-REPAIR wants it.
7. You enter `verified.json` like the other statements, within 24 hours. If somebody
   said something else meanwhile, the verifier needs a new review. The Flight Recorder gets the
   record of the reconciliation, and the breach is closed as soon as it has confirmed it.
   With that, all readiness tests of the lineage end, also those that somebody has begun.

The record names who took part, who acknowledged the breach, which harm remains, who
verified it and what they said about their independence. Of all other statements the
Flight Recorder gets only the digest and the kind, except for those of the owner, which
it gets word for word. If somebody affected tells later which harm remains, it gets that
as well. To withdraw a breach ends its repair too, and the Flight Recorder keeps what
was ordered and asked for.

#### What a repaired breach costs

The lineage gets back less than it had. The most that its agents can have is the standing
at the time of the breach, less its `delta` in `rules.repair.classes`, a quarter in the
draft. `unrepaired_raise` is added if somebody said that harm is not repaired. Another
breach never costs less than the one before. For a class with a `delta` of 0.25, a
standing of 80 becomes 60, and with another breach 45. KTP counts in seconds. So if
agents of one lineage break rules twice in one second, what somebody earned in between
gives nothing back for the second breach.

- **After a repair an agent needs a new readiness test for every action.** The earlier
  ones were from before it, and so are the orders for one.
- **Only acts of the agent itself lift this limit**, those that it does after the repair is
  in the audit chain. What counts is when the Oracle measured the act, and not when it
  heard of it. The limit rises by as many points as [they add to its
  resilience](#what-an-agent-earns). Neither time nor another entry of yours gives more. If
  you register the agent again, that ends too.
- **The acts lift it in the order in which the Oracle hears of them.** The enforcement point
  tells them in the order in which they were done. If one from before the repair still came
  later than others, those before it would lift nothing any more, also for a breach that
  is entered already.
- **The longest history counts for that,** because the same act adds much more to a short
  one. It is the longest that the agent had until the repair, or the agent that broke the
  rule, whichever is longer. So it does not help to say later that an agent had done less,
  to register it again, or to go on with another agent of the lineage. If you say later that
  it had done more, the same acts lift the limit less, for as long as you say so.
- KTP-REPAIR says "under the ordinary rail", and names no formula. This one is Library's
  own (`resilience-gain-v1`). With it, an agent with many acts gains little by one more,
  and one that has the full 70 points gains nothing.
- A new declaration with a smaller `delta` or `unrepaired_raise` lifts no limit. One
  with a larger value also counts for the breaches of before, and that stays, whatever
  you declare later.
- An agent that is registered again in another lineage brings its costs with it. The next
  breach in that lineage costs at least as much as its last one.
- The record stays open to everybody whom the breach affected. If they say later that
  harm is not repaired, you enter that in the same way. The breach stays closed, but it
  costs more.
- Who took part and what they said is deleted after the days of `reconciliation` in
  `records.kept`, both in the reconciliation of the Flight Recorder and in the Oracle,
  but not before `rest_seconds` are over. The breach stays closed and costs the same.
  Nobody can add anything to it then. **The records about the way there are of the type
  `system_event`**: the breach with its reason and with everybody whom it affected, the
  order, the keys, and what the owner signed. The draft keeps those for two years.
  Declare fewer days for them if names must not stay for that long.

A breach needs its place in the Flight Recorder before it can be repaired. One that was
entered with an earlier version of these programs never gets it. Stop the enforcement
point, withdraw that breach, enter it again, and start the enforcement point.

### What an agent can contest

An agent can say that a breach on its list or a decision about it was wrong. KTP-REPAIR
wants that for every breach, and KTP-HUMAN wants a way that never depends on what is
contested. So this also works for an agent that sleeps, that a breach stops, or that you have
removed. Declare in `contests` within how many days you answer, and to whom somebody can turn
after that:

```json
"contests": {"answer_days": 14, "escalation": "Write to the board: board@example.com"}
```

The agent hears both when it files. The status page says how many wait and until when, and
which one is late. Then look at it and answer:

```bash
ktp-admin contest list /srv/ktp/zone --as ~/ktp-operator
ktp-admin contest answer /srv/ktp/zone --as ~/ktp-operator contest-… --right \
  --reason 'The log was of another agent'
```

- **An answer corrects nothing.** If a breach never happened, withdraw it first: the command
  does not take `--right` before that. If a decision was wrong, correct what it rests on, and
  let the agent ask again. No decision is changed afterwards.
- **A breach that follows from [a withdrawal for a cause](#who-stands-behind-an-agent)** can
  be taken back only by the judge, and only before the attestation ends. After that nobody
  can, and you can only answer `--wrong`. Say in the reason why.
- The Flight Recorder keeps the filing and the answer, with both reasons, and whether the
  answer was late. The Oracle forgets a contest once it was answered for as many days as
  `system_event` is kept. One that nobody has answered stays.
- One thing can be contested once, and 20 contests of one agent can wait at the same time.
  If the operator did not answer well, the way goes on where `escalation` says, outside of
  these programs. Nobody checks that somebody is there.
- For a decision, the Oracle asks the enforcement point whom it was about. If that does not
  answer within five seconds, the agent has to come back later. Nobody finds the decisions
  that an enforcement point has forgotten: refusals after the days that their records are
  kept, and after [a restore](#copies-and-the-way-back) whatever came after the copy.
- An agent whose certificate was revoked or has ended cannot reach the Oracle. Its owner has
  to turn to `escalation`.
- If a framework forbade an action, neither you nor a contest can change that. Only the
  framework can.
- An agent sees its own breaches, with the reasons that somebody wrote. If a breach of
  another agent in its lineage stops it, it does not see that one and cannot contest it. It
  can contest its own refused decision.
- After a restore of the Oracle, a contest that was filed after the copy has to be filed
  again, and one that was answered after the copy waits again. Give the same answer. The
  Flight Recorder has both.

### Readiness tests

Before an agent may do something, somebody else has to test that it can. That is the
assessor. The key of the assessor must be on no computer that the operator of the
Oracle uses, or the test proves nothing.

1. The assessor runs `ktp-admin assessment key assessor.key --assessor assessor-1` and
   gives the operator what it prints. The operator adds that to `rules.assessors`,
   signs the declaration again and restarts the programs. A key lasts one year, and a
   test ends with it. An assessor can have two keys, but no two assessors the same one.
2. The operator orders a test, and gives the file to the assessor:
   ```bash
   ktp-admin assessment order /srv/ktp/zone --as ~/ktp-operator \
     AGENT_ID OPERATION --assessor assessor-1 --out order.json
   ```
3. The assessor does the checks that the order names, after the order was made. `tested`
   in the order says with which request. If it has a range, the test is about all of it,
   so at least the shortest and the longest text and each kind of character. Then the
   assessor signs, with a file for each check that shows its result:
   ```bash
   ktp-admin assessment sign order.json --key assessor.key --out signed.json \
     --check rollback 2027-01-15T08:00:00Z rollback.log
   ```
   This prints what the signature will be about, and then asks for the passphrase.
   Compare it with what was tested before you type that. Characters beyond ASCII are
   printed as numbers, such as `\u0430`, because some look like others. For `A-Z` and
   the like it says how many characters that means. With `--passphrase-file` nobody is
   asked, so whoever writes that call has to look first.
4. The operator enters it with `ktp-admin assessment enter`.

A test counts once, for exactly this software, this action or its range, and these
rules. It ends with its time, with other software, and with a new version of the rules.
`assessment suspend` ends it at once. `assessment list` shows what counts.

### Trust Proofs

An agent asks with its own certificate:

```http
POST /v1/trust-proofs

{"agent_id": "agent:guarantor:7gen:optimized:a1b2c3d4", "action": "urn:ktp:operation:write-report"}
```

The answer has the proof as a compact JWS in `jws`, with `proof_id`, `expires_at` and
`valid_for_seconds`. `action` is one that the rules declare. KTP-TRANSPORT has no such
member. It is needed here, because the sovereignty frameworks, the demand and the
readiness test are all about one action.

An agent gets as many proofs in 10 seconds as twice the number of the declared
actions, and 10 more. After that the answer is 429 with `Retry-After`. Its requests
are worked on one after the other, so no agent can keep the others waiting. There is also
[a limit for a day](#what-one-agent-can-have-recorded).

A proof lasts 8 seconds, or less if the agent sets `validity_seconds`, or if the
readiness test or the attestation behind the agent ends before. KTP allows 10 seconds,
but the readings and answers behind a proof are too old by then. `refresh` measures
again and gives a new proof. The former one ends in its own time.

For each proof, the Oracle measures the agent with the newest readings. It refuses for
the first of these reasons that applies:

| Reason | Answer |
|---|---|
| Something is wrong with the Oracle itself, such as no word from the Flight Recorder | 503 `UNAVAILABLE` |
| Another agent, or one that is not registered | 404 `TRUST_AGENT_UNKNOWN` |
| An action that the rules do not declare | 400 `BAD_REQUEST` |
| A framework forbids the action or has not answered | 403 `AUTHZ_SOUL_VETO` |
| An open breach of this agent | 403 `POLICY_VIOLATION` |
| The agent hibernates, and the action is no heartbeat | 403 `AGENT_HIBERNATING` |
| Its trust cannot be measured, for example because a sensor is silent | 503 `UNAVAILABLE` |
| It has no valid readiness test for this action | 403 `POLICY_VIOLATION` |

An agent falls into Hibernation with one score below 22. It wakes up after a minute of
scores of 24 or more, with a new one every 10 seconds at least. So it has to go on
asking. This survives a restart of the Oracle.

A low score is on the disk before anybody gets an answer, and so is every score that
changes something else. A good one is written without that wait, because the facts for an
action count for a tenth of a second only. If the power fails in the next few seconds, it
can get lost. Then a sleeping agent sleeps for longer.

**An agent that does not ask is not measured.** If it is silent during a crisis, it
does not fall into Hibernation. Its next proof is measured with the readings of that
moment, so no proof says more than the zone allows.

The proof says what was measured. It does not say that the agent may act: the tier and
the demand of the action are for the enforcement point to compare. Each proof and each
refusal goes to the Flight Recorder with all the readings, answers and breaches that
it rests on. The record of a proof is stored before the agent gets the proof. The
record of a refusal also says why Library refused and which inputs were unknown. The
agent does not hear that. If the score moves by 5 points or more, or into another tier,
that has a record of its own.

`POST /v1/trust-proofs/validate` does not exist here. Whoever needs to check a proof
does it with Library and `GET /v1/keys`.

### Facts for the enforcement point

The enforcement point asks before each request, with the agent, the action, the name
of the request and the proof. The Oracle measures again and answers with the evidence,
the state of the agent, whether the proof is revoked, the keys, and a signed decision
about the readiness test. These facts count for that moment only.

They also have what the Oracle signs about [the state of the system](#the-state-of-the-system),
how long the last stop took, how far its own memory has come, and [what the
operator](#stop-or-limit-something) has stopped or limited for this agent and this action.

In the evidence, `agent` is null if it is still the same as for the proof. The
enforcement point has it from there already, with the whole history.

### When something is taken away

Some changes restrict an agent: it is changed or removed, a framework no longer clears
an action, a breach is entered, a readiness test is suspended, somebody behind it
withdraws or is judged, a proof or a key is revoked, or you [stop or limit
something](#stop-or-limit-something). The Oracle stores the change first.
Then it tells the enforcement point at once, and waits 2 seconds at most. The answer has
the header `X-KTP-Stop`:

- `complete`: the enforcement point has dropped the facts that it had. No request that
  it lets through from now on rests on what was true before. It also has on its disk how far
  the Oracle is, so [an old copy of the Oracle](#the-state-of-the-system) cannot bring back
  what was taken away, not even after a power cut.
- `unconfirmed`: it has not answered. The change counts all the same, but a request
  that was checked just before can still go through. The Flight Recorder has the
  reason, and `ktp-admin` prints a warning.

**How long a stop takes is part of every decision.** The Oracle measures it from the moment
when it sends the stop until the enforcement point has confirmed it. So that there is always
a new measurement, it also sends stops that change nothing, three times in
`rules.execution.max_age_seconds.stop`. The one counts that began last. If that took longer
than `longest_stop_ms`, or if nobody confirmed it, no action can be done. That also counts
for a stop that is still on its way and has taken longer already. The status page of the
Oracle says so, and the next try comes a second later.

The Oracle uses one clock for both ends, which nobody can set, and rounds up to a whole
millisecond. The way of the answer is in it as well, so the facts are gone a little earlier
than it says. What is not in it is the time before: until somebody has noticed what is wrong,
and until the Oracle has stored it.

Neither stops work that has already begun. Changing or removing an agent also revokes
its proofs. If an agent revokes its own proof again, nothing changes, so there is no
stop and no header.

### Stop or limit something

Sometimes an agent has done nothing wrong, and you want less of it all the same: during an
incident, over a weekend, or while somebody looks at its work. The declaration stays as it is,
and so does its trust.

```bash
ktp-admin restriction set /srv/ktp/zone --as ~/ktp-operator --stop \
    --agent agent:guarantor:7gen:optimized:a1b2c3d4 --reason 'Incident 12'
ktp-admin restriction set /srv/ktp/zone --as ~/ktp-operator --supervision regulated \
    --limit effectBytes 100 --operation urn:ktp:operation:write-report --reason 'Audit week'
ktp-admin restriction list /srv/ktp/zone --as ~/ktp-operator
ktp-admin restriction lift /srv/ktp/zone --as ~/ktp-operator 1 --reason 'Incident 12 is over'
```

- `--stop` means that the action cannot be done, whoever agrees to it.
- `--supervision` names who has to agree [at least](#who-has-to-agree), and is `assisted` or
  `regulated`. If trust or the system asks for more, that counts. In a zone without these
  supervisors nobody can agree, so nothing can be done.
- `--limit` makes one of the sizes in `limits` smaller. It can be there several times, also
  together with `--supervision`. An action that is too large is refused. One of exactly this
  size is not, and a limit of 0 is possible.
- **Without `--agent` it is about every agent, and without `--operation` about every action.**
  With neither, `--stop` stops the whole zone. An agent has to be registered before you can
  name it.

It counts from the next request on, as [described above](#when-something-is-taken-away). This
also holds for every agent that you register later, and for a request that waits for somebody
to agree. If the answers cannot be enough any more, the agent hears that when it asks the next
time, and its supervisors do not see the question any more. That uses up the request ID.

A restriction can only make things stricter. All of them count together: the strictest level,
and the smallest of each size. If you lift one, the others still count. `lift` prints what it
has lifted. No number is used twice, also not after a [restore](#copies-and-the-way-back): then
the numbers go on far beyond the last one in the copy.

**It has no end of its own.** No time, no fresh proof, no restart and no new registration of
the agent ends it, only `restriction lift`. The Flight Recorder gets a `system_event` for
both, with the `event` `restricted` or `restriction_lifted`, who did it and why. The record of
a decision names those that counted for it, in `execution`, if the request got so far that the
enforcement point asked for the facts. The status page of the Oracle names what is stopped, as
long as it is. An agent whose action is stopped hears that the operator has stopped it, but
not why.

### What people outside can read

Every program asks for a certificate of the zone. So somebody outside cannot ask the Oracle
how to get a repair, or which keys count. KTP-ZONES and KTP-REPAIR want that published. If
the declaration names a directory in `published`, the Oracle writes these files there every
minute, and any web server can show them:

| File | Content |
|---|---|
| `ktp-zone` | The page `/.well-known/ktp-zone`, and the names of the other files |
| `keys.json` | The keys of the Oracle, without the revoked ones, as `/v1/keys` shows them |
| `revoked-keys.json` | The signed list of its revoked keys |
| `repair.json` | `profile`: what the rules say about repairs, with the `route`, which tells how to ask for one. `account`: how many breaches are open, what the zone can repair, and its tier. It is `null` if that cannot be told. |
| `authority.pem`, `revoked.pem` | The certificate of the zone's authority, and its list of revoked certificates |

```bash
mkdir -m 755 /srv/ktp-public
```

Make the directory for this alone, as the user of the Oracle, and let only that user write
there. No program starts if by its name the directory contains its own files or those of the
zone, or is among them, because a web server would show them. If only a link leads there, the
Oracle notices that before it writes, and warns. The declaration also refuses one that has
a [witness](#a-second-place) in it. Let the web server show `ktp-zone` as
`/.well-known/ktp-zone`, with the type `application/json`, and the others beside it. This
package has no web server for that.

**Check it.** A web server, or whoever hands the files on, can change them. So the Oracle
signs each of the first four with the key of its certificate. Whoever has all six files in
one directory needs only the fingerprint of the zone's authority, which is the `authority`
of the declaration. They have to get that from you on another way, not from the web server:

```bash
ktp-zone verify ./files --authority sha256:…
```

The command asks nobody, and needs no certificate and none of the server's packages. It
refuses files that were changed, exchanged, signed by something else than an Oracle of this
zone, or signed with a certificate that has ended or is revoked by the list beside them. Each
of the four signed files counts for an hour, so an old copy cannot hide for longer that a
key was revoked. Whoever changes files could still hold back the newest ones for that hour.

**It cannot tell that the list of revoked certificates is an old one.** `revoked.pem` counts
until the certificate of the authority ends, because the key of the authority is not at hand
every hour. Whoever has stolen the key of an Oracle can sign new files, and add the list
from before the theft was noticed. That works until the certificate of that Oracle ends. So
keep a copy of the newest list, and name it the next time. An older one is refused then:

```bash
ktp-zone verify ./files --authority sha256:… --revoked ./revoked-from-last-time.pem
```

The command prints the number of the list. If you doubt it, ask somebody of the zone for the
present number. For such a case it helps if the certificate of the Oracle counts for only a
short time.

The command also refuses files that other users can change. If your system makes new files
writable for a group, run `chmod -R go-w ./files` first.

**Nobody is named.** The files name no agent, no breach and nobody who took part in a
repair. But in a zone with few agents, the numbers alone can tell those who know it who a
breach was about. Decide with that in mind whether you publish them.

As long as the Oracle has a problem, for example because its clock is not sure, or the
Flight Recorder has not confirmed its start, it writes nothing, and the old files end. It
goes on with its work if it cannot write the files. `ktp-admin program status` warns then, and also if
there were no new ones for three minutes. The form of the files, the signature, the hour
and the minute are this package's choice.

### A second Oracle

Without an Oracle, no agent can do anything. So KTP-CORE wants a second one that takes over.
The standby has everything that the one in charge has, and does no other work. If the one in
charge is lost, the standby is in charge after half a minute, and nobody has to enter or test
anything again. You need not declare one.

**Set it up.** Add the second Oracle to the declaration, with a name and a port of its own,
and sign that:

```json
"oracle": {
  "name": "oracle-1", "listen": "127.0.0.1", "host": "localhost", "port": 8443,
  "standby": {
    "name": "oracle-2", "listen": "127.0.0.1", "host": "localhost", "port": 8444
  }
}
```

Make it like the first one, with `--standby`. It needs its own directory and certificate, and
should have its own system user and disk. Then restart every program:

```bash
ktp-oracle create /srv/ktp/oracle-2 --zone /srv/ktp/zone --standby
ktp-oracle run /srv/ktp/oracle-2 --zone /srv/ktp/zone
```

**See who is in charge.** The enforcement point knows it:

```bash
ktp-admin oracle show /srv/ktp/zone --as ~/ktp-operator
ktp-admin program status /srv/ktp/zone --as ~/ktp-operator oracle
```

Agents, sensors and all commands ask both of them until the one in charge answers. The other
one refuses with 503 and `NOT_IN_CHARGE`. What may have arrived at one of them is never sent
to the other one, because it could be done twice. So after a loss, one request of each agent
or sensor can fail without an answer.

**How it works.** The enforcement point says who is in charge, and only one is at any time.

- The one in charge sends each change to the standby, and calls it done once the standby has
  stored it. If the standby does not answer, the one in charge first tells the enforcement
  point that the standby misses something, and then goes on alone. A standby that misses
  something never takes over by itself. It gets everything again as soon as it is back.
- To tell the enforcement point the facts for a decision is a change, too, and facts count
  for 100 milliseconds. So if the standby needs more than 50 milliseconds for each of three
  changes, one after the other, the one in charge goes on alone for five minutes, and warns.
  Until then, some actions can be refused with 503.
- The one in charge reports to the enforcement point every ten seconds. After 25 seconds
  without an answer it stops its work by itself. After 30 seconds without a report, the
  enforcement point gives the charge to the standby, if that has everything and can work.
- The standby has its own keys, and its own name in the chain. No proof of the former one
  counts any more, so agents ask for new ones. The sensors have to report again. Each of the
  two lists only its own keys and its own revoked keys, also in what it publishes. So keep
  the former lists if you want to check something older.
- Records that the Flight Recorder had not confirmed come from the new one. The chain has each
  of them once. An Oracle that starts sends none before it knows who is in charge, because
  some things only count once the one in charge has heard that their record arrived.
- The former one follows when it comes back. It does not get the charge back by itself.
- One that starts again while it has the charge waits up to ten seconds for the other one,
  because its database could be an old copy, as described below. If the other one knows more,
  and has everything, that one gets the charge at once.

**When you have to decide.** Nobody takes over by itself if the standby misses changes, or if
the enforcement point no longer knows who was in charge, for example after a
[restore](#copies-and-the-way-back). `oracle show` says so. If both Oracles run, it also says
which of them has everything that the other one has. Give the charge to that one:

```bash
ktp-admin oracle give /srv/ktp/zone --as ~/ktp-operator oracle-2 --reason "The disk failed"
```

If it can miss changes, the command refuses that. With `--lose-changes` you accept it. Think
of what may be missing: a breach, a veto, or an agent that was removed. The Flight Recorder
keeps who has said this and why. The former one can then still answer for up to ten seconds,
or for 25 if it cannot reach the enforcement point, which does not ask it any more. In the
first second after a start, the command can refuse also what is right, because the Oracle has
not said yet what it has. Then use it once more.

**An old copy.** Somebody can put an old database under one of the two, or make an empty one
with the same name. Each of them says from which changes it goes on, and how many it has, and
the enforcement point keeps this of the one in charge. So one that misses something stores
nothing, never overwrites the other one, and does not take over.

- If the other one has everything, that one is in charge from then on.
- If the other one is away, or misses something, too, nobody works. `oracle show` says what is
  wrong. Start the right one, or put the right database back. If there is none, use `oracle
  give` with `--lose-changes` for the one that has more. The other one gets what that one has,
  and what it alone had is gone. From then on, the enforcement point also takes that one as it
  is, and [asks no longer](#the-state-of-the-system) for what it had before.
- One whose database was set back never sends a record again, because the Flight Recorder has
  newer ones with this name, and refuses it with `SENDER_IS_BEHIND`. Replace it by a new empty
  one, as below, also if it follows the other one by now.

A copy that misses only the very last change looks like an Oracle that has just failed. If the
standby is not there, misses something or cannot work, the one in charge goes on after ten
seconds. If the enforcement point has heard of that change, which it always does if somebody
has confirmed a stop, [it permits nothing](#the-state-of-the-system) even so. Otherwise nobody
notices that the change is gone.

**Replace one that is lost for good.** Make a new empty one with a name that was never used,
declare it in the place of the lost one, revoke the certificate of the former one, and restart
every program. If the lost one was the first, declare the other one as the first and the new
one as its `standby`. The new one gets everything from the other one. Do not restore a copy
for that, because it knows less.

If both are lost, [restore](#copies-and-the-way-back) the newest copy, declare it as the first
with a new empty standby, and use `oracle give` with `--lose-changes`. After that, enter what
is missing as for any restored program. As long as you have not confirmed that, neither of the
two does any work.

Make copies of both. A copy of the one that was in charge says best what is missing after it.
One of a standby is from the last time when that had everything, which is a few seconds ago, or
longer if it misses something just then. The same counts for one that was in charge, if the
enforcement point has not confirmed that for half a minute. One that never had everything
cannot be copied. The witness of such a one is of no use, because it does not know what the
other one did. In the first half minute after `oracle give`, a copy of the former one can
still say that it has everything. So make new copies once `oracle show` says that the other
one has everything.

After the restore of a copy, `restored show` can also name what is still there: changes from
the last two minutes before the copy of a standby, and everything from before `oracle give`
with `--lose-changes`. Look before you enter something again. It does not name once more what
you have given up with `--lose-changes` before the copy was made.

**What it cannot do.**

- On one computer, it helps if one of the programs or its disk fails, and not if the computer
  does. Only one computer is supported.
- Everything still depends on the enforcement point and the Flight Recorder. There is one of
  each. If the enforcement point is away as well, nobody can take over.
- A standby that answers slowly slows down each change, by two seconds at most. Then the
  other one goes on alone. If the enforcement point does not answer either, nothing can be
  stored, and a program can need some seconds more to end.
- If the declaration has [`published`](#what-people-outside-can-read), both Oracles need the
  same system user, because only one user can write in that directory. Otherwise the new one
  in charge warns that it cannot write there, and the files stay as they were until you give
  it the directory.
- An answer of 503 with "This cannot be stored now" can mean that the standby has stored it
  all the same. Look before you enter it again.

KTP-CORE names no protocol for this, so the protocol, all times and the commands are this
package's choice. `oracle-consensus.md` is for several Oracles that decide together. This is
none of that: one of them decides at any time. `examples/one_standby.py` kills the Oracle in
charge and shows what happens then.

## The enforcement point

It holds what agents want to change, and is the only way to it. Make it as its own
system user, get its certificate, and run it:

```bash
ktp-enforce create /srv/ktp/pep --zone /srv/ktp/zone
ktp-enforce run /srv/ktp/pep --zone /srv/ktp/zone
```

It has some pages of its own. `POST /v1/stops` is for the Oracle, `GET
/v1/requests/{request_id}` tells an agent what came of an earlier request,
`GET /v1/decisions/{decision_id}` tells only the Oracle whose decision that was, `GET
/v1/bypasses` and `POST /v1/bypasses/close` are about
[what nobody permitted](#what-was-really-done), and those below `/v1/questions` about
[who has to agree](#who-has-to-agree). Everything
else is a request for an action, whatever its method and its path. An action that the
operator [declared](#the-rules) can be done, and any other is refused and
[recorded](#what-a-refused-agent-hears).

### A request for an action

```http
PUT /reports/2026
X-Trust-Proof: eyJhbGciOi…
X-KTP-Request-ID: report-2026-0117
Content-Type: application/json

{"text": "All programs are running."}
```

KTP leaves open how an HTTP request becomes the canonical request that a decision is
bound to. Here it is so:

| Canonical request | Where it comes from |
|---|---|
| `actor`, `subject` | The certificate of the caller, which has to be an agent |
| `operation`, `resource`, `demand` | The declared action with this method and this path that has this content, or a range around it |
| `parameters` | The content that was sent, in its canonical form |
| `request_id` | `X-KTP-Request-ID`, from 1 to 255 letters, digits, `.`, `_`, `~`, `:` or `-` |
| `audience`, `replay_domain`, `classification_profile` | The declaration |

The proof travels as a compact JWS in `X-Trust-Proof`. The answer to an action that was
done is 200 with JSON: `request_id`, `decision_id`, `outcome`, which is `written`, and
what was done: `operation`, `parameters_digest` and `replay_domain`. The digest is about
the canonical JSON of the content. No other status and no other answer means that it was
done, and 500 says nothing about it.

**A request ID counts once** in the whole zone, until the operator changes the
`replay_domain`. Each new request needs a new one. It is used up as soon as Library has
bound it to a good proof, also if the action is then refused. A request that did not get
so far, for example because the Oracle was silent, can come again with the same one.

**When an answer got lost**, `GET /v1/requests/{request_id}` gives it again if this
agent had something done under that ID. Compare what was done with what you asked for,
because the ID can be that of another request. 404 means that it was not done so far.
The agent can then send the same request again with the same ID. It is done once at
most, even if the first one was only late. Such a question leaves no record. Ten seconds
after the last try, a 404 is final, because no proof lasts longer.

If [somebody had to agree](#who-has-to-agree), the request got a new ID from the question,
or several, one after the other. Each earlier one leads to what was done as well. The answer
then has it as `earlier_request_id`, and in `request_id` the one with which it was done. The
program remembers these IDs for ever, as all others.

### A report in parts

If the rules [allow that](#the-rules), an agent can send a report in several requests. Each
one names the report, its number, and whether it is the last:

```json
{"report": "r-1", "part": 1, "last": false, "text": "Three programs are running."}
```

**Each part is an action of its own**, with its own request ID, proof, facts, decision and
record. KTP wants that: what was permitted before does not carry on. If trust falls, a
framework says no, you stop something, or the Oracle does not answer after the third part,
there is no fourth one. What [somebody agrees to](#who-has-to-agree) is one part as well.

- The answer has `report`, which is `unfinished`, or `finished` with the last part.
- The parts come in order, 1 first. Any other number is refused.
- The sizes that count for a part are those of the whole report so far. That is what the
  Oracle signs in its decision about the system, and what [a smaller size that you have
  entered](#stop-or-limit-something) is compared with.
- The record of each decision has `part`: a digest `of` what names the report, its `number`,
  whether it is the `last`, and the `bytes` of all parts up to this one. The name of the
  report stands only in the protected data, and in what supervisors are asked about.
- The Oracle hears of [an act](#what-an-agent-earns) when the report is finished, and only
  once. The act has the risk of one part.

**A report that is not finished is thrown away** in two cases: the next part did not come
within `longest_pause_seconds`, or the Oracle has sent [a
stop](#when-something-is-taken-away) about this one agent: a proof of it was revoked, a
readiness test suspended, something about the people behind it has changed, you have taken
back one of its acts, or you have changed, removed, stopped or limited it. Then all of its
parts are deleted together. The Flight Recorder gets a `system_event` with the `event`
`report_dropped`. It says `why`, which is `no_part_came` or `agent_stopped`, how many
`parts` and `bytes` there were, and names the `decisions` whose parts are gone. `changed`
names the parts that somebody else has changed or deleted meanwhile. What is there of these
stays, and all of them are [found](#what-was-really-done).

- It takes some seconds until the parts are gone. No other part is taken from the moment on
  when the time is over.
- What is about every agent throws nothing away by itself: a breach, a veto, or [a stop
  without `--agent`](#stop-or-limit-something). No part follows as long as it forbids that.
  The parts that are there stay until their time is over.
- The same is true if the enforcement point did not get the stop, and the Oracle answered
  `unconfirmed`. The next part is decided with what counts by then. So nothing is permitted
  that the agent has lost, but if it gets that back in time, the report can go on.
- After [a restore](#copies-and-the-way-back), nothing is thrown away before you have
  confirmed it.
- One agent can have 100 reports that are not finished. Then no other one begins, unless it
  comes whole, in one part.
- If [a clock was ahead](#what-each-program-keeps) when a part came and is right again, the
  time of that report is over if it would end more than an hour and a minute from now.
- `GET /v1/requests/{request_id}` gives 404 for a part that was thrown away. The same request
  ID cannot be used again, and neither can the name of the report, also after it was finished.
  The name counts for one agent, one action and one `replay_domain`.
- **Until the last part is there, the others already lie in the table `reports`**, with the
  column `decision_id`. Whoever reads the file has to look whether the report is whole. The
  tables `draft_parts` and `drafts` say that: the `state` is `finished` then, and `open`
  before.

Nothing interrupts one part: it is one short write, and there is no moment in the middle at
which it could stop. The checkpoints of the RFC are the moments between two parts. The names
of the members, the pause, and that a report is thrown away as a whole are this package's
choice, because KTP leaves them to whoever declares the action.

### How it decides

It decides one request after the other, and takes 200 in 10 seconds from one agent.

1. The request itself: a proof, an agent, and a form that can be read.
2. The proof: signed by the Oracle for this agent and this zone, in its time and not
   revoked. Only then comes the action: declared, and the one that the proof is for.
3. The present: it asks the Oracle for [facts](#facts-for-the-enforcement-point), and
   Library decides with them. Sovereignty comes first. After that, everything that
   the proof said has to hold again, with the readings of now. Then comes what [the
   operator has stopped](#stop-or-limit-something).
4. The limits: none of the three sizes is larger than permitted by the declaration and the
   operator. Nobody has to agree to an action that is too large. Then comes what [the
   supervisors](#who-has-to-agree) have said.
5. [The state of the system](#the-state-of-the-system): it can take the action now.
6. The last moment: the clock, the end of the proof and the certificate of the agent
   are looked at again, right before the action is done.

The facts count for a tenth of a second from the moment of the question, and the action
has to begin in that time. If that fails three times, the answer is 503. **So the
computer has to be fast enough.** If it is not, or if it has too much other work, nothing
is permitted. The log of the enforcement point then says how old the facts were, and how
much of that the Oracle took.

A [stop](#when-something-is-taken-away) ends all facts at once. If the Oracle confirms
`complete`, every action that was let through before is done, and later ones know.

The report, the end of the request ID and the record of the decision are one
transaction. If the program is killed, all three are there, or none.

### The state of the system

Trust in an agent does not say whether the system can take an action just now. KTP's software
profile asks that, with six pieces of evidence:

| Piece | What it is here |
|---|---|
| Load | The newest reading of the signal that `rules.execution.load` names |
| Time of a stop | [The last one](#when-something-is-taken-away), and when that was |
| Irreversibility | What the rules declare for the action |
| Way back | The check `rollback` of the readiness test |
| Novelty | None, because an action that no readiness test is for is refused anyway |
| Supervision | Since when those can be reached who would have to agree |

Each one counts for a time, and [the rules](#the-rules) say how much trust it takes away. A
reading of the load counts until its feed would be silent, which is after five intervals.
What is from the future does not count at all. The Oracle signs the result as a
`ktp-software-substrate-decision-v1`: the risk, the trust that is left, the supervision that
this needs, and the three limits. This counts in the second in which it was made, and in the
next one. The enforcement point makes the same six pieces again from the facts, and Library
compares everything right before the action is done. What the Oracle signed has to be at
least as strict as what the enforcement point finds out. Such a decision alone permits
nothing. All that is described above has to be right as well.

The record of each decision has all of it in `execution`, so that somebody else can check it:
what the enforcement point has asked (`parameters_digest`, `session_digest`, `sizes`, `least`
and `there`), and what the Oracle has answered (`state`, `stop`, `restrictions` and
`decision`).

**If too little trust is left**, the agent hears that the system cannot take an action of this
risk now. The reason in the record is `KINETIC_CAPACITY_EXCEEDED`. It can be enough again as
soon as the system has less to do.

**An old copy of the Oracle.** The Oracle numbers its records, and says with each answer and
each stop how far it is. The numbers of an old copy grow again as soon as it works, so they
alone prove nothing. So each start of the Oracle has a name, and its database keeps how far
each one has come. The enforcement point remembers the newest start that it has heard of, and
the highest number of that one. If it meets another start, it asks what became of the one that
it knows. An old copy does not know that one, or says less of it, however often somebody has
started it meanwhile. Then it may have forgotten that something was taken away, and no action
can be done any more. The status page says so, and the Flight Recorder gets a `system_event`
with the `event` `oracle_set_back`, what the Oracle `had` before, and what it `has`.

- **Put the right database back**, if you still have it, and start the Oracle. It can prove
  that it has everything, and the Flight Recorder gets `oracle_has_all_again`. If the right
  Oracle has run the whole time, because somebody has started the copy somewhere else, start it
  once more.
- If the Flight Recorder has taken records of the copy meanwhile, it refuses the right one from
  then on, with `SENDER_IS_BEHIND`. Then make a [copy](#copies-and-the-way-back) of the right
  database, and restore that under a new name. The guide for [a loss](#after-a-loss) says how.
- If you do not have the right one any more, restore the newest copy under a new name. It asks
  for what is missing.
- If an Oracle has less than before without a new start, somebody has written into its
  database while it ran. Then it can never prove that again. Restore a copy.

The newest records do not count as long as they are not on the disk for certain. So a loss of
power looks like no old copy. The Oracle keeps its newest 10,000 starts. Of several in a row
that ended before they told anybody their name, it keeps only the first one. So an Oracle that
cannot start, and tries it again and again, forgets nothing. But a start counts if somebody
has killed it, or if it has tried to reach the enforcement point, also in vain. If the
enforcement point knows none of those that are kept, it takes the database for an old copy.

### Who has to agree

The less room there is between the trust in an agent and the risk of an action, the more
it needs. `rules.margins` says how much room each level of KTP takes:

| Level | What it needs |
|---|---|
| `stable` | Nothing more |
| `metacognitive` | The agent looks at its own action again, and signs that it still wants it |
| `assisted` | Every program in `supervision.assisted` agrees |
| `regulated` | Every program in `supervision.regulated` agrees |
| `silent_veto` | The action is refused, whoever agrees |

You declare the supervisors by the names in their certificates:

```json
"supervision": {
  "open_seconds": 300,
  "scope": "Every report before it is written",
  "authority": "They agree to one request, or stop it",
  "conflicts": "No supervisor runs on behalf of an agent's owner",
  "assisted": ["checker-1", "checker-2"],
  "regulated": ["approver"]
}
```

`scope`, `authority` and `conflicts` are the three things that KTP-HUMAN wants to know:
what the supervisors look at, what they can do, and how it is made sure that they are
independent. **Nobody checks that they are.** If a level has nobody, an action that needs it
is refused, and without `supervision` everything above `stable` is. A supervisor is a
program here, or a command that somebody runs. People with a role of their own, as KTP-HUMAN
describes them, come later. A change of `supervision` ends no readiness test, but it ends
every open question.

**Nobody is asked who cannot be reached.** KTP's software profile wants to know that somebody
can be reached in the same time as [a stop takes](#when-something-is-taken-away), which is a
second at most in the draft. **This package does not do that.** Nothing here calls a supervisor,
who looks for questions. So whoever has looked in the last
`rules.execution.max_age_seconds.supervision` seconds, which is 300 in the draft, counts as
somebody who can be reached. Each of them still has to agree before the action is done, and
in time. So somebody who has just left can only make the agent wait, and permits nothing. Let
each supervisor look again and again, every minute for example. A level counts
only if all of them are there. If not, an action that needs this level is refused at once, and
the reason in the record is `SOFTWARE_RESTRICTED`. The status page says who is missing.

- This also counts when the agent comes again after everybody has agreed.
- The enforcement point forgets it when it restarts. After that, the supervisors first have to
  look again.
- As long as neither `assisted` nor `regulated` can be reached, every action has less trust
  left, by the share of `supervision`. So it is in a zone without supervisors.

**The way of a question:**

1. The agent sends its request. The answer is 403 `POLICY_VIOLATION`, and
   `details.supervision` says the `level`, who is `asked`, until when (`ends_at`), and a
   new `request_id`. By KTP-CORE the first one is used up by then, also if the action is
   refused.
2. Whoever is asked finds the question, sees the whole request, and signs yes or no.
3. The agent sends the same action again, with the new `request_id`. **Everything is
   checked again**, with the facts of now. An agreement adds something that is needed. It
   replaces no trust, no answer of a framework and no readiness test.

A supervisor needs a directory with [a certificate](#give-a-component-its-certificate) of
the kind `supervisor`, and can read the zone's directory:

```bash
ktp-supervise list /srv/ktp/zone --as ~/ktp-checker
ktp-supervise show /srv/ktp/zone --as ~/ktp-checker request-…
ktp-supervise agree /srv/ktp/zone --as ~/ktp-checker request-… sha256:…
```

The last word is the digest that `show` prints at its end. It is about everything that a
signature covers. If the question is not the one that you have seen, nothing is signed.
`disagree` is the other answer, and needs no digest. Then the next try of the agent is
refused, whatever the others say. Nobody can take an answer back. A program does the same in
Python:

```python
from kinetic_trust_service.server.supervise import Supervisor

async with Supervisor(identity, declaration) as supervisor:
    for waiting in await supervisor.waiting():
        question = await supervisor.look(waiting.request_id)
        await supervisor.answer(question, favorable=is_fine(question))
```

`look` and the commands compare what they show with the digest that they sign, and with the
rules of the zone. So the enforcement point cannot show one request and have another one
signed. They refuse a question that is not open for exactly `open_seconds`, that begins
more than a minute after the time of the computer they run on, or that asks others than the
declaration names. **The rest they only repeat:**

- In what is signed: the thumbprint of the agent's key, and the digest of the limits.
  `show` prints both.
- Beside it: the trust in the agent, the name that the request had before, and what others
  have answered. The trust is missing if it cannot be measured now, because a sensor is
  silent.

**What an answer is worth.** It is about one request, with its content, its new
`request_id`, the agent, the key of its certificate, the limits of the action and the level.
It counts until `ends_at`, and only as long as the certificate of the supervisor counts. If
any of that changes, or if the action needs a higher level by now, the agent gets a new
question. If it needs a lower one by now, the answers count all the same: KTP-CORE lets
nobody lower a level that is already set.

A no counts longer than a yes. If somebody does not agree, and the action needs a higher
level by now, it is refused, and nobody else is asked. After that refusal the agent can ask
for the same action again, and that is a new question.

As long as an answer is missing, the program only says who is asked. It looks at what [the
operator](#stop-or-limit-something) has stopped or limited, and at nothing else. So it can be
that everybody agrees, and that the next try is refused all the same, for example because a
framework has stopped the action in the meantime.

**Give each supervisor a key of its own.** The program takes no answer that is signed with
the key which the agent uses at that moment, or with the key of another answer. It cannot
see that somebody has two keys, or that a supervisor has a key that was the agent's before.

**The names of a request.** Every question gives the request a new name. The agent can ask
for the result with any of them, and `earlier_request_id` in the answer is the one that it
asked with, if the action was done with another one. In one `replay_domain` the request is
done once, whatever name comes: the answer to another one is 403, and the result is there.

As long as the question is open, the agent can also send the action again with an earlier
name. The answer is 403 once more, and names the question. If no answer to that could count
by now, for example because the agent has a new key, it names a new question. After the end
of a question, only its own name leads on, because nothing has used that up. The agent sends
the action with it, or with a new one.

A name belongs to its content. If the agent sends something else with a name that it got,
that begins another request, and nothing compares that with the one before. So under the
names of the second request, the content of the first one can be done as well, as with any
new name.

An agent has at most one open question for each action. The newest one replaces the one
before, and whoever waits for that hears that it is over. The record of the decision has
what each supervisor signed, in `agreement`. If a question ends before the agent came again,
what was signed for it is in a `system_event`, `supervision_unused`.

The pages, for supervisors and agents:

| Page | What it does |
|---|---|
| `GET /v1/questions` | The open ones that wait for the caller, or about its own actions, 100 at most |
| `GET /v1/questions/{request_id}` | All of one question, and who has answered |
| `POST /v1/questions/{request_id}/statement` | Takes `{"statement": …}`, signed by the caller |

KTP names what each level needs, but it has no form for a statement. This one is a compact
JWS of the type `ktp-supervision-statement-v1`, with ES256 and the certificate of the signer
in `x5c`. The `terms` of a question are its content, together with `participant_id`,
`favorable`, `iat` and `jti`. So an auditor can check it years later with the authority of
the zone. It has 8 KiB at most.

The Flight Recorder does so in its own check. For each action that was permitted, it wants
one statement of everybody whom `agreement` names, all about the same `operation_digest`,
which count at the time of the decision. **What it cannot see:**

- whether these were the supervisors that the declaration named, and how long it let a
  question be open;
- whether one of their certificates was revoked by then;
- whether the key, the limits and the `topology_epoch` in the statements were those of the
  agent and of the zone. It sees only that all of them name the same ones;
- what the action was. The records keep only digests.

Whoever has the content of the
request can compare it: `operation_digest` is what Library's `digest_demand_operation` makes
of the canonical request without its version, `demand` and `classification_profile`.

### The signature of a decision

The Flight Recorder is another program, and other people read it. So the enforcement
point signs the Decision Geometry of the RFC, as a compact JWS of the type
`ktp-decision-geometry-v1`, in `carrier`. In a record that has it, `geometry` in
`content` is null, because it would say the same twice. A refusal from before there was a
geometry has no signature. If a permitted action cannot be signed, it is refused.

**The signature covers the evaluation behind the proof**, for exactly this request:
what was measured when the Oracle issued the proof, and that it permitted the action.
That is what Library can make a geometry of. What the enforcement point found out later is
in the same record without a signature: `live_reading`, `reason`, `supervision`,
`evidence` and `readiness`. So if an action is refused because trust has fallen since,
the signed part still says `stable`. Always read both.

The exception is the `decision` in `execution`. That is what the Oracle [said about the
system](#the-state-of-the-system) in that moment, and the Oracle has signed it. So two
programs have to sign before `verify` says that a permitted action is right.

Library's `verify_archived_carrier` checks such a signature without a server. It needs
the key, which the enforcement point announced in a `system_event` with the `event`
`key_created`. It says who evaluated the decision, not
that the action was done, and it never permits anything again.

`request_digest` and `proof_digest` in `content` are plain SHA-256 values, as in the
decision about the readiness test. Those of the same names inside the signed part are
others: `request-binding.md` puts a label before the bytes. The RFC wants both kinds
kept apart.

### What was really done

A decision only says what was decided. KTP-CORE wants a second record that says what was
seen at the place where actions are done. So when the Flight Recorder has confirmed a
permission, the enforcement point reads the report again, and records a `system_event`
with the `event` `execution_observed`. It names the decision and its `record_hash`, and
has an `evidence_state`:

| State | Meaning |
|---|---|
| `effect_confirmed` | The report is there, exactly as it was permitted |
| `dispatched` | It was written, but by now it is gone or different |

**A refusal gets no such record.** By KTP-CORE it is unverified then, which is not the
same as "it was not done". A permission whose record was still on its way when you updated
from an older version gets none either. The same program that wrote the report also looks
at it, so this is no word of somebody else.

**What nobody permitted.** All the time, this program also compares the reports with the
decisions. If somebody has changed `state.db` in another way, it finds one of these:

| Kind | What the data shows |
|---|---|
| `refused` | A report that names a refused decision |
| `undecided` | A report that names no decision which this program knows |
| `changed` | A report that is not what its decision permitted, or a second one for it |
| `deleted` | A permitted report that is gone |

Each one is recorded as a failure (`bypass_found`), **and until somebody has closed the
case, every action is refused**, also one that was asked for before. If nothing else
stands against an attempt, its record has the reason `BYPASS_OPEN`. Its request ID is used
up then. The records of what was found name the report and its digest, but not what it
says.

KTP-CORE names two kinds of a bypass: something was done after a refusal, or without any
decision where no enforcement point stands. The first is `refused`. That the other three
are of the second kind is this package's own reading, because whoever writes to the file
goes where no enforcement point stands.

- **`refused`:** KTP-CORE makes it a breach of that agent. The enforcement point tells the
  Oracle, which enters `act-outside-decision` with the time of the refusal. That closes
  the case, and [the breach restricts](#breaches) instead. Until the Oracle has answered,
  you cannot close it. If it knows no such agent, or cannot read what is noted here, the
  case is yours. Each further report is a further breach, also if the first one is over.
- **The others:** nobody knows who did it. Find it out. If it was an agent, enter the
  breach yourself. Then close the case:

```bash
ktp-admin bypass list /srv/ktp/zone --as ~/ktp-operator
ktp-admin bypass close /srv/ktp/zone --as ~/ktp-operator 3 --reason 'What it was'
```

This changes nothing in the data. A case that is closed does not come again, as long as
the report stays as it is. If it was put right and then changed again, that is a new case.
So is a deleted report that comes back with another row number.
At most 100 are open at once. A request ID that somebody else has written into the data
stays used (`REPORT_EXISTS`).

**Whoever can write to `state.db` can deceive this program.** Protect the file.

- They can write any name into it. So they can also make it look as if an agent had gone
  around its refusal. If you find that out, withdraw the breach.
- They can change what this program remembers of its decisions. Then only the Flight
  Recorder still has the truth, and nobody compares the two by themselves.
- They can stop the program, for example with a value in its own tables that it cannot
  read.
- If they change the form of the tables `reports`, `decisions`, `bypasses`, `drafts` or
  `draft_parts`, or add a trigger that names one of them, the program answers 503. It records
  `protected_tables_altered`, and again after each start. Closing does not help then. Stop
  the program, and give the tables their form again, with the same names, columns and
  indexes. What the Flight Recorder confirms in between is not noted here: such a
  permission gets no `execution_observed`, and a report that names such a refusal is
  `undecided`.

**It takes a while.** Every five seconds, the program looks at 500 reports, or at fewer if
those have more than 1 MiB together, and at 500 permissions. With 100,000 short reports, a
round takes about 17 minutes. When the program starts, it begins a new one.

The reports from before this version count as they were when you updated. This program
does not know the refusals from before, and it forgets each one after the days of
`authorization_decision`. A report that names one of those is `undecided`.

### What a refused agent hears

These answers have the form of KTP-ENFORCE, with the header `X-KTP-Veto: true`. For a
sovereignty constraint there is also `X-KTP-Veto-Type`.

| Answer | Reason |
|---|---|
| 401 `MISSING_TRUST_PROOF` | There is no proof |
| 401 `INVALID_TRUST_PROOF` | The proof is not right, has ended or is revoked, whatever the request asks for |
| 403 `SOVEREIGNTY_CONSTRAINT` | A framework forbids the action or has not answered |
| 403 `TRUST_INSUFFICIENT` | The trust of now is too low for this risk |
| 403 `TIER_RESTRICTION` | The agent hibernates, or its tier does not permit this |
| 403 `POLICY_VIOLATION` | Anything else, such as an action that nobody declared, a breach, no readiness test, a request ID that was used, [a system that is too busy, or nobody there who could agree](#the-state-of-the-system), [what the operator has stopped or limited](#stop-or-limit-something), [somebody who has not agreed](#who-has-to-agree), [a part that does not come next](#a-report-in-parts), or [something in the data that nobody permitted](#what-was-really-done) |
| 503 `ORACLE_UNAVAILABLE` | The Oracle does not answer, its database is [an old copy](#the-state-of-the-system), or its facts got too old three times before the action could begin |

Each answer that has a record names it in `X-KTP-Decision-ID`. With that name the agent can
[contest the decision](#what-an-agent-can-contest). The RFC has no header for it, so this one
is this package's choice.

The agent does not hear the exact reason. The Flight Recorder has it, together with what
the decision rests on: the geometry, the readings, the answers of the frameworks, the
breaches, and the whole decision about the readiness test. The record of a refusal says
which of these it did not get to. If a framework forbade the action, there is a second
record of the type `soul_veto`, because the zone keeps those longer.

Some answers have the form of KTP-TRANSPORT instead. These attempts are recorded too:

| Reason in the record | Answer |
|---|---|
| `REQUEST_MALFORMED` | 400, 406, 408, 413 or 415: no request ID, or a body or query that does not count |
| `CALLER_NOT_ADMITTED` | 401 or 503: the certificate of the agent stopped to count while the request waited |

**These have no record**, because the web server turns them away before the enforcement
point sees them: whoever has no valid certificate, too many requests at once, headers that
occur twice or are too large, a request that follows another declaration, and a wrong
method or caller on one of the program's own pages. If the program itself cannot work, for
example without a trusted clock, it answers 503 and records nothing. Of too many requests
[in a day](#what-one-agent-can-have-recorded) it records only the number.

### What it cannot do yet

- **Fast decisions.** KTP-ENFORCE names 15 milliseconds as a target. On one Mac, a
  request takes about 31, of which the facts are 14. With five attestations of people
  behind the agent it takes about 36, and 16 for the facts. The measured agent has a
  history of 500 acts, which is the longest that the Oracle takes, and it asks 14 times in
  a second.
- **Stop work that has begun.** An action here is one short write. A report [in
  parts](#a-report-in-parts) can stop between two of them.
- **People who supervise.** Whoever agrees is a program with a certificate, or somebody
  who uses one. KTP-HUMAN asks more of people: their workload, their training, and that they
  really look.
- **Sign a refusal with the facts of now.** Library makes a geometry only of the
  evaluation behind a proof. `decision-geometry.md` wants the inputs that were
  evaluated last.
- **Forget the request IDs that were used.** They stay for ever.

### What one agent can have recorded

What an agent asks for leaves records, and they stay as long as declared. The record of
a request without a proof has about 1 KiB, that of a proof 7, and one of an action that
was done about 31. A full disk stops the zone. So the Oracle and the enforcement point
each record only `limits.daily_requests` requests of one agent in a day: the Oracle
those for a proof, and the enforcement point those for an action.

After that, both answer 429 with `Retry-After` until the day ends, at midnight in UTC.
**Of these requests there is no record each.** The Flight Recorder gets two
`system_event`s:

| Event | When |
|---|---|
| `daily_limit_reached` | At the first request that was too much |
| `requests_not_recorded` | On the next day, with the number of them in `refused` |

KTP-AUDIT wants a record of each decision. These requests are not decided, and none of
them does anything. The status page names each agent that has reached its limit. Look at
what it does, or declare a larger number. Such an agent does not stop the others.
While a program does not trust its clock, no day ends.

With 20,000, one agent can fill about 800 MB a day in the Flight Recorder. An agent that
acts all day needs a new proof for each action every 8 seconds, which makes 10,800.
Refusals count as well. So declare more for an agent that does many different things all
day.

The Oracle also remembers each act that was done, because the agent [earned
something](#what-an-agent-earns) with it or can still do so. That is about half a
kilobyte, or 10 MB a day at this limit, and nothing deletes it.

## The agent's side

An agent needs its own directory with a certificate, as [any
component](#give-a-component-its-certificate), and can read the zone's directory. Then
it can ask for an action from a shell:

```bash
ktp-agent act /srv/ktp/zone --as ~/ktp-writer PUT /reports/2026 report.json
ktp-agent result /srv/ktp/zone --as ~/ktp-writer request-…
```

If [somebody has to agree](#who-has-to-agree) first, `act` says so and ends with 1. With
`--wait 60` it waits up to 60 seconds for them. Without, send the same action again with the
same `--request-id` as soon as they have answered. If the agent itself has to look again,
`ktp-agent show` shows what it asked for, and `ktp-agent confirm` signs that it still
wants that. It needs the digest that `show` prints.

`report.json` holds the content. It has to be exactly what the [rules](#the-rules)
declare, or inside of a declared range, or the command does not even ask. If the action is
refused, it says who refused it, the code, and what to do about it if that is known.

If the agent thinks that a refusal or a breach is wrong, it can [contest
that](#what-an-agent-can-contest). `contests` shows the breaches that stand against it, what
it has contested, and the answers:

```bash
ktp-agent contests /srv/ktp/zone --as ~/ktp-writer
ktp-agent contest /srv/ktp/zone --as ~/ktp-writer dr-… --reason 'The Oracle was only slow'
```

The command `act` first prints the name of the request, so that you can ask for the result if
you stop it. The exit code is 0 if the action was done, 1 if it was not, and 3 if nobody
knows. With 3, use `ktp-agent result` ten seconds later.

The same in Python:

```python
from getpass import getpass
from pathlib import Path

from kinetic_trust_service.server.agent import Agent, Refused, Unknown
from kinetic_trust_service.server.common.asking import join_zone

zone, home = Path("/srv/ktp/zone"), Path.home() / "ktp-writer"
declaration, identity = join_zone(zone, home, getpass)

async with Agent(identity, declaration) as agent:
    done = await agent.act("PUT", "/reports/2026", {"text": "All programs are running."})
```

- It gets a Trust Proof for the action and uses it again until 2 seconds before its end.
  After a refusal it gets a new one.
- It does one thing at a time, because the enforcement point takes one request of an
  agent at a time.
- `await agent.contest(name, reason)` contests a decision or a breach, and
  `await agent.contests()` returns what `ktp-agent contests` shows. `Refused` and `Done` have
  the name of the decision in `decision_id`.
- `Refused` means that the answer was no. It says what was decided, and KTP-CORE wants no
  more to be read into it. `remedy` and `wait` say what to do, if that is known.
- After a lost answer it asks what came of the request, and sends it once more if
  nothing did. If it is still not known, that is `Unknown`. Ask with
  `agent.result(request_id)` ten seconds later.
- If your program can crash or be cancelled while it waits, choose the `request_id`
  yourself and keep it. The same call with the same one does the work once, and says
  `Done` also if it was done before. If the name belongs to something else that was
  done, that is a `ValueError`. After a crash wait ten seconds before a new call, or a
  `Refused` can come before the old request arrives. After a `Refused`, take a new one,
  because the old one can be used up. Only if `supervision` says who has to agree, the
  same one goes on, as long as they can answer.
- With `patience=60`, `act` waits up to 60 seconds for those who have to agree. Other
  actions of the agent go on meanwhile. With `review`, a coroutine function of yours, the
  agent looks at its own action again: it gets the question, and returns whether the agent
  still wants that. **Let it really look**, or the level means nothing.
- `Over` is a `Refused` that says that nobody can agree any more, because time is over or
  another question took the place of this one. A call with its `request_id` asks again.
- An action that somebody agreed to was done under a new name, which `Done` has. Each
  earlier one finds it too.

**Try it.** These set up a whole zone in a temporary directory, with the commands of
this guide and the real programs. In the first one an agent writes a report, a framework
forbids the next one, and an auditor checks the records. In the second one an agent has
broken the rules, and can write again after the repair. In the third one a person outside
the zone stands behind an agent, and withdraws that. In the fourth one a supervisor has to
agree before the report is written:

```bash
PYTHONPATH=src python examples/one_report.py
```

```bash
PYTHONPATH=src python examples/one_repair.py
```

```bash
PYTHONPATH=src python examples/one_attestation.py
```

```bash
PYTHONPATH=src python examples/one_agreement.py
```

They are no example of a safe zone. One person plays every role, and the history of the
agent and what the sensors see are invented.

## Revoke and renew certificates

```bash
ktp-admin certificate revoke /srv/ktp/zone oracle-1.pem
ktp-admin zone renew /srv/ktp/zone
```

Programs look at the list of revoked certificates on every request, so a revocation
also ends connections that are open. If the list is missing, damaged or older than
one that a program has seen, the program answers nobody. Its log says why.

If you ever restore the zone's directory from a copy, its list may lack certificates
that were revoked since. Revoke those again before anything else. Programs notice a
list with an older number, or with a number that had another content. They cannot
notice what is missing in a list with a higher number.

No certificate lasts longer than a year, and none outlasts its authority. `renew`
gives the authority another year with the same key, so the other certificates stay
valid. Restart the programs after it.

## What the HTTPS server checks

1. TLS 1.3, and a certificate of this zone. Nobody else reaches the program.
2. HTTP/2, which is the minimum of KTP-TRANSPORT. Older versions are not spoken.
3. On every request, the certificate is still valid and not revoked, when the headers
   have come and again when the body has. Without that, the request gets the same answer
   as any other, and the connection ends.
4. The limits in the table below.
5. The path in its one plain spelling. Encoded, doubled and dotted paths do not
   exist. The enforcement point records them as actions that nobody declared. A header
   or a query parameter that occurs twice is refused.
6. The kind of caller, and the media types.

All of that comes before the server keeps any of the body.

| Limit | Value | Beyond it |
|---|---|---|
| Connections of one caller | 8 | The new one is closed |
| All connections | 200 | The new one is closed |
| Unfinished TLS handshakes | 100, for 5 seconds each | The oldest one is closed |
| Requests of one caller in a second | 100 | 429 |
| Requests of one caller at once | 64 | 429 |
| Requests at once in one connection | 32 | HTTP/2 makes the caller wait |
| Bodies of one caller in a second, as they arrive | 1 MiB | 429 |
| HTTP/2 frames of one caller in a second | 20 for each request allowed, so 2000 | The connection ends |
| Body | 64 KiB, if the page has no other limit | 413. After 1 MiB more, the rest is not read. |
| Headers | 16 KiB | 431, or the connection ends |
| Time for a body | 5 seconds | 408 |
| Time to take an answer | 30 seconds | The connection ends |
| Time without a request | 30 seconds | The connection ends |

A caller here means one certificate. So a stolen certificate that was revoked takes
nothing from the one that replaced it. The operator declares the first and the
fourth limit, and the others are fixed. Every 512 bytes of headers count as another
frame, because HTTP/2 can pack a whole header into one byte.

These limits need a certificate to count by. Whoever can reach the port without one
can still open so many connections that new ones fail. Connections that are open go
on. Let a firewall allow only the computers of the zone.

KTP-TRANSPORT requires limits but leaves the numbers open. These are this package's
choice. Errors have the form of KTP-TRANSPORT. For the cases that its registry does
not name, this package adds `BAD_REQUEST`, `NOT_FOUND`, `METHOD_NOT_ALLOWED`,
`NOT_ACCEPTABLE`, `REQUEST_TIMEOUT`, `PAYLOAD_TOO_LARGE`, `UNSUPPORTED_MEDIA_TYPE`,
`HEADERS_TOO_LARGE`, `RATE_LIMITED`, `CALLER_NOT_PERMITTED`, `INTERNAL_ERROR`,
`UNAVAILABLE`, `CONFLICT`, `KEY_NOT_CHANGED`, `DECLARATION_MISMATCH`,
`RECORD_CONFLICT`, `RECORDER_IS_BEHIND` and `SENDER_IS_BEHIND`.

A handler that has begun runs to its end, even if the caller hangs up. When a
program stops, it takes no new request and gives the running ones ten seconds.

## Where this differs from the RFC

- KTP's software profile lets an action wait for somebody's agreement only if they can be
  reached, and does not say how anybody knows that. Here it means that they
  [asked for questions](#who-has-to-agree) a short time ago.
- The same profile wants to know how long a stop takes, and not where that begins. Here it is
  from the moment when the Oracle [sends the stop](#when-something-is-taken-away) until the
  enforcement point has confirmed it. The time before that, in which the Oracle stores the
  change, and the work that has already begun do not count.
- KTP-CRYPTO derives the key for files from hardware IDs and the boot time. Such a
  key would be lost at each restart. This package uses a random secret file, or one
  that a passphrase protects (Argon2id with the Level 1 values of KTP-CRYPTO).
- KTP-CRYPTO also wants keys locked in memory and wiped after use. Python cannot do
  that reliably.
- KTP-CRYPTO refuses the higher of the two values that `s` can have in an ECDSA
  signature. That holds for everything that KTP signs. The signatures inside
  certificates and TLS follow the rules of X.509 and TLS, which allow both. TLS
  signatures also use random numbers, because Python cannot change that.
- TLS keys are encrypted in the PKCS 8 format with AES-256-CBC, because Python opens
  no other kind. The other files use AES-256-GCM.
- KTP-AUDIT wants each retention policy to declare who may read the records, when the
  time begins and how records are erased. Here these are the same for every type and
  every zone, so this guide says them and not the declaration.
- An unfinished TLS handshake counts for no caller, because nobody knows yet who it
  is.
- `GET /.well-known/ktp-zone` asks for a certificate, as every page does. For people
  outside, the Oracle can write it [into a file](#what-people-outside-can-read), which a web
  server has to show. It leaves out the members of KTP-ZONES that this server has no answer
  for, such as the zone type, the ingress and the governance.
- KTP-TRANSPORT shows `AGENT_HIBERNATING` in its example for a refused proof, and
  `AUTHZ_HIBERNATING` in its registry of codes. The Oracle uses the one of the example.
- KTP-ORACLE gives each revocation a reason, and tells the agent. Here a revoked proof
  has no reason, and the agent finds out at its next request.
- KTP-CORE wants whoever attests something false to lose standing, and KTP-REPAIR calls it
  a breach. People have no standing here, and the Oracle enters no breach of theirs.
- KTP-CORE lets a chain of several people and institutions stand behind an agent. Here it
  always has two members, the person and the institution. If
  `rules.external_root.hop_bound` is less than 2, nobody can stand behind an agent.
- KTP-AUDIT has a type of record that is called `attestation`, for a transaction that went
  well. What people outside the zone sign is a `system_event` here. The record of an act has
  the fields that KTP-IDENTITY gives an attestation. The others that KTP-AUDIT shows, such
  as the trust of that moment, are in the record of the decision, which it names.
- KTP-IDENTITY keeps the history of an agent as a chain that it carries and that is signed.
  Here the history stays in the Oracle, and each attestation is signed by itself, in a form
  of this package.
- KTP-CORE does not say how somebody finds that an attestation is false if nobody has
  withdrawn it. Here such a decision names the attestation itself.
- KTP-CORE records what was done without any decision against the enforcement level of the
  zone. That belongs to the zone types of KTP-ZONES, which this server does not have. So its
  records name no level.
- KTP-REPAIR keeps a reconciliation open to those whom the breach affected, and names no
  end. Here nobody can add anything after the days of `reconciliation`, because the names
  are gone then.
- `hand-back.md` wants a contest to go to somebody who is neither the agent nor the
  operator nor who measured it. Here [the operator answers](#what-an-agent-can-contest), and
  `escalation` only names somebody else. So this is no `ContestPath` of that document.
  KTP-HUMAN also wants a declared deadline for the escalation, the competence of whoever
  answers, and a safeguard against conflicts of interest. The declaration has no place for
  these, so write them where `escalation` leads.
- When Soul refuses a proof, the Oracle answers with `AUTHZ_SOUL_VETO` of
  KTP-TRANSPORT. The headers `X-KTP-Veto` and `X-KTP-Veto-Type` of KTP-CORE belong to
  the refusal of an action, and no action was tried yet.
