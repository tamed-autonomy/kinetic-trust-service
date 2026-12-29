# The KTP server

This is a guide to `kinetic_trust_service.server`. It will become three programs
on one computer: the Oracle, the enforcement point and the Flight Recorder. Each
will have its own files and its own system user.

**So far** there is what all three programs will share: certificates, the signed
zone declaration, the HTTPS server and client, the database file, the trusted clock
and the signing keys. No program exists yet, so nothing here protects anything. Do
not use it in production.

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
one with a higher number. Edit it before you sign it.

| Member | Content |
|---|---|
| `zone`, `version`, `authority` | The zone, a number that must rise, and the digest of the authority's key |
| `programs` | For each program its name, the address it listens on, its host name and its port |
| `time_servers` | Host and port of each time server. The list can be empty. |
| `limits` | Connections, and requests in a second, that one caller may use |

Restart the programs after signing. A program refuses a declaration that is older
than the one it used last, or that has another content under the same number. Every
reply names the declaration in `X-KTP-Declaration`.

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

The kinds are `oracle`, `pep` (the enforcement point), `recorder`, `agent`,
`sensor`, `operator` and `auditor`. Only the first three can be servers, and they
need a `--host`. An agent needs its KTP identifier in `--agent-id`.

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
name. It remembers the operator, and the highest number of the declaration, of the
list of revoked certificates and of the clock that the program has seen.

- A program does not start if a file is missing, damaged or open to other users. It
  never makes a new database by itself, because an empty one would have forgotten
  everything.
- Only one program can use a database at a time.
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
it.

**Two pages.** `GET /v1/health` is for everyone in the zone. It answers 200, or 503
when the program cannot work. `GET /v1/status` is for operators and auditors, and
names the problems. KTP-TRANSPORT also shows `mesh_status` on the health page. It is
left out, because one Oracle is no mesh.

## How programs call each other

A program checks the other one's certificate before it sends anything. The
certificate must name exactly the program that the declaration names, because
programs on one computer share a host name. It must also be valid at the latest time
that the caller ever trusted, and not be on the list of revoked ones.

Programs with different declarations refuse each other. So after you sign a new one,
restart all of them. Operators, auditors, agents and sensors are not refused.

## Signing keys

The Oracle will have one key for Trust Proofs and one for readiness decisions, and
the enforcement point one for its decision records. All of them are P-256 keys and
sign with ES256, which KTP-CRYPTO requires at Level 1. A program makes its keys
itself when it first runs with a trusted clock.

The operator changes keys while the program runs. This needs a certificate of the
kind `operator`. Keep its files in one directory, named `secret`, `tls.key` and
`tls.pem`, here `~/ktp-operator`:

```bash
ktp-admin key list /srv/ktp/zone --as ~/ktp-operator oracle
ktp-admin key rotate /srv/ktp/zone --as ~/ktp-operator oracle trust-proof
ktp-admin key revoke /srv/ktp/zone --as ~/ktp-operator oracle KEY --reason key_compromise
```

- **Rotate** at least 7 days before a key's year ends. The status page warns 30 days
  before. The new key signs at once. The former one stays valid for 7 days, but not
  beyond its own year, and is listed for 30 more.
- **Revoke** a key as soon as it may be known to others. It stops at once, and the
  program makes a new one. Signatures of a revoked key fail for good.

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
3. On every request, the certificate is still valid and not revoked. Without that,
   the request gets the same answer as any other, and the connection ends.
4. The limits in the table below.
5. The path in its one plain spelling. Encoded, doubled and dotted paths do not
   exist. A header or a query parameter that occurs twice is refused.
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
`HEADERS_TOO_LARGE`, `RATE_LIMITED`, `CALLER_NOT_PERMITTED`, `INTERNAL_ERROR` and
`UNAVAILABLE`.

A handler that has begun runs to its end, even if the caller hangs up. When a
program stops, it takes no new request and gives the running ones ten seconds.

## Where this differs from the RFC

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
- An unfinished TLS handshake counts for no caller, because nobody knows yet who it
  is.
