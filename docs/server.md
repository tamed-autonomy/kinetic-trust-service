# The KTP server

This is a guide to `kinetic_trust_service.server`. It will become three programs
on one computer: the Oracle, the enforcement point and the Flight Recorder. Each
will have its own files and its own system user.

**So far** there are the zone's certificates, the `ktp-admin` command and the HTTPS
server that all three programs will share. No program exists yet, so nothing here
protects anything. Do not use it in production.

It runs on Linux and macOS. Install it with its extra packages:

```bash
python -m pip install 'kinetic-trust-service[server]'
```

## Make a zone

The operator makes the zone once. The directory must not exist yet.

```bash
ktp-admin zone create /srv/ktp/zone --zone zone:example
```

`authority.pem` and `revoked.pem` in that directory are for every program. The rest
is in `private`: the authority's encrypted key and a copy of each certificate.
Only the passphrase opens the key, and nobody can recover it.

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

## Revoke and renew

```bash
ktp-admin certificate revoke /srv/ktp/zone oracle-1.pem
ktp-admin zone renew /srv/ktp/zone
```

Programs look at the list of revoked certificates on every request, so a revocation
also ends connections that are open. If the list is missing, damaged or older than
one that a program has seen, the program answers nobody.

No certificate lasts longer than a year, and none outlasts its authority. `renew`
gives the authority another year with the same key, so the other certificates stay
valid. Restart the programs after it.

## What the HTTPS server checks

1. TLS 1.3, and a certificate of this zone. Nobody else reaches the program.
2. The limits in the table below.
3. On every request, the certificate is still valid and not revoked. Without that,
   every request gets the same answer.
4. The path in its one plain spelling. Encoded, doubled and dotted paths do not
   exist. A header or a query parameter that occurs twice is refused.
5. The kind of caller, and the media types.

| Limit | Value | Beyond it |
|---|---|---|
| Connections of one caller | 8 | The new one is closed |
| All connections | 200 | The new one is closed |
| Requests of one caller in a second | 100 | 429 |
| Body | 1 MiB | 413. After 4 MiB more, the connection ends. |
| Headers | 16 KiB | 431, or the connection ends |
| Time for a body | 5 seconds | 408. The connection ends if more arrives. |
| Requests at once in one connection | 32 | HTTP/2 makes the caller wait |
| Time without a request | 30 seconds | The connection ends |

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
- TLS keys are encrypted in the PKCS 8 format with AES-256-CBC, because Python opens
  no other kind. The other files use AES-256-GCM.
- An unfinished TLS connection counts only in the limit for all connections, because
  nobody knows yet who it is.
