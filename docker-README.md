# is-this-you-cert-issuer

Signs a small JSON cert with a one-time P-384 key.

Publishes the public key as a DNS TXT record. Knot serves the zone unsigned. A DNSSEC proxy in front can sign the answers.

## Run

```
docker run --read-only --shm-size=64m --cap-add NET_BIND_SERVICE \
  -p 8080:8080 -p 53:53/udp -p 53:53/tcp \
  -v ity-data:/opt/data \
  -e ISSUER=example.com \
  -e SERVER_ID=iss1.example.com \
  is-this-you-cert-issuer
```

HTTP is port 8080. Put TLS in front.

```
curl -s -X POST http://127.0.0.1:8080/v1/certs \
  -H 'content-type: application/json' \
  -d '{"lifetime":3600,"payload":{"cert:":["age"],"permit:":["*"]}}'
```

## Record

TXT at `pubkey` + `.` + `issuer`. `pubkey` is relative to `issuer`. If `SERVER_ID` equals `ISSUER`, `pubkey` is only the 4×8 id. Two strings:

```
"ES384" "<base64 SubjectPublicKeyInfo DER>"
```

`sig` in the JSON is standard base64 of raw `r || s` (48 + 48 bytes). The issuer signs with P-384. A request `alg` may be `ES384` or `ES256`.

## Config

| Variable | Default |
| --- | --- |
| `ISSUER` | `example.com` |
| `SERVER_ID` | same as `ISSUER`. Must be `ISSUER` or a subdomain of it. |
| `MIN_LIFETIME` | `60` |
| `MAX_LIFETIME` | `7776000` (90 days) |
| `DEFAULT_LIFETIME` | `7776000` (90 days) |
| `SYSLOG_STDOUT` | unset. `Y` logs to stdout. |
| `SYSLOG_SERVER` | unset. Host to send syslog to. |

Data volume: `/opt/data`.

The update key is created at start and kept only in container memory (`/run`).
