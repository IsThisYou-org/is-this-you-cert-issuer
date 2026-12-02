# is-this-you-cert-issuer

Signs a small JSON cert with a one-time P-256 key.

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
  -d '{"is-this-you":{"lifetime":3600},"cert:":["age"],"permit:":["*"]}'
```

## Record

TXT at the `pubkey` in the response. Two strings:

```
"ES256" "<base64 SubjectPublicKeyInfo DER>"
```

`sig` in the JSON is standard base64 of raw `r || s` (32 + 32 bytes).

## Config

| Variable | Default |
| --- | --- |
| `ISSUER` | `example.com` |
| `SERVER_ID` | same as `ISSUER` |
| `MAX_LIFETIME` | `604800` |
| `DEFAULT_LIFETIME` | `86400` |
| `SYSLOG_STDOUT` | unset. `Y` logs to stdout. |
| `SYSLOG_SERVER` | unset. Host to send syslog to. |

Data volume: `/opt/data`.

The update key is created at start and kept only in container memory (`/run`).
