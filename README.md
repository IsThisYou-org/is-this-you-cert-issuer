# Is this you — cert issuer

A client sends a small JSON document.

The issuer adds its own fields, signs the document with a new key, and returns the signed JSON. That JSON is the cert.

The public half of the key is published in DNS. Anyone can check the signature. The issuer does not do DNSSEC. Knot serves the zone unsigned. A signing proxy in front signs the answers.

When the cert expires, the key is deleted. A signed NXDOMAIN means the cert is expired or pulled.

## API

`POST /v1/certs`

`Content-Type: application/json`

The container listens on port **8080**. Plain HTTP. Put a TLS shedder in front.

### Request

Issuer options go in one object, `is-this-you`. The issuer reads it, then removes the whole object before signing.

Everything else is the client's payload. It is copied into the cert unchanged. A claim named `lifetime` or `alg` stays a claim. It is not an option.

| Field inside `is-this-you` | Required | What happens |
| --- | --- | --- |
| `lifetime` | no | Seconds the cert should live. Default 86400. Cannot exceed the configured maximum. |
| `alg` | no | Absent or `ES256` is accepted. Anything else is HTTP 400, error `unsupported_alg`. |

New issuer options will go in this same object.

| Claim field | What it means |
| --- | --- |
| `cert:` | Types the cert authorises. Example: `["age"]`. |
| `permit:` | Domains the cert may be sent to. Absent means issuer-only. `["*"]` means anywhere. Use `*` for age and ID. |
| `req:` | Challenge material. |

Send at least one claim. The options object alone is not enough.

Do not send `pubkey`, `issuer`, `api`, `start`, `expiry`, `reqid`, or `sig`. The issuer sets those.

### Response

HTTP 201. JSON object.

| Field | Meaning |
| --- | --- |
| `pubkey` | Full DNS name of this cert's key. No trailing dot. |
| `issuer` | Domain this issuer controls. |
| `api` | `https://api.` plus `issuer`. No path. |
| `start` | Unix time, seconds. |
| `expiry` | Unix time, seconds. `start` plus the lifetime. |
| `reqid` | 4×8 request id for this server and this `start`. |
| `sig` | The signature. See below. |

Claim fields from the request are in the object too.

`is-this-you` is not in the object.

The TXT record shows up a moment later. The response is sent when the publish job is queued.

### Errors

JSON: `{"error": "...", "message": "..."}`

| Status | `error` | When |
| --- | --- | --- |
| 400 | `unsupported_alg` | `is-this-you.alg` is set and is not `ES256`. |
| 400 | `bad_request` | Bad JSON, bad lifetime, or no claims. |
| 413 | `payload_too_large` | Body bigger than 8192 bytes. |

`GET /health` is 200 when Knot answers SOA for this server's zone.

## Signed bytes

1. Remove `sig`.
2. Canonicalise the remaining object with JCS (RFC 8785).
3. Check the signature over those UTF-8 bytes.

`sig` is standard base64 (with `=` padding), not base64url.

The decoded bytes are raw `r || s`. `r` is 32 bytes. `s` is 32 bytes. Both are big-endian.

That is the JWS ES256 encoding (RFC 7518). It is not DER.

The curve is P-256. The hash is SHA-256. That is fixed.

## DNS record

One TXT record at `pubkey`.

Two character-strings:

```
"ES256" "<base64 SubjectPublicKeyInfo DER>"
```

`ES256` is the JOSE name (RFC 7518).

The second string is standard base64 of the SubjectPublicKeyInfo DER. It is not the raw point. It is not base64url.

The name `ES256` is the constant `KEY_ALGORITHM` in `src/cert_issuer/record.py`. Change it there if the label must change. The signature bytes stay raw `r || s`.

TTL is 60 seconds. That is fixed.

The record is removed at `expiry`.

## Names

Key names and `reqid` use the 4×8 form from [is-this-you-reference](https://github.com/IsThisYou-org/is-this-you-reference) `name/`.

Four blocks of eight. Hyphens between the blocks. The random part is the whole id.

```
dnrhrpr7-kbqkcpr7-eng1pffx-7atwre7z
```

The server id is the key's full DNS name minus the first label.

```
<4x8>.iss1.example.com   →   server id iss1.example.com
```

Each server owns its own sub-domain, so many servers can sit behind nginx.

`pubkey` in the cert is the full DNS name to query. Do not join it with `issuer`.

## Run

```
./dkmk
docker run --read-only --shm-size=64m --cap-add NET_BIND_SERVICE \
  -p 8080:8080 -p 53:53/udp -p 53:53/tcp \
  -v ity-data:/opt/data \
  -e ISSUER=example.com \
  -e SERVER_ID=iss1.example.com \
  -e SYSLOG_STDOUT=Y \
  is-this-you-cert-issuer
```

`./dkmk` writes `build.txt` (`date +%Y%m%d.%H%M`) and builds the image. `build.txt` is not committed.

```
curl -s -X POST http://127.0.0.1:8080/v1/certs \
  -H 'content-type: application/json' \
  -d '{"is-this-you":{"lifetime":3600},"cert:":["age"],"permit:":["*"]}'
```

Then:

```
dig TXT <pubkey> @127.0.0.1
```

You should see `"ES256"` and the base64 key.

## Config

| Variable | Default | Meaning |
| --- | --- | --- |
| `ISSUER` | `example.com` | Domain in the cert. `api` is `https://api.` plus this. |
| `SERVER_ID` | same as `ISSUER` | Zone this process owns. Keys are `<4x8>.<SERVER_ID>`. |
| `MAX_LIFETIME` | `604800` (7 days) | Longest lifetime, in seconds. Hard ceiling is 366 days. |
| `DEFAULT_LIFETIME` | `86400` (1 day) | Used when `is-this-you` omits `lifetime`. |
| `SYSLOG_SERVER` | unset | Send logs to this host. |
| `SYSLOG_STDOUT` | unset | `Y` prints logs on stdout. |

If neither syslog variable is set, logs go to `/opt/data/log/messages`.

These are fixed in code:

* HTTP port 8080
* DNS port 53
* Algorithm `ES256`, P-256, SHA-256
* Minimum lifetime 1 second
* TXT TTL 60 seconds
* Body limit 8192 bytes

Set `ISSUER` and `SERVER_ID` before real use. The defaults are only so the container can boot.

Changing `SERVER_ID` after the first start needs an empty data volume. The zone file is kept.

## Inside the container

Alpine 3.24. Read-only root. `/run` and `/tmp` are `/dev/shm`. Data is `/opt/data`.

| Process | Role |
| --- | --- |
| Knot | Authoritative for the server zone. Unsigned. |
| de-spooler | Reads spool jobs. Updates Knot. Deletes keys at expiry. |
| gunicorn | The HTTP API. |

Knot accepts updates only from `127.0.0.1` and only with a TSIG key.

The key is generated at start. It is long and random. It lives only in `/run` (tmpfs). Knot's config and the de-spooler share it.

Python services drop to user `ity` with `su-exec`. Knot starts as root so it can bind port 53, then drops to `ity`.

A start-up failure sleeps with a distinct number: 1000 setup, 1001 Knot, 1002 de-spooler, 1003 API.

## Spool

The API writes a job file. The de-spooler applies it to Knot with RFC 2136.

The file format is the dns-host spool, from `src/dns_host/spool.py` in [is-this-you-dns-host](https://github.com/IsThisYou-org/is-this-you-dns-host):

* magic `DHZONE1\n` (line 15)
* one JSON object, keys sorted, no extra spaces (`encode_job`, lines 28–43)

Fields: `apex`, `serial`, `expires_at`, `parent_zone`, `soa`, `soa_ttl`, `document`.

`document.rrsets[]` has `name`, `type`, `ttl`, and `wire` (base64 of the rdata).

dns-host uses one file as a whole zone. This issuer puts only the new TXT in `document`. The de-spooler adds that TXT, then deletes it at `expires_at`.

## Image

Local name: `is-this-you-cert-issuer`.

Hub name, when published by a person: `jamesstevens/is-this-you-cert-issuer`.

This repo does not push the image.
