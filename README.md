# Is this you — cert issuer

A client sends a small JSON document.

The issuer adds its own fields, signs the document with a new key, and returns the signed JSON. That JSON is the cert.

The public half of the key is published in DNS. Anyone can check the signature. The issuer does not do DNSSEC. Knot serves the zone unsigned. A signing proxy in front signs the answers.

When the cert expires, the key is deleted. A signed NXDOMAIN means the cert is expired or pulled.

The Key FQDN is `<4x8 key id>` + [`.` + `SERVER_ID`] + `.` + `ISSUER`. Leave out the bracketed part when `SERVER_ID` is unset. That is the same as the cert's `pubkey` + `.` + `issuer`. The cert's `pubkey` is `<4x8>[.SERVER_ID]`, for example `<4x8>.iss1`.

## API

`POST /v1/certs`

`Content-Type: application/json`

The container listens on port **8080**. Plain HTTP. Put a TLS shedder in front.

### Request

Only these top-level fields are accepted. Any other top-level field is HTTP 400.

| Field | Required | What happens |
| --- | --- | --- |
| `payload` | no | The client's data. Copied into the cert unchanged. |
| `alg` | no | The client key's algorithm. Absent, `ES384`, or `ES256` is accepted. `ES256` is for a key in phone hardware. Anything else is HTTP 400, error `unsupported_alg`. Not copied into the cert. |
| `lifetime` | no | Seconds the cert should live. Absent means 90 days. Outside the configured min and max is HTTP 400, error `lifetime_out_of_range`. Not copied into the cert. |
| `api` | no | Endpoint the app uses to refresh the cert. No dot means a label under `issuer` (`api` is `api.example.com`). A dot means a full host. `https://` is implied when no scheme is given. Copied into the cert unchanged. If omitted, the cert `api` is `api`. |

`payload.until` is the contract end, if the client sends one. The issuer does not change that value.

If it is present, two rules apply.

* The requested `lifetime` (or the 90-day default) must be at least one week, 604800 seconds. That number is fixed. Shorter is HTTP 400, error `lifetime_too_short_for_contract`.
* `expiry` is then the earlier of `start` plus `lifetime` and `payload.until`. A final cert may therefore be shorter than a week. If `payload.until` is not after `start`, the answer is HTTP 400, error `contract_expired`.

If `payload.until` is absent, there is no one-week rule. A single-use cert can be short, down to `MIN_LIFETIME`.

Usual fields inside `payload`:

| Field | What it means |
| --- | --- |
| `cert:` | Types the cert authorises. Example: `["age"]`. |
| `permit:` | Domains the cert may be sent to. The `permit:` list controls whether a challenge may name a different API endpoint. Absent means issuer-only. `["*"]` means anywhere. Use `*` for age and ID. |
| `req:` | Challenge material. |
| `until` | Contract end, Unix seconds. Plain client data. |

`cert:` and `permit:` must be a list.

```json
{"alg":"ES256","lifetime":3600,"payload":{"cert:":["age"],"permit:":["*"]}}
```

In this age example, `permit: ["*"]` lets any site that asks for the age cert name its own API endpoint in its challenge, so the attestation goes straight to that site instead of to the issuer's `api`.

The cert's own `api` is always allowed. `permit:` only adds extra endpoints.

An issuer at `ebay-keys.com` with `permit: ["ebay.com"]` lets attestations go to `ebay.com`.

`permit:` entries match the endpoint's host exactly. `ebay.com` does not cover `api.ebay.com`, and `*` means any host.

### Response

HTTP 201. JSON object.

| Field | Meaning |
| --- | --- |
| `pubkey` | `<4x8>[.SERVER_ID]`, for example `<4x8>.iss1`. |
| `issuer` | Says who is issuing the cert. Mostly for users, and so sites can decide which issuers' certs they will accept. Maybe a website at that domain, otherwise RDAP for the registrant, or a TXT record at the zone apex. Nothing is mandatory. |
| `api` | Endpoint the app goes to when it needs the cert refreshed. No dot means a label under `issuer`. A dot means a full host. If no scheme is given, `https://` is implied. The signed value is the one you sent, or `api` when you omitted it. |
| `start` | Unix time, seconds. |
| `expiry` | Unix time, seconds. `start` plus `lifetime`. |
| `payload` | Your payload, unchanged. Omitted when you did not send one. |
| `sig` | The signature. See below. |

The TXT record shows up a moment later. The response is sent when the publish job is queued.

### Errors

JSON: `{"error": "...", "message": "..."}`

| Status | `error` | When |
| --- | --- | --- |
| 400 | `unsupported_alg` | `alg` is set and is not `ES256` or `ES384`. |
| 400 | `lifetime_out_of_range` | `lifetime` is not a whole number of seconds inside min..max. |
| 400 | `lifetime_too_short_for_contract` | `payload.until` is set and `lifetime` is under one week. |
| 400 | `contract_expired` | `payload.until` is present and is not after `start`. |
| 400 | `trailing_dot` | `api` ends with a dot. |
| 400 | `not_a_list` | `cert:` or `permit:` is present and is not a list of strings. |
| 400 | `bad_request` | Bad JSON, an unknown top-level field, or `payload.until` is not a whole number. |
| 413 | `payload_too_large` | Body bigger than 8192 bytes. |

`GET /health` is 200 when Knot answers SOA for this server's zone.

## Signed bytes

1. Remove `sig`.
2. Canonicalise the remaining object with JCS (RFC 8785).
3. Check the signature over those UTF-8 bytes.

`sig` is standard base64 (with `=` padding), not base64url.

The decoded bytes are raw `r || s`. `r` is 48 bytes. `s` is 48 bytes. Both are big-endian.

That is the JWS ES384 encoding (RFC 7518). It is not DER.

The issuer curve is P-384. The hash is SHA-384. That is fixed. A phone-held client key may still be P-256.

## DNS record

One TXT record at the Key FQDN.

Two character-strings:

```
"ES384" "<base64 SubjectPublicKeyInfo DER>"
```

`ES384` is the JOSE name (RFC 7518).

The second string is standard base64 of the SubjectPublicKeyInfo DER. It is not the raw point. It is not base64url.

The name comes from `ISSUER_ALG` in the `ALGORITHMS` table in `src/cert_issuer/record.py`. Add or drop a row there to change which client algorithms are accepted, or which algorithm the issuer signs with.

The TXT TTL follows the cert's final lifetime, `expiry` minus `start`. Under 86400 seconds the TTL is 60. At 86400 seconds or more it is 3600. Verifiers still check `expiry` in the cert. The TTL only affects how fast an early delete is seen.

The record is removed at `expiry`.

## Names

Key names use the 4×8 form from [is-this-you-reference](https://github.com/IsThisYou-org/is-this-you-reference) `name/`.

Four blocks of eight. Hyphens between the blocks. The random part is the whole id.

```
dnrhrpr7-kbqkcpr7-eng1pffx-7atwre7z
```

`pubkey` in the cert is `<4x8>[.SERVER_ID]`. The TXT is at the Key FQDN. There is no absolute form, so a key can only live under the issuer's domain.

```
pubkey <4x8>.iss1
issuer example.com
Key FQDN <4x8>.iss1.example.com
```

`SERVER_ID` is relative to `ISSUER`. `SERVER_ID=iss1` with `ISSUER=example.com` is the zone `iss1.example.com`. There is no absolute form.

Unset, the zone is `ISSUER` itself, and `pubkey` is only the 4×8 id.

`a.iss1` is still relative. That zone is `a.iss1.example.com`.

The name's server id is the Key FQDN minus the first label.

```
<4x8>.iss1.example.com   →   server id iss1.example.com
```

Each server owns its own sub-domain, so many servers can sit behind nginx.

## Run

```
./dkmk
docker run --read-only --shm-size=64m --cap-add NET_BIND_SERVICE \
  -p 8080:8080 -p 53:53/udp -p 53:53/tcp \
  -v ity-data:/opt/data \
  -e ISSUER=example.com \
  -e SERVER_ID=iss1 \
  -e SYSLOG_STDOUT=Y \
  is-this-you-cert-issuer
```

`./dkmk` writes `build.txt` (`date +%Y%m%d.%H%M`) and builds the image. `build.txt` is not committed.

```
curl -s -X POST http://127.0.0.1:8080/v1/certs \
  -H 'content-type: application/json' \
  -d '{"lifetime":3600,"payload":{"cert:":["age"],"permit:":["*"]}}'
```

Then:

```
dig TXT <Key FQDN> @127.0.0.1
```

You should see `"ES384"` and the base64 key.

## Config

| Variable | Default | Meaning |
| --- | --- | --- |
| `ISSUER` | `example.com` | Domain in the cert, and the last part of the Key FQDN. When the request omits `api`, the cert `api` is the label `api`. |
| `SERVER_ID` | unset | Name under `ISSUER`. `iss1` is the zone `iss1.example.com`. Unset means the issuer zone, and `pubkey` is only the 4×8 id. |
| `MIN_LIFETIME` | `60` | Shortest `lifetime`, in seconds. Short enough for a login challenge. |
| `MAX_LIFETIME` | `7776000` (90 days) | Longest `lifetime`, in seconds. Hard ceiling is 366 days. |
| `DEFAULT_LIFETIME` | `7776000` (90 days) | Used when the request omits `lifetime`. |
| `SYSLOG_SERVER` | unset | Send logs to this host. |
| `SYSLOG_STDOUT` | unset | `Y` prints logs on stdout. |
| `NOTIFY` | unset | Secondaries to notify on each change. Each one may also AXFR/IXFR. `ip`, `ipv4:port`, `[ipv6]:port`, or `ipv6.port`. |
| `ALLOW_TRANSFER` | unset | Extra IPs or prefixes that may AXFR/IXFR and are not notified. |

Separate list items with commas or spaces. If both are unset, Knot allows no transfers. On a Docker host the AXFR request comes from the host's default IP, while the NOTIFY must go to the container's address.

If neither syslog variable is set, logs go to `/opt/data/log/messages`.

These are fixed in code:

* HTTP port 8080
* DNS port 53
* Issuer signature `ES384`, P-384, SHA-384
* Accepted client `alg` values `ES256` and `ES384`
* TXT TTL 60 seconds when the final lifetime is under 86400 seconds, otherwise 3600. Verifiers still check `expiry`. The TTL only affects how fast an early delete is seen.
* Body limit 8192 bytes

Set `ISSUER` and `SERVER_ID` before real use. The defaults are only so the container can boot.

Changing `SERVER_ID` after the first start needs an empty data volume. The zone file is named from `SERVER_ID` and `ISSUER`, and it is kept.

## Inside the container

Alpine 3.24. Read-only root. `/run` and `/tmp` are `/dev/shm`. Data is `/opt/data`.

| Process | Role |
| --- | --- |
| Knot | Authoritative for the server zone. Unsigned. |
| de-spooler | Reads spool jobs. Updates Knot. Deletes keys at `expiry`. |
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

SOA timers are fixed in code: refresh 900, retry 300, expire 259200 (3 days), minimum 30.

## Image

Local name: `is-this-you-cert-issuer`.

Hub name, when published by a person: `jamesstevens/is-this-you-cert-issuer`.

This repo does not push the image.
