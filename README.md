# Is this you — cert issuer

A client sends a small JSON document.

The issuer generates a fresh key, signs the cert, and drops the private key. The key is ES256 unless `alg` is ES384. The public key is not published until the app acks. Anyone can then check the signature. The issuer does not do DNSSEC. Knot serves the zone unsigned. A signing proxy in front signs the answers.

When the cert expires, one DNS update deletes the key at the cert's name and publishes the same TXT at `exp-` plus that name, for `refresh_grace` (30 days unless configured otherwise). A verifier that looks up the name in the cert gets NXDOMAIN. Refresh during the grace period uses the `exp-` name. Revocation deletes whichever name is published, immediately. A verifier MUST check `expiry` and MUST NOT treat a published key as proof the cert is still valid.

The Key FQDN is `<4x8 key id>` + [`.` + `server_id`] + `.` + `issuer`. Leave out the bracketed part when `server_id` is empty. That is the same as the cert's `pubkey` + `.` + `issuer`. The cert's `pubkey` is `<4x8>[.server_id]`, for example `<4x8>.iss1`.

## API

Two listeners. Both are plain HTTP.

The public port is **8080**. It serves holder operations: `POST /v1/refresh`, `POST /v1/ack`, and holder `POST /v1/revoke`. `GET /health` and `GET /` are on this port too. Put a TLS shedder in front of 8080.

The protected port is **8081**. It serves `POST /v1/sign` and operator `POST /v1/revoke`. `GET /health` and `GET /` answer here as well. 8081 is fixed in code, not a config key. Do not publish it. The TLS shedder and the host firewall must not expose 8081. Reach it from the operator network. A loopback mapping such as `127.0.0.1:8081:8081` stays on the host. Do not map 8081 to a public address.

`POST /v1/sign` on port 8080 is not found. `POST /v1/refresh` and `POST /v1/ack` are not served on port 8081. `POST /v1/revoke` on port 8080 is a holder revoke. The same path on port 8081 is an operator revoke.

### Sign

`POST /v1/sign` on port 8081.

`Content-Type: application/json`

### Request

Only these top-level fields are accepted. Any other top-level field is HTTP 400.

| Field | Required | What happens |
| --- | --- | --- |
| `payload` | yes | The client's data. Copied into the cert unchanged, apart from the checks below. |
| `lifetime` | no | Seconds the document should live. Outside the configured min and max is HTTP 400, error `lifetime_out_of_range`. Not copied into the cert. When omitted, a payload with a non-empty `cert` list uses `cert_default_lifetime` (90 days). An absent or empty `cert` list uses `non_cert_default_lifetime` (1 hour). |

The cert's `api` comes from config. It is not a request field. A body that includes `api` is HTTP 400, and the message names that field.

`payload.domain` is required only when `payload.cert` is a non-empty list. An `info` request, with no cert list, may omit it.

`payload.domain` is the domain the cert is issued to. It must be ASCII punycode, not raw UTF-8. Labels are letters, digits, and hyphens, 1 to 63 characters, and the whole name is at most 253 characters. A trailing dot is rejected. The dot is not treated as a relative or absolute marker.

The name is decoded with IDNA2008 (`idna.decode`). If that rejects it, Python's builtin IDNA codec is used (`name.encode("utf-8").decode("idna")`). Emoji names such as `xn--qei` (heart) and `xn--e28h` (grinning face) take that second path. The decoded name is encoded back the same way (`idna.encode`, then `text.encode("idna")`). The result must match the submitted name, ignoring case, so `xn--Bcher-kva` is accepted and kept as sent. If it does not match, the error is HTTP 400 `bad_domain` and the message says the name is not in canonical form. `xn--qei9934e` (heart plus U+FE0F) is rejected that way. A name that does not decode is also `bad_domain`.

The issuer then validates a DS for that name with the same DNSSEC walk as [is-this-you-dns-host](https://github.com/IsThisYou-org/is-this-you-dns-host) (`docs/validation.md`). The JSON DoH API (`doh_api`, default `https://api.isthisyou.org`) is only a fetcher. Its `AD` bit is not used. Queries are `rd=0` and `do=1`. The ICANN walk starts from the IANA root KSKs (tags 20326 and 38696) and reads the root from the public root servers via `servers=`. A Handshake TLD is an NXDOMAIN there; its DS and NS are then read with no `servers` parameter and trusted as the anchor. A validated DS means the domain is signed. A proved missing DS, or a name that does not exist, is HTTP 400 `domain_not_signed`. A signature that does not validate is HTTP 400 `dnssec_bogus`. A timeout or an upstream failure is HTTP 503 `lookup_unavailable`. That is not a rejection of the domain.

A payload with a non-empty `cert` list is a cert. `payload.until` is then required. It is the contract end, Unix seconds, a whole number, and it must be after `start`. The issuer does not change that value. If it is not after `start`, the answer is HTTP 400 `contract_expired`. If it is absent, the answer is HTTP 400 `missing_until`.

If `cert` is absent or an empty list, `until` is optional. When it is present the same checks apply, and it still caps `expiry`.

`expiry` is `start` plus `lifetime`, and not after `payload.until` when that is set. A document may be shorter than the requested lifetime when the contract end is sooner. Only `min_lifetime` and `max_lifetime` bound an explicit `lifetime`. Refresh copies `payload` unchanged, so the same rule picks the default lifetime.

Fields inside `payload`:

| Field | Required | What it means |
| --- | --- | --- |
| `domain` | when `cert` is a non-empty list | Domain the cert is issued to. ASCII punycode. See above. Optional when `cert` is absent or empty. When it is present it is checked the same way. |
| `until` | when `cert` is a non-empty list | Contract end, Unix seconds. Must be after `start`. Optional when `cert` is absent or empty. |
| `cert` | no | Types the cert authorises, a JSON list of strings. An age cert uses a band: `age_13-15`, `age_16-17`, `age_18-20`, `age_21+`. The name is `age_<min>-<max>` or `age_<min>+`. `login` and `2fa` are also type names. Absent or empty means this is not a cert: `until` is optional and the default lifetime is one hour. |
| `permit` | when `cert` includes `login` or `2fa` | Hosts a challenge may name in `payload.reply`, a JSON list of strings. Only when `cert` is a non-empty list. Otherwise HTTP 400 `permit_without_certs`. When `cert` includes `login` or `2fa`, `permit` is required and must be non-empty. A missing list is HTTP 400 `missing_permit`. An empty list is HTTP 400 `bad_request`. For other cert types, absent means issuer-only. Each entry is a domain name, or `*.` followed by a domain name. |
| `show_on` | no | Hosts that may show the cert, the same kind of list. Only when `cert` is a non-empty list. Otherwise HTTP 400 `show_on_without_certs`. Absent means any site. |
| `color` | no | Display only. When present it must be `#RRGGBB`. Anything else is HTTP 400. The value is copied unchanged. |
| `label` | no | Display only. Copied unchanged. |

`cert`, `permit`, and `show_on` must be JSON lists of strings. A bare string is HTTP 400 `not_a_list`. An entry that is not a domain name, and not `*.` followed by a domain name, is HTTP 400. The message names the field and the entry, and says what is wrong with it. A trailing dot is rejected and is not treated as a relative or absolute marker. `req` belongs on a challenge, not a cert. A payload that carries `req` is HTTP 400.

```json
{"lifetime":3600,"payload":{"domain":"alice.example","until":1893456000,"cert":["age_18-20"],"permit":["shop.example","*.shop.example"],"color":"#336699","label":"Age"}}
```

In this age example, `show_on` is absent, so any site may show the cert. `permit` names the hosts a challenge may put in `payload.reply`.

`shop.example` matches only that host. `*.shop.example` matches any name one or more labels below it, on a label boundary, such as `www.shop.example` and `abc.xyz.shop.example`. It does not match `shop.example` itself, and it does not match `someshop.example`. That is DNS wildcard matching (RFC 4592), not a single-label TLS wildcard. The match uses the host name only. A port is ignored, so `www.shop.example:443` matches `*.shop.example`. A trailing dot is not removed, so `shop.example.` does not match `shop.example`.

The cert's own `api` is always allowed. `permit` adds hosts beyond that.

An issuer at `ebay-keys.com` with `permit` `["ebay.com", "*.ebay.com"]` lets attestations go to `ebay.com` and to names below it, such as `www.ebay.com`. `api.ebay.com` matches `*.ebay.com`. `someebay.com` does not.

### Response

HTTP 201. JSON object.

| Field | Meaning |
| --- | --- |
| `pubkey` | `<4x8>[.server_id]`, for example `<4x8>.iss1`. |
| `issuer` | Says who is issuing the cert. Mostly for users, and so sites can decide which issuers' certs they will accept. Maybe a website at that domain, otherwise RDAP for the registrant, or a TXT record at the zone apex. Nothing is mandatory. |
| `api` | Endpoint for refresh and revoke. A label with no dot means `<label>.<issuer>`. A dotted name is the full host. The URL is `https://` plus that host. Issue and refresh both write the configured value. |
| `start` | Unix time, seconds. |
| `expiry` | Unix time, seconds. `start` plus `lifetime`, and not after `payload.until` when that is set. |
| `payload` | Your payload, unchanged. `domain` is present when the request was a cert. |
| `sig` | The issuer's signature over the other fields. ES256, or ES384 when `alg` is ES384. See below. |

The issuer generated the key, signed this cert, and dropped the private key. It is not in the response. The TXT is not published until ack.

### Errors

JSON: `{"error": "...", "message": "..."}`

| Status | `error` | When |
| --- | --- | --- |
| 400 | `lifetime_out_of_range` | `lifetime` is not a whole number of seconds inside min..max. |
| 400 | `missing_domain` | `payload.cert` is a non-empty list and `payload.domain` is absent. |
| 400 | `missing_until` | `payload.cert` is a non-empty list and `payload.until` is absent. |
| 400 | `missing_permit` | `payload.cert` includes `login` or `2fa` and `payload.permit` is absent. |
| 400 | `bad_domain` | `payload.domain` is not ASCII punycode, does not decode, or is not in canonical form. |
| 400 | `domain_not_signed` | The chain proves there is no DS, or the name does not exist. |
| 400 | `dnssec_bogus` | A DNSSEC signature on the chain did not validate. |
| 400 | `contract_expired` | `payload.until` is not after `start`. The same error refuses a refresh after `until`. |
| 400 | `bad_action` | `payload.action` is missing, or it is not the action for that path: `ack` on `POST /v1/ack`, `refresh` on `POST /v1/refresh`, `revoke` on holder `POST /v1/revoke`. |
| 400 | `not_a_list` | `payload.cert`, `payload.permit`, or `payload.show_on` is present and is not a list of strings. |
| 400 | `permit_without_certs` | `permit` is present and `cert` is absent or empty. |
| 400 | `show_on_without_certs` | `show_on` is present and `cert` is absent or empty. |
| 400 | `not_our_cert` | The cert presented for refresh or holder revoke was not signed by this server, or the signature does not match the published key. An operator `pubkey` that is not a 4×8 id for this server is the same error. |
| 400 | `cert_key_invalid` | The key TXT for this moment is not published under a validated chain, or an operator revoke names a pubkey that is neither pending nor published. Before `expiry` that name is the Key FQDN. After `expiry` it is the `exp-` name. A key deleted when the grace period ends, or by revoke, cannot be refreshed. |
| 400 | `expiry_required` | Operator revoke while `rename_at` is still stored, and `expiry` was omitted. |
| 400 | `expiry_mismatch` | Operator revoke while `rename_at` is still stored, and `expiry` is not that value. |
| 400 | `user_key_not_signed` | The user's single-use key has no validated TXT under the Signed Object's `issuer`. |
| 400 | `bad_signature` | The ack, refresh, or revoke signature does not verify under the key. |
| 400 | `ack_unknown` | The ack names a key id this server did not issue, or the pending entry has already been dropped. |
| 400 | `ack_late` | The ack arrived more than an hour after issue. The pending entry is dropped and the key is not published. |
| 400 | `bad_request` | The body is empty, is not JSON, or is not a JSON object. An unknown field, including `api` on sign. `payload.req`. `payload.color` not `#RRGGBB`. A `permit` or `show_on` entry that is not a domain name or `*.` followed by a domain name. `payload.permit` is empty when `payload.cert` includes `login` or `2fa`. `payload.until` or operator `expiry` not a whole number. The `Content-Type` header must be `application/json`. |
| 404 | `not_found` | `POST /v1/sign` on the public port, or `POST /v1/refresh` or `POST /v1/ack` on the protected port. |
| 403 | `domain_reregistered` | On refresh, RDAP says `payload.domain` was registered after the cert's `start`. |
| 413 | `payload_too_large` | Body bigger than 8192 bytes. |
| 503 | `lookup_unavailable` | The DNSSEC lookup did not complete. The domain was not rejected. |

`GET /health` is 200 when Knot answers SOA for this server's zone.

The HTTP body is the cert, including `sig`. The issuer made that signature with a fresh key and then dropped the private key. The phone never sends or holds the cert key. The TXT is not in DNS yet.

### Ack

`POST /v1/ack` on the public port.

The app posts a Signed Object. Refresh and holder revoke use the same object. The phone generates it. The signature is ES256 or ES384, the algorithm named on that key's TXT. The fields are:

| Field | Required | What it is |
| --- | --- | --- |
| `pubkey` | yes | Relative name of one of the holder's single-use keys. The first label is a 4×8 id. |
| `issuer` | yes | Domain that key is published under. When the cert has `payload.domain`, this is that domain. |
| `start` | yes | Unix seconds. |
| `expiry` | yes | Unix seconds, at most one hour after `start`. A longer window, or an `expiry` that is not still ahead, is refused. |
| `payload` | yes | `action` and `cert`. `action` must be `ack`, and it is signed with the rest of the object. A missing or different value is HTTP 400 `bad_action`. `cert` is the signed cert this server returned. |
| `sig` | yes | Standard base64 of raw `r \|\| s` over the JCS of this object with `sig` left out. |

```json
{"pubkey":"<4x8>","issuer":"shop.example","start":1700000000,"expiry":1700003600,"payload":{"action":"ack","cert":{"pubkey":"<4x8>.iss1","issuer":"example.com","api":"api","start":1700000000,"expiry":1700086400,"payload":{"domain":"alice.example","until":1893456000,"cert":["age_18-20"]},"sig":"<cert sig>"}},"sig":"<request sig>"}
```

The user's key is a TXT at `pubkey` + `.` + `issuer`. The same walk validates that TXT. There is no `lifetime` on an ack, and no request id. Clients must not follow a redirect. This service does not send one.

The issuer publishes a key only when its `<4x8>` id is on the pending list it wrote at issue time. The TXT bytes are the ones it stored then, not bytes from the request. It checks that the cert is the one it returned and that `cert.sig` matches the stored public key. On success the answer is HTTP 200, `{"pubkey": "<the cert pubkey>"}`, the TXT is queued, and the pending job is dropped. A repeat ack for a key that is already published is the same 200 and does not publish a second copy.

The deadline is one hour from issue. It is fixed in code, not a config option. After that the ack is HTTP 400 `ack_late` and the pending entry is removed. Entries older than an hour are also removed when another cert is issued, so the list empties itself. The list is files under `/opt/data/pending`, one per key id, so a restart still has the certs that have not been acked and have not gone past the hour.

Until the new cert is acked, the old key stays where it is: the live name before `expiry`, or the `exp-` name after it. Ack of a refresh is one zone update that deletes both of those names and adds the new key. The pending file records the old `pubkey` in `replaces`. If that ack never arrives, the pending entry is dropped after an hour and the old cert carries on. If the old key is already gone, because the grace period ended or it was revoked, the ack only publishes the new key. Revoking a cert that is still pending drops that entry and does not publish it. Revoking a published cert is unchanged.

### Refresh

`POST /v1/refresh` on the public port.

The app refreshes by posting straight to the `api` endpoint named in the cert it holds. Build the URL from that stored `api`: a label with no dot is that label under `issuer`, a dotted name is the host, and the scheme is `https`. Add the path `/v1/refresh`. For the default label `api` that is `https://api.example.com/v1/refresh`.

Clients must not follow an HTTP redirect. A redirect is a failed refresh. This service never answers a refresh with a redirect.

The body is the same Signed Object as ack. `payload.action` is `refresh`, and it is signed. A missing or different value is HTTP 400 `bad_action`. `payload.cert` is the old signed cert. `payload.lifetime` is optional, the same min and max as issue, and omitted means the configured default. The issuer generates the new cert key. The request has no `key`.

```json
{"pubkey":"<4x8>","issuer":"shop.example","start":1700003600,"expiry":1700007200,"payload":{"action":"refresh","cert":{"pubkey":"<4x8>.iss1","issuer":"example.com","api":"api","start":1700000000,"expiry":1700086400,"payload":{"domain":"alice.example","until":1893456000,"cert":["age_18-20"]},"sig":"<cert sig>"},"lifetime":3600},"sig":"<request sig>"}
```

There is no `reqid`. The cert's `pubkey` names it.

The user's key is a TXT at `pubkey` + `.` + `issuer`. The same walk validates that TXT. It has the same two character-strings as an issuer key.

The issuer checks, and keeps no record of the cert:

1. The old cert's `issuer` is this server, the `pubkey` is a 4×8 id for this server's zone at `start`, and the signature matches the published key. That key is ES256 or ES384. Before `expiry` that TXT is at the Key FQDN. At and after `expiry` it is at the `exp-` name, and only until `expiry` plus `refresh_grace`. The TXT must validate under DNSSEC.
2. The request signature validates under `issuer`, as above. When the cert has `payload.domain`, `issuer` is that domain.
3. When `payload.until` is set, `start` is before it. After `until` the answer is HTTP 400 `contract_expired`, even when the `exp-` key is still published. A payload with no `until` has no contract end.
4. When `payload.domain` is set, its RDAP `registration` event is read. The server comes from the IANA bootstrap file at `https://data.iana.org/rdap/dns.json`. If that date is later than the cert's `start`, the answer is HTTP 403 `domain_reregistered`. If the TLD has no RDAP server, the response has no registration event, or the lookup fails or times out (5 seconds), the refresh continues and a warning is logged.

It then issues a new cert: a new single-use `pubkey`, the payload copied unchanged, and `api` set to the issuer's configured `api`. The default is the label `api`. `expiry` is the new `start` plus `lifetime`, and not after `payload.until` when that is set. The default lifetime follows the copied payload, the same way as issue. The old key stays published until the new cert is acked. That ack removes it, including the `exp-` name if the key has already moved. Revoke deletes a published key immediately, and a revoked cert cannot be refreshed.

A verifier MUST check `expiry` and MUST NOT treat a published key as proof the cert is still valid. Looking up the name in the cert after `expiry` returns NXDOMAIN. The `exp-` name exists only so the holder can refresh.

If the issuer changes the `api` it writes into certs, it must keep every previous `api` endpoint serving `POST /v1/refresh` for at least `max_lifetime` plus `refresh_grace` seconds. Certs already issued still name the old endpoint until the grace period ends or they are refreshed. A refreshed cert names the current endpoint, so the next refresh goes there.

`src/cert_issuer/client.py` is the reference POST. It does not follow redirects.

## Revocation

Revocation deletes the key TXT immediately. There are two ways to ask, both `POST /v1/revoke`, distinguished by port. The delete removes whichever name is published: the Key FQDN before `expiry`, or the `exp-` name during the grace period. One update deletes both, so a revoke at the moment of the rename still clears the key. A pending cert that was never published is dropped and is not published. A revoked cert cannot be refreshed.

The ordinary expiry path is different. At `expiry` the live name is deleted and the `exp-` name is added. That name stays until `expiry` plus `refresh_grace`. The de-spooler removes `rename_at` from the job when it makes that move.

A verifier MUST check `expiry` and MUST NOT treat a published key as proof the cert is still valid. Whoever deletes a name, a verifier can still see the old TXT until it has expired from cache. The key TXT TTL is the maximum delay after an immediate delete: 60 seconds when the final lifetime, `expiry` minus `start`, is under 86400 seconds, and 300 seconds otherwise. A cert of a day or longer therefore takes at most 5 minutes to be seen as revoked. A short-lived cert takes at most 60 seconds. After the name is gone, a negative answer is cached for the SOA TTL, which is also 300 seconds.

### Holder revoke

`POST /v1/revoke` on port 8080, on the `api` host named in the cert. Send it there directly. A redirect is a failed revoke. This service does not answer with one.

The body is the same Signed Object as ack, signed with the holder's key. `payload.action` is `revoke`, and it is signed. A missing or different value is HTTP 400 `bad_action`. `payload` holds `action` and `cert`, the full cert. There is no `key` and no `lifetime`.

```json
{"pubkey":"<4x8>","issuer":"shop.example","start":1700003600,"expiry":1700007200,"payload":{"action":"revoke","cert":{"pubkey":"<4x8>.iss1","issuer":"example.com","api":"api","start":1700000000,"expiry":1700086400,"payload":{"domain":"alice.example","until":1893456000,"cert":["age_18-20"]},"sig":"<cert sig>"}},"sig":"<request sig>"}
```

There is no request id. The checks are the ones refresh uses for the old cert and the user key, including which DNS name is read. No new cert is issued. On success the answer is HTTP 200, `{"pubkey": "<the cert pubkey>"}`, and the de-spooler deletes the live name and the `exp-` name immediately. A pending unpublished cert is removed after the same signature check. If the name for this moment is already gone, and the cert is not pending, the error is `cert_key_invalid`.

The same JSON on port 8081 is not a holder revoke. Port 8080 does not run an operator revoke: a body that is only `pubkey` and `expiry` fails the Signed Object check and the key stays.

### Operator revoke

`POST /v1/revoke` on port 8081. The operator does not send the cert and does not sign with the holder's key. The domain is not sent and is not stored or checked.

| Field | Required | What it is |
| --- | --- | --- |
| `pubkey` | yes | The cert `pubkey`, `<4x8>[.server_id]`. |
| `expiry` | while `rename_at` is stored | The cert expiry, Unix seconds. It only checks that this is the intended key. |

While the job still has `rename_at`, which is the cert expiry, `expiry` is required and must equal that value. If it is missing the answer is HTTP 400 `expiry_required`. If it differs, the answer is HTTP 400 `expiry_mismatch`. The key is not revoked. A pending unpublished cert still has `rename_at` in its job, because the de-spooler never sees that file, so the same check applies.

After the de-spooler has removed `rename_at`, `expiry` may be present or absent and is not compared. `pubkey` is enough. A value that is present must still be a whole number of Unix seconds.

On success the answer is HTTP 200, `{"pubkey": "<the cert pubkey>"}`. The published name is deleted immediately, the same way as a holder revoke. A matching pending cert that was never published is dropped as well. A pubkey this server did not issue is `not_our_cert`. A pubkey that is not pending and not published is `cert_key_invalid`.

```json
{"pubkey":"<4x8>.iss1","expiry":1700086400}
```

After `rename_at` has been removed, `{"pubkey":"<4x8>.iss1"}` is enough.

## Signed bytes

1. Remove `sig`.
2. Canonicalise the remaining object with JCS (RFC 8785).
3. Check the signature over those UTF-8 bytes.

`sig` is standard base64 (with `=` padding), not base64url.

The decoded bytes are raw `r || s`. Both integers are big-endian. ES256 uses 32 bytes for each. ES384 uses 48 bytes for each.

That is the JWS encoding (RFC 7518). It is not DER.

The issuer signs the cert with its configured `alg`. The phone signs ack, refresh, and revoke with the algorithm on its own key. Both are ES256 or ES384. Any other algorithm is rejected.

## DNS record

One TXT record at the Key FQDN.

Two character-strings:

```
"ES256" "<base64 SubjectPublicKeyInfo DER>"
```

When `alg` is ES384 the first string is `ES384`. A holder key uses whichever of those two its TXT names.

`ES256` and `ES384` are the JOSE names (RFC 7518). ES256 is P-256 with SHA-256, DNSSEC algorithm 13. ES384 is P-384 with SHA-384, DNSSEC algorithm 14.

The second string is standard base64 of the SubjectPublicKeyInfo DER. It is not the raw point. It is not base64url.

The name on a key this server publishes is config `alg`. The built-in default is `ES256`, the `ISSUER_ALG` row of the `ALGORITHMS` table in `src/cert_issuer/record.py`. That table has two rows, ES256 and ES384. Verification of a cert, an ack, a refresh, or a holder revoke accepts either row.

The TXT TTL is 60 seconds when `expiry` minus `start` is under 86400 seconds, and 300 seconds otherwise. The `exp-` name uses that same TTL. How long a deletion takes to be seen is under Revocation.

## Key lifecycle

1. Until `expiry`, the TXT is at the Key FQDN: `<4x8>[.server_id].issuer`.
2. At `expiry`, one DNS UPDATE deletes that name and adds the same TXT at `exp-<4x8>[.server_id].issuer`. Only the first label changes. A verifier that looks up the cert's key name gets NXDOMAIN. The cert is expired. Refresh and revoke read the `exp-` name.
3. At `expiry` plus `refresh_grace`, the `exp-` name is deleted.
4. Revoke deletes whichever of those two names is published, immediately. A revoked cert cannot be refreshed.

Verifiers MUST check `expiry`. A published key, including the `exp-` name, is not proof the cert is still valid.

## Names

Key names use the 4×8 form from [is-this-you-reference](https://github.com/IsThisYou-org/is-this-you-reference) `name/`.

Four blocks of eight. Hyphens between the blocks. The random part is the whole id.

```
dnrhrpr7-kbqkcpr7-eng1pffx-7atwre7z
```

`pubkey` in the cert is `<4x8>[.server_id]`. The TXT is at the Key FQDN. There is no absolute form, so a key can only live under the issuer's domain.

```
pubkey <4x8>.iss1
issuer example.com
Key FQDN <4x8>.iss1.example.com
```

`server_id` is relative to `issuer`. `server_id: iss1` with `issuer: example.com` is the zone `iss1.example.com`. There is no absolute form.

Empty, the zone is `issuer` itself, and `pubkey` is only the 4×8 id.

`a.iss1` is still relative. That zone is `a.iss1.example.com`.

The name's server id is the Key FQDN minus the first label.

```
<4x8>.iss1.example.com   →   server id iss1.example.com
```

Each server owns its own sub-domain, so many servers can sit behind nginx.

## Cloud issuer DNAME layout

A multi-tenant cloud issuer gives each customer its own `DNAME` target. The customer's `DNAME` MUST point at that per-customer name.

```
itykeys.shop.example DNAME <customer>.cloud-issuer.example
```

The left-hand label `itykeys` identifies the issuer in the customer's zone. A user can join more than one cloud issuer under their own domain, see at a glance which `DNAME` belongs to which issuer, and remove one without affecting the others.

```
itykeys.shop.example DNAME <customer>.cloud-issuer.example
otherkeys.shop.example DNAME <customer>.other-issuer.example
```

`<customer>` is derived deterministically from the lowercased customer domain, as a single valid DNS label. A truncated SHA-256 in hex or base32 is one such label. Every issuer stack then agrees on the exact `<customer>` label with no coordination.

A shared target such as `itykeys.cloud-issuer.example` would let Customer B's keys resolve and DNSSEC-validate under Customer A's domain. Each unrelated customer therefore has its own `<customer>` label.

### Multi-zone shards

Numbered pubkey shards sit below `<customer>`:

```
1.<customer>.cloud-issuer.example
2.<customer>.cloud-issuer.example
```

Each shard is one server. `issuer: cloud-issuer.example` and `server_id: 1.<customer>` make the zone `1.<customer>.cloud-issuer.example`. The cert `pubkey` is `<4x8>.1.<customer>`. The Key FQDN is `<4x8>.1.<customer>.cloud-issuer.example`.

`<customer>` does not need its own delegated zone. Delegate `1.<customer>` and `2.<customer>` directly as labels inside `cloud-issuer.example`. `<customer>` then sits in that zone as an empty non-terminal: the name exists because names below it exist, and it holds no records of its own.

A lookup such as `<4x8>.1.itykeys.shop.example` rewrites via the `DNAME` to `<4x8>.1.<customer>.cloud-issuer.example`.

The same customer `DNAME` also works unchanged for a single-zone-per-customer layout. That zone is `<customer>.cloud-issuer.example`, and `<4x8>.itykeys.shop.example` rewrites to `<4x8>.<customer>.cloud-issuer.example`.

Benefits:

1. **One static `DNAME`.** The cloud issuer can add, rotate, or retire numbered shard zones, or change its backend infrastructure, and the customer never has to change their `DNAME`.
2. **Multiple cloud issuers without collisions.** The left-hand label identifies the issuer, so a user can join more than one cloud issuer under their own domain.

### Single-tenant issuer

Omitting `<customer>`, and pointing the `DNAME` at a shared name such as `itykeys.example.com`, applies to a single-tenant or self-hosted issuer, or to one organisation's own domains that are meant to share keys.

```
itykeys.shop.example DNAME itykeys.example.com
1.itykeys.example.com
2.itykeys.example.com
```

### Multi-stack customer registration

Design note only. This issuer does not yet implement customer registration.

Keep independent issuer stacks shared-nothing, with no shared filesystem or database. The registration call fans out to every stack, retries a couple of times, and fails asking the user to try again later if any stack is unreachable.

The phone generates the customer token and submits it on registration. Each stack stores only the SHA-256 hash and compares it in constant time. Retries are naturally idempotent: an exact match of `(domain, token_hash)` returns `200 OK`. A different token for an already-registered domain is rejected with `409 Conflict`.

## Run

```
./dkmk
docker run --read-only --shm-size=64m --cap-add NET_BIND_SERVICE \
  -p 8080:8080 -p 127.0.0.1:8081:8081 -p 53:53/udp -p 53:53/tcp \
  -v ity-data:/opt/data \
  -e SYSLOG_STDOUT=Y \
  is-this-you-cert-issuer
```

8080 is the public port. The `127.0.0.1:8081:8081` mapping stays on this host so an operator can sign and revoke. Do not publish 8081. The TLS shedder and the host firewall must not expose it.

Put `issuer`, `nameservers`, and `server_id` in `/opt/data/etc/config.yaml` on that volume before the first start. `nameservers` is required when the zone file is created. `etc/config.yaml.example` lists every key.

`./dkmk` writes `build.txt` (`date +%Y%m%d.%H%M`) and builds the image. `build.txt` is not committed.

```
curl -s -X POST http://127.0.0.1:8081/v1/sign \
  -H 'content-type: application/json' \
  -d '{"lifetime":3600,"payload":{"domain":"alice.example","until":1893456000,"cert":["age_18-20"],"permit":["shop.example","*.shop.example"]}}'
```

Then:

```
dig TXT <Key FQDN> @127.0.0.1
```

You should see `"ES256"` and the base64 key. With `alg: ES384` in the config, the first string is `"ES384"`.

## Config

The file is `/opt/data/etc/config.yaml`. `issuer` is required. `nameservers` is required when the zone file does not exist yet, because that is when the zone is created. Every other key has a built-in default. A missing file fails start-up because `issuer` is absent. Bad YAML, a value that is not a mapping, an unknown key, a wrong type, a missing `issuer`, a missing or empty `nameservers` when the zone file has to be created, an invalid `api`, an invalid `nameservers` value, or a value outside its range is logged to syslog and that process sleeps instead of restarting. `etc/config.yaml.example` is the same list.

| Key | Default | Meaning |
| --- | --- | --- |
| `issuer` | required | Domain in the cert, and the last part of the Key FQDN. There is no built-in domain. |
| `api` | `api` | Host written into the cert for refresh and revoke. A label with no dot means `<label>.<issuer>`. A dotted name is the full host. A leading `https://` is stripped. A trailing `.<issuer>` is stripped when that leaves a single label. The stored value is that label or the dotted host. An invalid value, including one that ends with a dot, stops start-up (`bad_api`). The message says `api` is not a valid host name. A value that is not a string says `api` must be a string. |
| `alg` | `ES256` | Algorithm for a cert key this server creates. `ES256` or `ES384`, the same strings as a pubkey TXT. One value for the whole server. Ack, refresh, and holder revoke accept either algorithm from the key's TXT. `POST /v1/sign` does not take this field. |
| `server_id` | empty | Name under `issuer`. `iss1` is the zone `iss1.example.com`. Empty means the issuer zone, and `pubkey` is only the 4×8 id. A multi-tenant cloud-issuer shard uses a numbered name under the customer label, such as `1.<customer>`, which is the zone `1.<customer>.cloud-issuer.example`. See Cloud issuer DNAME layout. |
| `nameservers` | required to create the zone | Host names outside the zone. Lower case only. When the zone file is created, one NS record is written at the apex for each name, and the SOA primary nameserver is the first name. No address records are written for them. A trailing dot is the same full name without the dot. The zone itself, and any name under the zone, are refused. Once the zone file exists, omitting this key does not stop start-up and does not change that file's NS or SOA records. |
| `min_lifetime` | `60` | Shortest `lifetime`, in seconds. From 1 second to 366 days. |
| `max_lifetime` | `7776000` (90 days) | Longest `lifetime`, in seconds. From `min_lifetime` to 366 days. |
| `cert_default_lifetime` | `7776000` (90 days) | Used when the request omits `lifetime` and `payload.cert` is a non-empty list. Must sit inside `min_lifetime`..`max_lifetime`. |
| `non_cert_default_lifetime` | `3600` (1 hour) | Used when the request omits `lifetime` and `cert` is absent or empty. Must sit inside `min_lifetime`..`max_lifetime`. |
| `refresh_grace` | `2592000` (30 days) | Seconds the `exp-` key TXT stays published after `expiry`. Whole seconds, from 0 to 366 days. Revoke ignores this and deletes immediately. |
| `notify` | unset | Secondaries to notify on each change. A list of addresses, or one string. Each one may also AXFR/IXFR. `ip`, `ipv4:port`, `[ipv6]:port`, or `ipv6.port`. |
| `allow_transfer` | unset | Extra IPs or prefixes that may AXFR/IXFR and are not notified. A list, or one string. |
| `doh_api` | `https://api.isthisyou.org` | Base URL of the JSON DoH API. DS and key lookups are `{doh_api}?name=&type=&do=1`. |

A missing or empty `nameservers` stops start-up only when the zone file has to be created. The message is `nameservers is required to create the zone`. Any other bad `nameservers` value stops start-up whether or not the zone file exists. The message names `nameservers` and the bad value, and it does not show a trailing dot:

* not a list: `nameservers value <value> is not a list of host names`
* an empty entry: `nameservers has an empty entry`
* not a host name: `nameservers entry <value> is not a valid host name`, or the host-name reason (`must be a DNS name`, `has an empty or over-long label`, `has a label that starts or ends with a hyphen`, `must be letters, digits, and hyphens`)
* lower case only, upper case is not supported: `nameservers entry <name> must be lowercase`
* the zone itself: `nameservers entry <name> is the zone itself`
* a name under the zone: `nameservers entry <name> is under the zone`
* a duplicate, including the same name with and without a trailing dot: `nameservers entry <name> is listed more than once`

A string for `notify` or `allow_transfer` separates items with commas or spaces. If both are unset, Knot allows no transfers. On a Docker host the AXFR request comes from the host's default IP, while the NOTIFY must go to the container's address.

Two environment variables are read by the syslog start script, before Python runs:

| Variable | Default | Meaning |
| --- | --- | --- |
| `SYSLOG_SERVER` | unset | Send logs to this host. |
| `SYSLOG_STDOUT` | unset | `Y` prints logs on stdout. |

If neither is set, logs go to `/opt/data/log/messages`.

These are fixed in code:

* Public HTTP port 8080
* Protected HTTP port 8081. Not a config key. Do not publish it.
* DNS port 53
* TXT TTL 60 seconds when the final lifetime is under 86400 seconds, otherwise 300. SOA TTL 300 seconds. See Revocation.
* Ack window 3600 seconds from issue. Pending files live in `/opt/data/pending`.
* Body limit 8192 bytes
* JSON DoH timeout 10 seconds
* Refresh path `/v1/refresh`, and no HTTP redirect on that path

Set `issuer` to the domain this server controls. `server_id` may be left out; the zone is then `issuer`. A multi-tenant cloud-issuer shard sets `server_id` to a numbered name under the customer label, such as `1.<customer>`. Set `nameservers` to host names outside that zone before the first start.

Changing `server_id` or `issuer` after the first start needs an empty data volume. The zone file is named from them, and it is kept. The NS records and the SOA primary nameserver are written only when that file is created. A later edit to `nameservers` does not change them.

## Inside the container

Alpine 3.24. Read-only root. `/run` and `/tmp` are `/dev/shm`. Data is `/opt/data`.

| Process | Role |
| --- | --- |
| Knot | Authoritative for the server zone. Unsigned. |
| de-spooler | Reads spool jobs. Updates Knot. At `expiry`, moves the TXT to the `exp-` name. Deletes that name after `refresh_grace`, or immediately on revoke. |
| gunicorn | The HTTP API. Public port 8080 and protected port 8081. |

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

dns-host uses one file as a whole zone. This issuer puts only the new TXT in `document`. `expires_at` is when the name is finally deleted: `expiry` plus `refresh_grace`. `document.rename_at` is the cert `expiry`, when one update deletes the live name and adds the `exp-` name. That update removes `rename_at`. Revoke sets `expires_at` to 0.

SOA timers are fixed in code: refresh 900, retry 300, expire 259200 (3 days), minimum 30. When the zone file is created, the SOA primary nameserver is the first `nameservers` name and the contact is `hostmaster` at the zone.

## Image

Local name: `is-this-you-cert-issuer`.

Hub name, when published by a person: `jamesstevens/is-this-you-cert-issuer`.

This repo does not push the image.
