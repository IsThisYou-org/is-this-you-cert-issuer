# is-this-you-cert-issuer

Signs a small JSON cert with a one-time P-256 key. `alg: ES384` selects P-384.

Publishes the public key as a DNS TXT record. Knot serves the zone unsigned. A DNSSEC proxy in front can sign the answers.

The Key FQDN is `<4x8 key id>` + [`.` + `server_id`] + `.` + `issuer`. Leave out the bracketed part when `server_id` is empty. That is the same as the cert's `pubkey` + `.` + `issuer`. The cert's `pubkey` is `<4x8>[.server_id]`, for example `<4x8>.iss1`.

A multi-tenant cloud issuer gives each customer a per-customer `DNAME` target, for example `itykeys.shop.example DNAME <customer>.cloud-issuer.example`. `<customer>` is a single DNS label derived deterministically from the lowercased customer domain, so every stack agrees on it. Numbered shards sit below that label, such as `1.<customer>.cloud-issuer.example`. `server_id` is then `1.<customer>`. `<customer>` need not be its own zone: delegate each numbered shard from `cloud-issuer.example`, and `<customer>` sits there as an empty non-terminal. The left-hand label `itykeys` identifies the issuer in the customer's zone. A shared target would let one customer's keys validate under another customer's domain. Omitting `<customer>` applies to a single-tenant or self-hosted issuer. Customer registration across shared-nothing stacks is a design note in the README; this image does not implement it yet.

## Run

```
docker run --read-only --shm-size=64m --cap-add NET_BIND_SERVICE \
  -p 8080:8080 -p 127.0.0.1:8081:8081 -p 53:53/udp -p 53:53/tcp \
  -v ity-data:/opt/data \
  is-this-you-cert-issuer
```

Write `/opt/data/etc/config.yaml` on that volume before the first start. `issuer` is required. `nameservers` is required when the zone file is created. `etc/config.yaml.example` lists every key.

The public port is 8080. Put TLS in front of that port. The protected port is 8081, fixed in code, not a config key. It serves `POST /v1/sign` and operator `POST /v1/revoke`. Do not publish 8081. The TLS shedder and the host firewall must not expose it. The loopback mapping above is only so an operator on this host can reach it.

```
curl -s -X POST http://127.0.0.1:8081/v1/sign \
  -H 'content-type: application/json' \
  -d '{"lifetime":3600,"payload":{"domain":"shop.example","until":1893456000,"cert":["age_18-20"],"permit":["shop.example","*.shop.example"]}}'
```

A payload with a non-empty `cert` list must include `payload.domain` and `payload.until`. `domain` is ASCII punycode and must have a DS that validates from the IANA root, or from a Handshake TLD anchor. `until` is the contract end in Unix seconds. `expiry` is not after that. When `cert` is absent or empty, `domain` and `until` are optional and an omitted `lifetime` is one hour.

The response is the cert, including `sig`. The issuer generated that key, signed with it, and dropped the private key. It is not stored or returned. The default key is ES256. `alg: ES384` selects ES384. The TXT is not published until `POST /v1/ack` on the public port, a Signed Object whose key is published under `issuer`, in the same way as refresh. The deadline is one hour. A repeat ack of a published key succeeds. The issuer publishes only a key id it has on its pending list. `POST /v1/sign` on port 8080 is not found.

Refresh is `POST /v1/refresh` on the public port, on the `api` host named in the cert being refreshed. Send it there directly. A redirect is a failed refresh, and this service does not answer a refresh with one. The new cert's `api` is the issuer's current `api`. If that endpoint changes, keep the old one serving refreshes for `max_lifetime` plus `refresh_grace`. An expired cert can be refreshed while the `exp-` key is still published and `payload.until` is still ahead. The new cert's `expiry` is still capped at `until`. The old key stays until the new cert is acked. That ack deletes the old name and the `exp-` name and adds the new key in one update. If the ack never arrives, the old cert carries on. A refresh also checks the domain's RDAP registration date. If it is later than the cert's `start`, the answer is HTTP 403 `domain_reregistered`. A failed RDAP lookup does not stop the refresh. `color`, when sent, must be `#RRGGBB`. `permit` and `show_on` are only allowed when `cert` is a non-empty list. Otherwise the errors are `permit_without_certs` and `show_on_without_certs`. When `cert` includes `login` or `2fa`, `permit` is required and must be non-empty: a missing list is HTTP 400 `missing_permit`, and an empty list is HTTP 400 `bad_request`. Each entry is a domain name, or `*.` followed by a domain name. A challenge names its response host in `payload.reply`. A bare name matches only that host. `*.shop.example` matches any name one or more labels below `shop.example`, and not `shop.example` itself. A port on that host is ignored. Absent `show_on` allows any site. The cert's `api` comes from config, not from the sign request.

## Record

TXT at the Key FQDN. Two strings:

```
"ES256" "<base64 SubjectPublicKeyInfo DER>"
```

With `alg: ES384` the first string is `ES384`. A holder key uses whichever of those two its TXT names.

`sig` in the JSON is standard base64 of raw `r || s`. ES256 is 32 + 32 bytes (P-256, SHA-256, algorithm 13). ES384 is 48 + 48 bytes (P-384, SHA-384, algorithm 14). Any other algorithm is rejected. Ack, refresh, and holder revoke are Signed Objects: `pubkey`, `issuer`, `start`, `expiry` (at most one hour after `start`), `payload`, and `sig`. `payload.action` is `ack`, `refresh`, or `revoke`, matching the path, and it is signed. A missing or different `action` is HTTP 400 `bad_action`. `issuer` is the domain the holder's key is published under. Those requests accept ES256 or ES384 from the key TXT. Operator revoke is not a Signed Object.

The TXT TTL is 60 seconds when `expiry` minus `start` is under 86400 seconds, and 300 seconds otherwise. At `expiry` one DNS update deletes that name and adds the same TXT, with the same TTL, at `exp-` plus the first label. That name stays for `refresh_grace` (30 days by default), then it is deleted. A lookup of the cert's own key name is NXDOMAIN after `expiry`. Verifiers MUST check `expiry` and MUST NOT treat a published key as proof the cert is still valid. Revocation deletes whichever name is published, immediately. That TTL is then the longest a deletion takes to be seen: 5 minutes for a cert of a day or longer, and 60 seconds for a shorter one. A negative answer is cached for the SOA TTL, also 300 seconds. A holder asks with `POST /v1/revoke` on port 8080, on the cert's `api` host, with the same proof as refresh and no redirect. An operator asks with `POST /v1/revoke` on port 8081. That body is `pubkey` (the cert pubkey) and, while the job still has `rename_at`, `expiry` equal to that value. After the de-spooler removes `rename_at`, `pubkey` alone is enough and `expiry` is not checked. Operator revoke also drops a pending cert that was never published. The domain is not sent. A revoked cert cannot be refreshed. Port 8080 does not accept an operator revoke.

## Config

`/opt/data/etc/config.yaml`. `issuer` is required. `nameservers` is required when the zone file is created, and may be omitted once that file exists. The zone's NS and SOA records are then left as they are. Every other key uses its default when omitted. A missing `issuer`, a missing `nameservers` when the zone file has to be created, or a bad file is logged to syslog and start-up stops.

| Key | Default |
| --- | --- |
| `issuer` | required. The domain this server controls. |
| `api` | `api`. Host written into the cert for refresh and revoke. A label means `<label>.<issuer>`. A dotted name is the full host. A leading `https://` is stripped, and a trailing `.<issuer>` is stripped when that leaves one label. An invalid value stops start-up. |
| `alg` | `ES256`. `ES256` or `ES384`. The curve for keys this server creates. Verification accepts both. |
| `server_id` | empty. Relative to `issuer`. Empty means the zone is `issuer`. `iss1` is the zone `iss1.example.com`. A multi-tenant cloud-issuer shard uses a numbered name under the customer label, such as `1.<customer>`. |
| `nameservers` | required to create the zone. Host names outside the zone. Lower case only. The first is the SOA primary nameserver. One NS record is written at the apex for each name. No glue is written. A trailing dot is the same name without the dot. The zone itself, and any name under it, are refused. Once the zone file exists, omitting this key leaves the zone's NS and SOA records unchanged. |
| `min_lifetime` | `60` |
| `max_lifetime` | `7776000` (90 days) |
| `cert_default_lifetime` | `7776000` (90 days). Omitted `lifetime` when `payload.cert` is a non-empty list. |
| `non_cert_default_lifetime` | `3600` (1 hour). Omitted `lifetime` when `cert` is absent or empty. |
| `refresh_grace` | `2592000` (30 days). How long the `exp-` TXT stays after `expiry`. 0 to 366 days. Revoke deletes immediately. |
| `notify` | unset. Secondaries to notify. Each may also AXFR/IXFR. |
| `allow_transfer` | unset. Extra IPs or prefixes that may AXFR/IXFR and are not notified. |
| `doh_api` | `https://api.isthisyou.org`. JSON DoH base URL for the DS lookup. |

If `notify` and `allow_transfer` are both unset, Knot allows no transfers. On a Docker host the AXFR request comes from the host's default IP, while the NOTIFY must go to the container's address.

`SYSLOG_STDOUT=Y` logs to stdout. `SYSLOG_SERVER` is a host to send syslog to. Both are environment variables, read before Python starts. If neither is set, logs go to `/opt/data/log/messages`.

Data volume: `/opt/data`.

The update key is created at start and kept only in container memory (`/run`).
