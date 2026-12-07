"""Build one cert, sign it, and encode the DNS spool job.

The HTTP layer returns the private key to the app once, so the app can
sign the ack. It is not written to disk. The key TXT is not published
until that ack. ``issue_cert`` and ``refresh_cert`` still return only
the cert and the job, for callers that publish immediately.

A refresh presents the old cert and a signature from a single-use key
published under ``payload.domain``. The issuer keeps no cert store.
The new key waits for its own ack.
"""

from __future__ import annotations

import base64
import time
from pathlib import Path

import dns.rdataclass
import dns.rdata
import dns.rdatatype
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_der_public_key,
)

from cert_issuer.config import SOA_TTL, ConfigError, Settings, _hostname
from cert_issuer.domain import DomainError, check_domain
from dnssec_validator import (
    ApiError,
    AuthenticatedAbsence,
    BadSignature,
    DohClient,
    DsMismatch,
    DsNotAuthenticated,
    DsUnsigned,
    ExpiredSignature,
    InsecureDelegation,
    Lookup,
    LookupError,
    NameDoesNotExist,
    NoDelegation,
    SignatureMissing,
    TldMissingAtRoot,
    authenticate_parent,
    authenticated_rrset,
    default_settings,
    normalise_name,
)
from cert_issuer.jcs import canonicalize
from cert_issuer.names import decode, generate, verify
from cert_issuer.pending import ACK_WINDOW, PendingStore
from cert_issuer.record import ALGORITHMS, ISSUER_ALG, Algorithm, key_ttl, public_key_txt
from cert_issuer.spool import decode_job, encode_job, pending, queue_delete, submit
from cert_issuer.zone import absolute_text, parent_text, soa_text

# Client claims belong in payload. These are the only other request fields.
_TOP_LEVEL = frozenset({"payload", "alg", "lifetime", "api"})
# Refresh fields. ``lifetime`` is optional. There is no request id.
_REFRESH_FIELDS = frozenset({"cert", "pubkey", "sig", "lifetime"})
_REVOKE_FIELDS = frozenset({"cert", "pubkey", "sig"})
_ACK_FIELDS = frozenset({"cert", "sig"})
# When present, these payload fields are lists of strings. Not rewritten.
_LIST_FIELDS = ("cert", "permit")
_HTTPS = "https://"
_REFRESH_PATH = "/v1/certs/refresh"

# A real resolver is a ``dnssec_validator.Lookup``. Issuer tests pass a callable.


class IssueError(Exception):
    """A request the issuer will not sign."""

    def __init__(self, status: int, error: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.error = error
        self.message = message


def issue_cert(
    body: object,
    settings: Settings,
    now: int | None = None,
    lookup: Lookup | None = None,
) -> tuple[dict, bytes]:
    """Return the signed cert and the spool-file bytes for its public key."""

    cert, job, _key = issue_unpublished(body, settings, now=now, lookup=lookup)
    return cert, job


def issue_unpublished(
    body: object,
    settings: Settings,
    now: int | None = None,
    lookup: Lookup | None = None,
) -> tuple[dict, bytes, str]:
    """Sign a cert and return its PKCS8 private key. Do not publish it here."""

    if not isinstance(body, dict):
        raise IssueError(400, "bad_request", "JSON body must be an object")
    unknown = sorted(key for key in body if key not in _TOP_LEVEL)
    if unknown:
        raise IssueError(400, "bad_request", "unknown field: " + ", ".join(unknown))
    _check_alg(body)
    start = _clock(now)
    lifetime = _lifetime(body, settings)
    api = _cert_api(body, settings)
    payload, until = _payload(body, start, _lookup(settings, lookup))
    return _sign_new(
        payload=payload,
        api=api,
        lifetime=lifetime,
        until=until,
        settings=settings,
        start=start,
    )


def refresh_cert(
    body: object,
    settings: Settings,
    now: int | None = None,
    lookup: Lookup | None = None,
) -> tuple[dict, bytes]:
    """Sign a replacement cert.

    The payload is copied. ``api`` is the issuer's current value, not the
    value in the old cert. The client posts here directly and does not
    follow a redirect. This route never answers with one.

    An expired cert is accepted while the ``exp-`` key TXT is still
    published (until ``expiry`` plus ``REFRESH_GRACE``) and while now is
    before ``payload.until``. Before ``expiry`` the key is read at the
    Key FQDN. At and after ``expiry`` it is read at the ``exp-`` name.
    After ``until`` the error is ``contract_expired``. Once the key is
    gone, including after revoke, the error is ``cert_key_invalid``.
    """

    cert, job, _key = refresh_unpublished(body, settings, now=now, lookup=lookup)
    return cert, job


def refresh_unpublished(
    body: object,
    settings: Settings,
    now: int | None = None,
    lookup: Lookup | None = None,
) -> tuple[dict, bytes, str]:
    """Sign a replacement and return its PKCS8 private key. Do not publish it."""

    start = _clock(now)
    old, resolve = _presented_cert(body, settings, lookup, _REFRESH_FIELDS, start)
    until = _until(old["payload"], start)
    _verify_user(body, _user_key_name(body["pubkey"], old["payload"]["domain"]), resolve)
    lifetime = _lifetime(body, settings)
    return _sign_new(
        payload=dict(old["payload"]),
        api=settings.api,
        lifetime=lifetime,
        until=until,
        settings=settings,
        start=start,
    )


def revoke_cert(
    body: object,
    settings: Settings,
    lookup: Lookup | None = None,
    now: int | None = None,
) -> dict:
    """Queue deletion of whichever key name is published.

    Authentication matches refresh, including the live name before
    ``expiry`` and the ``exp-`` name after it. The de-spooler then
    deletes both names immediately. There is no new cert and no request
    id. A revoked cert cannot be refreshed.
    """

    start = _clock(now)
    old, resolve = _presented_cert(body, settings, lookup, _REVOKE_FIELDS, start)
    _verify_user(body, _user_key_name(body["pubkey"], old["payload"]["domain"]), resolve)
    full = full_key_name(old["pubkey"], settings.issuer)
    if queue_delete((settings.spool_dir, settings.live_dir), full) == 0:
        raise IssueError(400, "cert_key_invalid", "the cert's published key did not validate")
    return {"pubkey": old["pubkey"]}


def hold_for_ack(settings: Settings, cert: dict, job: bytes) -> None:
    """Remember this key id until the app acks. The private key is not stored."""

    label = str(cert["pubkey"]).split(".", 1)[0]
    try:
        PendingStore(settings.pending_dir).add(
            label,
            int(cert["start"]),
            job,
            _spki_from_job(job),
            int(cert["start"]),
        )
    except FileExistsError as exc:
        raise IssueError(500, "clock", "key id already pending") from exc


def ack_cert(body: object, settings: Settings, now: int | None = None) -> dict:
    """Publish a pending key once the app proves it holds the private key.

    The request ``sig`` is over the JCS of the body with ``sig`` left out,
    made by the cert's own ES384 key. A repeat ack of a key that was
    already published succeeds and does not publish again. A key id this
    server did not issue is ``ack_unknown``. An ack more than an hour
    after issue is ``ack_late`` and the pending entry is dropped.
    """

    if not isinstance(body, dict):
        raise IssueError(400, "bad_request", "JSON body must be an object")
    unknown = sorted(key for key in body if key not in _ACK_FIELDS)
    if unknown:
        raise IssueError(400, "bad_request", "unknown field: " + ", ".join(unknown))
    for name in ("cert", "sig"):
        if name not in body:
            raise IssueError(400, "bad_request", f"{name} is required")
    if not isinstance(body["sig"], str) or body["sig"] == "":
        raise IssueError(400, "bad_request", "sig must be standard base64")
    cert = body["cert"]
    if not isinstance(cert, dict) or not isinstance(cert.get("pubkey"), str):
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    label = cert["pubkey"].split(".", 1)[0]
    if decode(label) is None:
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    stamp = _clock(now)
    store = PendingStore(settings.pending_dir)
    store.sweep(stamp, keep=label)
    record = store.get(label)
    if record is not None and not record.acked and stamp > record.issued_at + ACK_WINDOW:
        store.delete(label)
        raise IssueError(400, "ack_late", "the ack arrived more than an hour after the cert was issued")
    public_key = None
    job = None
    if record is not None and record.job is not None and not record.acked:
        public_key = load_der_public_key(record.spki)
        job = record.job
    elif record is not None and record.acked:
        public_key = load_der_public_key(record.spki)
    else:
        published = _published_job(settings, label)
        if published is None:
            raise IssueError(400, "ack_unknown", "no cert with this key is waiting to be published")
        public_key = load_der_public_key(_spki_from_job(published))
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not _cert_signed_by(cert, public_key):
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    if not _request_signed_by(body, public_key, ISSUER_ALG):
        raise IssueError(400, "bad_signature", "the request signature did not verify")
    if job is not None:
        submit(settings.spool_dir, job)
        store.mark_acked(label)
    elif record is not None and record.acked and stamp > record.issued_at + ACK_WINDOW:
        store.delete(label)
    return {"pubkey": cert["pubkey"]}


def revoke_pending(
    body: object,
    settings: Settings,
    lookup: Lookup | None = None,
    now: int | None = None,
) -> dict | None:
    """Drop a cert that has not been published yet.

    ``None`` means this key is not pending, so the caller uses the
    published-key revoke. A pending cert is removed only after the same
    user-key proof as a published revoke, checked against the stored key
    instead of DNS.
    """

    if not isinstance(body, dict):
        return None
    cert = body.get("cert")
    if not isinstance(cert, dict) or not isinstance(cert.get("pubkey"), str):
        return None
    label = cert["pubkey"].split(".", 1)[0]
    if decode(label) is None:
        return None
    store = PendingStore(settings.pending_dir)
    record = store.get(label)
    if record is None or record.acked or record.job is None:
        return None
    unknown = sorted(key for key in body if key not in _REVOKE_FIELDS)
    if unknown:
        raise IssueError(400, "bad_request", "unknown field: " + ", ".join(unknown))
    for name in ("cert", "pubkey", "sig"):
        if name not in body:
            raise IssueError(400, "bad_request", f"{name} is required")
    public_key = load_der_public_key(record.spki)
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not _cert_signed_by(cert, public_key):
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    payload = cert.get("payload")
    if not isinstance(payload, dict):
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    resolve = _lookup(settings, lookup)
    _verify_user(body, _user_key_name(body["pubkey"], payload["domain"]), resolve)
    store.delete(label)
    return {"pubkey": cert["pubkey"]}


def _presented_cert(body: object, settings: Settings, lookup, allowed: frozenset, now: int) -> tuple[dict, object]:
    """The old cert, after it has been checked as one this server issued."""

    if not isinstance(body, dict):
        raise IssueError(400, "bad_request", "JSON body must be an object")
    unknown = sorted(key for key in body if key not in allowed)
    if unknown:
        raise IssueError(400, "bad_request", "unknown field: " + ", ".join(unknown))
    for name in ("cert", "pubkey", "sig"):
        if name not in body:
            raise IssueError(400, "bad_request", f"{name} is required")
    if not isinstance(body["sig"], str) or body["sig"] == "":
        raise IssueError(400, "bad_request", "sig must be standard base64")
    resolve = _lookup(settings, lookup)
    return _old_cert(body["cert"], settings, resolve, now), resolve


def full_key_name(pubkey: str, issuer: str) -> str:
    """Return the Key FQDN."""

    return f"{pubkey}.{issuer}"


def expired_key_name(pubkey: str, issuer: str) -> str:
    """Key FQDN during the refresh grace.

    The first label gains the prefix ``exp-``. Any server-id labels stay
    where they are. ``<4x8>.iss1.example.com`` becomes
    ``exp-<4x8>.iss1.example.com``.
    """

    return _prefix_first_label(full_key_name(pubkey, issuer), "exp-")


def published_key_name(pubkey: str, issuer: str, expiry: int, now: int) -> str:
    """Name where the key TXT is published at ``now``.

    Before ``expiry`` that is the Key FQDN. At and after ``expiry`` it is
    the ``exp-`` name, until the grace period deletes it.
    """

    if now >= expiry:
        return expired_key_name(pubkey, issuer)
    return full_key_name(pubkey, issuer)


def _prefix_first_label(name: str, prefix: str) -> str:
    dotted = name.endswith(".")
    text = name[:-1] if dotted else name
    first, dot, rest = text.partition(".")
    renamed = prefix + first
    if dot:
        renamed = f"{renamed}.{rest}"
    if dotted:
        renamed += "."
    return renamed


def api_url(api: str, issuer: str) -> str:
    """URL for a cert ``api``.

    No scheme means ``https://``. A host with no dot is a label under
    ``issuer``. The signed cert keeps the client's string. Call this
    only when a URL is needed.
    """

    host = _api_host(api)
    if host.endswith("."):
        raise ValueError("api must not end with a dot")
    if "." not in host:
        host = f"{host}.{issuer}"
    return _HTTPS + host


def refresh_url(api: str, issuer: str) -> str:
    """URL the app POSTs to when it refreshes the cert."""

    return api_url(api, issuer) + _REFRESH_PATH


def _lookup(settings: Settings, lookup):
    if lookup is not None:
        return lookup
    return DohClient(settings.doh_api, timeout=8)


def _clock(now: int | None) -> int:
    start = int(time.time()) if now is None else int(now)
    if start < 0 or start > 0xFFFFFFFF:
        raise IssueError(500, "clock", "server clock is outside the id range")
    return start


def _cert_signed_by(cert: dict, public_key) -> bool:
    if not isinstance(cert.get("sig"), str):
        return False
    signed = dict(cert)
    signature = signed.pop("sig")
    try:
        data = canonicalize(signed)
    except (TypeError, ValueError):
        return False
    return _verify_raw(public_key, signature, data, ISSUER_ALG)


def _request_signed_by(body: dict, public_key, alg: Algorithm) -> bool:
    covered = {key: value for key, value in body.items() if key != "sig"}
    try:
        data = canonicalize(covered)
    except (TypeError, ValueError):
        return False
    return _verify_raw(public_key, body["sig"], data, alg)


def _spki_from_job(job: bytes) -> bytes:
    decoded = decode_job(Path("job"), job)
    item = decoded.document["rrsets"][0]
    wire = base64.b64decode(item["wire"][0])
    rdata = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.TXT, wire, 0, len(wire))
    strings = [part.decode("ascii") for part in rdata.strings]
    return base64.b64decode(strings[1], validate=True)


def _published_job(settings: Settings, key_id: str) -> bytes | None:
    """A spool or live job whose key id was already published."""

    for directory in (settings.spool_dir, settings.live_dir):
        for path in pending(directory):
            try:
                data = path.read_bytes()
                job = decode_job(path, data)
            except (OSError, ValueError):
                continue
            live = str(job.document.get("live_name", ""))
            if live.split(".", 1)[0] == key_id:
                return data
    return None


def _sign_new(
    payload: dict,
    api: str,
    lifetime: int,
    until: int,
    settings: Settings,
    start: int,
) -> tuple[dict, bytes, str]:
    expiry = _expiry(start, lifetime, until)
    private_key = ec.generate_private_key(ISSUER_ALG.curve)
    try:
        key_label = generate(settings.zone, start)
        pubkey = key_label if settings.server_id == "" else f"{key_label}.{settings.server_id}"
        full_name = full_key_name(pubkey, settings.issuer)
        signed = {
            "pubkey": pubkey,
            "issuer": settings.issuer,
            "api": api,
            "start": start,
            "expiry": expiry,
            "payload": payload,
        }
        signature = _sign(private_key, canonicalize(signed))
        rdata = public_key_txt(private_key.public_key())
        holding = base64.b64encode(private_key.private_bytes(Encoding.DER, PrivateFormat.PKCS8,
                                                             NoEncryption())).decode("ascii")
    finally:
        # The PKCS8 copy is what the app uses to ack. Nothing else keeps the key.
        del private_key

    signed["sig"] = signature
    job = _job(settings, full_name, rdata, start, expiry)
    return signed, job, holding


def _cert_api(body: dict, settings: Settings) -> str:
    """The ``api`` string that is signed.

    A client value is copied unchanged. When the client omits it, the
    issuer writes the label ``api``.
    """

    if "api" not in body:
        return settings.api
    value = body["api"]
    if isinstance(value, str) and _api_host(value).endswith("."):
        raise IssueError(400, "trailing_dot", "api must not end with a dot")
    if not isinstance(value, str) or not _api_acceptable(value):
        raise IssueError(400, "bad_request", "api must be a label or a host")
    return value


def _api_host(value: str) -> str:
    if value.startswith(_HTTPS):
        return value[len(_HTTPS):]
    return value


def _api_acceptable(value: str) -> bool:
    if value.startswith(_HTTPS):
        host = value[len(_HTTPS):]
    elif "://" in value:
        return False
    else:
        host = value
    if host == "" or any(mark in host for mark in "/?#"):
        return False
    try:
        _hostname(host, "api")
    except ConfigError:
        return False
    return True


def _check_alg(body: dict) -> None:
    if "alg" not in body:
        return
    if body["alg"] not in ALGORITHMS:
        names = ", ".join(sorted(ALGORITHMS))
        raise IssueError(400, "unsupported_alg", f"alg must be one of {names}")


def _lifetime(body: dict, settings: Settings) -> int:
    if "lifetime" not in body:
        return settings.default_lifetime
    value = body["lifetime"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise IssueError(400, "lifetime_out_of_range", "lifetime must be a whole number of seconds")
    if value < settings.min_lifetime or value > settings.max_lifetime:
        raise IssueError(
            400,
            "lifetime_out_of_range",
            f"lifetime must be from {settings.min_lifetime} to {settings.max_lifetime} seconds",
        )
    return value


def _expiry(start: int, lifetime: int, until: int) -> int:
    """Cert end is start plus lifetime, and not after ``payload.until``."""

    expiry = start + lifetime
    if until < expiry:
        return until
    return expiry


def _payload(body: dict, start: int, lookup: Lookup) -> tuple[dict, int]:
    """Copy the client payload. ``domain``, ``until``, and ``cert`` are mandatory."""

    if "payload" not in body:
        raise IssueError(400, "bad_request", "payload is required")
    supplied = body["payload"]
    if not isinstance(supplied, dict):
        raise IssueError(400, "bad_request", "payload must be an object")
    if "req" in supplied:
        raise IssueError(400, "bad_request", "payload.req belongs on a challenge, not a cert")
    copied = dict(supplied)
    _check_lists(copied)
    if "cert" not in copied or copied["cert"] == []:
        raise IssueError(400, "missing_cert", "payload.cert is required and lists what the cert authorises")
    if "domain" not in copied:
        raise IssueError(400, "missing_domain", "payload.domain is required")
    try:
        check_domain(copied["domain"])
    except DomainError as exc:
        raise IssueError(400, "bad_domain", str(exc)) from exc
    until = _until(copied, start)
    _require_ds(copied["domain"], lookup)
    return copied, until


def _until(payload: dict, start: int) -> int:
    if "until" not in payload:
        raise IssueError(400, "missing_until", "payload.until is required")
    until = payload["until"]
    if isinstance(until, bool) or not isinstance(until, int):
        raise IssueError(400, "bad_request", "payload.until must be a whole number of Unix seconds")
    if until <= start:
        raise IssueError(400, "contract_expired", "payload.until must be after start")
    return until


def _require_ds(domain: str, lookup) -> None:
    try:
        _ask(lookup, domain, "DS")
    except (LookupError, ApiError) as exc:
        _raise_walk(exc, code="domain_not_signed", message="payload.domain has no DNSSEC-signed DS record")


def _check_lists(payload: dict) -> None:
    """Refuse a ``cert`` or ``permit`` that is not a list of strings.

    The value is not rewritten. A string, including one with commas,
    is not a list.
    """

    for name in _LIST_FIELDS:
        if name not in payload:
            continue
        value = payload[name]
        if isinstance(value, str) or not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise IssueError(400, "not_a_list", f"{name} must be a list of strings")


def _old_cert(cert: object, settings: Settings, lookup, now: int) -> dict:
    """The presented cert, after its signature has been checked."""

    if not isinstance(cert, dict) or not isinstance(cert.get("sig"), str):
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    if cert.get("issuer") != settings.issuer or not isinstance(cert.get("pubkey"), str):
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    if not isinstance(cert.get("api"), str) or not isinstance(cert.get("payload"), dict):
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    start = cert.get("start")
    expiry = cert.get("expiry")
    if isinstance(start, bool) or not isinstance(start, int):
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    pubkey = cert["pubkey"]
    label, dot, rest = pubkey.partition(".")
    if settings.server_id == "":
        if dot:
            raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    elif rest != settings.server_id:
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    if not verify(label, settings.zone, start):
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    signed = dict(cert)
    signature = signed.pop("sig")
    full = published_key_name(pubkey, settings.issuer, expiry, now)
    try:
        _verify_issuer_key(signed, signature, full, lookup)
    except (TypeError, ValueError) as exc:
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server") from exc
    if "domain" not in cert["payload"] or "until" not in cert["payload"]:
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    return cert


def _verify_issuer_key(signed: dict, signature: str, full_name: str, lookup) -> None:
    try:
        records = _ask(lookup, full_name, "TXT")
    except (LookupError, ApiError) as exc:
        _raise_walk(exc, code="cert_key_invalid", message="the cert's published key did not validate")
    saw_key = False
    data = canonicalize(signed)
    for strings in records:
        parsed = _parse_txt_key(strings)
        if parsed is None or parsed[0].name != ISSUER_ALG.name:
            continue
        saw_key = True
        if _verify_raw(parsed[1], signature, data, parsed[0]):
            return
    if saw_key:
        raise IssueError(400, "not_our_cert", "the cert was not issued by this server")
    raise IssueError(400, "cert_key_invalid", "the cert's published key did not validate")


def _user_key_name(pubkey: object, domain: str) -> str:
    """Key FQDN of the user's single-use key. ``pubkey`` is relative to ``domain``."""

    if not isinstance(pubkey, str) or pubkey == "":
        raise IssueError(400, "bad_request", "pubkey must be a key name under payload.domain")
    try:
        _hostname(pubkey, "pubkey")
    except ConfigError as exc:
        raise IssueError(400, "bad_request", "pubkey must be a key name under payload.domain") from exc
    label = pubkey.split(".", 1)[0]
    if decode(label) is None:
        raise IssueError(400, "bad_request", "pubkey must name a single-use key")
    return f"{pubkey}.{domain}"


def _verify_user(body: dict, full_name: str, lookup: Lookup) -> None:
    covered = {key: value for key, value in body.items() if key != "sig"}
    try:
        data = canonicalize(covered)
    except (TypeError, ValueError) as exc:
        raise IssueError(400, "bad_request", "request could not be canonicalised") from exc
    try:
        records = _ask(lookup, full_name, "TXT")
    except (LookupError, ApiError) as exc:
        _raise_walk(exc, code="user_key_not_signed", message="the user key did not validate under payload.domain")
    saw_key = False
    for strings in records:
        parsed = _parse_txt_key(strings)
        if parsed is None:
            continue
        saw_key = True
        if _verify_raw(parsed[1], body["sig"], data, parsed[0]):
            return
    if saw_key:
        raise IssueError(400, "bad_signature", "the request signature did not verify")
    raise IssueError(400, "user_key_not_signed", "the user key did not validate under payload.domain")


_INSECURE = (
    InsecureDelegation,
    DsNotAuthenticated,
    NameDoesNotExist,
    TldMissingAtRoot,
    NoDelegation,
    AuthenticatedAbsence,
)
_BOGUS = (BadSignature, ExpiredSignature, DsMismatch, DsUnsigned, SignatureMissing)


def _ask(lookup, name: str, rdtype: str):
    """Run the dns-host walk, or a test callable that skips it."""

    if isinstance(lookup, Lookup):
        settings = default_settings()
        if rdtype == "DS":
            delegation = authenticate_parent(lookup, settings, normalise_name(name))
            if delegation.proved_ds_absent or delegation.ds_rrset is None:
                raise InsecureDelegation(403, "parent_chain_invalid", f"insecure delegation at {name}")
            return None
        rrset = authenticated_rrset(lookup, settings, name, rdtype)
        return [[part.decode("ascii") for part in rdata.strings] for rdata in rrset]
    return lookup(name, rdtype)


def _raise_walk(exc: Exception, *, code: str, message: str) -> None:
    if isinstance(exc, LookupError) or (isinstance(exc, ApiError) and exc.status == 503):
        raise IssueError(503, "lookup_unavailable", "the DNSSEC lookup did not complete") from exc
    if isinstance(exc, _BOGUS):
        raise IssueError(400, "dnssec_bogus", exc.message) from exc
    if isinstance(exc, _INSECURE) or (isinstance(exc, ApiError) and exc.error == "parent_ds_missing"):
        raise IssueError(400, code, message) from exc
    if isinstance(exc, ApiError):
        raise IssueError(400, "dnssec_bogus", exc.message) from exc
    raise exc


def _parse_txt_key(strings: list[str]) -> tuple[Algorithm, ec.EllipticCurvePublicKey] | None:
    if len(strings) != 2 or strings[0] not in ALGORITHMS:
        return None
    alg = ALGORITHMS[strings[0]]
    try:
        public = load_der_public_key(base64.b64decode(strings[1], validate=True))
    except Exception:
        return None
    if not isinstance(public, ec.EllipticCurvePublicKey) or public.curve.name != alg.curve.name:
        return None
    return alg, public


def _verify_raw(public_key, signature: str, data: bytes, alg: Algorithm) -> bool:
    try:
        raw = base64.b64decode(signature, validate=True)
    except Exception:
        return False
    if len(raw) != alg.size * 2:
        return False
    part_r = int.from_bytes(raw[:alg.size], "big")
    part_s = int.from_bytes(raw[alg.size:], "big")
    try:
        public_key.verify(
            encode_dss_signature(part_r, part_s),
            data,
            ec.ECDSA(alg.hash()),
        )
    except Exception:
        return False
    return True


def _sign(private_key, data: bytes) -> str:
    """Standard base64 of raw ``r || s``. Not DER, not base64url."""

    der_sig = private_key.sign(data, ec.ECDSA(ISSUER_ALG.hash()))
    part_r, part_s = decode_dss_signature(der_sig)
    width = ISSUER_ALG.size
    raw = part_r.to_bytes(width, "big") + part_s.to_bytes(width, "big")
    return base64.b64encode(raw).decode("ascii")


def _job(settings: Settings, pubkey: str, rdata, start: int, expiry: int) -> bytes:
    wire = base64.b64encode(rdata.to_wire()).decode("ascii")
    apex = absolute_text(settings.zone)
    ttl = key_ttl(expiry - start)
    kind = dns.rdatatype.to_text(dns.rdatatype.TXT)
    live = {
        "name": absolute_text(pubkey),
        "type": kind,
        "ttl": ttl,
        "wire": [wire],
    }
    expired = dict(live)
    expired["name"] = absolute_text(_prefix_first_label(pubkey, "exp-"))
    document = {
        "apex": apex,
        "rrsets": [live],
        "live_name": live["name"],
        "rename_at": expiry,
        "expired": expired,
    }
    return encode_job(
        apex=apex,
        serial=start,
        expires_at=expiry + settings.refresh_grace,
        parent_zone=parent_text(settings.zone),
        soa=soa_text(settings.zone, start),
        soa_ttl=SOA_TTL,
        document=document,
    )
