"""Build one cert, sign it, and encode the DNS spool job.

The issuer generates a fresh key for the cert, signs with it, and
drops the private key in the same function. The curve is the configured
``alg``: ES256 unless that setting is ES384. The private key is not
stored, logged, or returned. The public-key TXT waits on the pending
list until ``POST /v1/ack``.

Ack, refresh, and holder revoke are Signed Objects. That signature is
from a single-use key the phone holds, published under the object's
``issuer``. The signed ``payload`` carries ``action`` (``ack``,
``refresh``, or ``revoke``) and ``cert``. Refresh may also carry
``lifetime``. Operator revoke is plain JSON, ``pubkey`` and optionally
``expiry``, and is not a Signed Object. The issuer keeps no cert store.
The new key waits for its own ack. The cert ``api`` comes from config.
"""

from __future__ import annotations

import base64
import re
import time
from pathlib import Path

import dns.rdataclass
import dns.rdata
import dns.rdatatype
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key

from cert_issuer.config import SOA_TTL, ConfigError, Settings, _hostname
from cert_issuer.domain import DomainError, check_domain
from cert_issuer.hosts import HostPatternError, check_host_pattern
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
from cert_issuer.names import decode, fnv1a32, generate, verify
from cert_issuer.pending import ACK_WINDOW, PendingStore
from cert_issuer.rdap import registration_time
from cert_issuer.record import ALGORITHMS, Algorithm, algorithm_of, key_ttl, public_key_txt
from cert_issuer.spool import decode_job, encode_job, jobs_for_owner, pending, queue_delete, submit
from cert_issuer.zone import absolute_text, parent_text, soa_text

# Client claims belong in payload. These are the only other request fields.
# The issuer generates the cert key. The request has no public key.
# ``api`` is config, so a client field of that name is rejected.
_TOP_LEVEL = frozenset({"payload", "lifetime"})
# Ack, refresh, and holder revoke are Signed Objects. The same fields, one check.
_SIGNED_FIELDS = frozenset({"pubkey", "issuer", "start", "expiry", "payload", "sig"})
# Operator revoke. ``expiry`` is a sanity check against ``rename_at``.
_OPERATOR_FIELDS = frozenset({"pubkey", "expiry"})
_ACK_PAYLOAD = frozenset({"action", "cert"})
_REFRESH_PAYLOAD = frozenset({"action", "cert", "lifetime"})
_REVOKE_PAYLOAD = frozenset({"action", "cert"})
# A phone Signed Object lives at most one hour.
_SIGNED_WINDOW = 3600
# When present, these payload fields are lists of strings. Not rewritten.
_LIST_FIELDS = ("cert", "permit", "show_on")
# Host patterns. A bare name or ``*.`` plus a domain name. Not rewritten.
_HOST_FIELDS = ("permit", "show_on")
# These cert types need at least one permit host. Age bands do not.
_PERMIT_REQUIRED_CERTS = frozenset({"login", "2fa"})
_COLOR = re.compile(r"^#[0-9A-Fa-f]{6}$")
_HTTPS = "https://"
_REFRESH_PATH = "/v1/refresh"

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
    """Return the signed cert and the spool job for its public key."""

    _require_object(body)
    unknown = sorted(key for key in body if key not in _TOP_LEVEL)
    if unknown:
        raise IssueError(400, "bad_request", _unknown_field_message(unknown))
    start = _clock(now)
    payload, until = _payload(body, start, _lookup(settings, lookup))
    lifetime = _lifetime(body, settings, _default_lifetime(settings, payload))
    return _sign_new(
        payload=payload,
        api=settings.api,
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

    The payload is copied. ``api`` is the issuer's configured value.
    The client posts here directly and does not follow a redirect.
    This route never answers with one.

    An expired cert is accepted while the ``exp-`` key TXT is still
    published (until ``expiry`` plus ``refresh_grace``) and, when
    ``payload.until`` is set, while now is before it. Before ``expiry`` the key is read at the
    Key FQDN. At and after ``expiry`` it is read at the ``exp-`` name.
    After ``until`` the error is ``contract_expired``. Once the key is
    gone, including after revoke, the error is ``cert_key_invalid``.
    """

    start = _clock(now)
    resolve = _lookup(settings, lookup)
    signed = _signed_request(body, resolve, start)
    _payload_fields(signed, _REFRESH_PAYLOAD, "refresh", "/v1/refresh")
    old = _old_cert(signed["payload"]["cert"], settings, resolve, start)
    _same_holder(signed, old)
    _registration_guard(old)
    until = _read_until(old["payload"], start, required=_is_cert(old["payload"]))
    lifetime = _lifetime(signed["payload"], settings, _default_lifetime(settings, old["payload"]), "payload.lifetime")
    return _sign_new(
        payload=dict(old["payload"]),
        api=settings.api,
        lifetime=lifetime,
        until=until,
        settings=settings,
        start=start,
        replaces=old["pubkey"],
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
    resolve = _lookup(settings, lookup)
    signed = _signed_request(body, resolve, start)
    _payload_fields(signed, _REVOKE_PAYLOAD, "revoke", "/v1/revoke")
    old = _old_cert(signed["payload"]["cert"], settings, resolve, start)
    _same_holder(signed, old)
    full = full_key_name(old["pubkey"], settings.issuer)
    if queue_delete((settings.spool_dir, settings.live_dir), full) == 0:
        raise IssueError(400, "cert_key_invalid", "payload.cert.pubkey is not published")
    return {"pubkey": old["pubkey"]}


def hold_for_ack(settings: Settings, cert: dict, job: bytes) -> None:
    """Remember this key id until the app acks.

    A refresh records the old cert's ``pubkey`` in ``replaces``. The old
    key stays published until this entry is acked.
    """

    label = str(cert["pubkey"]).split(".", 1)[0]
    replaces = decode_job(Path("job"), job).document.get("replaces")
    if not isinstance(replaces, str) or replaces == "":
        replaces = None
    try:
        PendingStore(settings.pending_dir).add(
            label,
            int(cert["start"]),
            job,
            _spki_from_job(job),
            int(cert["start"]),
            cert=cert,
            replaces=replaces,
        )
    except FileExistsError as exc:
        raise IssueError(500, "clock", "the new pubkey is already pending") from exc


def ack_cert(
    body: object,
    settings: Settings,
    lookup: Lookup | None = None,
    now: int | None = None,
) -> dict:
    """Publish a pending key after the same Signed Object refresh uses.

    ``issuer`` is the domain the signing key is published under.
    The cert must be the one this server returned, including the
    ``sig`` this server made. A repeat ack of a key that was
    already published succeeds and does not publish again. A key id this
    server did not issue is ``ack_unknown``. An ack more than an hour
    after issue is ``ack_late`` and the pending entry is dropped.
    """

    stamp = _clock(now)
    resolve = _lookup(settings, lookup)
    signed = _signed_request(body, resolve, stamp)
    _payload_fields(signed, _ACK_PAYLOAD, "ack", "/v1/ack")
    cert = signed["payload"]["cert"]
    if not isinstance(cert, dict):
        raise IssueError(400, "not_our_cert", "payload.cert must be an object")
    if not isinstance(cert.get("pubkey"), str) or cert.get("pubkey") == "":
        raise IssueError(400, "not_our_cert", "payload.cert.pubkey must be a string")
    if not isinstance(cert.get("payload"), dict):
        raise IssueError(400, "not_our_cert", "payload.cert.payload must be an object")
    label = cert["pubkey"].split(".", 1)[0]
    if decode(label) is None:
        raise IssueError(400, "not_our_cert", "payload.cert.pubkey is not a key id from this server")
    _same_holder(signed, cert)
    store = PendingStore(settings.pending_dir)
    store.sweep(stamp, keep=label)
    record = store.get(label)
    if record is not None and not record.acked and stamp > record.issued_at + ACK_WINDOW:
        store.delete(label)
        raise IssueError(400, "ack_late", "payload.cert was issued more than an hour ago")
    public_key, job = _pending_key(settings, store, record, label)
    if record is not None and not _same_issued_cert(record.cert, cert):
        raise IssueError(400, "not_our_cert", "payload.cert does not match the cert this server issued")
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not _cert_signed_by(cert, public_key):
        raise IssueError(400, "not_our_cert", "payload.cert.sig does not match the key this server stored")
    if job is not None:
        submit(settings.spool_dir, job)
        store.mark_acked(label)
    elif record is not None and record.acked and stamp > record.issued_at + ACK_WINDOW:
        store.delete(label)
    return {"pubkey": cert["pubkey"]}


def _signed_request(body: object, lookup, now: int) -> dict:
    """One Signed Object, used by ack, refresh, and revoke.

    The phone sets ``pubkey``, ``issuer``, ``start``, ``expiry``,
    ``payload``, and ``sig``. ``issuer`` is the domain the signing key
    is published under. ``expiry`` is at most one hour after ``start``.
    """

    _require_object(body)
    unknown = sorted(key for key in body if key not in _SIGNED_FIELDS)
    if unknown:
        raise IssueError(400, "bad_request", _unknown_field_message(unknown))
    for name in ("pubkey", "issuer", "start", "expiry", "payload", "sig"):
        if name not in body:
            raise IssueError(400, "bad_request", f"{name} is required")
    if not isinstance(body["sig"], str) or body["sig"] == "":
        raise IssueError(400, "bad_request", "sig must be standard base64")
    if not isinstance(body["payload"], dict):
        raise IssueError(400, "bad_request", "payload must be an object")
    start = body["start"]
    expiry = body["expiry"]
    if isinstance(start, bool) or not isinstance(start, int):
        raise IssueError(400, "bad_request", "start must be a whole number of Unix seconds")
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        raise IssueError(400, "bad_request", "expiry must be a whole number of Unix seconds")
    if expiry <= start:
        raise IssueError(400, "bad_request", "expiry must be after start")
    if expiry - start > _SIGNED_WINDOW:
        raise IssueError(400, "bad_request", "expiry must be at most one hour after start")
    if now >= expiry:
        raise IssueError(400, "bad_request", "expiry is not after the current time")
    if not isinstance(body["issuer"], str):
        raise IssueError(400, "bad_request", "issuer must be a domain name")
    try:
        _hostname(body["issuer"], "issuer")
    except ConfigError as exc:
        raise IssueError(400, "bad_request", str(exc)) from exc
    _verify_user(body, _user_key_name(body["pubkey"], body["issuer"]), lookup)
    return body


def _require_object(body: object) -> None:
    if not isinstance(body, dict):
        raise IssueError(400, "bad_request", "the request body must be a JSON object")


def _unknown_field_message(names: list[str]) -> str:
    if len(names) == 1:
        return f"{names[0]} is not a field of this request"
    if len(names) == 2:
        return f"{names[0]} and {names[1]} are not fields of this request"
    return ", ".join(names) + " are not fields of this request"


def _payload_fields(signed: dict, allowed: frozenset, action: str, path: str) -> None:
    payload = signed["payload"]
    unknown = sorted(f"payload.{key}" for key in payload if key not in allowed)
    if unknown:
        raise IssueError(400, "bad_request", _unknown_field_message(unknown))
    if payload.get("action") != action:
        raise IssueError(400, "bad_action", f'payload.action must be "{action}" for POST {path}')
    if "cert" not in payload:
        raise IssueError(400, "bad_request", "payload.cert is required")


def _same_holder(signed: dict, cert: dict) -> None:
    """When the cert names a domain, the signing key is published there."""

    payload = cert.get("payload")
    if not isinstance(payload, dict) or "domain" not in payload:
        return
    if signed["issuer"] != payload["domain"]:
        raise IssueError(400, "bad_request", "issuer must equal the cert's payload.domain")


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
    payload = body.get("payload")
    if not isinstance(payload, dict):
        return None
    cert = payload.get("cert")
    if not isinstance(cert, dict) or not isinstance(cert.get("pubkey"), str):
        return None
    label = cert["pubkey"].split(".", 1)[0]
    if decode(label) is None:
        return None
    store = PendingStore(settings.pending_dir)
    record = store.get(label)
    if record is None or record.acked or record.job is None:
        return None
    stamp = _clock(now)
    resolve = _lookup(settings, lookup)
    signed = _signed_request(body, resolve, stamp)
    _payload_fields(signed, _REVOKE_PAYLOAD, "revoke", "/v1/revoke")
    cert = signed["payload"]["cert"]
    if not _same_issued_cert(record.cert, cert):
        raise IssueError(400, "not_our_cert", "payload.cert does not match the cert this server issued")
    _same_holder(signed, cert)
    store.delete(label)
    return {"pubkey": cert["pubkey"]}


def operator_revoke(body: object, settings: Settings) -> dict:
    """Delete a cert key without the holder's signature.

    The body is ``pubkey`` (``<4x8>[.server_id]``) and, while the spool
    job still has ``rename_at``, ``expiry``. That second field must
    equal ``rename_at``, which is the cert expiry. The de-spooler
    removes ``rename_at`` when it moves the key to the ``exp-`` name.
    Once that field is gone, ``expiry`` is not checked. A pending
    unpublished cert still has ``rename_at`` in its job, so the same
    check applies, and the pending file is dropped.
    """

    _require_object(body)
    unknown = sorted(key for key in body if key not in _OPERATOR_FIELDS)
    if unknown:
        raise IssueError(400, "bad_request", _unknown_field_message(unknown))
    if "pubkey" not in body:
        raise IssueError(400, "bad_request", "pubkey is required")
    pubkey = _operator_pubkey(body["pubkey"], settings)
    supplied = _operator_expiry(body)
    label = pubkey.split(".", 1)[0]
    store = PendingStore(settings.pending_dir)
    record = store.get(label)
    pending_job = _pending_operator_job(record)
    owner = full_key_name(pubkey, settings.issuer)
    published = jobs_for_owner((settings.spool_dir, settings.live_dir), owner)
    if pending_job is None and not published:
        raise IssueError(400, "cert_key_invalid", "pubkey is not published or pending")
    _require_operator_expiry(supplied, pending_job, published)
    if published and queue_delete((settings.spool_dir, settings.live_dir), owner) == 0:
        raise IssueError(400, "cert_key_invalid", "pubkey is not published or pending")
    if pending_job is not None:
        store.delete(label)
    return {"pubkey": pubkey}


def _operator_pubkey(pubkey: object, settings: Settings) -> str:
    """The cert pubkey, ``<4x8>[.server_id]``, for this server's zone."""

    if not isinstance(pubkey, str) or pubkey == "":
        raise IssueError(400, "bad_request", "pubkey must be a cert key id")
    label, dot, rest = pubkey.partition(".")
    if settings.server_id == "":
        if dot:
            raise IssueError(400, "not_our_cert", "pubkey was not issued by this server")
    elif rest != settings.server_id:
        raise IssueError(400, "not_our_cert", "pubkey was not issued by this server")
    decoded = decode(label)
    if decoded is None:
        raise IssueError(400, "not_our_cert", "pubkey is not a key id from this server")
    _stamp, server_hash = decoded
    if server_hash != fnv1a32(settings.zone):
        raise IssueError(400, "not_our_cert", "pubkey was not issued by this server")
    return pubkey


def _operator_expiry(body: dict) -> int | None:
    """The sanity-check expiry, or None when the field was omitted.

    A present value is always a whole number of Unix seconds. After
    ``rename_at`` has been removed the number is not compared.
    """

    if "expiry" not in body:
        return None
    expiry = body["expiry"]
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        raise IssueError(400, "bad_request", "expiry must be a whole number of Unix seconds")
    return expiry


def _pending_operator_job(record):
    """The unpublished job, or None when this id is not waiting to be published."""

    if record is None or record.acked or record.job is None:
        return None
    try:
        job = decode_job(Path("pending"), record.job)
    except ValueError:
        return None
    if _stored_rename_at(job.document) is None:
        raise IssueError(400, "cert_key_invalid", "the pending cert has no expiry to compare")
    return job


def _require_operator_expiry(supplied: int | None, pending_job, published: list) -> None:
    """Before expiry, ``expiry`` must equal every stored ``rename_at``.

    ``rename_at`` still on the job means the de-spooler has not moved
    the key yet. That includes a pending cert, which the de-spooler
    never sees. When every published job has had ``rename_at`` removed,
    and there is no pending job, the check is skipped.
    """

    stored: list[int] = []
    if pending_job is not None:
        when = _stored_rename_at(pending_job.document)
        if when is not None:
            stored.append(when)
    for job in published:
        when = _stored_rename_at(job.document)
        if when is not None:
            stored.append(when)
    if not stored:
        return
    if supplied is None:
        raise IssueError(400, "expiry_required", "expiry is required before the cert's expiry")
    if any(item != supplied for item in stored):
        raise IssueError(400, "expiry_mismatch", "expiry does not match the cert's expiry")


def _stored_rename_at(document: dict) -> int | None:
    when = document.get("rename_at")
    if isinstance(when, bool) or not isinstance(when, int):
        return None
    return when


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
    """URL for a stored cert ``api``.

    A label with no dot means ``<label>.<issuer>``. A dotted name is
    the host. The scheme is ``https``. ``api`` is the value config
    stored, with no scheme and no trailing dot.
    """

    if _stored_api_rejected(api):
        raise ValueError("api is not a valid host name")
    host = api if "." in api else f"{api}.{issuer}"
    return _HTTPS + host


def _stored_api_rejected(api: object) -> bool:
    """True when ``api`` is not a stored label or dotted host."""

    if not isinstance(api, str) or api == "" or api.endswith("."):
        return True
    if "://" in api:
        return True
    return any(mark in api for mark in "/?#")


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
        raise IssueError(500, "clock", "the server clock is outside the key id range")
    return start


def _cert_signed_by(cert: dict, public_key) -> bool:
    if not isinstance(cert.get("sig"), str) or not isinstance(public_key, ec.EllipticCurvePublicKey):
        return False
    alg = algorithm_of(public_key)
    if alg is None:
        return False
    signed = dict(cert)
    signature = signed.pop("sig")
    try:
        data = canonicalize(signed)
    except (TypeError, ValueError):
        return False
    return _verify_raw(public_key, signature, data, alg)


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
    until: int | None,
    settings: Settings,
    start: int,
    replaces: str | None = None,
) -> tuple[dict, bytes]:
    """Sign one cert with a fresh key, then drop that private key.

    The curve is ``settings.alg``.
    """

    expiry = _expiry(start, lifetime, until)
    alg = ALGORITHMS[settings.alg]
    private_key = ec.generate_private_key(alg.curve)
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
        signature = _sign(private_key, canonicalize(signed), alg)
        rdata = public_key_txt(private_key.public_key(), alg)
    finally:
        # The only reference this function holds. Nothing persisted it.
        del private_key
    signed["sig"] = signature
    job = _job(settings, full_name, rdata, start, expiry, replaces=replaces)
    return signed, job


def _sign(private_key, data: bytes, alg: Algorithm) -> str:
    der_sig = private_key.sign(data, ec.ECDSA(alg.hash()))
    part_r, part_s = decode_dss_signature(der_sig)
    raw = part_r.to_bytes(alg.size, "big") + part_s.to_bytes(alg.size, "big")
    return base64.b64encode(raw).decode("ascii")


def _pending_key(settings: Settings, store: PendingStore, record, label: str):
    if record is not None and record.job is not None and not record.acked:
        return load_der_public_key(record.spki), record.job
    if record is not None and record.acked:
        return load_der_public_key(record.spki), None
    published = _published_job(settings, label)
    if published is None:
        raise IssueError(400, "ack_unknown", "payload.cert.pubkey is not waiting to be published")
    return load_der_public_key(_spki_from_job(published)), None


def _same_issued_cert(stored, presented: dict) -> bool:
    if not isinstance(stored, dict):
        return True
    left = {key: value for key, value in stored.items() if key != "sig"}
    right = {key: value for key, value in presented.items() if key != "sig"}
    return left == right


def _is_cert(payload: dict) -> bool:
    """A cert lists what it authorises. An absent or empty list is not one."""

    value = payload.get("cert")
    return isinstance(value, list) and len(value) > 0


def _default_lifetime(settings: Settings, payload: dict) -> int:
    if _is_cert(payload):
        return settings.cert_default_lifetime
    return settings.non_cert_default_lifetime


def _lifetime(body: dict, settings: Settings, default: int, field: str = "lifetime") -> int:
    if "lifetime" not in body:
        return default
    value = body["lifetime"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise IssueError(400, "lifetime_out_of_range", f"{field} must be a whole number of seconds")
    if value < settings.min_lifetime or value > settings.max_lifetime:
        raise IssueError(
            400,
            "lifetime_out_of_range",
            f"{field} must be from {settings.min_lifetime} to {settings.max_lifetime} seconds",
        )
    return value


def _expiry(start: int, lifetime: int, until: int | None) -> int:
    """End is start plus lifetime, and not after ``payload.until`` when that is set."""

    expiry = start + lifetime
    if until is not None and until < expiry:
        return until
    return expiry


def _payload(body: dict, start: int, lookup: Lookup) -> tuple[dict, int | None]:
    """Copy the client payload.

    ``domain`` and ``until`` are required when ``cert`` is a non-empty
    list. Otherwise both are optional. An empty ``cert`` list is kept.
    A ``domain`` that is present is still checked.
    """

    if "payload" not in body:
        raise IssueError(400, "bad_request", "payload is required")
    supplied = body["payload"]
    if not isinstance(supplied, dict):
        raise IssueError(400, "bad_request", "payload must be an object")
    if "req" in supplied:
        raise IssueError(400, "bad_request", "payload.req belongs on a challenge, not a cert")
    copied = dict(supplied)
    _check_lists(copied)
    _check_color(copied)
    cert = _is_cert(copied)
    if "permit" in copied and not cert:
        raise IssueError(400, "permit_without_certs",
                         "payload.permit is only allowed when payload.cert lists something")
    if "show_on" in copied and not cert:
        raise IssueError(400, "show_on_without_certs",
                         "payload.show_on is only allowed when payload.cert lists something")
    _check_host_patterns(copied)
    if cert and "domain" not in copied:
        raise IssueError(400, "missing_domain", "payload.domain is required")
    _require_permit_for_types(copied)
    if "domain" in copied:
        try:
            check_domain(copied["domain"])
        except DomainError as exc:
            raise IssueError(400, "bad_domain", str(exc)) from exc
        _require_ds(copied["domain"], lookup)
    until = _read_until(copied, start, required=cert)
    return copied, until


def _read_until(payload: dict, start: int, required: bool) -> int | None:
    if "until" not in payload:
        if required:
            raise IssueError(400, "missing_until", "payload.until is required")
        return None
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
        _raise_walk(
            exc,
            code="domain_not_signed",
            message="payload.domain has no DNSSEC-signed DS record",
            unavailable="the DNSSEC lookup for payload.domain did not complete",
        )


def _registration_guard(cert: dict) -> None:
    """Refuse a refresh when the domain was registered after ``cert.start``.

    A missing RDAP answer does not refuse the refresh. ``registration_time``
    logs that case.
    """

    domain = cert["payload"].get("domain")
    if not isinstance(domain, str) or domain == "":
        return
    registered = registration_time(domain)
    if registered is not None and registered > int(cert["start"]):
        raise IssueError(403, "domain_reregistered", "payload.domain was registered after this cert was issued")


def _check_color(payload: dict) -> None:
    """``color``, when present, is ``#RRGGBB``. The value is not rewritten."""

    if "color" not in payload:
        return
    value = payload["color"]
    if not isinstance(value, str) or _COLOR.fullmatch(value) is None:
        raise IssueError(400, "bad_request", "payload.color must be #RRGGBB")


def _require_permit_for_types(payload: dict) -> None:
    """``login`` and ``2fa`` need a present, non-empty ``permit`` list."""

    certs = payload.get("cert")
    if not isinstance(certs, list) or not any(item in _PERMIT_REQUIRED_CERTS for item in certs):
        return
    message = "payload.permit is required and must be non-empty when payload.cert includes login or 2fa"
    if "permit" not in payload:
        raise IssueError(400, "missing_permit", message)
    if not payload["permit"]:
        raise IssueError(400, "bad_request", message)


def _check_host_patterns(payload: dict) -> None:
    """Refuse a ``permit`` or ``show_on`` entry that is not a host pattern.

    The list is not rewritten. A trailing dot is rejected.
    """

    for name in _HOST_FIELDS:
        if name not in payload:
            continue
        for entry in payload[name]:
            try:
                check_host_pattern(entry)
            except HostPatternError as exc:
                raise IssueError(400, "bad_request", f'payload.{name} entry "{entry}" {exc.detail}') from exc


def _check_lists(payload: dict) -> None:
    """Refuse a ``cert``, ``permit``, or ``show_on`` that is not a list of strings.

    The value is not rewritten. A string, including one with commas,
    is not a list.
    """

    for name in _LIST_FIELDS:
        if name not in payload:
            continue
        value = payload[name]
        if isinstance(value, str) or not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise IssueError(400, "not_a_list", f"payload.{name} must be a list of strings")


def _old_cert(cert: object, settings: Settings, lookup, now: int) -> dict:
    """The presented cert, after its signature has been checked."""

    if not isinstance(cert, dict):
        raise IssueError(400, "not_our_cert", "payload.cert must be an object")
    if not isinstance(cert.get("sig"), str) or cert.get("sig") == "":
        raise IssueError(400, "not_our_cert", "payload.cert.sig must be standard base64")
    if cert.get("issuer") != settings.issuer:
        raise IssueError(400, "not_our_cert", "payload.cert.issuer is not this server")
    if not isinstance(cert.get("pubkey"), str) or cert.get("pubkey") == "":
        raise IssueError(400, "not_our_cert", "payload.cert.pubkey must be a string")
    if not isinstance(cert.get("api"), str) or cert.get("api") == "":
        raise IssueError(400, "not_our_cert", "payload.cert.api must be a string")
    if not isinstance(cert.get("payload"), dict):
        raise IssueError(400, "not_our_cert", "payload.cert.payload must be an object")
    start = cert.get("start")
    expiry = cert.get("expiry")
    if isinstance(start, bool) or not isinstance(start, int):
        raise IssueError(400, "not_our_cert", "payload.cert.start must be a whole number of Unix seconds")
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        raise IssueError(400, "not_our_cert", "payload.cert.expiry must be a whole number of Unix seconds")
    pubkey = cert["pubkey"]
    label, dot, rest = pubkey.partition(".")
    if settings.server_id == "":
        if dot:
            raise IssueError(400, "not_our_cert", "payload.cert.pubkey was not issued by this server")
    elif rest != settings.server_id:
        raise IssueError(400, "not_our_cert", "payload.cert.pubkey was not issued by this server")
    if not verify(label, settings.zone, start):
        raise IssueError(400, "not_our_cert", "payload.cert.pubkey was not issued by this server")
    signed = dict(cert)
    signature = signed.pop("sig")
    full = published_key_name(pubkey, settings.issuer, expiry, now)
    try:
        _verify_issuer_key(signed, signature, full, lookup)
    except (TypeError, ValueError) as exc:
        raise IssueError(400, "not_our_cert", "payload.cert.sig does not match the published key") from exc
    if _is_cert(cert["payload"]) and "domain" not in cert["payload"]:
        raise IssueError(400, "not_our_cert", "payload.cert.payload.domain is required")
    if _is_cert(cert["payload"]) and "until" not in cert["payload"]:
        raise IssueError(400, "not_our_cert", "payload.cert.payload.until is required")
    return cert


def _verify_issuer_key(signed: dict, signature: str, full_name: str, lookup) -> None:
    try:
        records = _ask(lookup, full_name, "TXT")
    except (LookupError, ApiError) as exc:
        _raise_walk(
            exc,
            code="cert_key_invalid",
            message="payload.cert.pubkey has no validated TXT",
            unavailable="the DNSSEC lookup for payload.cert.pubkey did not complete",
        )
    saw_key = False
    data = canonicalize(signed)
    for strings in records:
        parsed = _parse_txt_key(strings)
        if parsed is None:
            continue
        saw_key = True
        if _verify_raw(parsed[1], signature, data, parsed[0]):
            return
    if saw_key:
        raise IssueError(400, "not_our_cert", "payload.cert.sig does not match the published key")
    raise IssueError(400, "cert_key_invalid", "payload.cert.pubkey has no validated TXT")


def _user_key_name(pubkey: object, domain: str) -> str:
    """Key FQDN of the user's single-use key. ``pubkey`` is relative to ``domain``."""

    if not isinstance(pubkey, str) or pubkey == "":
        raise IssueError(400, "bad_request", "pubkey must be a key name under issuer")
    try:
        _hostname(pubkey, "pubkey")
    except ConfigError as exc:
        raise IssueError(400, "bad_request", str(exc)) from exc
    label = pubkey.split(".", 1)[0]
    if decode(label) is None:
        raise IssueError(400, "bad_request", "pubkey must name a single-use key")
    return f"{pubkey}.{domain}"


def _verify_user(body: dict, full_name: str, lookup: Lookup) -> None:
    covered = {key: value for key, value in body.items() if key != "sig"}
    try:
        data = canonicalize(covered)
    except (TypeError, ValueError) as exc:
        raise IssueError(400, "bad_request", "the signed fields could not be canonicalised") from exc
    try:
        records = _ask(lookup, full_name, "TXT")
    except (LookupError, ApiError) as exc:
        _raise_walk(
            exc,
            code="user_key_not_signed",
            message="pubkey has no validated TXT under issuer",
            unavailable="the DNSSEC lookup for pubkey did not complete",
        )
    saw_key = False
    for strings in records:
        parsed = _parse_txt_key(strings)
        if parsed is None:
            continue
        saw_key = True
        if _verify_raw(parsed[1], body["sig"], data, parsed[0]):
            return
    if saw_key:
        raise IssueError(400, "bad_signature", "sig did not verify under pubkey")
    raise IssueError(400, "user_key_not_signed", "pubkey has no validated TXT under issuer")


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


def _raise_walk(exc: Exception, *, code: str, message: str, unavailable: str) -> None:
    if isinstance(exc, LookupError) or (isinstance(exc, ApiError) and exc.status == 503):
        raise IssueError(503, "lookup_unavailable", unavailable) from exc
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


def _job(settings: Settings, pubkey: str, rdata, start: int, expiry: int, replaces: str | None = None) -> bytes:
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
    if replaces:
        # Ack of this refresh deletes both names in the same update as the add.
        # Whichever is still published goes; a name that is already gone is a no-op.
        document["replaces"] = replaces
        document["replace_names"] = [
            absolute_text(full_key_name(replaces, settings.issuer)),
            absolute_text(expired_key_name(replaces, settings.issuer)),
        ]
    return encode_job(
        apex=apex,
        serial=start,
        expires_at=expiry + settings.refresh_grace,
        parent_zone=parent_text(settings.zone),
        soa=soa_text(settings.zone, start),
        soa_ttl=SOA_TTL,
        document=document,
    )
