"""Build one cert, sign it, and encode the DNS spool job.

The private key exists only inside ``issue_cert``. It is not written
anywhere and is not returned.
"""

from __future__ import annotations

import base64
import time

import dns.rdatatype
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from cert_issuer.config import SOA_TTL, ConfigError, Settings, _hostname
from cert_issuer.jcs import canonicalize
from cert_issuer.names import generate
from cert_issuer.record import ALGORITHMS, ISSUER_ALG, KEY_TTL, public_key_txt
from cert_issuer.spool import encode_job
from cert_issuer.zone import absolute_text, parent_text, soa_text

# Client claims belong in payload. These are the only other request fields.
_TOP_LEVEL = frozenset({"payload", "alg", "lifetime", "api"})
# When present, these payload fields are lists of strings. Not rewritten.
_LIST_FIELDS = ("cert:", "permit:")
_HTTPS = "https://"
# A cert that names a contract end must be asked for at least this long
# before that end can cap it. Not configurable.
CONTRACT_MIN_LIFETIME = 7 * 86400


class IssueError(Exception):
    """A request the issuer will not sign."""

    def __init__(self, status: int, error: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.error = error
        self.message = message


def issue_cert(body: object, settings: Settings, now: int | None = None) -> tuple[dict, bytes]:
    """Return the signed cert and the spool-file bytes for its public key."""

    if not isinstance(body, dict):
        raise IssueError(400, "bad_request", "JSON body must be an object")
    unknown = sorted(key for key in body if key not in _TOP_LEVEL)
    if unknown:
        raise IssueError(400, "bad_request", "unknown field: " + ", ".join(unknown))
    _check_alg(body)
    start = int(time.time()) if now is None else int(now)
    if start < 0 or start > 0xFFFFFFFF:
        raise IssueError(500, "clock", "server clock is outside the id range")
    payload = _payload(body)
    lifetime = _lifetime(body, settings)
    expiry = _expiry(start, lifetime, payload)

    private_key = ec.generate_private_key(ISSUER_ALG.curve)
    try:
        key_label = generate(settings.server_id, start)
        full_name = f"{key_label}.{settings.server_id}"
        pubkey = full_name[:-(len(settings.issuer) + 1)]
        signed = {
            "pubkey": pubkey,
            "issuer": settings.issuer,
            "api": _cert_api(body, settings),
            "start": start,
            "expiry": expiry,
        }
        if payload is not None:
            signed["payload"] = payload
        signature = _sign(private_key, canonicalize(signed))
        rdata = public_key_txt(private_key.public_key())
    finally:
        # Drop the only reference this function holds. Nothing persisted it.
        del private_key

    signed["sig"] = signature
    job = _job(settings, full_name, rdata, start, expiry)
    return signed, job


def full_key_name(pubkey: str, issuer: str) -> str:
    """DNS name of the key. ``pubkey`` is always relative to ``issuer``."""

    return f"{pubkey}.{issuer}"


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


def _expiry(start: int, lifetime: int, payload: dict | None) -> int:
    """Cert end is start plus lifetime, and not after a contract end.

    ``payload.until`` is left as the client sent it. It only limits expiry.
    """

    expiry = start + lifetime
    if payload is None or "until" not in payload:
        return expiry
    until = payload["until"]
    if isinstance(until, bool) or not isinstance(until, int):
        raise IssueError(400, "bad_request", "payload.until must be a whole number of Unix seconds")
    if until <= start:
        raise IssueError(400, "contract_expired", "payload.until must be after start")
    if lifetime < CONTRACT_MIN_LIFETIME:
        raise IssueError(
            400,
            "lifetime_too_short_for_contract",
            f"lifetime must be at least {CONTRACT_MIN_LIFETIME} seconds when payload.until is set",
        )
    if until < expiry:
        return until
    return expiry


def _payload(body: dict) -> dict | None:
    """Return a copy of the client payload, or None when it was omitted."""

    if "payload" not in body:
        return None
    supplied = body["payload"]
    if not isinstance(supplied, dict):
        raise IssueError(400, "bad_request", "payload must be an object")
    copied = dict(supplied)
    _check_lists(copied)
    return copied


def _check_lists(payload: dict) -> None:
    """Refuse a ``cert:`` or ``permit:`` that is not a list of strings.

    The value is not rewritten. A string, including one with commas,
    is not a list.
    """

    for name in _LIST_FIELDS:
        if name not in payload:
            continue
        value = payload[name]
        if isinstance(value, str) or not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise IssueError(400, "not_a_list", f"{name} must be a list of strings")


def _sign(private_key, data: bytes) -> str:
    """Standard base64 of raw ``r || s``. Not DER, not base64url."""

    der_sig = private_key.sign(data, ec.ECDSA(ISSUER_ALG.hash()))
    part_r, part_s = decode_dss_signature(der_sig)
    width = ISSUER_ALG.size
    raw = part_r.to_bytes(width, "big") + part_s.to_bytes(width, "big")
    return base64.b64encode(raw).decode("ascii")


def _job(settings: Settings, pubkey: str, rdata, start: int, expiry: int) -> bytes:
    wire = base64.b64encode(rdata.to_wire()).decode("ascii")
    apex = absolute_text(settings.server_id)
    document = {
        "apex":
        apex,
        "rrsets": [{
            "name": absolute_text(pubkey),
            "type": dns.rdatatype.to_text(dns.rdatatype.TXT),
            "ttl": KEY_TTL,
            "wire": [wire],
        }],
    }
    return encode_job(
        apex=apex,
        serial=start,
        expires_at=expiry,
        parent_zone=parent_text(settings.server_id),
        soa=soa_text(settings.server_id, start),
        soa_ttl=SOA_TTL,
        document=document,
    )
