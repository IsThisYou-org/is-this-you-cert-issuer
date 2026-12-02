"""Build one cert, sign it, and encode the DNS spool job.

The private key exists only inside ``issue_cert``. It is not written
anywhere and is not returned.
"""

from __future__ import annotations

import base64
import time

import dns.rdatatype
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from cert_issuer.config import MIN_LIFETIME, SOA_TTL, Settings
from cert_issuer.jcs import canonicalize
from cert_issuer.names import generate
from cert_issuer.record import KEY_ALGORITHM, KEY_TTL, public_key_txt
from cert_issuer.spool import encode_job
from cert_issuer.zone import absolute_text, parent_text, soa_text

# Issuer options live here so they cannot collide with the client's claims.
# The whole object is removed before signing.
_OPTIONS = "is-this-you"
_OPTION_FIELDS = frozenset({"alg", "lifetime"})
# The issuer sets these. A client must not send them.
_RESERVED = frozenset({"pubkey", "issuer", "api", "start", "expiry", "reqid", "sig"})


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
    options = _options(body)
    _check_alg(options)
    lifetime = _lifetime(options, settings)
    # Everything except the options object is the client's payload, unchanged.
    claims = {key: value for key, value in body.items() if key != _OPTIONS}
    for key in claims:
        if key in _RESERVED:
            raise IssueError(400, "bad_request", f"{key} is set by the issuer")
    if not claims:
        raise IssueError(400, "bad_request", "request has no claims to sign")

    start = int(time.time()) if now is None else int(now)
    if start < 0 or start > 0xFFFFFFFF:
        raise IssueError(500, "clock", "server clock is outside the id range")
    expiry = start + lifetime
    private_key = ec.generate_private_key(ec.SECP256R1())
    try:
        key_label = generate(settings.server_id, start)
        reqid = generate(settings.server_id, start)
        pubkey = f"{key_label}.{settings.server_id}"
        signed = {
            "pubkey": pubkey,
            "issuer": settings.issuer,
            "api": settings.api,
            "start": start,
            "expiry": expiry,
            "reqid": reqid,
        }
        signed.update(claims)
        signature = _sign(private_key, canonicalize(signed))
        rdata = public_key_txt(private_key.public_key())
    finally:
        # Drop the only reference this function holds. Nothing persisted it.
        del private_key

    signed["sig"] = signature
    job = _job(settings, pubkey, rdata, start, expiry)
    return signed, job


def _options(body: dict) -> dict:
    if _OPTIONS not in body:
        return {}
    options = body[_OPTIONS]
    if not isinstance(options, dict):
        raise IssueError(400, "bad_request", "is-this-you must be an object")
    unknown = sorted(key for key in options if key not in _OPTION_FIELDS)
    if unknown:
        names = ", ".join(unknown)
        raise IssueError(400, "bad_request", f"unknown issuer option: {names}")
    return options


def _check_alg(options: dict) -> None:
    if "alg" not in options:
        return
    if options["alg"] != KEY_ALGORITHM:
        raise IssueError(400, "unsupported_alg", f"alg must be {KEY_ALGORITHM}")


def _lifetime(options: dict, settings: Settings) -> int:
    if "lifetime" not in options:
        return settings.default_lifetime
    value = options["lifetime"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise IssueError(400, "bad_request", "lifetime must be a whole number of seconds")
    if value < MIN_LIFETIME or value > settings.max_lifetime:
        raise IssueError(
            400,
            "bad_request",
            f"lifetime must be from {MIN_LIFETIME} to {settings.max_lifetime} seconds",
        )
    return value


def _sign(private_key, data: bytes) -> str:
    """Standard base64 of raw ``r || s`` (32 bytes each). Not DER, not base64url."""

    der_sig = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
    part_r, part_s = decode_dss_signature(der_sig)
    raw = part_r.to_bytes(32, "big") + part_s.to_bytes(32, "big")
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
