"""Algorithms and the TXT record that publishes one single-use public key.

``ALGORITHMS`` is the only table. The issuer always signs with
``ISSUER_ALG`` (ES384). A request ``alg`` may name any entry in the
table: ES384, or ES256 for a key that a phone hardware store can hold.

The TXT record is one rdata with two character-strings::

    "ES384" "<base64 SubjectPublicKeyInfo DER>"

The first string is ``ISSUER_ALG.name``. The second is standard base64
(RFC 4648 section 4, with ``=`` padding) of the SubjectPublicKeyInfo
DER. It is not the raw point, and it is not base64url.

``sig`` is standard base64 of raw ``r || s``. Each integer is
``ISSUER_ALG.size`` bytes, big-endian. That is the JWS encoding for
ES384 (RFC 7518). It is not DER.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

import dns.rdataclass
import dns.rdata
import dns.rdatatype
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


@dataclass(frozen=True)
class Algorithm:
    """One JOSE ECDSA algorithm. ``size`` is the octet length of r and of s."""

    name: str
    curve: ec.EllipticCurve
    digest: type
    size: int

    def hash(self):
        return self.digest()


# Add or drop a row here. Nothing else lists the algorithms.
ALGORITHMS = {
    "ES256": Algorithm("ES256", ec.SECP256R1(), hashes.SHA256, 32),
    "ES384": Algorithm("ES384", ec.SECP384R1(), hashes.SHA384, 48),
}

# The cert signature and the published key. Not a request option.
ISSUER_ALG = ALGORITHMS["ES384"]

# TXT TTL from the cert's final lifetime (expiry minus start). Not configurable.
# A verifier still checks expiry. The TTL only affects how fast an early delete is seen.
KEY_TTL_SHORT = 60
KEY_TTL_LONG = 3600
KEY_TTL_LONG_LIFETIME = 86400


def key_ttl(lifetime: int) -> int:
    """TXT TTL for a cert that lives ``lifetime`` seconds."""

    if lifetime >= KEY_TTL_LONG_LIFETIME:
        return KEY_TTL_LONG
    return KEY_TTL_SHORT


def public_key_txt(public_key):
    """TXT rdata for ``public_key``: issuer algorithm name, then base64 SPKI."""

    der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    encoded = base64.b64encode(der).decode("ascii")
    if len(ISSUER_ALG.name) > 255 or len(encoded) > 255:
        raise ValueError("TXT character-string would exceed 255 bytes")
    presentation = f'"{ISSUER_ALG.name}" "{encoded}"'
    return dns.rdata.from_text(
        dns.rdataclass.IN,
        dns.rdatatype.TXT,
        presentation,
    )
