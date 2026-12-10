"""Algorithms and the TXT record that publishes one single-use public key.

``ALGORITHMS`` is the only table. A signature is ES256 (P-256, SHA-256,
DNSSEC algorithm 13) or ES384 (P-384, SHA-384, DNSSEC algorithm 14).
Any other algorithm is rejected. ``ISSUER_ALG`` is the built-in default
for keys this server creates. Config ``alg`` overrides it.

The TXT record is one rdata with two character-strings::

    "ES256" "<base64 SubjectPublicKeyInfo DER>"

The first string is the key's algorithm name. The second is standard
base64 (RFC 4648 section 4, with ``=`` padding) of the
SubjectPublicKeyInfo DER. It is not the raw point, and it is not
base64url.

``sig`` is standard base64 of raw ``r || s``. Each integer is
``Algorithm.size`` bytes, big-endian: 32 for ES256 and 48 for ES384.
That is the JWS encoding (RFC 7518). It is not DER.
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

# Built-in signing algorithm. Config ``alg`` overrides it. Not a sign-request field.
DEFAULT_ALG = "ES256"
ISSUER_ALG = ALGORITHMS[DEFAULT_ALG]

# TXT TTL from the cert's final lifetime (expiry minus start). Not configurable.
# The long value matches SOA_TTL so positive and negative caching are both 5 minutes.
KEY_TTL_SHORT = 60
KEY_TTL_LONG = 300
KEY_TTL_LONG_LIFETIME = 86400


def key_ttl(lifetime: int) -> int:
    """TXT TTL for a cert that lives ``lifetime`` seconds."""

    if lifetime >= KEY_TTL_LONG_LIFETIME:
        return KEY_TTL_LONG
    return KEY_TTL_SHORT


def algorithm_of(key) -> Algorithm | None:
    """The ``ALGORITHMS`` row for this key's curve, or None."""

    curve = getattr(key, "curve", None)
    if curve is None:
        return None
    return next((item for item in ALGORITHMS.values() if item.curve.name == curve.name), None)


def public_key_txt(public_key, alg: Algorithm | None = None):
    """TXT rdata for ``public_key``: algorithm name, then base64 SPKI.

    ``alg`` defaults to the row for the key's curve. A curve that is
    not ES256 or ES384, or an ``alg`` for a different curve, is refused.
    """

    chosen = alg if alg is not None else algorithm_of(public_key)
    if chosen is None or algorithm_of(public_key) != chosen:
        raise ValueError("public key algorithm is not ES256 or ES384")
    der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    encoded = base64.b64encode(der).decode("ascii")
    if len(chosen.name) > 255 or len(encoded) > 255:
        raise ValueError("TXT character-string would exceed 255 bytes")
    presentation = f'"{chosen.name}" "{encoded}"'
    return dns.rdata.from_text(
        dns.rdataclass.IN,
        dns.rdatatype.TXT,
        presentation,
    )
