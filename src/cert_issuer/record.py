"""The TXT record that publishes one single-use public key.

Change ``KEY_ALGORITHM`` to rename the algorithm. It is the first
character-string of the TXT record, and the only ``alg`` value
``is-this-you`` may carry. The signature bytes do not change with the label:
they stay raw ``r || s`` for P-256, standard base64.

The record is one TXT rdata with two character-strings::

    "ES256" "<base64 SubjectPublicKeyInfo DER>"

The second string is standard base64 (RFC 4648 section 4, with ``=``
padding) of the SubjectPublicKeyInfo DER encoding. It is not the raw
uncompressed point, and it is not base64url.
"""

from __future__ import annotations

import base64

import dns.rdataclass
import dns.rdata
import dns.rdatatype
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# JOSE algorithm name, RFC 7518. One place on purpose.
KEY_ALGORITHM = "ES256"

# Short, so a removed key stops being cached quickly. Not configurable.
KEY_TTL = 60


def public_key_txt(public_key):
    """TXT rdata for ``public_key``: algorithm name, then base64 SPKI."""

    der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    encoded = base64.b64encode(der).decode("ascii")
    if len(KEY_ALGORITHM) > 255 or len(encoded) > 255:
        raise ValueError("TXT character-string would exceed 255 bytes")
    presentation = f'"{KEY_ALGORITHM}" "{encoded}"'
    return dns.rdata.from_text(
        dns.rdataclass.IN,
        dns.rdatatype.TXT,
        presentation,
    )
