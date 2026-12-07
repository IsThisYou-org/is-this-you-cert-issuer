"""Checks on ``payload.domain``.

The name must be ASCII punycode. It is decoded to Unicode with IDNA2008
and, when that rejects the name, with Python's builtin IDNA codec, which
accepts emoji labels. The decoded name is encoded back the same way and
must match the submitted name, ignoring case. A trailing dot is rejected
and is not treated as a relative or absolute marker.
"""

from __future__ import annotations

import idna


class DomainError(Exception):
    """``payload.domain`` is not a domain name this issuer will sign."""


def check_domain(value: object) -> None:
    """Raise ``DomainError`` when ``value`` is not an acceptable domain."""

    if not isinstance(value, str) or value == "":
        raise DomainError("payload.domain must be an ASCII domain name")
    if not value.isascii():
        raise DomainError("payload.domain must be ASCII punycode, not raw UTF-8")
    if value.endswith("."):
        raise DomainError("payload.domain must not end with a dot")
    if len(value) > 253:
        raise DomainError("payload.domain is longer than 253 characters")
    labels = value.split(".")
    for label in labels:
        if label == "" or len(label) > 63:
            raise DomainError("payload.domain has an empty or over-long label")
        if label.startswith("-") or label.endswith("-"):
            raise DomainError("payload.domain has a label that starts or ends with a hyphen")
        for char in label:
            if not (char.isascii() and (char.isalpha() or char.isdigit() or char == "-")):
                raise DomainError("payload.domain must be letters, digits, and hyphens")
    decoded = _decode(value)
    try:
        decoded.encode("utf-8")
    except UnicodeError as exc:
        raise DomainError("payload.domain does not decode to UTF-8") from exc
    canonical = _encode(decoded)
    if canonical.lower() != value.lower():
        raise DomainError("payload.domain is not in canonical form")


def _decode(name: str) -> str:
    """IDNA2008 first, then the builtin codec. Emoji takes the second path."""

    try:
        return idna.decode(name)
    except idna.IDNAError:
        pass
    try:
        return name.encode("utf-8").decode("idna")
    except UnicodeError as exc:
        if _failed_round_trip(exc):
            raise DomainError("payload.domain is not in canonical form") from exc
        raise DomainError("payload.domain does not decode to UTF-8") from exc


def _encode(text: str) -> str:
    """The reverse of ``_decode``. Used only for the canonical-form check."""

    try:
        return idna.encode(text).decode("utf-8")
    except idna.IDNAError:
        pass
    try:
        return text.encode("idna").decode("utf-8")
    except UnicodeError as exc:
        raise DomainError("payload.domain is not in canonical form") from exc


def _failed_round_trip(exc: UnicodeError) -> bool:
    """True when the builtin codec refused the name because it does not round-trip."""

    if not exc.args:
        return False
    reason = exc.args[0]
    return isinstance(reason, str) and "round-trip" in reason
