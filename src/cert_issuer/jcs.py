"""JSON Canonicalization Scheme, RFC 8785.

The signed bytes are ``canonicalize(object)`` with ``sig`` left out.
Object keys sort by UTF-16 code units. Numbers follow ES6
``Number.prototype.toString``. Strings stay UTF-8: controls are escaped,
and ``/`` is not escaped.
"""

from __future__ import annotations

# I-JSON integers (RFC 7493), the range RFC 8785 requires.
_SAFE_INTEGER = 2**53 - 1

_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def canonicalize(value: object) -> bytes:
    """Return the RFC 8785 encoding of ``value`` as UTF-8 bytes."""

    return _encode(value, set()).encode("utf-8")


def _encode(value: object, seen: set[int]) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, int):
        return _number(value)
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, list):
        marker = id(value)
        if marker in seen:
            raise ValueError("circular JSON")
        seen.add(marker)
        try:
            return "[" + ",".join(_encode(item, seen) for item in value) + "]"
        finally:
            seen.discard(marker)
    if isinstance(value, dict):
        marker = id(value)
        if marker in seen:
            raise ValueError("circular JSON")
        seen.add(marker)
        try:
            return _object(value, seen)
        finally:
            seen.discard(marker)
    raise TypeError(f"cannot canonicalise {type(value).__name__}")


def _object(value: dict, seen: set[int]) -> str:
    try:
        items = sorted(value.items(), key=lambda item: item[0].encode("utf-16-be"))
    except AttributeError as exc:
        raise TypeError("JSON object keys must be strings") from exc
    parts = []
    for key, item in items:
        if not isinstance(key, str):
            raise TypeError("JSON object keys must be strings")
        parts.append(_string(key) + ":" + _encode(item, seen))
    return "{" + ",".join(parts) + "}"


def _string(value: str) -> str:
    out = ['"']
    for char in value:
        if char in _ESCAPES:
            out.append(_ESCAPES[char])
            continue
        code = ord(char)
        if code < 0x20:
            out.append(f"\\u{code:04x}")
            continue
        out.append(char)
    out.append('"')
    return "".join(out)


def _number(value: int | float) -> str:
    if isinstance(value, int) and abs(value) > _SAFE_INTEGER:
        raise ValueError("integer is outside the range JSON canonicalisation allows")
    number = float(value)
    if number != number or number == float("inf") or number == float("-inf"):
        raise ValueError("invalid JSON number")
    return _es6(number)


def _es6(number: float) -> str:
    """ES6 number-to-string, including the signed-zero case."""

    if number == 0:
        return "0"
    text = str(number)
    if "n" in text:
        raise ValueError("invalid JSON number")
    sign = ""
    if text[0] == "-":
        sign = "-"
        text = text[1:]
    exponent = ""
    exponent_value = 0
    split = text.find("e")
    if split > 0:
        exponent = text[split:]
        # Python writes ``e-07``. ES6 writes ``e-7``.
        if len(exponent) >= 3 and exponent[2] == "0":
            exponent = exponent[:2] + exponent[3:]
        text = text[:split]
        exponent_value = int(exponent[1:])
    first = text
    dot = ""
    last = ""
    split = text.find(".")
    if split > 0:
        dot = "."
        first = text[:split]
        last = text[split + 1:]
    if last == "0":
        dot = ""
        last = ""
    if 0 < exponent_value < 21:
        first += last
        last = ""
        dot = ""
        exponent = ""
        extra = exponent_value - len(first)
        while extra >= 0:
            extra -= 1
            first += "0"
    elif -7 < exponent_value < 0:
        last = first + last
        first = "0"
        dot = "."
        exponent = ""
        shift = exponent_value
        while shift < -1:
            shift += 1
            last = "0" + last
    return sign + first + dot + last + exponent
