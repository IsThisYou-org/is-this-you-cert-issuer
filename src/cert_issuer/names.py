"""4x8 request ids.

This is the Python form of IsThisYou-org/is-this-you-reference ``name/``.
The printed id is 35 characters: four blocks of eight, hyphens between
the blocks. The low two bits of each character carry the data. The other
bits only pick a lookalike from a fixed pool.

Bit 0 of character i (leftmost character is i = 0) is bit i of the Unix
time. Bit 1 is bit i of ``FNV-1a-32(server id) XOR time``.

The server id is the key's full DNS name with the first label removed.
It is lowercase and has no trailing dot.
"""

from __future__ import annotations

import secrets

# Pools selected by the low two bits: index = (server_bit << 1) | time_bit.
POOLS = (
    "dhlptx048",
    "aeimquy159",
    "bfjnrvz26",
    "cgkosw37",
)

ID_LENGTH = 35
_FNV_OFFSET = 2166136261
_FNV_PRIME = 16777619


def fnv1a32(server_id: str) -> int:
    """FNV-1a 32-bit over the ASCII bytes of ``server_id``."""

    digest = _FNV_OFFSET
    for byte in server_id.encode("ascii"):
        digest ^= byte
        digest = (digest * _FNV_PRIME) & 0xFFFFFFFF
    return digest


def bad_server_id(server_id: str) -> bool:
    """True when the reference code would refuse this server id."""

    if server_id is None:
        return True
    for char in server_id:
        if "A" <= char <= "Z":
            return True
    return server_id.endswith(".")


def generate(server_id: str, unix_time: int) -> str:
    """Build one 4x8 id for ``server_id`` at ``unix_time``."""

    if bad_server_id(server_id):
        raise ValueError("server id must be lowercase and have no trailing dot")
    stamp = unix_time & 0xFFFFFFFF
    mixed = fnv1a32(server_id) ^ stamp
    chars: list[str] = []
    for index in range(32):
        if index > 0 and index % 8 == 0:
            chars.append("-")
        time_bit = (stamp >> index) & 1
        server_bit = (mixed >> index) & 1
        pool = POOLS[(server_bit << 1) | time_bit]
        chars.append(pool[_random_index(len(pool))])
    return "".join(chars)


def decode(name: str) -> tuple[int, int] | None:
    """Return ``(unix_time, server_hash)`` or None when ``name`` is not an id."""

    if name is None or len(name) != ID_LENGTH:
        return None
    if name[8] != "-" or name[17] != "-" or name[26] != "-":
        return None
    stamp = 0
    mixed = 0
    bit = 0
    for index, char in enumerate(name):
        if index in (8, 17, 26):
            continue
        if not (("0" <= char <= "9") or ("a" <= char <= "z")):
            return None
        bits = ord(char) & 3
        stamp |= (bits & 1) << bit
        mixed |= ((bits >> 1) & 1) << bit
        bit += 1
    return stamp, mixed ^ stamp


def verify(name: str, server_id: str, expected_start: int) -> bool:
    """True only when the id matches ``server_id`` and ``expected_start``."""

    if bad_server_id(server_id):
        return False
    decoded = decode(name)
    if decoded is None:
        return False
    stamp, server_hash = decoded
    if stamp != (expected_start & 0xFFFFFFFF):
        return False
    return server_hash == fnv1a32(server_id)


def _random_index(length: int) -> int:
    """Uniform index in ``0 .. length-1``. Leftover byte values are redrawn."""

    limit = 256 - (256 % length)
    while True:
        value = secrets.token_bytes(1)[0]
        if value < limit:
            return value % length
