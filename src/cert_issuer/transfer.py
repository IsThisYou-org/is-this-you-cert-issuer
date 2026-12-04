"""NOTIFY targets and extra transfer clients.

NOTIFY entries may name a port. ALLOW_TRANSFER entries are addresses
or prefixes, with no port. Knot is given ``addr@port`` for each notify
remote. Transfers use the IP only, with no TSIG.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass


@dataclass(frozen=True)
class NotifyTarget:
    """One secondary. ``ip`` is a compressed address with no port."""

    ip: str
    port: int

    def knot_address(self) -> str:
        """Knot remote address, ``addr@port``."""

        return f"{self.ip}@{self.port}"


def parse_notify(raw: str) -> tuple[NotifyTarget, ...]:
    """NOTIFY list. A bare IP uses port 53."""

    return tuple(_notify_token(token) for token in _tokens(raw))


def parse_allow_transfer(raw: str) -> tuple[str, ...]:
    """ALLOW_TRANSFER list. IPs and CIDR prefixes. No ports."""

    return tuple(_allow_token(token) for token in _tokens(raw))


def _tokens(raw: str) -> list[str]:
    parts: list[str] = []
    for chunk in raw.split(","):
        parts.extend(chunk.split())
    return parts


def _notify_token(token: str) -> NotifyTarget:
    from cert_issuer.config import ConfigError

    if token.endswith("."):
        raise ConfigError(f"NOTIFY address must not end with a dot: {token}")
    if "/" in token:
        raise ConfigError(f"NOTIFY address must be a single IP: {token}")
    if token.startswith("["):
        return _bracket_v6(token)
    if token.count(":") == 1:
        host, port_text = token.split(":", 1)
        ipv4 = _ipv4(host)
        if ipv4 is not None:
            return NotifyTarget(ipv4, _port(port_text, token))
    if ":" in token and "." in token:
        host, port_text = token.rsplit(".", 1)
        ipv6 = _ipv6(host)
        if ipv6 is not None and port_text.isdigit():
            return NotifyTarget(ipv6, _port(port_text, token))
    ip = _ip(token)
    if ip is None:
        raise ConfigError(f"NOTIFY address is invalid: {token}")
    return NotifyTarget(ip, 53)


def _bracket_v6(token: str) -> NotifyTarget:
    from cert_issuer.config import ConfigError

    end = token.find("]")
    if end < 2 or not token.startswith("[") or not token[end:].startswith("]:"):
        raise ConfigError(f"NOTIFY address is invalid: {token}")
    host = token[1:end]
    ipv6 = _ipv6(host)
    if ipv6 is None:
        raise ConfigError(f"NOTIFY address is invalid: {token}")
    return NotifyTarget(ipv6, _port(token[end + 2:], token))


def _allow_token(token: str) -> str:
    from cert_issuer.config import ConfigError

    if token.endswith("."):
        raise ConfigError(f"ALLOW_TRANSFER address must not end with a dot: {token}")
    if _has_port(token):
        raise ConfigError(f"ALLOW_TRANSFER must not include a port: {token}")
    if "/" in token:
        try:
            network = ipaddress.ip_network(token, strict=True)
        except ValueError as exc:
            raise ConfigError(f"ALLOW_TRANSFER prefix is invalid: {token}") from exc
        return str(network)
    ip = _ip(token)
    if ip is None:
        raise ConfigError(f"ALLOW_TRANSFER address is invalid: {token}")
    return ip


def _has_port(token: str) -> bool:
    if token.startswith("["):
        return True
    if token.count(":") == 1 and _ipv4(token.split(":", 1)[0]) is not None:
        return True
    if ":" in token and "." in token:
        host, port_text = token.rsplit(".", 1)
        if _ipv6(host) is not None and port_text.isdigit():
            return True
    return False


def _port(text: str, token: str) -> int:
    from cert_issuer.config import ConfigError

    if not text.isdigit():
        raise ConfigError(f"NOTIFY port is invalid: {token}")
    number = int(text)
    if number < 1 or number > 65535:
        raise ConfigError(f"NOTIFY port is invalid: {token}")
    return number


def _ip(token: str) -> str | None:
    try:
        return str(ipaddress.ip_address(token))
    except ValueError:
        return None


def _ipv4(token: str) -> str | None:
    try:
        address = ipaddress.ip_address(token)
    except ValueError:
        return None
    if address.version != 4:
        return None
    return str(address)


def _ipv6(token: str) -> str | None:
    try:
        address = ipaddress.ip_address(token)
    except ValueError:
        return None
    if address.version != 6:
        return None
    return str(address)
