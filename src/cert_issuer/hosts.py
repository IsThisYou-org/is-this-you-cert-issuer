"""Host patterns on ``permit`` and ``show_on``.

A bare name matches that host only. ``*.example.com`` matches any name
one or more labels below ``example.com``, and not ``example.com``
itself. That is a DNS wildcard (RFC 4592), not a single-label TLS
wildcard. A port on the host being matched is ignored. A trailing dot
is not removed and is not a relative or absolute marker.
"""

from __future__ import annotations

from cert_issuer.domain import DomainError, check_domain


class HostPatternError(ValueError):
    """One ``permit`` or ``show_on`` entry is not a host pattern."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


def check_host_pattern(entry: str) -> None:
    """Raise ``HostPatternError`` when ``entry`` is not a host pattern.

    A pattern is a domain name, or ``*.`` followed by a domain name.
    The value is not rewritten.
    """

    if not isinstance(entry, str) or entry == "":
        raise HostPatternError("must be a domain name or *. followed by a domain name")
    wildcard = entry.startswith("*.")
    name = entry[2:] if wildcard else entry
    if wildcard and (name == "" or name.startswith(".") or "*" in name):
        raise HostPatternError("must be *. followed by a domain name")
    if not wildcard and "*" in entry:
        raise HostPatternError("must be a domain name or *. followed by a domain name")
    try:
        check_domain(name)
    except DomainError as exc:
        detail = str(exc)
        prefix = "payload.domain "
        if detail.startswith(prefix):
            detail = detail[len(prefix):]
        raise HostPatternError(detail) from exc


def host_matches(pattern: str, host: str) -> bool:
    """Whether one stored pattern matches ``host``.

    ``host`` may end with ``:`` and a port. That port is ignored.
    Comparison is case-insensitive. A trailing dot on either side is
    left in place, so ``example.com.`` does not match ``example.com``.
    """

    name = _without_port(host).lower()
    rule = pattern.lower()
    if rule.startswith("*."):
        parent = rule[2:]
        suffix = "." + parent
        if parent == "" or not name.endswith(suffix):
            return False
        head = name[:-len(suffix)]
        return head != "" and not head.startswith(".") and not head.endswith(".") and ".." not in head
    return name == rule


def pattern_allows(patterns: list[str] | None, host: str) -> bool:
    """Whether ``host`` matches any pattern. An empty or absent list matches nothing."""

    if not patterns:
        return False
    return any(host_matches(pattern, host) for pattern in patterns)


def show_on_allows(entries: list[str] | None, host: str) -> bool:
    """Whether ``host`` may show the cert.

    A missing ``show_on`` allows any site. A present list allows the
    host when one entry matches.
    """

    if entries is None:
        return True
    return pattern_allows(entries, host)


def _without_port(host: str) -> str:
    """The host with a trailing numeric port removed."""

    if host.startswith("["):
        end = host.find("]")
        if end != -1 and host[end + 1:end + 2] == ":":
            return host[:end + 1]
        return host
    if ":" not in host:
        return host
    name, port = host.rsplit(":", 1)
    if port.isdigit() and name != "":
        return name
    return host
