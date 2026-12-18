"""Names and SOA text shared by the signer and Knot's zone file."""

from __future__ import annotations

import dns.name

from cert_issuer.config import (
    SOA_EXPIRE,
    SOA_MINIMUM,
    SOA_REFRESH,
    SOA_RETRY,
    SOA_TTL,
    ConfigError,
)


def absolute(hostname: str) -> dns.name.Name:
    return dns.name.from_text(hostname, origin=dns.name.root)


def absolute_text(hostname: str) -> str:
    return absolute(hostname).to_text()


def parent_text(hostname: str) -> str:
    return absolute(hostname).parent().to_text()


def soa_text(server_id: str, serial: int, primary: str | None = None) -> str:
    """Presentation form of the zone SOA, without a class or type.

    ``primary`` is the SOA MNAME. The initial zone passes the first
    configured nameserver. Spool jobs omit it and keep ``ns1.<zone>``.
    The contact stays ``hostmaster.<zone>``.
    """

    mname = absolute_text(primary) if primary else f"ns1.{server_id}."
    return (f"{mname} hostmaster.{server_id}. {int(serial)} "
            f"{SOA_REFRESH} {SOA_RETRY} {SOA_EXPIRE} {SOA_MINIMUM}")


def zone_file(server_id: str, nameservers: tuple[str, ...] | list[str]) -> str:
    """Initial unsigned zone. Knot bumps the serial on each update.

    One NS record at the apex for each nameserver. The first name is
    the SOA primary. The names are outside the zone, so there is no glue.
    """

    if not nameservers:
        raise ConfigError("nameservers is required to create the zone")
    apex = absolute_text(server_id)
    lines = [f"{apex} {SOA_TTL} IN SOA {soa_text(server_id, 1, nameservers[0])}"]
    for name in nameservers:
        lines.append(f"{apex} {SOA_TTL} IN NS {absolute_text(name)}")
    return "\n".join(lines) + "\n"
