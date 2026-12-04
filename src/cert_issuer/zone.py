"""Names and SOA text shared by the signer and Knot's zone file."""

from __future__ import annotations

import dns.name

from cert_issuer.config import (
    SOA_EXPIRE,
    SOA_MINIMUM,
    SOA_REFRESH,
    SOA_RETRY,
    SOA_TTL,
)


def absolute(hostname: str) -> dns.name.Name:
    return dns.name.from_text(hostname, origin=dns.name.root)


def absolute_text(hostname: str) -> str:
    return absolute(hostname).to_text()


def parent_text(hostname: str) -> str:
    return absolute(hostname).parent().to_text()


def soa_text(server_id: str, serial: int) -> str:
    """Presentation form of the zone SOA, without a class or type."""

    return (f"ns1.{server_id}. hostmaster.{server_id}. {int(serial)} "
            f"{SOA_REFRESH} {SOA_RETRY} {SOA_EXPIRE} {SOA_MINIMUM}")


def zone_file(server_id: str) -> str:
    """Initial unsigned zone. Knot bumps the serial on each update."""

    apex = absolute_text(server_id)
    ns_name = f"ns1.{server_id}."
    soa = soa_text(server_id, 1)
    return (f"{apex} {SOA_TTL} IN SOA {soa}\n"
            f"{apex} {SOA_TTL} IN NS {ns_name}\n"
            f"{ns_name} {SOA_TTL} IN A 127.0.0.1\n")
