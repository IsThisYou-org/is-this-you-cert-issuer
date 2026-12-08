"""RDAP registration date for a refresh.

The bootstrap file is IANA's domain list. Its URL is fixed. A missing
server, a missing registration event, or a failed lookup does not stop
the refresh. The caller logs that and continues.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
TIMEOUT = 5
_MAX_BYTES = 1_000_000

log = logging.getLogger("cert_issuer.rdap")

# TLD (or longer suffix) to one RDAP base URL. Filled after a good fetch.
_servers: dict[str, str] | None = None


class RdapError(Exception):
    """The registration date could not be read."""


def registration_time(domain: str, fetch=None) -> int | None:
    """Unix time of the RDAP ``registration`` event.

    ``None`` means the date is not available. The refresh is still allowed.
    ``fetch(url)`` returns the response body and is used by tests.
    """

    getter = fetch or _fetch
    try:
        base = _base_url(domain, getter, remember=fetch is None)
        if base is None:
            raise RdapError("no rdap server for this tld")
        body = _json(_call(getter, _domain_url(base, domain)), "rdap domain")
        return _registration(body)
    except RdapError as exc:
        log.warning("rdap refresh allowed domain=%s reason=%s", domain, exc)
        return None


def _base_url(domain: str, fetch, remember: bool) -> str | None:
    global _servers
    if remember and _servers is not None:
        servers = _servers
    else:
        servers = _parse_bootstrap(_json(_call(fetch, BOOTSTRAP_URL), "rdap bootstrap"))
        if remember:
            _servers = servers
    for suffix in _suffixes(domain):
        if suffix in servers:
            return servers[suffix]
    return None


def _parse_bootstrap(payload: object) -> dict[str, str]:
    if not isinstance(payload, dict):
        raise RdapError("rdap bootstrap is not an object")
    services = payload.get("services")
    if not isinstance(services, list):
        raise RdapError("rdap bootstrap has no services")
    found: dict[str, str] = {}
    for service in services:
        if not isinstance(service, list) or len(service) != 2:
            continue
        names, urls = service
        if not isinstance(names, list) or not isinstance(urls, list) or not urls:
            continue
        base = next((item for item in urls if isinstance(item, str) and item.startswith("https://")), None)
        if base is None:
            base = urls[0] if isinstance(urls[0], str) else None
        if not isinstance(base, str) or base == "":
            continue
        for name in names:
            if not isinstance(name, str) or name == "":
                continue
            key = _ascii_suffix(name)
            if key not in found:
                found[key] = base
    return found


def _registration(payload: object) -> int:
    if not isinstance(payload, dict):
        raise RdapError("rdap domain is not an object")
    events = payload.get("events")
    if not isinstance(events, list):
        raise RdapError("rdap response has no registration event")
    for event in events:
        if not isinstance(event, dict):
            continue
        if str(event.get("eventAction", "")).lower() != "registration":
            continue
        return _event_time(event.get("eventDate"))
    raise RdapError("rdap response has no registration event")


def _event_time(value: object) -> int:
    if not isinstance(value, str) or value == "":
        raise RdapError("rdap registration event has no date")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        when = datetime.fromisoformat(text)
    except ValueError as exc:
        raise RdapError("rdap registration date is not a time") from exc
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return int(when.timestamp())


def _suffixes(domain: str) -> list[str]:
    labels = _ascii_suffix(domain).split(".")
    return [".".join(labels[index:]) for index in range(len(labels)) if labels[index] != ""]


def _ascii_suffix(name: str) -> str:
    text = name.strip().lower().rstrip(".")
    try:
        return text.encode("idna").decode("ascii")
    except UnicodeError:
        return text


def _domain_url(base: str, domain: str) -> str:
    root = base if base.endswith("/") else base + "/"
    return urllib.parse.urljoin(root, "domain/" + urllib.parse.quote(_ascii_suffix(domain), safe=""))


def _json(raw: bytes, what: str) -> object:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise RdapError(f"{what} is not json") from exc


def _call(fetch, url: str) -> bytes:
    try:
        body = fetch(url)
    except RdapError:
        raise
    except Exception as exc:
        raise RdapError(f"rdap lookup failed: {exc}") from exc
    if not isinstance(body, bytes):
        raise RdapError("rdap response is not bytes")
    return body


def _fetch(url: str) -> bytes:
    request = urllib.request.Request(
        url,
        headers={
            "accept": "application/rdap+json, application/json",
            "user-agent": "is-this-you-cert-issuer",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            body = response.read(_MAX_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RdapError(f"rdap lookup failed: {exc}") from exc
    if len(body) > _MAX_BYTES:
        raise RdapError("rdap response is too large")
    return body
