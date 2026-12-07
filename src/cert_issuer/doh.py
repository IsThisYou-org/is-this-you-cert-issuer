"""JSON DoH lookups against the Is this you resolver API.

The public service answers at the base URL itself
(``https://api.isthisyou.org/?name=``). ``/resolv`` is not what that
host serves. ``do=1`` asks for DNSSEC material. No ``servers`` parameter
is sent, so ICANN and Handshake names both use the API's own resolver.
"""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.parse
import urllib.request

import dns.rdataclass
import dns.rdata
import dns.rdatatype

# One lookup. Two of them (a refresh) still fit inside the gunicorn timeout.
DOH_TIMEOUT = 10

_DS = 43
_TXT = 16


class DohUnavailable(Exception):
    """The lookup did not produce a DNS reply. Not a decision about the name."""


class Insecure(Exception):
    """A DNS reply that is not a secure answer for the name."""


def query_url(base_url: str, name: str, rrtype: str) -> str:
    """URL for one JSON lookup. The name is sent without a trailing dot."""

    query = urllib.parse.urlencode({"name": name, "type": rrtype, "do": "1"})
    return base_url.rstrip("/") + "?" + query


def fetch(base_url: str, name: str, rrtype: str, timeout: float = DOH_TIMEOUT) -> dict:
    """Return the JSON body. Raise ``DohUnavailable`` when the call does not complete."""

    request = urllib.request.Request(
        query_url(base_url, name, rrtype),
        headers={"Accept": "application/dns-json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                raise DohUnavailable("DNS lookup failed")
            raw = response.read()
    except DohUnavailable:
        raise
    except Exception as exc:
        raise DohUnavailable("DNS lookup failed") from exc
    try:
        message = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DohUnavailable("DNS lookup failed") from exc
    if not isinstance(message, dict):
        raise DohUnavailable("DNS lookup failed")
    return message


def require_secure_ds(message: dict, name: str) -> None:
    """Require a DNSSEC-validated DS for ``name``.

    ``AD`` must be true and ``Status`` must be NOERROR. One DS in the
    answer section is enough. The digest is not checked. The API spells
    the owner with a trailing dot; that dot is only its presentation
    form.
    """

    _secure_noerror(message)
    if not any(_is_type(record, _DS, "DS", name) for record in _answers(message)):
        raise Insecure("no DS")


def require_secure_txt(message: dict, name: str) -> list[list[str]]:
    """Return character-strings from DNSSEC-validated TXT records at ``name``."""

    _secure_noerror(message)
    found: list[list[str]] = []
    for record in _answers(message):
        if not _is_type(record, _TXT, "TXT", name):
            continue
        strings = _txt_strings(record)
        if strings:
            found.append(strings)
    if not found:
        raise Insecure("no TXT")
    return found


def _secure_noerror(message: dict) -> None:
    """NOERROR with AD set. Any other reply raises."""

    status = _status(message)
    # SERVFAIL, REFUSED, and anything else that is not an answer.
    if status not in (0, 3):
        raise DohUnavailable("DNS lookup failed")
    if message.get("AD") is not True or status != 0:
        raise Insecure("insecure")


def _status(message: dict) -> int:
    status = message.get("Status") if isinstance(message, dict) else None
    if isinstance(status, bool) or not isinstance(status, int):
        raise DohUnavailable("DNS lookup failed")
    return status


def _answers(message: dict) -> list:
    answer = message.get("Answer")
    if answer is None:
        return []
    if not isinstance(answer, list):
        raise DohUnavailable("DNS lookup failed")
    return answer


def _is_type(record: object, code: int, typename: str, name: str) -> bool:
    if not isinstance(record, dict) or not _same_name(record.get("name"), name):
        return False
    if "type" in record:
        return record.get("type") == code
    return record.get("typename") == typename


def _same_name(presented: object, queried: str) -> bool:
    if not isinstance(presented, str) or presented == "":
        return False
    # The JSON API always writes one trailing dot. It is not a separate name.
    if presented.endswith("."):
        presented = presented[:-1]
    return presented.lower() == queried.lower()


def _txt_strings(record: dict) -> list[str] | None:
    raw = record.get("rdata")
    try:
        if isinstance(raw, str) and raw != "":
            wire = base64.b64decode(raw, validate=True)
            parsed = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.TXT, wire, 0, len(wire))
        else:
            data = record.get("data")
            if not isinstance(data, str) or data == "":
                return None
            parsed = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, data)
        return [part.decode("ascii") for part in parsed.strings]
    except Exception:
        return None
