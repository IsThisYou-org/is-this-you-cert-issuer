"""RDAP registration date. The HTTP calls are fixtures."""

import json
import logging

from cert_issuer.rdap import BOOTSTRAP_URL, registration_time

_BOOT = "https://rdap.example/v1/"


def _bootstrap(*pairs):
    services = [[[name], [url]] for name, url in pairs]
    return json.dumps({"services": services}).encode()


def _domain(when: str):
    body = {"events": [{"eventAction": "registration", "eventDate": when}]}
    return json.dumps(body).encode()


def _fetch(pages: dict):
    seen = []

    def fetch(url: str) -> bytes:
        seen.append(url)
        if url not in pages:
            raise TimeoutError("timed out")
        return pages[url]

    fetch.seen = seen
    return fetch


def test_registration_later_than_a_known_time():
    fetch = _fetch({
        BOOTSTRAP_URL: _bootstrap(("com", _BOOT)),
        _BOOT + "domain/shop.example.com": _domain("2024-01-02T00:00:00Z"),
    })
    assert registration_time("shop.example.com", fetch=fetch) == 1704153600


def test_longest_suffix_wins():
    fetch = _fetch({
        BOOTSTRAP_URL: _bootstrap(("uk", "https://rdap.uk/"), ("co.uk", _BOOT)),
        _BOOT + "domain/shop.co.uk": _domain("2020-01-01T00:00:00Z"),
    })
    assert registration_time("shop.co.uk", fetch=fetch) == 1577836800
    assert fetch.seen[1].startswith(_BOOT)


def test_missing_server_event_and_timeout_allow_the_refresh(caplog):
    caplog.set_level(logging.WARNING)
    assert registration_time("shop.example", fetch=_fetch({BOOTSTRAP_URL: _bootstrap(("com", _BOOT))})) is None
    assert "no rdap server" in caplog.text

    caplog.clear()
    pages = {
        BOOTSTRAP_URL: _bootstrap(("example", _BOOT)),
        _BOOT + "domain/shop.example": json.dumps({
            "events": []
        }).encode(),
    }
    assert registration_time("shop.example", fetch=_fetch(pages)) is None
    assert "no registration event" in caplog.text

    caplog.clear()

    def down(_url):
        raise TimeoutError("timed out")

    assert registration_time("shop.example", fetch=down) is None
    assert "timed out" in caplog.text
