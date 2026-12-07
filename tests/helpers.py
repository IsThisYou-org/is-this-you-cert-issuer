"""Shared fixtures for the unit tests."""

from __future__ import annotations

from cert_issuer.config import Settings

_NOW = 1_700_000_000


def claim(now=_NOW, **overrides) -> dict:
    """A payload the issuer will accept when the DS lookup is mocked."""

    body = {
        "domain": "signed.example",
        "until": now + 1_000_000,
        "cert": ["age_18-20"],
        "permit": ["*"],
    }
    body.update(overrides)
    return body


def signed_ds(name, rrtype):
    """JSON DoH reply: one DNSSEC-validated DS at ``name``."""

    if rrtype != "DS":
        raise AssertionError(rrtype)
    return {
        "Status": 0,
        "AD": True,
        "Answer": [{
            "name": f"{name}.",
            "type": 43,
            "typename": "DS",
            "data": "31589 8 2 AA",
        }],
    }


def settings(tmp_path, **overrides) -> Settings:
    values = {
        "issuer": "example.com",
        "server_id": "iss1",
        "min_lifetime": 1,
        "max_lifetime": 1000,
        "default_lifetime": 60,
        "spool_dir": tmp_path / "spool",
        "live_dir": tmp_path / "live",
        "tsig_path": tmp_path / "tsig.key",
        "knot_conf": tmp_path / "knot.conf",
        "zone_dir": tmp_path / "knot",
    }
    values.update(overrides)
    return Settings(**values)
