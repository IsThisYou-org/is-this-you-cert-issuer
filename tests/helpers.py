"""Shared fixtures for the unit tests."""

from __future__ import annotations

from cert_issuer.config import Settings


def settings(tmp_path, **overrides) -> Settings:
    values = {
        "issuer": "example.com",
        "server_id": "iss1.example.com",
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
