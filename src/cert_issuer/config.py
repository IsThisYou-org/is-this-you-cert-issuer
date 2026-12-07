"""Runtime settings.

Only a few values come from the environment. Ports, the signature
algorithm, and the TXT TTL are fixed in code.
"""

from __future__ import annotations

import os
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from cert_issuer.transfer import NotifyTarget, parse_allow_transfer, parse_notify

# Seconds. A requested lifetime must fall inside min..max.
# 90 days is the span used when the request omits lifetime.
LIFETIME_FLOOR = 1
DEFAULT_MIN_LIFETIME = 60
DEFAULT_LIFETIME = 90 * 86400
DEFAULT_MAX_LIFETIME = 90 * 86400
LIFETIME_CEILING = 366 * 86400

# How long the key TXT stays published after the cert's expiry, so a
# holder can still refresh. Revoke deletes the key immediately.
DEFAULT_REFRESH_GRACE = 30 * 86400

HTTP_PORT = 8080
DNS_PORT = 53
MAX_BODY_BYTES = 8192

# SOA timers for the unsigned zone Knot serves. The minimum is the
# negative-cache TTL once a key name has been removed.
SOA_REFRESH = 900
SOA_RETRY = 300
SOA_EXPIRE = 259200
SOA_MINIMUM = 30
SOA_TTL = 300

TSIG_NAME = "ity-update."
TSIG_ALGORITHM = "hmac-sha256"

# Signed when a request omits api. A label under the issuer domain.
DEFAULT_API = "api"

# JSON DoH base URL. The lookup is ``{base}?name=&type=&do=1``.
DEFAULT_DOH_API = "https://api.isthisyou.org"

DATA_DIR = Path("/opt/data")
RUN_DIR = Path("/run/knot")


class ConfigError(ValueError):
    """The process cannot start with these settings."""


@dataclass(frozen=True)
class Settings:
    issuer: str
    server_id: str
    min_lifetime: int
    max_lifetime: int
    default_lifetime: int
    spool_dir: Path = DATA_DIR / "spool"
    live_dir: Path = DATA_DIR / "live"
    pending_dir: Path = DATA_DIR / "pending"
    tsig_path: Path = RUN_DIR / "tsig.key"
    knot_conf: Path = RUN_DIR / "knot.conf"
    zone_dir: Path = DATA_DIR / "knot"
    notify: tuple[NotifyTarget, ...] = ()
    allow_transfer: tuple[str, ...] = ()
    doh_api: str = DEFAULT_DOH_API
    refresh_grace: int = DEFAULT_REFRESH_GRACE

    @property
    def api(self) -> str:
        """Default cert ``api`` when the request omits one.

        The short label ``api``. A client-supplied value is stored as
        given and is not passed through here.
        """

        return DEFAULT_API

    @property
    def zone(self) -> str:
        """Zone apex. ``server_id`` is relative to ``issuer``.

        Empty ``server_id`` means the issuer zone itself.
        """

        if self.server_id == "":
            return self.issuer
        return f"{self.server_id}.{self.issuer}"

    @property
    def zone_file(self) -> Path:
        return self.zone_dir / f"{self.zone}.zone"

    @classmethod
    def load(cls) -> Settings:
        issuer = _hostname(_optional("ISSUER", "example.com"), "ISSUER")
        server_raw = os.environ.get("SERVER_ID", "").strip()
        server_id = "" if server_raw == "" else _hostname(server_raw, "SERVER_ID")
        minimum = _seconds("MIN_LIFETIME", DEFAULT_MIN_LIFETIME)
        maximum = _seconds("MAX_LIFETIME", DEFAULT_MAX_LIFETIME)
        default = _seconds("DEFAULT_LIFETIME", DEFAULT_LIFETIME)
        if minimum < LIFETIME_FLOOR or minimum > LIFETIME_CEILING:
            raise ConfigError(f"MIN_LIFETIME must be from {LIFETIME_FLOOR} to {LIFETIME_CEILING} seconds")
        if maximum < minimum or maximum > LIFETIME_CEILING:
            raise ConfigError(f"MAX_LIFETIME must be from {minimum} to {LIFETIME_CEILING} seconds")
        if default < minimum or default > maximum:
            raise ConfigError("DEFAULT_LIFETIME must be from MIN_LIFETIME to MAX_LIFETIME")
        grace = _seconds("REFRESH_GRACE", DEFAULT_REFRESH_GRACE)
        if grace > LIFETIME_CEILING:
            raise ConfigError(f"REFRESH_GRACE must be from 0 to {LIFETIME_CEILING} seconds")
        return cls(
            issuer=issuer,
            server_id=server_id,
            min_lifetime=minimum,
            max_lifetime=maximum,
            default_lifetime=default,
            notify=parse_notify(os.environ.get("NOTIFY", "")),
            allow_transfer=parse_allow_transfer(os.environ.get("ALLOW_TRANSFER", "")),
            doh_api=_doh_api(_optional("DOH_API", DEFAULT_DOH_API)),
            refresh_grace=grace,
        )


def _optional(name: str, default: str) -> str:
    raw = os.environ.get(name, "").strip()
    return default if raw == "" else raw


def _doh_api(value: str) -> str:
    """Base URL of the JSON DoH API. No query string. A trailing slash is dropped."""

    text = value.strip().rstrip("/")
    if text == "":
        text = DEFAULT_DOH_API
    parts = urllib.parse.urlsplit(text)
    if parts.scheme not in ("http", "https") or parts.netloc == "" or parts.query or parts.fragment:
        raise ConfigError("DOH_API must be an http or https base URL")
    return text


def _seconds(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if raw == "":
        return default
    if not raw.isdigit():
        raise ConfigError(f"{name} must be a whole number of seconds")
    return int(raw)


def _hostname(value: str, what: str) -> str:
    """Lowercase DNS name. A name that ends with a dot is rejected."""

    if value != value.lower():
        raise ConfigError(f"{what} must be lowercase")
    if value.endswith("."):
        raise ConfigError(f"{what} must not end with a dot")
    if value == "" or len(value) > 253:
        raise ConfigError(f"{what} must be a DNS name")
    labels = value.split(".")
    for label in labels:
        if label == "" or len(label) > 63:
            raise ConfigError(f"{what} has an empty or over-long label")
        if label.startswith("-") or label.endswith("-"):
            raise ConfigError(f"{what} has a label that starts or ends with a hyphen")
        for char in label:
            if not (char.isascii() and (char.islower() or char.isdigit() or char == "-")):
                raise ConfigError(f"{what} must be letters, digits, and hyphens")
    return value
