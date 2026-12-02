"""Runtime settings.

Only a few values come from the environment. Ports, the signature
algorithm, the minimum lifetime, and the TXT TTL are fixed in code.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# Seconds. A client may ask for a very short lifetime so a record can be
# removed in a test. The configured maximum cannot exceed the ceiling.
MIN_LIFETIME = 1
DEFAULT_LIFETIME = 86400
DEFAULT_MAX_LIFETIME = 7 * 86400
LIFETIME_CEILING = 366 * 86400

HTTP_PORT = 8080
DNS_PORT = 53
MAX_BODY_BYTES = 8192

# SOA timers for the unsigned zone Knot serves. The minimum is the
# negative-cache TTL once a key name has been removed.
SOA_REFRESH = 7200
SOA_RETRY = 1800
SOA_EXPIRE = 1209600
SOA_MINIMUM = 30
SOA_TTL = 300

TSIG_NAME = "ity-update."
TSIG_ALGORITHM = "hmac-sha256"

DATA_DIR = Path("/opt/data")
RUN_DIR = Path("/run/knot")


class ConfigError(ValueError):
    """The process cannot start with these settings."""


@dataclass(frozen=True)
class Settings:
    issuer: str
    server_id: str
    max_lifetime: int
    default_lifetime: int
    spool_dir: Path = DATA_DIR / "spool"
    live_dir: Path = DATA_DIR / "live"
    tsig_path: Path = RUN_DIR / "tsig.key"
    knot_conf: Path = RUN_DIR / "knot.conf"
    zone_dir: Path = DATA_DIR / "knot"

    @property
    def api(self) -> str:
        """Public HTTPS URL. A TLS shedder sits in front of this container."""

        return f"https://api.{self.issuer}"

    @property
    def zone_file(self) -> Path:
        return self.zone_dir / f"{self.server_id}.zone"

    @classmethod
    def load(cls) -> Settings:
        issuer = _hostname(_optional("ISSUER", "example.com"), "ISSUER")
        server_raw = os.environ.get("SERVER_ID", "").strip()
        server_id = issuer if server_raw == "" else _hostname(server_raw, "SERVER_ID")
        maximum = _seconds("MAX_LIFETIME", DEFAULT_MAX_LIFETIME)
        default = _seconds("DEFAULT_LIFETIME", DEFAULT_LIFETIME)
        if maximum < MIN_LIFETIME or maximum > LIFETIME_CEILING:
            raise ConfigError(f"MAX_LIFETIME must be from {MIN_LIFETIME} to {LIFETIME_CEILING} seconds")
        if default < MIN_LIFETIME or default > maximum:
            raise ConfigError("DEFAULT_LIFETIME must be at least "
                              f"{MIN_LIFETIME} and no more than MAX_LIFETIME")
        return cls(
            issuer=issuer,
            server_id=server_id,
            max_lifetime=maximum,
            default_lifetime=default,
        )


def _optional(name: str, default: str) -> str:
    raw = os.environ.get(name, "").strip()
    return default if raw == "" else raw


def _seconds(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if raw == "":
        return default
    if not raw.isdigit():
        raise ConfigError(f"{name} must be a whole number of seconds")
    return int(raw)


def _hostname(value: str, what: str) -> str:
    """Lowercase DNS name, no trailing dot. Rejects anything else."""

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
