"""Runtime settings.

Values come from ``/opt/data/etc/config.yaml``. A missing file is an
empty mapping. Every key has a built-in default except ``issuer``,
which names the zone and has no safe stand-in. A missing ``issuer``
is a start-up error. ``nameservers`` lists host names outside the
zone. Creating the zone requires it. Once the zone file exists it
may be omitted, and the zone's NS and SOA records are left as they
are. Ports and the TXT TTL are fixed in code.
``alg`` selects ES256 or ES384. The built-in default is ES256.
``api`` is the cert endpoint for refresh and revoke. It is not taken
from the client's request. A missing ``api`` is the label ``api``.

``SYSLOG_SERVER`` and ``SYSLOG_STDOUT`` stay in the environment. The
syslog start script reads them before Python runs.
"""

from __future__ import annotations

import logging
import logging.handlers
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

import dns.name
import yaml

from cert_issuer.record import ALGORITHMS, DEFAULT_ALG
from cert_issuer.transfer import NotifyTarget, parse_allow_transfer, parse_notify

# Seconds. A requested lifetime must fall inside min..max.
LIFETIME_FLOOR = 1
DEFAULT_MIN_LIFETIME = 60
CERT_DEFAULT_LIFETIME = 90 * 86400
NON_CERT_DEFAULT_LIFETIME = 3600
DEFAULT_MAX_LIFETIME = 90 * 86400
LIFETIME_CEILING = 366 * 86400

# How long the key TXT stays published after the cert's expiry, so a
# holder can still refresh. Revoke deletes the key immediately.
DEFAULT_REFRESH_GRACE = 30 * 86400

# Public holder API: refresh, ack, holder revoke, health, and index.
HTTP_PORT = 8080
# Operator API: sign and operator revoke. Hard-coded. Not a config key.
# The TLS shedder and the host firewall must not publish this port.
PROTECTED_HTTP_PORT = 8081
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

# Stored when config omits api. A label under the issuer domain.
DEFAULT_API = "api"
_API_PREFIX = "https://"

# JSON DoH base URL. The lookup is ``{base}?name=&type=&do=1``.
DEFAULT_DOH_API = "https://api.isthisyou.org"

DATA_DIR = Path("/opt/data")
RUN_DIR = Path("/run/knot")
CONFIG_PATH = DATA_DIR / "etc" / "config.yaml"

# Keys /opt/data/etc/config.yaml may set. Anything else is a start-up error.
_CONFIG_KEYS = frozenset({
    "issuer",
    "server_id",
    "min_lifetime",
    "max_lifetime",
    "cert_default_lifetime",
    "non_cert_default_lifetime",
    "refresh_grace",
    "notify",
    "allow_transfer",
    "doh_api",
    "alg",
    "api",
    "nameservers",
})


class ConfigError(ValueError):
    """The process cannot start with these settings."""

    def __init__(self, message: str, *, error: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.error = error


@dataclass(frozen=True)
class Settings:
    issuer: str
    server_id: str
    min_lifetime: int
    max_lifetime: int
    cert_default_lifetime: int
    non_cert_default_lifetime: int = NON_CERT_DEFAULT_LIFETIME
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
    alg: str = DEFAULT_ALG
    # Stored form: one label, or a dotted host. Not a URL.
    api: str = DEFAULT_API
    # Host names outside the zone. Used when the zone file is created.
    nameservers: tuple[str, ...] = ()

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
    def load(cls, path: Path | None = None) -> Settings:
        raw = _read_config(CONFIG_PATH if path is None else path)
        issuer = _hostname(_required_text(raw, "issuer"), "issuer")
        server_raw = _text(raw, "server_id", "")
        server_id = "" if server_raw == "" else _hostname(server_raw, "server_id")
        minimum = _whole(raw, "min_lifetime", DEFAULT_MIN_LIFETIME)
        maximum = _whole(raw, "max_lifetime", DEFAULT_MAX_LIFETIME)
        cert_default = _whole(raw, "cert_default_lifetime", CERT_DEFAULT_LIFETIME)
        non_cert_default = _whole(raw, "non_cert_default_lifetime", NON_CERT_DEFAULT_LIFETIME)
        if minimum < LIFETIME_FLOOR or minimum > LIFETIME_CEILING:
            raise ConfigError(f"min_lifetime must be from {LIFETIME_FLOOR} to {LIFETIME_CEILING} seconds")
        if maximum < minimum or maximum > LIFETIME_CEILING:
            raise ConfigError(f"max_lifetime must be from {minimum} to {LIFETIME_CEILING} seconds")
        if cert_default < minimum or cert_default > maximum:
            raise ConfigError("cert_default_lifetime must be from min_lifetime to max_lifetime")
        if non_cert_default < minimum or non_cert_default > maximum:
            raise ConfigError("non_cert_default_lifetime must be from min_lifetime to max_lifetime")
        grace = _whole(raw, "refresh_grace", DEFAULT_REFRESH_GRACE)
        if grace < 0 or grace > LIFETIME_CEILING:
            raise ConfigError(f"refresh_grace must be from 0 to {LIFETIME_CEILING} seconds")
        zone = issuer if server_id == "" else f"{server_id}.{issuer}"
        return cls(
            issuer=issuer,
            server_id=server_id,
            min_lifetime=minimum,
            max_lifetime=maximum,
            cert_default_lifetime=cert_default,
            non_cert_default_lifetime=non_cert_default,
            notify=_address_list(raw, "notify", parse_notify),
            allow_transfer=_address_list(raw, "allow_transfer", parse_allow_transfer),
            doh_api=_doh_api(_text(raw, "doh_api", DEFAULT_DOH_API)),
            refresh_grace=grace,
            alg=_alg(raw),
            api=_config_api(raw, issuer),
            nameservers=_nameservers(raw, zone),
        )


def _alg(raw: dict) -> str:
    """Signing algorithm. The same strings a pubkey TXT uses."""

    if "alg" not in raw or raw["alg"] is None:
        return DEFAULT_ALG
    value = raw["alg"]
    if not isinstance(value, str):
        raise ConfigError("alg must be a string")
    text = value.strip()
    if text not in ALGORITHMS:
        raise ConfigError("alg must be " + " or ".join(sorted(ALGORITHMS)))
    return text


def _config_api(raw: dict, issuer: str) -> str:
    """The stored cert ``api``. Missing means the label ``api``."""

    if "api" not in raw or raw["api"] is None:
        return normalise_api(DEFAULT_API, issuer)
    value = raw["api"]
    if not isinstance(value, str):
        raise ConfigError("api must be a string", error="bad_api")
    return normalise_api(value.strip(), issuer)


def normalise_api(value: str, issuer: str) -> str:
    """Stored form of config ``api``.

    Strip a leading ``https://``. Then strip a trailing ``.<issuer>``
    when that leaves a single label. The stored value is that label,
    meaning ``<label>.<issuer>``, or a dotted host name.

    An invalid value, including one that ends with a dot, is
    ``bad_api``.
    """

    host = value[len(_API_PREFIX):] if value.startswith(_API_PREFIX) else value
    suffix = "." + issuer
    if host.endswith(suffix):
        label = host[:-len(suffix)]
        if label != "" and "." not in label:
            host = label
    if host == "" or host.endswith(".") or "://" in host or any(mark in host for mark in "/?#@"):
        raise ConfigError("api is not a valid host name", error="bad_api")
    try:
        return _hostname(host, "api")
    except ConfigError as exc:
        raise ConfigError("api is not a valid host name", error="bad_api") from exc


def _doh_api(value: str) -> str:
    """Base URL of the JSON DoH API. No query string. A trailing slash is dropped."""

    text = value.strip().rstrip("/")
    if text == "":
        text = DEFAULT_DOH_API
    parts = urllib.parse.urlsplit(text)
    if parts.scheme not in ("http", "https") or parts.netloc == "" or parts.query or parts.fragment:
        raise ConfigError("doh_api must be an http or https base URL")
    return text


def _read_config(path: Path) -> dict:
    """The config mapping. A missing file is an empty mapping."""

    if not path.is_file():
        return {}
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"config.yaml is not valid YAML: {exc}") from exc
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ConfigError("config.yaml must be a mapping")
    unknown = sorted(key for key in loaded if key not in _CONFIG_KEYS)
    if unknown:
        raise ConfigError("config.yaml has an unknown key: " + ", ".join(unknown))
    return loaded


def log_startup(exc: BaseException | str) -> None:
    """One line on stderr, and the same line to syslog when it is up."""

    text = str(exc).strip() or "start-up failed"
    message = text if text.startswith("cert-issuer:") else f"cert-issuer: {text}"
    print(message, file=sys.stderr)
    syslog_line(message)


def syslog_line(text: str) -> None:
    """Send one line to ``/dev/log``. No socket, or a failed send, is ignored."""

    message = " ".join(text.split())
    if message == "" or not Path("/dev/log").is_socket():
        return
    try:
        handler = logging.handlers.SysLogHandler(address="/dev/log")
    except OSError:
        return
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger = logging.getLogger("cert_issuer.startup")
    logger.setLevel(logging.ERROR)
    logger.handlers[:] = [handler]
    logger.propagate = False
    try:
        logger.error(message)
    except OSError:
        return


def load_checked() -> Settings:
    """Load settings. A bad config is logged, then the process exits 1.

    The start scripts turn that exit into ``exec sleep``.
    """

    try:
        return Settings.load()
    except ConfigError as exc:
        log_startup(exc)
        raise SystemExit(1) from exc


def _required_text(raw: dict, name: str) -> str:
    if name not in raw or raw[name] is None:
        raise ConfigError(f"{name} is required in config.yaml")
    value = raw[name]
    if not isinstance(value, str):
        raise ConfigError(f"{name} must be a string")
    text = value.strip()
    if text == "":
        raise ConfigError(f"{name} is required in config.yaml")
    return text


def _text(raw: dict, name: str, default: str) -> str:
    if name not in raw or raw[name] is None:
        return default
    value = raw[name]
    if not isinstance(value, str):
        raise ConfigError(f"{name} must be a string")
    return value.strip()


def _whole(raw: dict, name: str, default: int) -> int:
    if name not in raw or raw[name] is None:
        return default
    value = raw[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{name} must be a whole number of seconds")
    return value


def _address_list(raw: dict, name: str, parse) -> tuple:
    if name not in raw or raw[name] is None:
        return parse("")
    value = raw[name]
    if isinstance(value, str):
        return parse(value)
    if isinstance(value, list):
        found = []
        for item in value:
            if not isinstance(item, str):
                raise ConfigError(f"{name} entries must be strings")
            found.extend(parse(item))
        return tuple(found)
    raise ConfigError(f"{name} must be a list of addresses")


def _nameservers(raw: dict, zone: str) -> tuple[str, ...]:
    """Host names written when the zone file is created.

    Missing, null, or an empty list is an empty tuple. That is allowed
    until the zone file has to be created. A present value is checked
    here, so a bad name stops start-up even when the zone file exists.
    One trailing dot is not a marker: the name is the same without it.
    """

    if "nameservers" not in raw or raw["nameservers"] is None:
        return ()
    value = raw["nameservers"]
    if not isinstance(value, list):
        shown = _without_trailing_dots(value)
        if shown == "":
            raise ConfigError("nameservers value is not a list of host names")
        raise ConfigError(f"nameservers value {shown} is not a list of host names")
    found: list[str] = []
    for item in value:
        name = _nameserver_name(item)
        _nameserver_outside_zone(name, zone)
        if name in found:
            raise ConfigError(f"nameservers entry {name} is listed more than once")
        found.append(name)
    return tuple(found)


def _nameserver_name(value: object) -> str:
    """One nameserver. A single trailing dot is dropped."""

    if value is None:
        raise ConfigError("nameservers has an empty entry")
    if not isinstance(value, str):
        raise ConfigError(f"nameservers entry {value!r} is not a valid host name")
    text = value.strip()
    if text == "" or text.strip(".") == "":
        raise ConfigError("nameservers has an empty entry")
    if text.endswith("."):
        text = text[:-1]
    if text.endswith("."):
        shown = text.rstrip(".")
        raise ConfigError(f"nameservers entry {shown} is not a valid host name")
    return _hostname(text, f"nameservers entry {text}")


def _nameserver_outside_zone(name: str, zone: str) -> None:
    """Refuse the zone itself and any name under it. Glue is not written."""

    host = dns.name.from_text(name, origin=dns.name.root)
    apex = dns.name.from_text(zone, origin=dns.name.root)
    if host == apex:
        raise ConfigError(f"nameservers entry {name} is the zone itself")
    if host.is_subdomain(apex):
        raise ConfigError(f"nameservers entry {name} is under the zone")


def _without_trailing_dots(value: object) -> str:
    """Display form of a bad value. Trailing dots are not shown."""

    if isinstance(value, str):
        return value.strip().rstrip(".")
    return repr(value)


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
