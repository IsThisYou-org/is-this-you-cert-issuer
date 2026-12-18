"""Write Knot's config, the loopback TSIG key, and the initial zone.

Called once from ``start_up``, before init. The key is random, long, and
stored only under ``/run`` (tmpfs). Knot's config and the de-spooler both
read it. It is not written under ``/opt/data``.
"""

from __future__ import annotations

import base64
import os

from cert_issuer.config import RUN_DIR, TSIG_ALGORITHM, TSIG_NAME, Settings, log_startup
from cert_issuer.zone import zone_file


def main() -> None:
    try:
        settings = Settings.load()
        write(settings)
    except Exception as exc:
        log_startup(f"knot setup failed: {exc}")
        raise SystemExit(1) from exc


def write(settings: Settings) -> None:
    secret = base64.b64encode(os.urandom(32)).decode("ascii")
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    settings.zone_dir.mkdir(parents=True, exist_ok=True)
    _write(settings.tsig_path, f"{TSIG_NAME}\n{TSIG_ALGORITHM}\n{secret}\n", 0o440)
    _write(settings.knot_conf, _config(settings, secret), 0o440)
    ensure_zone(settings)


def ensure_zone(settings: Settings) -> None:
    """Write the initial zone when the zone file is absent.

    An existing file is not rewritten. Its NS and SOA records stay as
    they are, including when ``nameservers`` is missing. Creating the
    file requires ``nameservers``.
    """

    if settings.zone_file.exists():
        return
    _write(settings.zone_file, zone_file(settings.zone, settings.nameservers), 0o644)


def _config(settings: Settings, secret: str) -> str:
    zone = settings.zone + "."
    zone_path = settings.zone_file
    storage = settings.zone_dir
    # Both the address and the key must match. Anything else is refused.
    # difference-no-serial is rejected unless the journal stores the whole zone.
    # Transfers are a separate ACL, with no TSIG. Updates stay on localhost.
    remote = _remote_block(settings)
    transfer = _transfer_acl(settings)
    acl_names = "localhost_update"
    notify = ""
    if transfer:
        acl_names = "localhost_update, transfer"
    if settings.notify:
        names = ", ".join(f"notify{index}" for index in range(len(settings.notify)))
        notify = f"\n    notify: [ {names} ]"
    return f"""server:
  rundir: "{RUN_DIR}"
  user: ity:ity
  pidfile: "{RUN_DIR}/knot.pid"
  listen: [ "0.0.0.0@53" ]

log:
  - target: syslog
    any: info

database:
  storage: "{storage}"
  journal-db-max-size: 64M

key:
  - id: "{TSIG_NAME}"
    algorithm: {TSIG_ALGORITHM}
    secret: "{secret}"
{remote}
acl:
  - id: localhost_update
    address: [ "127.0.0.1" ]
    action: update
    key: "{TSIG_NAME}"
    update-type: [ TXT ]
{transfer}
zone:
  - domain: {zone}
    storage: "{storage}"
    file: "{zone_path}"
    acl: [ {acl_names} ]{notify}
    dnssec-signing: off
    serial-policy: increment
    journal-content: all
    zonefile-sync: 0
    zonefile-load: difference-no-serial
    journal-max-usage: 16M
"""


def _remote_block(settings: Settings) -> str:
    if not settings.notify:
        return ""
    lines = ["remote:"]
    for index, target in enumerate(settings.notify):
        lines.append(f"  - id: notify{index}")
        lines.append(f'    address: "{target.knot_address()}"')
    return "\n".join(lines) + "\n"


def _transfer_acl(settings: Settings) -> str:
    addresses: list[str] = []
    for target in settings.notify:
        if target.ip not in addresses:
            addresses.append(target.ip)
    for item in settings.allow_transfer:
        if item not in addresses:
            addresses.append(item)
    if not addresses:
        return ""
    quoted = ", ".join(f'"{item}"' for item in addresses)
    return f"""  - id: transfer
    address: [ {quoted} ]
    action: transfer
"""


def _write(path, text: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(handle, text.encode("utf-8"))
    finally:
        os.close(handle)


if __name__ == "__main__":
    main()
