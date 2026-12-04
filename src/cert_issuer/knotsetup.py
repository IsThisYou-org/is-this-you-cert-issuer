"""Write Knot's config, the loopback TSIG key, and the initial zone.

Called once from ``start_up``, before init. The key is random, long, and
stored only under ``/run`` (tmpfs). Knot's config and the de-spooler both
read it. It is not written under ``/opt/data``.
"""

from __future__ import annotations

import base64
import os
import sys

from cert_issuer.config import RUN_DIR, TSIG_ALGORITHM, TSIG_NAME, Settings
from cert_issuer.zone import zone_file


def main() -> None:
    try:
        settings = Settings.load()
        write(settings)
    except Exception as exc:
        print(f"knot setup failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


def write(settings: Settings) -> None:
    secret = base64.b64encode(os.urandom(32)).decode("ascii")
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    settings.zone_dir.mkdir(parents=True, exist_ok=True)
    _write(settings.tsig_path, f"{TSIG_NAME}\n{TSIG_ALGORITHM}\n{secret}\n", 0o440)
    _write(settings.knot_conf, _config(settings, secret), 0o440)
    if not settings.zone_file.exists():
        _write(settings.zone_file, zone_file(settings.server_id), 0o644)


def _config(settings: Settings, secret: str) -> str:
    zone = settings.server_id + "."
    zone_path = settings.zone_file
    storage = settings.zone_dir
    # Both the address and the key must match. Anything else is refused.
    # difference-no-serial is rejected unless the journal stores the whole zone.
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

acl:
  - id: localhost_update
    address: [ "127.0.0.1" ]
    action: update
    key: "{TSIG_NAME}"
    update-type: [ TXT ]

zone:
  - domain: {zone}
    storage: "{storage}"
    file: "{zone_path}"
    acl: [ localhost_update ]
    dnssec-signing: off
    serial-policy: increment
    journal-content: all
    zonefile-sync: 0
    zonefile-load: difference-no-serial
    journal-max-usage: 16M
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
