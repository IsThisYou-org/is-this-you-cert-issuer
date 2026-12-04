"""Apply spool jobs to Knot, then delete each key at expiry.

One process. Jobs are the dns-host spool format. Each document's RRsets
are added with an RFC 2136 update, then removed when ``expires_at`` has
passed. A signed NXDOMAIN from the DNSSEC proxy is what verifiers see
after that delete.

The update is sent to 127.0.0.1 and signed with the TSIG key in
``/run/knot/tsig.key``. Knot accepts an update only when both match.
"""

from __future__ import annotations

import base64
import logging
import logging.handlers
import os
import time

import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdata
import dns.rdatatype
import dns.tsig
import dns.tsigkeyring
import dns.update

from cert_issuer.config import DNS_PORT, TSIG_ALGORITHM, Settings
from cert_issuer.spool import decode_job, pending

log = logging.getLogger("cert_issuer.despool")


def run_once(spool_dir, live_dir, send, now: int | None = None) -> None:
    """Add pending jobs, then delete live jobs whose expiry has passed.

    ``send(job, action)`` performs the update. ``action`` is ``add`` or
    ``delete``. A failure leaves the file in place so the next pass retries.
    """

    stamp = int(time.time()) if now is None else int(now)
    for path in pending(spool_dir):
        try:
            job = decode_job(path, path.read_bytes())
            send(job, "add")
        except Exception as exc:
            log.error("spool add failed path=%s error=%s", path.name, exc)
            if _unreadable(path):
                path.unlink(missing_ok=True)
            continue
        live_dir.mkdir(parents=True, exist_ok=True)
        os.replace(path, live_dir / path.name)
        log.info("key published apex=%s expires_at=%s", job.apex, job.expires_at)

    if not live_dir.is_dir():
        return
    for path in sorted(live_dir.iterdir(), key=lambda item: item.name):
        if path.name.startswith(".") or not path.is_file():
            continue
        try:
            job = decode_job(path, path.read_bytes())
        except Exception as exc:
            log.error("live file dropped path=%s error=%s", path.name, exc)
            path.unlink(missing_ok=True)
            continue
        if stamp < job.expires_at:
            continue
        try:
            send(job, "delete")
        except Exception as exc:
            log.error("spool delete failed path=%s error=%s", path.name, exc)
            continue
        path.unlink(missing_ok=True)
        log.info("key removed apex=%s", job.apex)


def knot_send(settings: Settings):
    """Return ``send(job, action)`` that updates Knot over the loopback TSIG key."""

    key_name, keyring = _load_tsig(settings.tsig_path)

    def send(job, action: str) -> None:
        update = dns.update.Update(
            job.apex,
            keyring=keyring,
            keyname=dns.name.from_text(key_name),
            keyalgorithm=dns.tsig.HMAC_SHA256,
        )
        for name, ttl, rdtype, rdatas in _rrsets(job.document):
            if action == "add":
                update.add(name, ttl, *rdatas)
            elif action == "delete":
                update.delete(name, rdtype)
            else:
                raise ValueError(f"unknown spool action {action}")
        response = dns.query.tcp(update, "127.0.0.1", port=DNS_PORT, timeout=2)
        if response.rcode() != dns.rcode.NOERROR:
            code = dns.rcode.to_text(response.rcode())
            raise RuntimeError(f"Knot refused the update ({code})")

    return send


def serve_forever(settings: Settings | None = None) -> None:
    settings = settings or Settings.load()
    _configure_syslog()
    send = None
    while True:
        try:
            if send is None:
                send = knot_send(settings)
            run_once(settings.spool_dir, settings.live_dir, send)
        except Exception as exc:
            log.error("de-spooler pass failed error=%s", exc)
            send = None
        time.sleep(0.5)


def _rrsets(document: dict):
    found = []
    for item in document["rrsets"]:
        rdtype = dns.rdatatype.from_text(str(item["type"]))
        name = dns.name.from_text(str(item["name"]))
        ttl = int(item["ttl"])
        rdatas = []
        for encoded in item["wire"]:
            wire = base64.b64decode(encoded)
            rdatas.append(dns.rdata.from_wire(dns.rdataclass.IN, rdtype, wire, 0, len(wire)))
        found.append((name, ttl, rdtype, rdatas))
    return found


def _load_tsig(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    if len(lines) < 3:
        raise ValueError("TSIG key file is incomplete")
    key_name, algorithm, secret = lines[0].strip(), lines[1].strip(), lines[2].strip()
    if algorithm != TSIG_ALGORITHM:
        raise ValueError("TSIG key file algorithm is not hmac-sha256")
    keyring = dns.tsigkeyring.from_text({key_name: secret})
    return key_name, keyring


def _unreadable(path) -> bool:
    try:
        decode_job(path, path.read_bytes())
    except ValueError:
        return True
    except OSError:
        return False
    return False


def _configure_syslog() -> None:
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    if any(isinstance(handler, logging.handlers.SysLogHandler) for handler in root.handlers):
        return
    handler = logging.handlers.SysLogHandler(address="/dev/log")
    handler.setFormatter(logging.Formatter("cert-issuer: %(message)s"))
    root.addHandler(handler)


def main() -> None:
    serve_forever()


if __name__ == "__main__":
    main()
