"""Apply spool jobs to Knot.

One process. Jobs are the dns-host spool format. A cert job is added at
the Key FQDN. At ``rename_at`` (the cert ``expiry``) one RFC 2136 update
deletes that name and adds the same TXT at the ``exp-`` name. At
``expires_at`` (``expiry`` plus ``REFRESH_GRACE``) the ``exp-`` name is
deleted. Revoke sets ``expires_at`` to 0, so the next pass deletes
whichever of the two names is published.

A verifier that looks up the cert's key name gets NXDOMAIN once the
cert has expired. The cert's ``expiry`` is what verifiers must check.
A published key is not proof the cert is still valid.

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
from cert_issuer.spool import decode_job, pending, replace_job

log = logging.getLogger("cert_issuer.despool")


def run_once(spool_dir, live_dir, send, now: int | None = None) -> None:
    """Publish pending jobs, rename at expiry, and delete when the grace ends.

    ``send(job, action)`` performs one DNS update. ``action`` is ``add``,
    ``rename``, or ``delete``. A failure leaves the file in place so the
    next pass retries. ``rename`` is one update: delete the live name and
    add the ``exp-`` name. ``add`` of a refresh also deletes the old key's
    live name and its ``exp-`` name in that same update.
    """

    stamp = int(time.time()) if now is None else int(now)
    for path in pending(spool_dir):
        try:
            job = decode_job(path, path.read_bytes())
        except Exception as exc:
            log.error("spool add failed path=%s error=%s", path.name, exc)
            if _unreadable(path):
                path.unlink(missing_ok=True)
            continue
        try:
            if stamp >= job.expires_at:
                send(job, "add")
                send(job, "delete")
                path.unlink(missing_ok=True)
                continue
            if _rename_due(job, stamp):
                send(job, "rename")
                _mark_renamed(path, job)
            else:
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
        if stamp >= job.expires_at:
            try:
                send(job, "delete")
            except Exception as exc:
                log.error("spool delete failed path=%s error=%s", path.name, exc)
                continue
            path.unlink(missing_ok=True)
            log.info("key removed apex=%s", job.apex)
            continue
        if not _rename_due(job, stamp):
            continue
        try:
            send(job, "rename")
            _mark_renamed(path, job)
        except Exception as exc:
            log.error("spool rename failed path=%s error=%s", path.name, exc)
            continue
        log.info("key moved to grace name apex=%s", job.apex)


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
        fill_update(update, job, action)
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


def fill_update(update, job, action: str) -> None:
    """Add the RRsets for one de-spooler action to a single DNS UPDATE."""

    if action == "add":
        for name in _replace_names(job.document):
            update.delete(name, dns.rdatatype.TXT)
        for name, ttl, _rdtype, rdatas in _rrsets(job.document):
            update.add(name, ttl, *rdatas)
        return
    if action == "delete":
        for name in _delete_names(job.document):
            update.delete(name, dns.rdatatype.TXT)
        return
    if action == "rename":
        expired = job.document.get("expired")
        if not isinstance(expired, dict):
            raise ValueError("spool job has no grace name")
        live = job.document["rrsets"][0]["name"]
        update.delete(dns.name.from_text(str(live)), dns.rdatatype.TXT)
        name, ttl, _rdtype, rdatas = _one_rrset(expired)
        update.add(name, ttl, *rdatas)
        return
    raise ValueError(f"unknown spool action {action}")


def _rename_due(job, stamp: int) -> bool:
    when = job.document.get("rename_at")
    if isinstance(when, bool) or not isinstance(when, int):
        return False
    return stamp >= when


def _mark_renamed(path, job) -> None:
    """Remember that the live name has been replaced by the ``exp-`` name."""

    expired = job.document.get("expired")
    if not isinstance(expired, dict):
        raise ValueError("spool job has no grace name")
    document = dict(job.document)
    document["rrsets"] = [expired]
    document.pop("rename_at", None)
    replace_job(path, job, document=document)


def _replace_names(document: dict) -> list:
    """Old key names a refresh ack removes while adding the new TXT."""

    names = document.get("replace_names")
    if not isinstance(names, list):
        return []
    return [dns.name.from_text(str(item)) for item in names if isinstance(item, str) and item != ""]


def _delete_names(document: dict) -> list:
    """Every name a delete should remove: the live name and the ``exp-`` name."""

    found = []
    seen = set()
    for text in _name_texts(document):
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        found.append(dns.name.from_text(text))
    return found


def _name_texts(document: dict) -> list[str]:
    texts = [str(item.get("name", "")) for item in document.get("rrsets", [])]
    live = document.get("live_name")
    if isinstance(live, str):
        texts.append(live)
    expired = document.get("expired")
    if isinstance(expired, dict) and isinstance(expired.get("name"), str):
        texts.append(expired["name"])
    return [text for text in texts if text != ""]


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


def _one_rrset(item: dict):
    return _rrsets({"rrsets": [item]})[0]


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
