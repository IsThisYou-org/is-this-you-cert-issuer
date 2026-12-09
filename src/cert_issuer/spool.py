"""Spool files between the API and the de-spooler.

The byte format is the dns-host zone spool, copied from
IsThisYou-org/is-this-you-dns-host ``src/dns_host/spool.py``:

* magic ``DHZONE1\\n`` (that file, line 15)
* then one JSON object, ``separators=(",", ":")`` and ``sort_keys=True``
  (``encode_job``, lines 28-43)

Fields are ``apex``, ``serial``, ``expires_at``, ``parent_zone``, ``soa``,
``soa_ttl``, and ``document``. ``document`` has ``apex`` and ``rrsets``.
Each RRset has ``name``, ``type``, ``ttl``, and ``wire`` (base64 of the
rdata wire). ``submit`` and ``pending`` follow the same file protocol
(lines 60-107): a reader sees either an empty placeholder or a complete
file.

dns-host treats one file as a whole zone. This issuer puts only the new
TXT RRset in ``document``. ``expires_at`` is when that name is finally
deleted: for a cert, ``expiry`` plus ``REFRESH_GRACE``. ``document``
also carries ``rename_at`` (the cert ``expiry``), ``live_name``, and
``expired`` (the same TXT at the ``exp-`` name). At ``rename_at`` the
de-spooler deletes the live name and adds ``expired`` in one update.
Revoke sets ``expires_at`` to 0.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

import dns.name

MAGIC = b"DHZONE1\n"


@dataclass
class SpoolJob:
    path: Path
    apex: str
    serial: int
    expires_at: int
    parent_zone: str
    soa: str
    soa_ttl: int
    document: dict


def encode_job(
    *,
    apex: str,
    serial: int,
    expires_at: int,
    parent_zone: str,
    soa: str,
    soa_ttl: int,
    document: dict,
) -> bytes:
    payload = {
        "apex": apex,
        "serial": int(serial),
        "expires_at": int(expires_at),
        "parent_zone": parent_zone,
        "soa": soa.replace("\n", " "),
        "soa_ttl": int(soa_ttl),
        "document": document,
    }
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return MAGIC + body.encode("utf-8")


def decode_job(path: Path, data: bytes) -> SpoolJob:
    if not data.startswith(MAGIC):
        raise ValueError("spool file is not a zone document")
    try:
        payload = json.loads(data[len(MAGIC):].decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("spool file is not a zone document") from exc
    document = payload.get("document")
    if not isinstance(document, dict) or "rrsets" not in document:
        raise ValueError("spool file document is incomplete")
    try:
        return SpoolJob(
            path=path,
            apex=str(payload["apex"]),
            serial=int(payload["serial"]),
            expires_at=int(payload["expires_at"]),
            parent_zone=str(payload["parent_zone"]),
            soa=str(payload["soa"]),
            soa_ttl=int(payload["soa_ttl"]),
            document=document,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("spool file header is incomplete") from exc


def submit(spool_dir: Path, payload: bytes) -> Path:
    """Publish one complete spool file. The final name is the empty placeholder."""

    spool_dir.mkdir(parents=True, exist_ok=True)
    temporary_dir = spool_dir / "tmp"
    temporary_dir.mkdir(parents=True, exist_ok=True)
    placeholder_fd, placeholder_name = tempfile.mkstemp(prefix="job", dir=spool_dir)
    os.close(placeholder_fd)
    data_fd, data_name = tempfile.mkstemp(prefix="data", dir=temporary_dir)
    try:
        with os.fdopen(data_fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.rename(data_name, placeholder_name)
    except Exception:
        if os.path.exists(data_name):
            os.unlink(data_name)
        if os.path.exists(placeholder_name):
            os.unlink(placeholder_name)
        raise
    return Path(placeholder_name)


def jobs_for_owner(directories, owner: str) -> list[SpoolJob]:
    """Spool and live jobs whose live name or ``exp-`` name is ``owner``.

    ``owner`` is the cert's Key FQDN. A renamed job still matches,
    because ``live_name`` is left in place when ``rename_at`` is removed.
    """

    wanted = dns.name.from_text(owner)
    found: list[SpoolJob] = []
    for directory in directories:
        if not isinstance(directory, Path) or not directory.is_dir():
            continue
        for path in directory.iterdir():
            if path.name.startswith(".") or not path.is_file():
                continue
            try:
                job = decode_job(path, path.read_bytes())
            except (OSError, ValueError):
                continue
            if any(_same_owner(item, wanted) for item in _job_names(job.document)):
                found.append(job)
    return found


def queue_delete(directories, owner: str) -> int:
    """Mark every job for ``owner`` expired so the de-spooler deletes it.

    ``owner`` is the cert's Key FQDN. A job matches on that live name
    and on the ``exp-`` name. ``expires_at`` of 0 is already in the past,
    so the next pass deletes whichever of the two names is published.
    Returns how many job files were updated.
    """

    updated = 0
    for job in jobs_for_owner(directories, owner):
        replace_job(job.path, job, expires_at=0)
        updated += 1
    return updated


def replace_job(path: Path, job: SpoolJob, *, document: dict | None = None, expires_at: int | None = None) -> None:
    """Rewrite one spool file in place. The replacement is a complete file."""

    payload = encode_job(
        apex=job.apex,
        serial=job.serial,
        expires_at=job.expires_at if expires_at is None else expires_at,
        parent_zone=job.parent_zone,
        soa=job.soa,
        soa_ttl=job.soa_ttl,
        document=job.document if document is None else document,
    )
    _replace(path, payload)


def _job_names(document: dict) -> list[str]:
    names = [str(item.get("name", "")) for item in document.get("rrsets", [])]
    live = document.get("live_name")
    if isinstance(live, str):
        names.append(live)
    expired = document.get("expired")
    if isinstance(expired, dict) and isinstance(expired.get("name"), str):
        names.append(expired["name"])
    return names


def _same_owner(stored: str, wanted) -> bool:
    try:
        return dns.name.from_text(stored) == wanted
    except Exception:
        return False


def _replace(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.revoke")
    temporary.write_bytes(payload)
    os.replace(temporary, path)


def pending(spool_dir: Path) -> list[Path]:
    """Oldest non-empty regular files. Empty files, directories, and hidden names are ignored."""

    if not spool_dir.is_dir():
        return []
    found: list[Path] = []
    for entry in spool_dir.iterdir():
        if entry.name.startswith("."):
            continue
        if not entry.is_file():
            continue
        try:
            size = entry.stat().st_size
        except OSError:
            continue
        if size <= 0:
            continue
        found.append(entry)
    found.sort(key=lambda item: (item.stat().st_mtime_ns, item.name))
    return found
