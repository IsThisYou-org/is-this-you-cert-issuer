"""Certs that are signed and not yet published.

One file per key id, the ``<4x8>`` label. The file holds the spool job
until the app acks. The private key is not stored. After a successful
ack the job bytes are dropped and the file only remembers that this id
was published, until an hour after issue. Files older than that are
removed, so the directory empties itself.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass

from cert_issuer.names import decode

# Hard-coded. Not a config option.
ACK_WINDOW = 3600


@dataclass
class PendingRecord:
    key_id: str
    issued_at: int
    acked: bool
    job: bytes | None
    spki: bytes
    cert: dict
    replaces: str | None = None


class PendingStore:
    """The pending directory. Safe to open again after a restart."""

    def __init__(self, directory) -> None:
        self.directory = directory

    def add(
        self,
        key_id: str,
        issued_at: int,
        job: bytes,
        spki: bytes,
        now: int,
        cert: dict | None = None,
        replaces: str | None = None,
    ) -> None:
        self.sweep(now)
        path = self._path(key_id)
        if path.exists():
            raise FileExistsError(key_id)
        payload = {
            "acked": False,
            "cert": cert or {},
            "id": key_id,
            "issued_at": int(issued_at),
            "job": _b64(job),
            "spki": _b64(spki),
        }
        if replaces:
            payload["replaces"] = replaces
        self._write(path, payload)

    def get(self, key_id: str) -> PendingRecord | None:
        path = self._path(key_id)
        if not path.is_file():
            return None
        return _read(path)

    def mark_acked(self, key_id: str) -> None:
        record = self.get(key_id)
        if record is None:
            return
        payload = {
            "acked": True,
            "cert": record.cert,
            "id": record.key_id,
            "issued_at": record.issued_at,
            "job": None,
            "spki": _b64(record.spki),
        }
        if record.replaces:
            payload["replaces"] = record.replaces
        self._write(self._path(key_id), payload)

    def delete(self, key_id: str) -> None:
        self._path(key_id).unlink(missing_ok=True)

    def sweep(self, now: int, keep: str | None = None) -> None:
        """Drop records whose hour has passed. ``keep`` is left for the caller."""

        if not self.directory.is_dir():
            return
        for path in list(self.directory.iterdir()):
            if path.name.startswith(".") or not path.is_file():
                continue
            if keep is not None and path.name == keep:
                continue
            try:
                record = _read(path)
            except (OSError, ValueError):
                path.unlink(missing_ok=True)
                continue
            if now > record.issued_at + ACK_WINDOW:
                path.unlink(missing_ok=True)

    def _path(self, key_id: str):
        if decode(key_id) is None:
            raise ValueError("key id")
        return self.directory / key_id

    def _write(self, path, payload: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.write_text(json.dumps(payload, separators=(",", ":"), sort_keys=True), encoding="utf-8")
        os.replace(temporary, path)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _read(path) -> PendingRecord:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        job = payload.get("job")
        return PendingRecord(
            key_id=str(payload["id"]),
            issued_at=int(payload["issued_at"]),
            acked=bool(payload["acked"]),
            job=None if job is None else base64.b64decode(job, validate=True),
            spki=base64.b64decode(payload["spki"], validate=True),
            cert=payload.get("cert") if isinstance(payload.get("cert"), dict) else {},
            replaces=payload["replaces"] if isinstance(payload.get("replaces"), str) and payload["replaces"] else None,
        )
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError("pending file is incomplete") from exc
