"""The spool bytes match the dns-host job format."""

import base64
import json

from cert_issuer.config import DEFAULT_REFRESH_GRACE
from cert_issuer.issue import issue_cert
from cert_issuer.spool import MAGIC, decode_job, encode_job, pending, submit
from tests.helpers import claim, settings, signed_ds


def test_magic_and_compact_sorted_json(tmp_path):
    _cert, job = issue_cert(
        {
            "lifetime": 15,
            "payload": claim(now=1_700_000_000)
        },
        settings(tmp_path),
        now=1_700_000_000,
        lookup=signed_ds,
    )
    assert job.startswith(MAGIC)
    payload = json.loads(job[len(MAGIC):])
    again = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    assert job == MAGIC + again
    for field in ("apex", "serial", "expires_at", "parent_zone", "soa", "soa_ttl", "document"):
        assert field in payload
    assert payload["apex"] == "iss1.example.com."
    assert payload["parent_zone"] == "example.com."
    assert payload["expires_at"] == 1_700_000_015 + DEFAULT_REFRESH_GRACE
    assert payload["document"]["rename_at"] == 1_700_000_015
    live = payload["document"]["rrsets"][0]["name"]
    expired = payload["document"]["expired"]["name"]
    assert expired == "exp-" + live
    assert expired.split(".", 1)[1] == live.split(".", 1)[1]
    assert payload["serial"] == 1_700_000_000
    assert payload["soa_ttl"] == 300
    document = payload["document"]
    assert document["apex"] == payload["apex"]
    assert document["rrsets"][0]["type"] == "TXT"
    wire = base64.b64decode(document["rrsets"][0]["wire"][0])
    assert wire[0] == len(b"ES384")
    assert wire[1:1 + len(b"ES384")] == b"ES384"


def test_submit_hides_partial_files(tmp_path):
    spool = tmp_path / "spool"
    path = submit(
        spool,
        encode_job(
            apex="example.com.",
            serial=2,
            expires_at=3,
            parent_zone="com.",
            soa="ns.example.com. host.example.com. 2 1 1 1 1",
            soa_ttl=300,
            document={
                "apex": "example.com.",
                "rrsets": []
            },
        ))
    assert path.parent == spool
    assert path.stat().st_size > 0
    assert pending(spool) == [path]
    # A reader must not see the tmp directory's contents as jobs.
    assert not any(item.name == "tmp" for item in pending(spool))
    decoded = decode_job(path, path.read_bytes())
    assert decoded.serial == 2
    assert decoded.expires_at == 3


def test_decode_rejects_a_bad_magic(tmp_path):
    from pathlib import Path

    import pytest

    from cert_issuer.spool import decode_job as decode

    with pytest.raises(ValueError):
        decode(Path("x"), b"nope")
