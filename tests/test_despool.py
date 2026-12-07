"""The de-spooler publishes a key, moves it at expiry, then deletes it."""

import dns.name
import dns.rdatatype
import dns.update

from cert_issuer.despool import fill_update, run_once
from cert_issuer.issue import expired_key_name, issue_cert
from cert_issuer.spool import decode_job, submit
from tests.helpers import claim, settings, signed_ds

_NOW = 1_700_000_000


def test_add_then_delete(tmp_path):
    grace = 5
    cfg = settings(tmp_path, refresh_grace=grace)
    _cert, job = issue_cert({"lifetime": 10, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    submit(cfg.spool_dir, job)
    calls = []

    def send(spooled, action):
        calls.append((action, spooled.expires_at, spooled.document["rrsets"][0]["type"]))

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW)
    assert calls == [("add", _NOW + 10 + grace, "TXT")]
    assert list(cfg.spool_dir.glob("job*")) == []
    assert len(list(cfg.live_dir.iterdir())) == 1

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW + 10)
    assert [item[0] for item in calls] == ["add", "rename"]
    live_path = next(cfg.live_dir.iterdir())
    stored = decode_job(live_path, live_path.read_bytes())
    assert stored.document["rrsets"][0]["name"].startswith("exp-")
    assert "rename_at" not in stored.document
    assert stored.expires_at == _NOW + 10 + grace

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW + 10 + grace)
    assert calls[-1][0] == "delete"
    assert list(cfg.live_dir.iterdir()) == []


def test_rename_is_one_update(tmp_path):
    cfg = settings(tmp_path, refresh_grace=30)
    cert, job = issue_cert({"lifetime": 10, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    decoded = decode_job(cfg.spool_dir / "job", job)
    update = dns.update.Update(dns.name.from_text(decoded.apex))
    fill_update(update, decoded, "rename")
    names = [rrset.name.to_text() for rrset in update.authority]
    live = decoded.document["live_name"]
    expired = expired_key_name(cert["pubkey"], cert["issuer"]) + "."
    assert names == [live, expired]
    assert update.authority[0].rdtype == dns.rdatatype.TXT
    assert update.authority[1].rdtype == dns.rdatatype.TXT
    assert len(update.authority) == 2

    deletion = dns.update.Update(dns.name.from_text(decoded.apex))
    fill_update(deletion, decoded, "delete")
    deleted = {rrset.name.to_text() for rrset in deletion.authority}
    assert deleted == {live, expired}


def test_failed_add_stays_queued(tmp_path):
    cfg = settings(tmp_path)
    _cert, job = issue_cert({"lifetime": 5, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    submit(cfg.spool_dir, job)

    def send(_job, _action):
        raise RuntimeError("knot down")

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW)
    assert len(list(cfg.spool_dir.glob("job*"))) == 1
    assert not cfg.live_dir.exists() or list(cfg.live_dir.glob("*")) == []
