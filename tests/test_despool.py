"""The de-spooler adds a job, then deletes it at expiry."""

from cert_issuer.issue import issue_cert
from cert_issuer.spool import submit
from cert_issuer.despool import run_once
from tests.helpers import claim, settings, signed_ds

_NOW = 1_700_000_000


def test_add_then_delete(tmp_path):
    cfg = settings(tmp_path)
    _cert, job = issue_cert({"lifetime": 10, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    submit(cfg.spool_dir, job)
    calls = []

    def send(spooled, action):
        calls.append((action, spooled.expires_at, spooled.document["rrsets"][0]["type"]))

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW)
    assert calls == [("add", _NOW + 10, "TXT")]
    assert list(cfg.spool_dir.glob("job*")) == []
    assert len(list(cfg.live_dir.iterdir())) == 1

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW + 9)
    assert calls == [("add", _NOW + 10, "TXT")]

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW + 10)
    assert calls[-1][0] == "delete"
    assert list(cfg.live_dir.iterdir()) == []


def test_failed_add_stays_queued(tmp_path):
    cfg = settings(tmp_path)
    _cert, job = issue_cert({"lifetime": 5, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    submit(cfg.spool_dir, job)

    def send(_job, _action):
        raise RuntimeError("knot down")

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW)
    assert len(list(cfg.spool_dir.glob("job*"))) == 1
    assert not cfg.live_dir.exists() or list(cfg.live_dir.glob("*")) == []
