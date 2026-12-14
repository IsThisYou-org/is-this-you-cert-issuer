"""The de-spooler publishes a key, moves it at expiry, then deletes it."""

import dns.name
import dns.rdatatype
import dns.update
from cryptography.hazmat.primitives.asymmetric import ec

from cert_issuer.despool import fill_update, run_once
from cert_issuer.issue import expired_key_name, full_key_name, hold_for_ack, refresh_cert
from cert_issuer.names import generate
from cert_issuer.pending import PendingStore
from cert_issuer.spool import decode_job, submit
from tests.helpers import claim, issued, proof, settings, signed_ds
from tests.test_refresh import _asking

_NOW = 1_700_000_000


def test_add_then_delete(tmp_path):
    grace = 5
    cfg = settings(tmp_path, refresh_grace=grace)
    _cert, job = issued({"lifetime": 10, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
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
    cert, job = issued({"lifetime": 10, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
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


def test_refresh_add_deletes_the_old_key_in_the_same_update(tmp_path):
    cfg = settings(tmp_path, max_lifetime=90 * 86400, refresh_grace=30)
    cert, job = issued(
        {
            "lifetime": 7200,
            "payload": claim(now=_NOW, until=_NOW + 90 * 86400)
        },
        cfg,
        now=_NOW,
        lookup=signed_ds,
    )
    submit(cfg.spool_dir, job)
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)
    when = _NOW + 5
    new_cert, new_job = refresh_cert(
        proof(user, user_name, cert["payload"]["domain"], {"cert": cert}, when, action="refresh"),
        cfg,
        now=when,
        lookup=_asking([], cert, job, user, user_name, full_key_name(cert["pubkey"], cert["issuer"])),
    )
    hold_for_ack(cfg, new_cert, new_job)
    stored = PendingStore(cfg.pending_dir).get(new_cert["pubkey"].split(".", 1)[0])
    assert stored.replaces == cert["pubkey"]

    decoded = decode_job(cfg.spool_dir / "job", new_job)
    update = dns.update.Update(dns.name.from_text(decoded.apex))
    fill_update(update, decoded, "add")
    live = full_key_name(cert["pubkey"], cert["issuer"]) + "."
    expired = expired_key_name(cert["pubkey"], cert["issuer"]) + "."
    names = [rrset.name.to_text() for rrset in update.authority]
    assert names == [live, expired, decoded.document["rrsets"][0]["name"]]
    assert update.authority[0].deleting == dns.rdatatype.ANY
    assert update.authority[1].deleting == dns.rdatatype.ANY
    assert update.authority[2].deleting is None

    calls = []
    run_once(cfg.spool_dir, cfg.live_dir, lambda _job, action: calls.append(action), now=when)
    assert calls == ["add"]
    live = next(path for path in cfg.live_dir.iterdir() if not path.name.startswith("."))
    assert decode_job(
        live, live.read_bytes()).document["rrsets"][0]["name"] == full_key_name(cert["pubkey"], cert["issuer"]) + "."
    PendingStore(cfg.pending_dir).sweep(when + 3601)
    assert PendingStore(cfg.pending_dir).get(new_cert["pubkey"].split(".", 1)[0]) is None
    run_once(cfg.spool_dir, cfg.live_dir, lambda _job, action: calls.append(action), now=when + 3601)
    assert calls == ["add"]


def test_failed_add_stays_queued(tmp_path):
    cfg = settings(tmp_path)
    _cert, job = issued({"lifetime": 5, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    submit(cfg.spool_dir, job)

    def send(_job, _action):
        raise RuntimeError("knot down")

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW)
    assert len(list(cfg.spool_dir.glob("job*"))) == 1
    assert not cfg.live_dir.exists() or list(cfg.live_dir.glob("*")) == []
