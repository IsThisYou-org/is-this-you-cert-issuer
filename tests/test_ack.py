"""The key TXT is published only after an ack signed by a domain key."""

import base64
import json
from pathlib import Path

import dns.rdataclass
import dns.rdata
import dns.rdatatype
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cert_issuer.app import create_app
from cert_issuer.issue import IssueError, ack_cert, full_key_name
from cert_issuer.names import generate
from cert_issuer.record import public_key_txt
from cert_issuer.pending import ACK_WINDOW, PendingStore
from cert_issuer.spool import decode_job, pending, submit
from dnssec_validator import NameDoesNotExist
from tests.helpers import claim, issued, proof, protected_client, public_client, settings, signed_ds

_NOW = 1_700_000_000


def _clients(cfg, lookup):
    app = create_app(cfg, check_dns=lambda: True, lookup=lookup)
    return public_client(app), protected_client(app)


def test_ack_in_time_publishes_and_repeat_is_harmless(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    public, protected = _clients(cfg, lookup)
    issued_body = protected.post("/v1/sign", json={"payload": _payload()}).get_json()
    assert isinstance(issued_body["sig"], str) and issued_body["sig"]
    assert "key" not in issued_body
    assert pending(cfg.spool_dir) == []
    signed = issued_body

    first = public.post("/v1/ack", json=_proof(user, user_name, signed))
    assert first.status_code == 200
    assert first.headers.get("Location") is None
    assert first.get_json() == {"pubkey": signed["pubkey"]}
    assert len(pending(cfg.spool_dir)) == 1

    again = public.post("/v1/ack", json=_proof(user, user_name, signed))
    assert again.status_code == 200
    assert again.get_json()["pubkey"] == signed["pubkey"]
    assert len(pending(cfg.spool_dir)) == 1


def test_late_ack_is_rejected_and_dropped(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    public, protected = _clients(cfg, lookup)
    cert = protected.post("/v1/sign", json={"payload": _payload()}).get_json()
    path = cfg.pending_dir / cert["pubkey"].split(".", 1)[0]
    stored = json.loads(path.read_text(encoding="utf-8"))
    stored["issued_at"] = _NOW - ACK_WINDOW - 1
    path.write_text(json.dumps(stored), encoding="utf-8")

    late = public.post("/v1/ack", json=_proof(user, user_name, cert))
    assert late.status_code == 400
    assert late.get_json()["error"] == "ack_late"
    assert not path.exists()
    assert pending(cfg.spool_dir) == []


def test_unknown_key_and_bad_signature(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    public, protected = _clients(cfg, lookup)
    other = generate("iss1.example.com", _NOW)
    unknown = public.post(
        "/v1/ack",
        json=_proof(user, user_name, {
            "pubkey": f"{other}.iss1",
            "payload": _payload(),
            "sig": "AA"
        }),
    )
    assert unknown.status_code == 400
    assert unknown.get_json()["error"] == "ack_unknown"

    cert = protected.post("/v1/sign", json={"payload": _payload()}).get_json()
    signed = cert
    body = _proof(user, user_name, signed)
    body["sig"] = "A" * 88
    bad = public.post("/v1/ack", json=body)
    assert bad.status_code == 400
    assert bad.get_json()["error"] == "bad_signature"
    assert pending(cfg.spool_dir) == []
    assert (cfg.pending_dir / cert["pubkey"].split(".", 1)[0]).is_file()


def test_revoke_while_pending_drops_the_entry(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    public, protected = _clients(cfg, lookup)
    cert = protected.post("/v1/sign", json={"payload": _payload()}).get_json()
    revoked = public.post("/v1/revoke", json=_proof(user, user_name, cert, action="revoke"))
    assert revoked.status_code == 200
    assert revoked.get_json() == {"pubkey": cert["pubkey"]}
    assert not (cfg.pending_dir / cert["pubkey"].split(".", 1)[0]).exists()
    assert pending(cfg.spool_dir) == []

    later = public.post("/v1/ack", json=_proof(user, user_name, cert))
    assert later.status_code == 400
    assert later.get_json()["error"] == "ack_unknown"


def test_pending_list_survives_a_new_process(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    first = protected_client(create_app(cfg, check_dns=lambda: True, lookup=lookup))
    cert = first.post("/v1/sign", json={"payload": _payload()}).get_json()
    label = cert["pubkey"].split(".", 1)[0]
    assert PendingStore(cfg.pending_dir).get(label) is not None

    second = public_client(create_app(cfg, check_dns=lambda: True, lookup=lookup))
    acked = second.post("/v1/ack", json=_proof(user, user_name, cert))
    assert acked.status_code == 200
    assert len(pending(cfg.spool_dir)) == 1
    assert PendingStore(cfg.pending_dir).get(label).acked


def test_sweep_drops_an_expired_entry(tmp_path):
    cfg = settings(tmp_path)
    store = PendingStore(cfg.pending_dir)
    key_id = generate("iss1.example.com", _NOW)
    store.add(key_id, _NOW, b"job", b"spki", _NOW)
    store.sweep(_NOW + ACK_WINDOW + 5)
    assert store.get(key_id) is None
    assert list(cfg.pending_dir.iterdir()) == []


def test_action_must_match_the_path_and_is_signed(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    public, protected = _clients(cfg, lookup)
    cert = protected.post("/v1/sign", json={"payload": _payload()}).get_json()

    missing = public.post("/v1/ack", json=proof(user, user_name, "signed.example", {"cert": cert}, int(cert["start"])))
    assert missing.status_code == 400
    assert missing.get_json()["error"] == "bad_action"
    assert missing.get_json()["message"] == 'payload.action must be "ack" for POST /v1/ack'

    wrong = public.post("/v1/ack", json=_proof(user, user_name, cert, action="refresh"))
    assert wrong.status_code == 400
    assert wrong.get_json()["error"] == "bad_action"

    refresh = public.post("/v1/refresh", json=_proof(user, user_name, cert, action="ack"))
    assert refresh.status_code == 400
    body = refresh.get_json()
    assert body["error"] == "bad_action"
    assert body["message"] == 'payload.action must be "refresh" for POST /v1/refresh'

    revoke = public.post("/v1/revoke", json=_proof(user, user_name, cert, action="ack"))
    assert revoke.status_code == 400
    assert revoke.get_json()["message"] == 'payload.action must be "revoke" for POST /v1/revoke'

    tampered = _proof(user, user_name, cert, action="ack")
    tampered["payload"] = dict(tampered["payload"])
    tampered["payload"]["action"] = "refresh"
    changed = public.post("/v1/refresh", json=tampered)
    assert changed.status_code == 400
    assert changed.get_json()["error"] == "bad_signature"
    assert "sig" in changed.get_json()["message"]


def test_signed_object_window(tmp_path):
    cfg = settings(tmp_path)
    user = ec.generate_private_key(ec.SECP256R1())
    name = generate("user.example", _NOW)
    long = proof(user, name, "signed.example", {"cert": {}}, _NOW, window=3601)
    with pytest.raises(IssueError) as caught:
        ack_cert(long, cfg, lookup=signed_ds, now=_NOW)
    assert "one hour" in str(caught.value)

    stale = proof(user, name, "signed.example", {"action": "ack", "cert": {}}, _NOW - 120, window=60)
    with pytest.raises(IssueError) as caught:
        ack_cert(stale, cfg, lookup=signed_ds, now=_NOW)
    assert "expiry" in str(caught.value)


def test_ack_library_clock_rejects_a_late_request(tmp_path):
    cfg = settings(tmp_path)
    cert = protected_client(create_app(cfg, check_dns=lambda: True, lookup=signed_ds)).post("/v1/sign",
                                                                                            json={
                                                                                                "payload": _payload()
                                                                                            }).get_json()
    user, user_name, lookup = _domain_key()
    late = int(cert["start"]) + ACK_WINDOW + 1
    with pytest.raises(IssueError) as caught:
        ack_cert(
            _proof(user, user_name, cert, now=late),
            cfg,
            lookup=lookup,
            now=late,
        )
    assert caught.value.error == "ack_late"


def test_refresh_key_waits_for_its_own_ack(tmp_path):
    import time

    cfg = settings(tmp_path)
    issued_at = int(time.time())
    cert, job = issued(
        {
            "lifetime": 90,
            "payload": claim(now=issued_at, until=4_000_000_000)
        },
        cfg,
        now=issued_at,
        lookup=signed_ds,
    )
    submit(cfg.spool_dir, job)
    user, user_name, lookup = _domain_key(cert, job)
    client = public_client(create_app(cfg, check_dns=lambda: True, lookup=lookup))
    before = len(pending(cfg.spool_dir))
    refreshed = client.post("/v1/refresh", json=_proof(user, user_name, cert, lifetime=30, action="refresh"))
    assert refreshed.status_code == 201
    body = refreshed.get_json()
    assert body["pubkey"] != cert["pubkey"]
    assert isinstance(body["sig"], str) and body["sig"]
    assert len(pending(cfg.spool_dir)) == before
    acked = client.post("/v1/ack", json=_proof(user, user_name, body))
    assert acked.status_code == 200
    assert len(pending(cfg.spool_dir)) == before + 1
    key_id = body["pubkey"].split(".", 1)[0]
    names = [decode_job(Path("job"), path.read_bytes()).document["live_name"] for path in pending(cfg.spool_dir)]
    assert any(name.startswith(key_id) for name in names)


def _payload():
    return claim(now=_NOW, until=4_000_000_000)


def _domain_key(cert=None, job=None):
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)
    domain = "signed.example"
    issuer_rows = None
    issuer_name = None
    if cert is not None and job is not None:
        item = decode_job(Path("job"), job).document["rrsets"][0]
        wire = base64.b64decode(item["wire"][0])
        rdata = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.TXT, wire, 0, len(wire))
        issuer_rows = [part.decode("ascii") for part in rdata.strings]
        issuer_name = full_key_name(cert["pubkey"], cert["issuer"])

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == f"{user_name}.{domain}" and rrtype == "TXT":
            return [[part.decode("ascii") for part in public_key_txt(user.public_key()).strings]]
        if issuer_name is not None and name == issuer_name and rrtype == "TXT":
            return [issuer_rows]
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    return user, user_name, lookup


def _proof(user, user_name, cert, lifetime=None, now=None, action="ack"):
    import time

    stamp = int(time.time()) if now is None else now
    payload = {"action": action, "cert": cert}
    if lifetime is not None:
        payload["lifetime"] = lifetime
    domain = "signed.example"
    if isinstance(cert, dict) and isinstance(cert.get("payload"), dict) and "domain" in cert["payload"]:
        domain = cert["payload"]["domain"]
    return proof(user, user_name, domain, payload, stamp)
