"""The key TXT is published only after an ack signed by a domain key."""

import base64
import json
from pathlib import Path

import dns.rdataclass
import dns.rdata
import dns.rdatatype
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cert_issuer.app import create_app
from cert_issuer.issue import IssueError, ack_cert, full_key_name
from cert_issuer.names import generate
from cert_issuer.pending import ACK_WINDOW, PendingStore
from cert_issuer.spool import decode_job, pending, submit
from dnssec_validator import NameDoesNotExist
from tests.helpers import app_key, claim, issued, proof, settings, sign_cert, signed_ds

_NOW = 1_700_000_000


def test_ack_in_time_publishes_and_repeat_is_harmless(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    client = create_app(cfg, check_dns=lambda: True, lookup=lookup).test_client()
    private, spki, alg = app_key()
    issued_body = client.post("/v1/certs", json={"key": spki, "payload": _payload()}).get_json()
    assert "sig" not in issued_body
    assert "key" not in issued_body
    assert pending(cfg.spool_dir) == []
    signed = sign_cert(private, alg, issued_body)

    first = client.post("/v1/certs/ack", json=_proof(user, user_name, signed))
    assert first.status_code == 200
    assert first.headers.get("Location") is None
    assert first.get_json() == {"pubkey": signed["pubkey"]}
    assert len(pending(cfg.spool_dir)) == 1

    again = client.post("/v1/certs/ack", json=_proof(user, user_name, signed))
    assert again.status_code == 200
    assert again.get_json()["pubkey"] == signed["pubkey"]
    assert len(pending(cfg.spool_dir)) == 1


def test_late_ack_is_rejected_and_dropped(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    client = create_app(cfg, check_dns=lambda: True, lookup=lookup).test_client()
    _private, spki, _alg = app_key()
    cert = client.post("/v1/certs", json={"key": spki, "payload": _payload()}).get_json()
    path = cfg.pending_dir / cert["pubkey"].split(".", 1)[0]
    stored = json.loads(path.read_text(encoding="utf-8"))
    stored["issued_at"] = _NOW - ACK_WINDOW - 1
    path.write_text(json.dumps(stored), encoding="utf-8")

    late = client.post("/v1/certs/ack", json=_proof(user, user_name, cert))
    assert late.status_code == 400
    assert late.get_json()["error"] == "ack_late"
    assert not path.exists()
    assert pending(cfg.spool_dir) == []


def test_unknown_key_and_bad_signature(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    client = create_app(cfg, check_dns=lambda: True, lookup=lookup).test_client()
    other = generate("iss1.example.com", _NOW)
    unknown = client.post(
        "/v1/certs/ack",
        json=_proof(user, user_name, {
            "pubkey": f"{other}.iss1",
            "payload": _payload(),
            "sig": "AA"
        }),
    )
    assert unknown.status_code == 400
    assert unknown.get_json()["error"] == "ack_unknown"

    private, spki, alg = app_key()
    cert = client.post("/v1/certs", json={"key": spki, "payload": _payload()}).get_json()
    signed = sign_cert(private, alg, cert)
    body = _proof(user, user_name, signed)
    body["sig"] = "A" * 88
    bad = client.post("/v1/certs/ack", json=body)
    assert bad.status_code == 400
    assert bad.get_json()["error"] == "bad_signature"
    assert pending(cfg.spool_dir) == []
    assert (cfg.pending_dir / cert["pubkey"].split(".", 1)[0]).is_file()


def test_revoke_while_pending_drops_the_entry(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    client = create_app(cfg, check_dns=lambda: True, lookup=lookup).test_client()
    _private, spki, _alg = app_key()
    cert = client.post("/v1/certs", json={"key": spki, "payload": _payload()}).get_json()
    revoked = client.post("/v1/certs/revoke", json=_proof(user, user_name, cert))
    assert revoked.status_code == 200
    assert revoked.get_json() == {"pubkey": cert["pubkey"]}
    assert not (cfg.pending_dir / cert["pubkey"].split(".", 1)[0]).exists()
    assert pending(cfg.spool_dir) == []

    later = client.post("/v1/certs/ack", json=_proof(user, user_name, cert))
    assert later.status_code == 400
    assert later.get_json()["error"] == "ack_unknown"


def test_pending_list_survives_a_new_process(tmp_path):
    cfg = settings(tmp_path)
    user, user_name, lookup = _domain_key()
    first = create_app(cfg, check_dns=lambda: True, lookup=lookup).test_client()
    private, spki, alg = app_key()
    cert = first.post("/v1/certs", json={"key": spki, "payload": _payload()}).get_json()
    label = cert["pubkey"].split(".", 1)[0]
    assert PendingStore(cfg.pending_dir).get(label) is not None

    second = create_app(cfg, check_dns=lambda: True, lookup=lookup).test_client()
    acked = second.post("/v1/certs/ack", json=_proof(user, user_name, sign_cert(private, alg, cert)))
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


def test_signed_object_window(tmp_path):
    cfg = settings(tmp_path)
    user = ec.generate_private_key(ec.SECP384R1())
    name = generate("user.example", _NOW)
    long = proof(user, name, "signed.example", {"cert": {}}, _NOW, window=3601)
    with pytest.raises(IssueError) as caught:
        ack_cert(long, cfg, lookup=signed_ds, now=_NOW)
    assert "one hour" in str(caught.value)

    stale = proof(user, name, "signed.example", {"cert": {}}, _NOW - 120, window=60)
    with pytest.raises(IssueError) as caught:
        ack_cert(stale, cfg, lookup=signed_ds, now=_NOW)
    assert "expired" in str(caught.value)


def test_ack_library_clock_rejects_a_late_request(tmp_path):
    cfg = settings(tmp_path)
    client = create_app(cfg, check_dns=lambda: True, lookup=signed_ds).test_client()
    _private, spki, _alg = app_key()
    cert = client.post("/v1/certs", json={"key": spki, "payload": _payload()}).get_json()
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
    client = create_app(cfg, check_dns=lambda: True, lookup=lookup).test_client()
    before = len(pending(cfg.spool_dir))
    private, spki, alg = app_key()
    refreshed = client.post("/v1/certs/refresh", json=_proof(user, user_name, cert, key=spki, lifetime=30))
    assert refreshed.status_code == 201
    body = refreshed.get_json()
    assert body["pubkey"] != cert["pubkey"]
    assert "sig" not in body
    assert len(pending(cfg.spool_dir)) == before
    acked = client.post("/v1/certs/ack", json=_proof(user, user_name, sign_cert(private, alg, body)))
    assert acked.status_code == 200
    assert len(pending(cfg.spool_dir)) == before + 1
    key_id = body["pubkey"].split(".", 1)[0]
    names = [decode_job(Path("job"), path.read_bytes()).document["live_name"] for path in pending(cfg.spool_dir)]
    assert any(name.startswith(key_id) for name in names)


def _payload():
    return claim(now=_NOW, until=4_000_000_000)


def _domain_key(cert=None, job=None):
    user = ec.generate_private_key(ec.SECP384R1())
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
            return [["ES384", _user_spki(user)]]
        if issuer_name is not None and name == issuer_name and rrtype == "TXT":
            return [issuer_rows]
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    return user, user_name, lookup


def _proof(user, user_name, cert, key=None, lifetime=None, now=None):
    import time

    stamp = int(time.time()) if now is None else now
    payload = {"cert": cert}
    if key is not None:
        payload["key"] = key
    if lifetime is not None:
        payload["lifetime"] = lifetime
    domain = "signed.example"
    if isinstance(cert, dict) and isinstance(cert.get("payload"), dict) and "domain" in cert["payload"]:
        domain = cert["payload"]["domain"]
    return proof(user, user_name, domain, payload, stamp)


def _user_spki(private_key) -> str:
    der = private_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode("ascii")
