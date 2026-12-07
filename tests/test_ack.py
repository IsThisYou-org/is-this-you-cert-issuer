"""The key TXT is published only after the app acks with the cert's key."""

import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_private_key

from cert_issuer.app import create_app
from cert_issuer.issue import IssueError, ack_cert, full_key_name
from cert_issuer.jcs import canonicalize
from cert_issuer.names import generate
from cert_issuer.pending import ACK_WINDOW, PendingStore
from cert_issuer.record import ALGORITHMS, ISSUER_ALG
from cert_issuer.spool import pending
from dnssec_validator import NameDoesNotExist
from tests.helpers import claim, settings, signed_ds

_NOW = 1_700_000_000


def test_ack_in_time_publishes_and_repeat_is_harmless(tmp_path):
    cfg = settings(tmp_path)
    client = create_app(cfg, check_dns=lambda: True, lookup=signed_ds).test_client()
    issued = client.post("/v1/certs", json={"lifetime": 90, "payload": _payload()}).get_json()
    cert, key = issued["cert"], issued["key"]
    assert pending(cfg.spool_dir) == []
    assert PendingStore(cfg.pending_dir).get(cert["pubkey"].split(".", 1)[0]) is not None

    first = client.post("/v1/certs/ack", json=_ack(cert, key))
    assert first.status_code == 200
    assert first.headers.get("Location") is None
    assert first.get_json() == {"pubkey": cert["pubkey"]}
    assert len(pending(cfg.spool_dir)) == 1
    record = PendingStore(cfg.pending_dir).get(cert["pubkey"].split(".", 1)[0])
    assert record is not None and record.acked and record.job is None

    again = client.post("/v1/certs/ack", json=_ack(cert, key))
    assert again.status_code == 200
    assert again.get_json()["pubkey"] == cert["pubkey"]
    assert len(pending(cfg.spool_dir)) == 1


def test_late_ack_is_rejected_and_dropped(tmp_path):
    cfg = settings(tmp_path)
    client = create_app(cfg, check_dns=lambda: True, lookup=signed_ds).test_client()
    issued = client.post("/v1/certs", json={"payload": _payload()}).get_json()
    cert, key = issued["cert"], issued["key"]
    path = cfg.pending_dir / cert["pubkey"].split(".", 1)[0]
    stored = json.loads(path.read_text(encoding="utf-8"))
    stored["issued_at"] = _NOW - ACK_WINDOW - 1
    path.write_text(json.dumps(stored), encoding="utf-8")

    late = client.post("/v1/certs/ack", json=_ack(cert, key))
    assert late.status_code == 400
    assert late.get_json()["error"] == "ack_late"
    assert not path.exists()
    assert pending(cfg.spool_dir) == []


def test_unknown_key_and_bad_signature(tmp_path):
    cfg = settings(tmp_path)
    client = create_app(cfg, check_dns=lambda: True, lookup=signed_ds).test_client()
    unknown = client.post("/v1/certs/ack", json={"cert": {"pubkey": "nope", "sig": "AA"}, "sig": "AA"})
    assert unknown.status_code == 400
    assert unknown.get_json()["error"] == "not_our_cert"

    issued = client.post("/v1/certs", json={"payload": _payload()}).get_json()
    body = _ack(issued["cert"], issued["key"])
    body["sig"] = "A" * 128
    bad = client.post("/v1/certs/ack", json=body)
    assert bad.status_code == 400
    assert bad.get_json()["error"] == "bad_signature"
    assert pending(cfg.spool_dir) == []
    assert (cfg.pending_dir / issued["cert"]["pubkey"].split(".", 1)[0]).is_file()

    other = generate("iss1.example.com", _NOW)
    missing = client.post(
        "/v1/certs/ack",
        json=_ack({
            "pubkey": f"{other}.iss1",
            "issuer": "example.com",
            "sig": "AA"
        }, issued["key"]),
    )
    assert missing.status_code == 400
    assert missing.get_json()["error"] == "ack_unknown"


def test_revoke_while_pending_drops_the_entry(tmp_path):
    cfg = settings(tmp_path)
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == f"{user_name}.signed.example" and rrtype == "TXT":
            return [["ES256", _user_spki(user)]]
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    client = create_app(cfg, check_dns=lambda: True, lookup=lookup).test_client()
    issued = client.post("/v1/certs", json={"payload": _payload()}).get_json()
    cert = issued["cert"]
    revoked = client.post("/v1/certs/revoke", json=_user_request(user, user_name, cert))
    assert revoked.status_code == 200
    assert revoked.get_json() == {"pubkey": cert["pubkey"]}
    assert not (cfg.pending_dir / cert["pubkey"].split(".", 1)[0]).exists()
    assert pending(cfg.spool_dir) == []

    later = client.post("/v1/certs/ack", json=_ack(cert, issued["key"]))
    assert later.status_code == 400
    assert later.get_json()["error"] == "ack_unknown"


def test_pending_list_survives_a_new_process(tmp_path):
    cfg = settings(tmp_path)
    first = create_app(cfg, check_dns=lambda: True, lookup=signed_ds).test_client()
    issued = first.post("/v1/certs", json={"payload": _payload()}).get_json()
    label = issued["cert"]["pubkey"].split(".", 1)[0]
    assert PendingStore(cfg.pending_dir).get(label) is not None

    second = create_app(cfg, check_dns=lambda: True, lookup=signed_ds).test_client()
    acked = second.post("/v1/certs/ack", json=_ack(issued["cert"], issued["key"]))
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


def test_ack_library_clock_rejects_a_late_request(tmp_path):
    cfg = settings(tmp_path)
    client = create_app(cfg, check_dns=lambda: True, lookup=signed_ds).test_client()
    issued = client.post("/v1/certs", json={"payload": _payload()}).get_json()
    with pytest.raises(IssueError) as caught:
        ack_cert(_ack(issued["cert"], issued["key"]), cfg, now=int(issued["cert"]["start"]) + ACK_WINDOW + 1)
    assert caught.value.error == "ack_late"


def test_refresh_key_waits_for_its_own_ack(tmp_path):
    import time
    from pathlib import Path

    from cert_issuer.issue import issue_cert
    from cert_issuer.record import public_key_txt
    from cert_issuer.spool import decode_job, submit

    cfg = settings(tmp_path)
    issued_at = int(time.time())
    cert, job = issue_cert(
        {
            "lifetime": 90,
            "payload": claim(now=issued_at, until=4_000_000_000)
        },
        cfg,
        now=issued_at,
        lookup=signed_ds,
    )
    submit(cfg.spool_dir, job)
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)
    issuer_key = _public_from_job(job)

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == full_key_name(cert["pubkey"], cert["issuer"]):
            return [[part.decode("ascii") for part in public_key_txt(issuer_key).strings]]
        if name == f"{user_name}.{cert['payload']['domain']}":
            return [["ES256", _user_spki(user)]]
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    client = create_app(cfg, check_dns=lambda: True, lookup=lookup).test_client()
    before = len(pending(cfg.spool_dir))
    refreshed = client.post("/v1/certs/refresh", json=_user_request(user, user_name, cert, lifetime=30))
    assert refreshed.status_code == 201
    body = refreshed.get_json()
    assert body["cert"]["pubkey"] != cert["pubkey"]
    assert len(pending(cfg.spool_dir)) == before
    acked = client.post("/v1/certs/ack", json=_ack(body["cert"], body["key"]))
    assert acked.status_code == 200
    assert len(pending(cfg.spool_dir)) == before + 1
    key_id = body["cert"]["pubkey"].split(".", 1)[0]
    names = [decode_job(Path("job"), path.read_bytes()).document["live_name"] for path in pending(cfg.spool_dir)]
    assert any(name.startswith(key_id) for name in names)


def _payload():
    return claim(now=_NOW, until=4_000_000_000)


def _ack(cert, key_b64):
    private = load_der_private_key(base64.b64decode(key_b64), password=None)
    body = {"cert": cert}
    body["sig"] = _sign(private, ISSUER_ALG, body)
    return body


def _user_request(user, user_name, cert, lifetime=None):
    body = {"cert": cert, "pubkey": user_name}
    if lifetime is not None:
        body["lifetime"] = lifetime
    body["sig"] = _sign(user, ALGORITHMS["ES256"], body)
    return body


def _sign(private_key, alg, obj) -> str:
    der_sig = private_key.sign(canonicalize(obj), ec.ECDSA(alg.hash()))
    part_r, part_s = decode_dss_signature(der_sig)
    raw = part_r.to_bytes(alg.size, "big") + part_s.to_bytes(alg.size, "big")
    return base64.b64encode(raw).decode("ascii")


def _user_spki(private_key) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    der = private_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode("ascii")


def _public_from_job(job):
    from pathlib import Path

    import dns.rdataclass
    import dns.rdata
    import dns.rdatatype
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    from cert_issuer.spool import decode_job

    item = decode_job(Path("job"), job).document["rrsets"][0]
    wire = base64.b64decode(item["wire"][0])
    rdata = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.TXT, wire, 0, len(wire))
    strings = [part.decode("ascii") for part in rdata.strings]
    return load_der_public_key(base64.b64decode(strings[1], validate=True))
