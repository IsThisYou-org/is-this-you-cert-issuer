"""Stateless refresh. The new cert carries the issuer's current api."""

import base64
from pathlib import Path

import dns.rdataclass
import pytest
import dns.rdata
import dns.rdatatype
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

from cert_issuer.app import create_app
from cert_issuer.despool import run_once
from cert_issuer.issue import (
    IssueError,
    expired_key_name,
    full_key_name,
    refresh_cert,
    revoke_cert,
)
from cert_issuer.names import generate
from cert_issuer.record import ISSUER_ALG, public_key_txt
from cert_issuer.spool import decode_job, pending, submit
from dnssec_validator import NameDoesNotExist
from tests.helpers import claim, issued, proof, public_client, settings, signed_ds

_NOW = 1_700_000_000


def test_refresh_copies_payload_and_writes_the_current_api(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issued(
        {
            "api": "shop",
            "lifetime": 90,
            "payload": claim(now=_NOW, color="#336699", label="Age")
        },
        cfg,
        now=_NOW,
        lookup=signed_ds,
    )
    assert cert["api"] == "shop"
    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)
    domain = cert["payload"]["domain"]

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name in (full_key_name(cert["pubkey"], cert["issuer"]), expired_key_name(cert["pubkey"], cert["issuer"])):
            return _rows(public_key_txt(issuer_key))
        if name == f"{user_name}.{domain}":
            return _rows(_user_txt(user.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    refreshed, new_job = refresh_cert(
        proof(user, user_name, domain, {
            "cert": cert,
            "lifetime": 30
        }, _NOW + 10),
        cfg,
        now=_NOW + 10,
        lookup=lookup,
    )

    assert refreshed["pubkey"] != cert["pubkey"]
    assert refreshed["api"] == cfg.api
    assert refreshed["api"] == "api"
    assert refreshed["issuer"] == cert["issuer"]
    assert refreshed["start"] == _NOW + 10
    assert refreshed["expiry"] == _NOW + 40
    assert refreshed["payload"] == cert["payload"]
    assert refreshed["payload"]["domain"] == "signed.example"
    assert refreshed["payload"]["until"] == _NOW + 1_000_000
    assert "reqid" not in refreshed
    assert decode_job(Path("job"), new_job).expires_at == refreshed["expiry"] + cfg.refresh_grace

    when = _NOW + 1_000_000 - 5
    request = _request(user, user_name, cert, lifetime=100, now=when)
    capped, _job = refresh_cert(request, cfg, now=when, lookup=lookup)
    assert capped["expiry"] == cert["payload"]["until"]
    assert capped["api"] == "api"


def test_refresh_before_expiry_reads_the_live_name(tmp_path):
    cfg = settings(tmp_path, refresh_grace=80)
    cert, job = issued({"lifetime": 40, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)
    seen = []
    refresh_cert(
        _request(user, user_name, cert, lifetime=30),
        cfg,
        now=cert["expiry"] - 1,
        lookup=_asking(seen, cert, job, user, user_name, full_key_name(cert["pubkey"], cert["issuer"])),
    )
    live = full_key_name(cert["pubkey"], cert["issuer"])
    assert live in seen
    assert expired_key_name(cert["pubkey"], cert["issuer"]) not in seen


def test_reregistered_domain_refuses_the_refresh(tmp_path, monkeypatch):
    cfg = settings(tmp_path)
    cert, job = issued({"lifetime": 40, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)
    monkeypatch.setattr("cert_issuer.issue.registration_time", lambda domain: _NOW + 1)
    with pytest.raises(IssueError) as caught:
        refresh_cert(
            _request(user, user_name, cert),
            cfg,
            now=_NOW + 5,
            lookup=_asking([], cert, job, user, user_name, full_key_name(cert["pubkey"], cert["issuer"])),
        )
    assert caught.value.status == 403
    assert caught.value.error == "domain_reregistered"

    monkeypatch.setattr("cert_issuer.issue.registration_time", lambda domain: _NOW)
    refreshed, _job = refresh_cert(
        _request(user, user_name, cert, now=_NOW + 5),
        cfg,
        now=_NOW + 5,
        lookup=_asking([], cert, job, user, user_name, full_key_name(cert["pubkey"], cert["issuer"])),
    )
    assert refreshed["payload"] == cert["payload"]


def test_refresh_just_after_expiry_reads_the_expired_name(tmp_path):
    grace = 80
    cfg = settings(tmp_path, refresh_grace=grace, cert_default_lifetime=30)
    until = _NOW + 200
    cert, job = issued(
        {
            "lifetime": 40,
            "payload": claim(now=_NOW, until=until)
        },
        cfg,
        now=_NOW,
        lookup=signed_ds,
    )
    assert cert["expiry"] == _NOW + 40
    assert decode_job(Path("job"), job).expires_at == cert["expiry"] + grace
    assert decode_job(Path("job"), job).document["expired"]["name"].startswith("exp-")
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)
    seen = []
    expired = expired_key_name(cert["pubkey"], cert["issuer"])
    refreshed, new_job = refresh_cert(
        _request(user, user_name, cert, lifetime=30),
        cfg,
        now=cert["expiry"] + 1,
        lookup=_asking(seen, cert, job, user, user_name, expired),
    )
    assert expired in seen
    assert full_key_name(cert["pubkey"], cert["issuer"]) not in seen
    assert refreshed["start"] == cert["expiry"] + 1
    assert refreshed["expiry"] == refreshed["start"] + 30
    assert refreshed["expiry"] < until
    assert refreshed["payload"] == cert["payload"]
    assert decode_job(Path("job"), new_job).expires_at == refreshed["expiry"] + grace


def test_refresh_of_an_expired_cert_ignores_the_live_name(tmp_path):
    cfg = settings(tmp_path, refresh_grace=80)
    cert, job = issued({"lifetime": 40, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)
    live = full_key_name(cert["pubkey"], cert["issuer"])
    with pytest.raises(IssueError) as caught:
        refresh_cert(
            _request(user, user_name, cert),
            cfg,
            now=cert["expiry"] + 1,
            lookup=_asking([], cert, job, user, user_name, live),
        )
    assert caught.value.status == 400
    assert caught.value.error == "cert_key_invalid"


def test_refresh_after_grace_is_refused(tmp_path):
    grace = 50
    cfg = settings(tmp_path, refresh_grace=grace)
    cert, _job = issued(
        {
            "lifetime": 40,
            "payload": claim(now=_NOW, until=_NOW + 10_000)
        },
        cfg,
        now=_NOW,
        lookup=signed_ds,
    )
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)

    def gone(name, rrtype):
        if name == f"{user_name}.{cert['payload']['domain']}" and rrtype == "TXT":
            return _rows(_user_txt(user.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    with pytest.raises(IssueError) as caught:
        refresh_cert(
            _request(user, user_name, cert),
            cfg,
            now=cert["expiry"] + grace + 1,
            lookup=gone,
        )
    assert caught.value.status == 400
    assert caught.value.error == "cert_key_invalid"


def test_revoke_of_a_live_cert_rejects_a_later_refresh(tmp_path):
    grace = 100
    cfg = settings(tmp_path, refresh_grace=grace)
    cert, job = issued(
        {
            "lifetime": 40,
            "payload": claim(now=_NOW, until=_NOW + 10_000)
        },
        cfg,
        now=_NOW,
        lookup=signed_ds,
    )
    submit(cfg.spool_dir, job)
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)
    seen = []
    result = revoke_cert(
        _request(user, user_name, cert),
        cfg,
        lookup=_asking(seen, cert, job, user, user_name, full_key_name(cert["pubkey"], cert["issuer"])),
        now=cert["expiry"] - 5,
    )
    assert result == {"pubkey": cert["pubkey"]}
    assert full_key_name(cert["pubkey"], cert["issuer"]) in seen
    stored = decode_job(pending(cfg.spool_dir)[0], pending(cfg.spool_dir)[0].read_bytes())
    assert stored.expires_at == 0

    calls = []

    def send(_spooled, action):
        calls.append(action)

    run_once(cfg.spool_dir, cfg.live_dir, send, now=cert["expiry"] - 5)
    assert calls == ["add", "delete"]

    def gone(name, rrtype):
        if name == f"{user_name}.{cert['payload']['domain']}" and rrtype == "TXT":
            return _rows(_user_txt(user.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    with pytest.raises(IssueError) as caught:
        refresh_cert(_request(user, user_name, cert), cfg, now=cert["expiry"] + 1, lookup=gone)
    assert caught.value.status == 400
    assert caught.value.error == "cert_key_invalid"


def test_revoke_during_grace_reads_the_expired_name(tmp_path):
    grace = 100
    cfg = settings(tmp_path, refresh_grace=grace)
    cert, job = issued(
        {
            "lifetime": 40,
            "payload": claim(now=_NOW, until=_NOW + 10_000)
        },
        cfg,
        now=_NOW,
        lookup=signed_ds,
    )
    submit(cfg.spool_dir, job)

    def send(_spooled, _action):
        return None

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW)
    run_once(cfg.spool_dir, cfg.live_dir, send, now=cert["expiry"])
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)
    seen = []
    expired = expired_key_name(cert["pubkey"], cert["issuer"])
    result = revoke_cert(
        _request(user, user_name, cert),
        cfg,
        lookup=_asking(seen, cert, job, user, user_name, expired),
        now=cert["expiry"] + 1,
    )
    assert result == {"pubkey": cert["pubkey"]}
    assert expired in seen
    live_path = next(cfg.live_dir.iterdir())
    stored = decode_job(live_path, live_path.read_bytes())
    assert stored.expires_at == 0


def test_refresh_after_until_is_refused(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issued(
        {"payload": claim(now=_NOW, until=_NOW + 100)},
        cfg,
        now=_NOW,
        lookup=signed_ds,
    )
    issuer_lookup = _issuer_only(cert, job)
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)
    when = _NOW + 100

    def lookup(name, rrtype):
        if name == f"{user_name}.{cert['payload']['domain']}" and rrtype == "TXT":
            return _rows(_user_txt(user.public_key()))
        return issuer_lookup(name, rrtype)

    with pytest.raises(IssueError) as caught:
        refresh_cert(_request(user, user_name, cert, now=when), cfg, now=when, lookup=lookup)
    assert caught.value.status == 400
    assert caught.value.error == "contract_expired"


def test_bad_user_signature_and_missing_user_key(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issued({"payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)
    domain = cert["payload"]["domain"]
    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))

    def lookup(name, rrtype):
        if name == full_key_name(cert["pubkey"], cert["issuer"]) and rrtype == "TXT":
            return _rows(public_key_txt(issuer_key))
        if name == f"{user_name}.{domain}" and rrtype == "TXT":
            return _rows(_user_txt(user.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    request = _request(user, user_name, cert)
    request["sig"] = request["sig"][:-2] + ("AA" if not request["sig"].endswith("AA") else "BB")
    with pytest.raises(IssueError) as caught:
        refresh_cert(request, cfg, now=_NOW + 5, lookup=lookup)
    assert caught.value.status == 400
    assert caught.value.error == "bad_signature"

    def missing_user(name, rrtype):
        if name == full_key_name(cert["pubkey"], cert["issuer"]) and rrtype == "TXT":
            return _rows(public_key_txt(issuer_key))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    with pytest.raises(IssueError) as caught:
        refresh_cert(_request(user, user_name, cert), cfg, now=_NOW + 5, lookup=missing_user)
    assert caught.value.status == 400
    assert caught.value.error == "user_key_not_signed"


def test_a_cert_from_somewhere_else_is_refused(tmp_path):
    cfg = settings(tmp_path)
    seen = []
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", _NOW)
    foreign = {
        "issuer": "other.example",
        "pubkey": "nope",
        "api": "api",
        "start": _NOW,
        "expiry": _NOW + 10,
        "payload": {
            "domain": "signed.example",
            "cert": ["age_18-20"],
            "until": _NOW + 100
        },
        "sig": "AA",
    }

    def lookup(name, rrtype):
        seen.append((name, rrtype))
        if name == f"{user_name}.signed.example" and rrtype == "TXT":
            return _rows(_user_txt(user.public_key()))
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    with pytest.raises(IssueError) as caught:
        refresh_cert(proof(user, user_name, "signed.example", {"cert": foreign}, _NOW), cfg, now=_NOW, lookup=lookup)
    assert caught.value.status == 400
    assert caught.value.error == "not_our_cert"
    assert all(name != "other.example" for name, _rrtype in seen)


def test_refresh_http_is_not_a_redirect(tmp_path):
    cfg = settings(tmp_path)
    issued_at = 4_000_000_000 - 10_000
    cert, job = issued(
        {
            "api": "shop",
            "payload": claim(now=issued_at, until=4_000_000_000)
        },
        cfg,
        now=issued_at,
        lookup=signed_ds,
    )
    user = ec.generate_private_key(ec.SECP384R1())
    user_name = generate("user.example", issued_at)
    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))
    domain = cert["payload"]["domain"]

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == full_key_name(cert["pubkey"], cert["issuer"]):
            return _rows(public_key_txt(issuer_key))
        if name == f"{user_name}.{domain}":
            return _rows(_user_txt(user.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    app = create_app(cfg, check_dns=lambda: True, lookup=lookup)
    client = public_client(app)
    response = client.post(
        "/v1/refresh",
        json=_request(user, user_name, cert, lifetime=20, now=int(__import__("time").time())),
    )
    assert response.status_code == 201
    assert response.headers.get("Location") is None
    body = response.get_json()
    assert body["api"] == "api"
    assert body["payload"]["domain"] == domain
    assert isinstance(body["sig"], str) and body["sig"]
    assert "key" not in body
    assert pending(cfg.spool_dir) == []

    slash = client.post("/v1/refresh/", json={})
    assert slash.status_code not in (301, 302, 303, 307, 308)
    assert slash.status_code == 400


def _request(user, user_name, cert, lifetime=None, now=_NOW):
    payload = {"cert": cert}
    if lifetime is not None:
        payload["lifetime"] = lifetime
    domain = cert["payload"].get("domain", "signed.example")
    return proof(user, user_name, domain, payload, now)


def _asking(seen, cert, job, user, user_name, issuer_name):
    """Lookup that publishes the issuer key only at ``issuer_name``."""

    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))
    domain = cert["payload"]["domain"]

    def lookup(name, rrtype):
        if rrtype == "TXT":
            seen.append(name)
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == issuer_name:
            return _rows(public_key_txt(issuer_key))
        if name == f"{user_name}.{domain}":
            return _rows(_user_txt(user.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    return lookup


def _issuer_only(cert, job):
    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))
    names = {
        full_key_name(cert["pubkey"], cert["issuer"]),
        expired_key_name(cert["pubkey"], cert["issuer"]),
    }

    def lookup(name, rrtype):
        if name in names and rrtype == "TXT":
            return _rows(public_key_txt(issuer_key))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    return lookup


def _public_key(job, full_name):
    decoded = decode_job(Path("job"), job)
    item = decoded.document["rrsets"][0]
    assert item["name"] == full_name + "."
    wire = base64.b64decode(item["wire"][0])
    rdata = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.TXT, wire, 0, len(wire))
    strings = [part.decode("ascii") for part in rdata.strings]
    assert strings[0] == ISSUER_ALG.name
    return load_der_public_key(base64.b64decode(strings[1], validate=True))


def _user_txt(public_key):
    der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    encoded = base64.b64encode(der).decode("ascii")
    presentation = f'"ES384" "{encoded}"'
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, presentation)


def _rows(rdata):
    return [[part.decode("ascii") for part in rdata.strings]]
