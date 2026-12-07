"""Stateless refresh. The new cert carries the issuer's current api."""

import base64
from pathlib import Path

import dns.rdataclass
import pytest
import dns.rdata
import dns.rdatatype
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

from cert_issuer.app import create_app
from cert_issuer.issue import IssueError, full_key_name, issue_cert, refresh_cert
from cert_issuer.jcs import canonicalize
from cert_issuer.names import generate
from cert_issuer.record import ALGORITHMS, ISSUER_ALG, public_key_txt
from cert_issuer.spool import decode_job
from tests.helpers import claim, settings, signed_ds

_NOW = 1_700_000_000


def test_refresh_copies_payload_and_writes_the_current_api(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issue_cert(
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
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)
    domain = cert["payload"]["domain"]

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == full_key_name(cert["pubkey"], cert["issuer"]):
            return _txt(name, public_key_txt(issuer_key))
        if name == f"{user_name}.{domain}":
            return _txt(name, _user_txt(user.public_key()))
        raise AssertionError(name)

    body = {"cert": cert, "pubkey": user_name, "lifetime": 30}
    body["sig"] = _sign(user, ALGORITHMS["ES256"], body)
    refreshed, new_job = refresh_cert(body, cfg, now=_NOW + 10, lookup=lookup)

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
    assert decode_job(Path("job"), new_job).expires_at == refreshed["expiry"]

    request = _request(user, user_name, cert, lifetime=100)
    capped, _job = refresh_cert(request, cfg, now=_NOW + 1_000_000 - 5, lookup=lookup)
    assert capped["expiry"] == cert["payload"]["until"]
    assert capped["api"] == "api"


def test_refresh_after_until_is_refused(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issue_cert(
        {"payload": claim(now=_NOW, until=_NOW + 100)},
        cfg,
        now=_NOW,
        lookup=signed_ds,
    )
    lookup = _issuer_only(cert, job)
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)
    with pytest.raises(IssueError) as caught:
        refresh_cert(_request(user, user_name, cert), cfg, now=_NOW + 100, lookup=lookup)
    assert caught.value.status == 400
    assert caught.value.error == "contract_expired"


def test_bad_user_signature_and_missing_user_key(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issue_cert({"payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)
    domain = cert["payload"]["domain"]
    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))

    def lookup(name, rrtype):
        if name == full_key_name(cert["pubkey"], cert["issuer"]) and rrtype == "TXT":
            return _txt(name, public_key_txt(issuer_key))
        if name == f"{user_name}.{domain}" and rrtype == "TXT":
            return _txt(name, _user_txt(user.public_key()))
        return {"Status": 0, "AD": True, "Answer": []}

    request = _request(user, user_name, cert)
    request["sig"] = request["sig"][:-2] + ("AA" if not request["sig"].endswith("AA") else "BB")
    with pytest.raises(IssueError) as caught:
        refresh_cert(request, cfg, now=_NOW + 5, lookup=lookup)
    assert caught.value.status == 400
    assert caught.value.error == "bad_signature"

    def missing_user(name, rrtype):
        if name == full_key_name(cert["pubkey"], cert["issuer"]) and rrtype == "TXT":
            return _txt(name, public_key_txt(issuer_key))
        return {"Status": 0, "AD": False, "Answer": []}

    with pytest.raises(IssueError) as caught:
        refresh_cert(_request(user, user_name, cert), cfg, now=_NOW + 5, lookup=missing_user)
    assert caught.value.status == 400
    assert caught.value.error == "user_key_not_signed"


def test_a_cert_from_somewhere_else_is_refused(tmp_path):
    cfg = settings(tmp_path)
    seen = []

    def lookup(name, rrtype):
        seen.append(name)
        return signed_ds(name, rrtype)

    with pytest.raises(IssueError) as caught:
        refresh_cert(
            {
                "cert": {
                    "issuer": "other.example",
                    "pubkey": "nope",
                    "sig": "AA"
                },
                "pubkey": "nope",
                "sig": "AA"
            },
            cfg,
            now=_NOW,
            lookup=lookup,
        )
    assert caught.value.status == 400
    assert caught.value.error == "not_our_cert"
    assert seen == []


def test_refresh_http_is_not_a_redirect(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issue_cert(
        {
            "api": "shop",
            "payload": claim(now=_NOW, until=4_000_000_000)
        },
        cfg,
        now=_NOW,
        lookup=signed_ds,
    )
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)
    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))
    domain = cert["payload"]["domain"]

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == full_key_name(cert["pubkey"], cert["issuer"]):
            return _txt(name, public_key_txt(issuer_key))
        if name == f"{user_name}.{domain}":
            return _txt(name, _user_txt(user.public_key()))
        return {"Status": 0, "AD": True, "Answer": []}

    app = create_app(cfg, check_dns=lambda: True, lookup=lookup)
    client = app.test_client()
    response = client.post("/v1/certs/refresh", json=_request(user, user_name, cert, lifetime=20))
    assert response.status_code == 201
    assert response.headers.get("Location") is None
    body = response.get_json()
    assert body["api"] == "api"
    assert body["payload"]["domain"] == domain

    slash = client.post("/v1/certs/refresh/", json={})
    assert slash.status_code not in (301, 302, 303, 307, 308)
    assert slash.status_code == 400


def _request(user, user_name, cert, lifetime=None):
    body = {"cert": cert, "pubkey": user_name}
    if lifetime is not None:
        body["lifetime"] = lifetime
    body["sig"] = _sign(user, ALGORITHMS["ES256"], {key: value for key, value in body.items() if key != "sig"})
    return body


def _sign(private_key, alg, obj) -> str:
    der_sig = private_key.sign(canonicalize(obj), ec.ECDSA(alg.hash()))
    part_r, part_s = decode_dss_signature(der_sig)
    raw = part_r.to_bytes(alg.size, "big") + part_s.to_bytes(alg.size, "big")
    return base64.b64encode(raw).decode("ascii")


def _issuer_only(cert, job):
    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))

    def lookup(name, rrtype):
        if name == full_key_name(cert["pubkey"], cert["issuer"]) and rrtype == "TXT":
            return _txt(name, public_key_txt(issuer_key))
        return {"Status": 0, "AD": True, "Answer": []}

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
    presentation = f'"ES256" "{encoded}"'
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, presentation)


def _txt(name, rdata):
    return {
        "Status":
        0,
        "AD":
        True,
        "Answer": [{
            "name": name + ".",
            "type": 16,
            "typename": "TXT",
            "rdata": base64.b64encode(rdata.to_wire()).decode("ascii"),
        }],
    }
