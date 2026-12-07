"""A holder can queue deletion of the cert key. Expiry uses the same delete."""

import base64
from pathlib import Path

import dns.rdataclass
import dns.rdata
import dns.rdatatype
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

from cert_issuer.app import create_app
from cert_issuer.despool import run_once
from cert_issuer.issue import IssueError, full_key_name, issue_cert, revoke_cert
from cert_issuer.jcs import canonicalize
from cert_issuer.names import generate
from cert_issuer.record import ALGORITHMS, ISSUER_ALG, public_key_txt
from cert_issuer.spool import decode_job, pending, submit
from dnssec_validator import NameDoesNotExist
from tests.helpers import claim, settings, signed_ds

_NOW = 1_700_000_000


def test_revoke_queues_the_expiry_delete(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issue_cert({"lifetime": 90, "payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    submit(cfg.spool_dir, job)
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)
    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == full_key_name(cert["pubkey"], cert["issuer"]):
            return _rows(public_key_txt(issuer_key))
        if name == f"{user_name}.{cert['payload']['domain']}":
            return _rows(_user_txt(user.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    result = revoke_cert(_request(user, user_name, cert), cfg, lookup=lookup, now=_NOW)
    assert result == {"pubkey": cert["pubkey"]}
    stored = decode_job(pending(cfg.spool_dir)[0], pending(cfg.spool_dir)[0].read_bytes())
    assert stored.expires_at == 0

    calls = []

    def send(spooled, action):
        calls.append(action)

    run_once(cfg.spool_dir, cfg.live_dir, send, now=_NOW)
    assert calls == ["add", "delete"]
    assert not cfg.live_dir.exists() or list(cfg.live_dir.iterdir()) == []


def test_revoke_of_a_missing_key_is_refused(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issue_cert({"payload": claim(now=_NOW)}, cfg, now=_NOW, lookup=signed_ds)
    path = submit(cfg.spool_dir, job)
    before = path.read_bytes()
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    with pytest.raises(IssueError) as caught:
        revoke_cert(_request(user, user_name, cert), cfg, lookup=lookup, now=_NOW)
    assert caught.value.status == 400
    assert caught.value.error == "cert_key_invalid"
    assert path.read_bytes() == before


def test_revoke_http_is_not_a_redirect(tmp_path):
    cfg = settings(tmp_path)
    issued = 4_000_000_000 - 10_000
    cert, job = issue_cert({"payload": claim(now=issued, until=4_000_000_000)}, cfg, now=issued, lookup=signed_ds)
    submit(cfg.spool_dir, job)
    user = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", issued)
    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == full_key_name(cert["pubkey"], cert["issuer"]):
            return _rows(public_key_txt(issuer_key))
        if name == f"{user_name}.{cert['payload']['domain']}":
            return _rows(_user_txt(user.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    client = create_app(cfg, check_dns=lambda: True, lookup=lookup).test_client()
    response = client.post("/v1/certs/revoke", json=_request(user, user_name, cert))
    assert response.status_code == 200
    assert response.headers.get("Location") is None
    assert response.get_json()["pubkey"] == cert["pubkey"]

    slash = client.post("/v1/certs/revoke/", json={})
    assert slash.status_code not in (301, 302, 303, 307, 308)


def _request(user, user_name, cert):
    body = {"cert": cert, "pubkey": user_name}
    body["sig"] = _sign(user, body)
    return body


def _sign(private_key, obj) -> str:
    alg = ALGORITHMS["ES256"]
    der_sig = private_key.sign(canonicalize(obj), ec.ECDSA(alg.hash()))
    part_r, part_s = decode_dss_signature(der_sig)
    raw = part_r.to_bytes(alg.size, "big") + part_s.to_bytes(alg.size, "big")
    return base64.b64encode(raw).decode("ascii")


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
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, f'"ES256" "{encoded}"')


def _rows(rdata):
    return [[part.decode("ascii") for part in rdata.strings]]
