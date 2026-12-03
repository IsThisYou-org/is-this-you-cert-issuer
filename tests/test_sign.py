"""Signing, the TXT record, and an untouched client payload."""

import base64
from pathlib import Path

import dns.rdataclass
import dns.rdata
import dns.rdatatype
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key

from cert_issuer.issue import IssueError, issue_cert
from cert_issuer.jcs import canonicalize
from cert_issuer.names import verify
from cert_issuer.record import KEY_ALGORITHM, KEY_TTL
from cert_issuer.spool import decode_job
from tests.helpers import settings

_NOW = 1_700_000_000


def _issue(tmp_path, body, **overrides):
    return issue_cert(body, settings(tmp_path, **overrides), now=_NOW)


def test_round_trip_and_record(tmp_path):
    body = {
        "alg": "ES256",
        "lifetime": 90,
        "payload": {
            "cert:": ["age"],
            "permit:": ["*"],
            "req:": "challenge",
            "until": _NOW + 90,
        },
    }
    cert, job = _issue(tmp_path, body)

    assert "alg" not in cert
    assert "lifetime" not in cert
    assert cert["issuer"] == "example.com"
    assert cert["api"] == "https://api.example.com"
    assert cert["start"] == _NOW
    assert cert["expiry"] == _NOW + 90
    assert cert["payload"]["until"] == _NOW + 90
    assert cert["payload"]["cert:"] == ["age"]
    assert cert["payload"]["permit:"] == ["*"]
    assert cert["payload"]["req:"] == "challenge"
    assert verify(cert["reqid"], "iss1.example.com", _NOW)
    label, _, rest = cert["pubkey"].partition(".")
    assert rest == "iss1.example.com"
    assert verify(label, "iss1.example.com", _NOW)

    raw = base64.b64decode(cert["sig"], validate=True)
    assert len(raw) == 64
    signed = dict(cert)
    signature = signed.pop("sig")
    assert signature == cert["sig"]
    public_key = _public_key_from_job(job, cert["pubkey"], cert["expiry"])
    der = encode_dss_signature(
        int.from_bytes(raw[:32], "big"),
        int.from_bytes(raw[32:], "big"),
    )
    public_key.verify(der, canonicalize(signed), ec.ECDSA(hashes.SHA256()))


def test_expiry_is_the_server_default(tmp_path):
    cert, job = _issue(tmp_path, {"payload": {"cert:": ["id"]}})
    assert cert["expiry"] == _NOW + 60
    assert "until" not in cert["payload"]
    assert cert["payload"]["cert:"] == ["id"]
    decoded = decode_job(Path("job"), job)
    assert decoded.expires_at == cert["expiry"]

    bare, _job = _issue(tmp_path, {})
    assert "payload" not in bare
    assert bare["expiry"] == _NOW + 60


def test_payload_is_copied_unchanged(tmp_path):
    cert, _job = _issue(
        tmp_path,
        {
            "payload": {
                "cert:": "age",
                "permit:": ["shop.example", "*"],
                "note": {
                    "n": 1
                },
            },
        },
    )
    assert cert["payload"]["cert:"] == "age"
    assert cert["payload"]["permit:"] == ["shop.example", "*"]
    assert cert["payload"]["note"] == {"n": 1}
    assert "until" not in cert["payload"]
    assert "cert:" not in cert


def test_alg_absent_or_es256_is_not_in_the_cert(tmp_path):
    for body in ({}, {"alg": "ES256"}, {"alg": "ES256", "payload": {"cert:": ["age"]}}):
        cert, _job = _issue(tmp_path, body)
        assert "alg" not in cert
        assert KEY_ALGORITHM == "ES256"


def test_other_alg_is_rejected(tmp_path):
    for alg in ("RS256", "es256", "ecdsa-p256", "", None, 256, True):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"alg": alg, "payload": {"cert:": ["age"]}})
        assert caught.value.status == 400
        assert caught.value.error == "unsupported_alg"


def test_unknown_top_level_key_is_rejected(tmp_path):
    for body in (
        {
            "cert:": ["age"]
        },
        {
            "hours": 30
        },
        {
            "expiry": _NOW + 10
        },
        {
            "is-this-you": {
                "alg": "ES256"
            }
        },
        {
            "payload": {},
            "note": "no"
        },
    ):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, body)
        assert caught.value.status == 400
        assert caught.value.error == "bad_request"


def test_lifetime_range(tmp_path):
    cert, _job = _issue(tmp_path, {"lifetime": 1, "payload": {"cert:": ["age"]}})
    assert cert["expiry"] == _NOW + 1
    assert "lifetime" not in cert

    cert, _job = _issue(tmp_path, {"lifetime": 1000})
    assert cert["expiry"] == _NOW + 1000
    assert "payload" not in cert

    for bad in (0, 1001, True, 10.5, "90"):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"lifetime": bad})
        assert caught.value.status == 400
        assert caught.value.error == "lifetime_out_of_range"


def test_contract_end_caps_expiry(tmp_path):
    later = _NOW + 1000
    cert, job = _issue(tmp_path, {"lifetime": 30, "payload": {"until": later, "cert:": ["age"]}})
    assert cert["expiry"] == _NOW + 30
    assert cert["payload"]["until"] == later
    assert decode_job(Path("job"), job).expires_at == cert["expiry"]

    sooner = _NOW + 10
    cert, job = _issue(tmp_path, {"lifetime": 30, "payload": {"until": sooner}})
    assert cert["expiry"] == sooner
    assert cert["payload"]["until"] == sooner
    assert decode_job(Path("job"), job).expires_at == sooner

    exact = _NOW + 30
    cert, _job = _issue(tmp_path, {"lifetime": 30, "payload": {"until": exact}})
    assert cert["expiry"] == exact

    for ended in (_NOW, _NOW - 5):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"lifetime": 30, "payload": {"until": ended}})
        assert caught.value.status == 400
        assert caught.value.error == "contract_expired"

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"payload": {"until": "soon"}})
    assert caught.value.status == 400
    assert caught.value.error == "bad_request"


def test_payload_must_be_an_object(tmp_path):
    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"payload": ["age"]})
    assert caught.value.status == 400
    assert caught.value.error == "bad_request"


def test_tamper_fails(tmp_path):
    cert, job = _issue(tmp_path, {"payload": {"cert:": ["age"]}})
    raw = base64.b64decode(cert["sig"])
    signed = dict(cert)
    signed.pop("sig")
    signed["payload"] = dict(signed["payload"])
    signed["payload"]["cert:"] = ["id"]
    public_key = _public_key_from_job(job, cert["pubkey"], cert["expiry"])
    der = encode_dss_signature(
        int.from_bytes(raw[:32], "big"),
        int.from_bytes(raw[32:], "big"),
    )
    try:
        public_key.verify(der, canonicalize(signed), ec.ECDSA(hashes.SHA256()))
    except Exception:
        return
    raise AssertionError("tampered cert verified")


def _public_key_from_job(job: bytes, pubkey: str, until: int):
    decoded = decode_job(Path("job"), job)
    assert decoded.expires_at == until
    item = decoded.document["rrsets"][0]
    assert item["type"] == "TXT"
    assert item["ttl"] == KEY_TTL
    assert item["name"] == pubkey + "."
    wire = base64.b64decode(item["wire"][0])
    rdata = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.TXT, wire, 0, len(wire))
    strings = [part.decode("ascii") for part in rdata.strings]
    assert strings == [KEY_ALGORITHM, strings[1]]
    assert strings[0] == "ES256"
    return load_der_public_key(base64.b64decode(strings[1], validate=True))
