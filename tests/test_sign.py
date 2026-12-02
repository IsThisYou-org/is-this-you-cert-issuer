"""Signing, the TXT record, and stripping the issuer options object."""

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
        "is-this-you": {
            "lifetime": 90,
            "alg": "ES256",
        },
        "cert:": ["age"],
        "permit:": ["*"],
        "req:": "challenge",
    }
    cert, job = _issue(tmp_path, body)

    assert "is-this-you" not in cert
    assert "lifetime" not in cert
    assert "alg" not in cert
    assert cert["issuer"] == "example.com"
    assert cert["api"] == "https://api.example.com"
    assert cert["start"] == _NOW
    assert cert["expiry"] == _NOW + 90
    assert cert["cert:"] == ["age"]
    assert cert["permit:"] == ["*"]
    assert cert["req:"] == "challenge"
    assert verify(cert["reqid"], "iss1.example.com", _NOW)
    label, _, rest = cert["pubkey"].partition(".")
    assert rest == "iss1.example.com"
    assert verify(label, "iss1.example.com", _NOW)

    raw = base64.b64decode(cert["sig"], validate=True)
    assert len(raw) == 64
    signed = dict(cert)
    signature = signed.pop("sig")
    assert signature == cert["sig"]
    public_key = _public_key_from_job(job, cert["pubkey"])
    der = encode_dss_signature(
        int.from_bytes(raw[:32], "big"),
        int.from_bytes(raw[32:], "big"),
    )
    public_key.verify(der, canonicalize(signed), ec.ECDSA(hashes.SHA256()))


def test_lifetime_default_and_maximum(tmp_path):
    cert, _job = _issue(tmp_path, {"cert:": ["id"]})
    assert cert["expiry"] - cert["start"] == 60

    cert, _job = _issue(tmp_path, {"is-this-you": {"lifetime": 1000}, "cert:": ["id"]})
    assert cert["expiry"] - cert["start"] == 1000
    assert "is-this-you" not in cert

    for bad in (1001, 0, -5, True, 10.5, "90"):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"is-this-you": {"lifetime": bad}, "cert:": ["id"]})
        assert caught.value.status == 400
        assert caught.value.error == "bad_request"


def test_client_lifetime_is_a_claim(tmp_path):
    """A payload property named lifetime is not the requested lifetime."""

    cert, _job = _issue(tmp_path, {"lifetime": 5, "cert:": ["age"]})
    assert cert["lifetime"] == 5
    assert cert["expiry"] - cert["start"] == 60
    assert "is-this-you" not in cert


def test_alg_absent_or_es256_is_stripped(tmp_path):
    bodies = (
        {
            "cert:": ["age"]
        },
        {
            "is-this-you": {},
            "cert:": ["age"]
        },
        {
            "is-this-you": {
                "alg": "ES256"
            },
            "cert:": ["age"]
        },
    )
    for body in bodies:
        cert, _job = _issue(tmp_path, body)
        assert "is-this-you" not in cert
        assert "alg" not in cert
        assert KEY_ALGORITHM == "ES256"


def test_other_alg_is_rejected(tmp_path):
    for alg in ("RS256", "es256", "ecdsa-p256", "", None, 256, True):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"is-this-you": {"alg": alg}, "cert:": ["age"]})
        assert caught.value.status == 400
        assert caught.value.error == "unsupported_alg"


def test_payload_passes_through_untouched(tmp_path):
    cert, _job = _issue(
        tmp_path,
        {
            "is-this-you": {
                "lifetime": 30
            },
            "cert:": "age",
            "permit:": ["shop.example", "*"],
            "note": {
                "n": 1
            },
        },
    )
    assert cert["cert:"] == "age"
    assert cert["permit:"] == ["shop.example", "*"]
    assert cert["note"] == {"n": 1}
    assert "is-this-you" not in cert


def test_tamper_fails(tmp_path):
    cert, job = _issue(tmp_path, {"is-this-you": {"lifetime": 30}, "cert:": ["age"]})
    raw = base64.b64decode(cert["sig"])
    signed = dict(cert)
    signed.pop("sig")
    signed["cert:"] = ["id"]
    public_key = _public_key_from_job(job, cert["pubkey"])
    der = encode_dss_signature(
        int.from_bytes(raw[:32], "big"),
        int.from_bytes(raw[32:], "big"),
    )
    try:
        public_key.verify(der, canonicalize(signed), ec.ECDSA(hashes.SHA256()))
    except Exception:
        return
    raise AssertionError("tampered cert verified")


def test_client_cannot_set_issuer_fields(tmp_path):
    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"cert:": ["age"], "pubkey": "nope.example.com"})
    assert caught.value.status == 400
    assert caught.value.error == "bad_request"


def test_options_object_must_be_an_object(tmp_path):
    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"is-this-you": ["ES256"], "cert:": ["age"]})
    assert caught.value.status == 400
    assert caught.value.error == "bad_request"

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"is-this-you": {"hours": 1}, "cert:": ["age"]})
    assert caught.value.error == "bad_request"
    assert "hours" in caught.value.message


def test_empty_claims_are_refused(tmp_path):
    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"is-this-you": {"lifetime": 10, "alg": "ES256"}})
    assert caught.value.status == 400
    assert caught.value.error == "bad_request"


def _public_key_from_job(job: bytes, pubkey: str):
    decoded = decode_job(Path("job"), job)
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
