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

from cert_issuer.config import ConfigError
from cert_issuer.issue import CONTRACT_MIN_LIFETIME, IssueError, api_url, full_key_name, issue_cert
from cert_issuer.jcs import canonicalize
from cert_issuer.names import verify
from cert_issuer.record import ISSUER_ALG, key_ttl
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
        },
    }
    cert, job = _issue(tmp_path, body)

    assert "alg" not in cert
    assert "lifetime" not in cert
    assert cert["issuer"] == "example.com"
    assert cert["api"] == "api"
    assert api_url(cert["api"], cert["issuer"]) == "https://api.example.com"
    assert cert["start"] == _NOW
    assert cert["expiry"] == _NOW + 90
    assert cert["payload"]["cert:"] == ["age"]
    assert cert["payload"]["permit:"] == ["*"]
    assert cert["payload"]["req:"] == "challenge"
    assert "reqid" not in cert
    label, _, rest = cert["pubkey"].partition(".")
    assert rest == "iss1"
    full = full_key_name(cert["pubkey"], cert["issuer"])
    assert full == f"{label}.iss1.example.com"
    assert verify(label, "iss1.example.com", _NOW)

    raw = base64.b64decode(cert["sig"], validate=True)
    assert len(raw) == ISSUER_ALG.size * 2
    signed = dict(cert)
    signature = signed.pop("sig")
    assert signature == cert["sig"]
    public_key = _public_key_from_job(job, full, cert["expiry"])
    assert public_key.curve.name == "secp384r1"
    width = ISSUER_ALG.size
    der = encode_dss_signature(
        int.from_bytes(raw[:width], "big"),
        int.from_bytes(raw[width:], "big"),
    )
    public_key.verify(der, canonicalize(signed), ec.ECDSA(hashes.SHA384()))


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
                "cert:": ["age"],
                "permit:": ["shop.example", "*"],
                "note": {
                    "n": 1
                },
            },
        },
    )
    assert cert["payload"]["cert:"] == ["age"]
    assert cert["payload"]["permit:"] == ["shop.example", "*"]
    assert cert["payload"]["note"] == {"n": 1}
    assert "until" not in cert["payload"]
    assert "cert:" not in cert


def test_list_field_string_is_rejected(tmp_path):
    for body in (
        {
            "payload": {
                "cert:": "age"
            }
        },
        {
            "payload": {
                "permit:": "*"
            }
        },
        {
            "payload": {
                "cert:": "age,id"
            }
        },
        {
            "payload": {
                "permit:": "ebay.com,shop.example"
            }
        },
        {
            "payload": {
                "cert:": ["age", 1]
            }
        },
        {
            "payload": {
                "permit:": {
                    "host": "ebay.com"
                }
            }
        },
    ):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, body)
        assert caught.value.status == 400
        assert caught.value.error == "not_a_list"


def test_list_field_list_is_kept(tmp_path):
    body = {"payload": {"cert:": ["age"], "permit:": ["ebay.com", "*"]}}
    cert, _job = _issue(tmp_path, body)
    assert cert["payload"]["cert:"] == ["age"]
    assert cert["payload"]["permit:"] == ["ebay.com", "*"]
    assert cert["payload"] == body["payload"]


def test_txt_ttl_follows_final_lifetime(tmp_path):
    wide = {"max_lifetime": 90 * 86400, "default_lifetime": 90 * 86400}
    for lifetime, ttl in ((86399, 60), (86400, 3600)):
        _cert, job = _issue(tmp_path, {"lifetime": lifetime}, **wide)
        decoded = decode_job(Path("job"), job)
        assert decoded.expires_at - _NOW == lifetime
        assert decoded.document["rrsets"][0]["ttl"] == ttl


def test_pubkey_is_relative_to_issuer(tmp_path):
    """Unset SERVER_ID: pubkey is the 4x8 id. DNS uses the Key FQDN."""
    cert, job = _issue(tmp_path, {}, server_id="")
    assert "." not in cert["pubkey"]
    full = full_key_name(cert["pubkey"], cert["issuer"])
    assert full == cert["pubkey"] + ".example.com"
    assert verify(cert["pubkey"], "example.com", _NOW)
    _public_key_from_job(job, full, cert["expiry"])

    nested, _job = _issue(tmp_path, {}, server_id="a.iss1")
    assert nested["pubkey"].endswith(".a.iss1")
    assert full_key_name(nested["pubkey"], "example.com") == nested["pubkey"] + ".example.com"


def test_server_id_is_relative_to_issuer(tmp_path, monkeypatch):
    from cert_issuer.config import Settings

    plain = settings(tmp_path)
    assert plain.server_id == "iss1"
    assert plain.zone == "iss1.example.com"
    assert settings(tmp_path, server_id="").zone == "example.com"
    assert settings(tmp_path, server_id="a.iss1").zone == "a.iss1.example.com"
    assert settings(tmp_path, server_id="keys.example.net").zone == "keys.example.net.example.com"

    monkeypatch.setenv("ISSUER", "example.com")
    monkeypatch.delenv("SERVER_ID", raising=False)
    assert Settings.load().zone == "example.com"

    monkeypatch.setenv("SERVER_ID", "iss1")
    loaded = Settings.load()
    assert loaded.server_id == "iss1"
    assert loaded.zone == "iss1.example.com"

    monkeypatch.setenv("SERVER_ID", "a.iss1")
    assert Settings.load().zone == "a.iss1.example.com"

    monkeypatch.setenv("ISSUER", "example.com.")
    monkeypatch.setenv("SERVER_ID", "iss1")
    with pytest.raises(ConfigError) as caught:
        Settings.load()
    assert "dot" in str(caught.value)

    monkeypatch.setenv("ISSUER", "example.com")
    monkeypatch.setenv("SERVER_ID", "iss1.")
    with pytest.raises(ConfigError) as caught:
        Settings.load()
    assert "dot" in str(caught.value)


def test_client_api_is_signed_unchanged(tmp_path):
    bare, _job = _issue(tmp_path, {"api": "api.example.com"})
    assert bare["api"] == "api.example.com"
    assert api_url(bare["api"], "example.com") == "https://api.example.com"
    assert "reqid" not in bare

    label, _job = _issue(tmp_path, {"api": "shop"})
    assert label["api"] == "shop"
    assert api_url(label["api"], "example.com") == "https://shop.example.com"

    explicit, _job = _issue(tmp_path, {"api": "https://refresh.example.com"})
    assert explicit["api"] == "https://refresh.example.com"
    assert api_url(explicit["api"], "example.com") == "https://refresh.example.com"

    scheme_label, _job = _issue(tmp_path, {"api": "https://api"})
    assert scheme_label["api"] == "https://api"
    assert api_url(scheme_label["api"], "example.com") == "https://api.example.com"

    for bad in (
            "http://api.example.com",
            "api.example.com/v1",
            "https://api.example.com/v1",
            "https://",
            "",
            "API.example.com",
            "https://API.example.com",
            None,
            True,
    ):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"api": bad})
        assert caught.value.status == 400
        assert caught.value.error == "bad_request"

    for dotted in ("api.", "https://api.example.com.", "example.com."):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"api": dotted})
        assert caught.value.status == 400
        assert caught.value.error == "trailing_dot"


def test_alg_absent_or_es256_is_not_in_the_cert(tmp_path):
    for body in ({}, {"alg": "ES256"}, {"alg": "ES384"}, {"alg": "ES384", "payload": {"cert:": ["age"]}}):
        cert, _job = _issue(tmp_path, body)
        assert "alg" not in cert
        assert ISSUER_ALG.name == "ES384"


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
    wide = {"max_lifetime": 90 * 86400, "default_lifetime": 90 * 86400}
    week = CONTRACT_MIN_LIFETIME
    later = _NOW + week + 100
    body = {"lifetime": week, "payload": {"until": later, "cert:": ["age"]}}
    cert, job = _issue(tmp_path, body, **wide)
    assert cert["expiry"] == _NOW + week
    assert cert["payload"]["until"] == later
    assert cert["payload"]["cert:"] == ["age"]
    assert decode_job(Path("job"), job).expires_at == cert["expiry"]

    sooner = _NOW + 10
    cert, job = _issue(tmp_path, {"lifetime": week, "payload": {"until": sooner}}, **wide)
    assert cert["expiry"] == sooner
    assert cert["payload"]["until"] == sooner
    assert decode_job(Path("job"), job).expires_at == sooner

    exact = _NOW + week
    cert, _job = _issue(tmp_path, {"lifetime": week, "payload": {"until": exact}}, **wide)
    assert cert["expiry"] == exact

    short = {"lifetime": week - 1, "payload": {"until": later}}
    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, short, **wide)
    assert caught.value.status == 400
    assert caught.value.error == "lifetime_too_short_for_contract"

    short_default = {"min_lifetime": 1, "default_lifetime": 60, "max_lifetime": 90 * 86400}
    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"payload": {"until": later}}, **short_default)
    assert caught.value.error == "lifetime_too_short_for_contract"

    for ended in (_NOW, _NOW - 5):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"lifetime": week, "payload": {"until": ended}}, **wide)
        assert caught.value.status == 400
        assert caught.value.error == "contract_expired"

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"lifetime": week, "payload": {"until": "soon"}}, **wide)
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
    public_key = _public_key_from_job(job, full_key_name(cert["pubkey"], cert["issuer"]), cert["expiry"])
    width = ISSUER_ALG.size
    der = encode_dss_signature(
        int.from_bytes(raw[:width], "big"),
        int.from_bytes(raw[width:], "big"),
    )
    try:
        public_key.verify(der, canonicalize(signed), ec.ECDSA(hashes.SHA384()))
    except Exception:
        return
    raise AssertionError("tampered cert verified")


def _public_key_from_job(job: bytes, pubkey: str, until: int):
    decoded = decode_job(Path("job"), job)
    assert decoded.expires_at == until
    item = decoded.document["rrsets"][0]
    assert item["type"] == "TXT"
    assert item["ttl"] == key_ttl(until - _NOW)
    assert item["name"] == pubkey + "."
    wire = base64.b64decode(item["wire"][0])
    rdata = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.TXT, wire, 0, len(wire))
    strings = [part.decode("ascii") for part in rdata.strings]
    assert strings == [ISSUER_ALG.name, strings[1]]
    assert strings[0] == "ES384"
    return load_der_public_key(base64.b64decode(strings[1], validate=True))
