"""ES256 is the signing default. Verification accepts ES256 and ES384."""

import base64

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from cert_issuer.config import ConfigError, Settings
from cert_issuer.issue import IssueError, ack_cert, full_key_name, hold_for_ack, refresh_cert, revoke_cert
from cert_issuer.jcs import canonicalize
from cert_issuer.names import generate
from cert_issuer.record import ALGORITHMS, ISSUER_ALG, public_key_txt
from dnssec_validator import NameDoesNotExist
from tests.helpers import app_key, claim, issued, proof, settings, signed_ds
from tests.test_refresh import _asking, _public_key, _rows
from tests.test_sign import _config, _public_key_from_job

_NOW = 1_700_000_000


def _body():
    return {"lifetime": 90, "payload": claim(now=_NOW)}


def _assert_sig(cert, job, alg_name):
    alg = ALGORITHMS[alg_name]
    raw = base64.b64decode(cert["sig"], validate=True)
    assert len(raw) == alg.size * 2
    full = full_key_name(cert["pubkey"], cert["issuer"])
    public_key = _public_key_from_job(job, full, cert["expiry"], alg_name)
    assert public_key.curve.name == alg.curve.name
    signed = {key: value for key, value in cert.items() if key != "sig"}
    der = encode_dss_signature(
        int.from_bytes(raw[:alg.size], "big"),
        int.from_bytes(raw[alg.size:], "big"),
    )
    public_key.verify(der, canonicalize(signed), ec.ECDSA(alg.hash()))


def test_default_signature_is_es256(tmp_path):
    cert, job = issued(_body(), settings(tmp_path), now=_NOW, lookup=signed_ds)
    assert ISSUER_ALG.name == "ES256"
    assert settings(tmp_path).alg == "ES256"
    _assert_sig(cert, job, "ES256")


def test_configured_es384_signature(tmp_path):
    cert, job = issued(_body(), settings(tmp_path, alg="ES384"), now=_NOW, lookup=signed_ds)
    _assert_sig(cert, job, "ES384")


def test_config_alg_defaults_and_rejects(tmp_path):
    loaded = Settings.load(_config(tmp_path, "issuer: example.com\n"))
    assert loaded.alg == "ES256"
    chosen = Settings.load(_config(tmp_path, "issuer: example.com\nalg: ES384\n"))
    assert chosen.alg == "ES384"
    quoted = Settings.load(_config(tmp_path, 'issuer: example.com\nalg: "ES256"\n'))
    assert quoted.alg == "ES256"
    for text in (
            "issuer: example.com\nalg: ES512\n",
            "issuer: example.com\nalg: es256\n",
            "issuer: example.com\nalg: 13\n",
            "issuer: example.com\nalg: ''\n",
            "issuer: example.com\nalg:\n  - ES256\n",
    ):
        with pytest.raises(ConfigError) as caught:
            Settings.load(_config(tmp_path, text))
        assert "alg" in str(caught.value)


def test_refresh_verifies_an_es384_holder_when_the_issuer_is_es256(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issued(_body(), cfg, now=_NOW, lookup=signed_ds)
    user, _spki, alg = app_key("ES384")
    assert alg.name == "ES384"
    user_name = generate("user.example", _NOW)
    refreshed, new_job = refresh_cert(
        proof(user, user_name, cert["payload"]["domain"], {"cert": cert}, _NOW + 10, action="refresh"),
        cfg,
        now=_NOW + 10,
        lookup=_asking([], cert, job, user, user_name, full_key_name(cert["pubkey"], cert["issuer"])),
    )
    _assert_sig(cert, job, "ES256")
    _assert_sig(refreshed, new_job, "ES256")


def test_refresh_verifies_an_es256_holder_when_the_issuer_signs_es384(tmp_path):
    cfg = settings(tmp_path, alg="ES384")
    cert, job = issued(_body(), cfg, now=_NOW, lookup=signed_ds)
    user, _spki, alg = app_key("ES256")
    assert alg.name == "ES256"
    user_name = generate("user.example", _NOW)
    refreshed, new_job = refresh_cert(
        proof(user, user_name, cert["payload"]["domain"], {"cert": cert}, _NOW + 10, action="refresh"),
        cfg,
        now=_NOW + 10,
        lookup=_asking([], cert, job, user, user_name, full_key_name(cert["pubkey"], cert["issuer"])),
    )
    _assert_sig(cert, job, "ES384")
    _assert_sig(refreshed, new_job, "ES384")


def test_an_es256_issuer_refreshes_an_es384_cert(tmp_path):
    issued_with = settings(tmp_path, alg="ES384")
    cert, job = issued(_body(), issued_with, now=_NOW, lookup=signed_ds)
    current = settings(tmp_path, alg="ES256")
    user, _spki, _alg = app_key("ES384")
    user_name = generate("user.example", _NOW)
    refreshed, new_job = refresh_cert(
        proof(user, user_name, cert["payload"]["domain"], {"cert": cert}, _NOW + 10, action="refresh"),
        current,
        now=_NOW + 10,
        lookup=_asking([], cert, job, user, user_name, full_key_name(cert["pubkey"], cert["issuer"])),
    )
    _assert_sig(cert, job, "ES384")
    _assert_sig(refreshed, new_job, "ES256")


def test_ack_and_revoke_accept_an_es384_holder_under_es256(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issued(_body(), cfg, now=_NOW, lookup=signed_ds)
    hold_for_ack(cfg, cert, job)
    user, _spki, _alg = app_key("ES384")
    user_name = generate("user.example", _NOW)
    domain = cert["payload"]["domain"]
    lookup = _asking([], cert, job, user, user_name, full_key_name(cert["pubkey"], cert["issuer"]))
    acked = ack_cert(
        proof(user, user_name, domain, {"cert": cert}, _NOW + 5, action="ack"),
        cfg,
        lookup=lookup,
        now=_NOW + 5,
    )
    assert acked["pubkey"] == cert["pubkey"]
    revoked = revoke_cert(
        proof(user, user_name, domain, {"cert": cert}, _NOW + 6, action="revoke"),
        cfg,
        lookup=lookup,
        now=_NOW + 6,
    )
    assert revoked["pubkey"] == cert["pubkey"]


def test_other_txt_algorithms_are_rejected(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issued(_body(), cfg, now=_NOW, lookup=signed_ds)
    user, spki, _alg = app_key("ES256")
    user_name = generate("user.example", _NOW)
    domain = cert["payload"]["domain"]
    full = full_key_name(cert["pubkey"], cert["issuer"])
    issuer_key = _public_key(job, full)
    body = proof(user, user_name, domain, {"cert": cert}, _NOW + 10, action="refresh")

    def lookup_user(strings):

        def lookup(name, rrtype):
            if rrtype == "DS":
                return signed_ds(name, rrtype)
            if name == full:
                return _rows(public_key_txt(issuer_key))
            if name == f"{user_name}.{domain}":
                return [strings]
            raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

        return lookup

    for strings in (["ES512", spki], ["RS256", spki], ["ES384", spki], ["ES256", "AAAA"]):
        with pytest.raises(IssueError) as caught:
            refresh_cert(body, cfg, now=_NOW + 10, lookup=lookup_user(strings))
        assert caught.value.error == "user_key_not_signed"

    def lookup_cert(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == full:
            return [["ES512", spki]]
        if name == f"{user_name}.{domain}":
            return _rows(public_key_txt(user.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    with pytest.raises(IssueError) as caught:
        refresh_cert(body, cfg, now=_NOW + 10, lookup=lookup_cert)
    assert caught.value.error == "cert_key_invalid"


def test_a_wider_signature_does_not_verify(tmp_path):
    cfg = settings(tmp_path)
    cert, job = issued(_body(), cfg, now=_NOW, lookup=signed_ds)
    user, _spki, _alg = app_key("ES256")
    user_name = generate("user.example", _NOW)
    body = proof(user, user_name, cert["payload"]["domain"], {"cert": cert}, _NOW + 10, action="refresh")
    raw = base64.b64decode(body["sig"])
    assert len(raw) == 64
    body["sig"] = base64.b64encode(raw + (b"\x00" * 32)).decode("ascii")
    with pytest.raises(IssueError) as caught:
        refresh_cert(
            body,
            cfg,
            now=_NOW + 10,
            lookup=_asking([], cert, job, user, user_name, full_key_name(cert["pubkey"], cert["issuer"])),
        )
    assert caught.value.error == "bad_signature"


def test_public_key_txt_rejects_another_curve():
    private = ec.generate_private_key(ec.SECP521R1())
    with pytest.raises(ValueError):
        public_key_txt(private.public_key())
