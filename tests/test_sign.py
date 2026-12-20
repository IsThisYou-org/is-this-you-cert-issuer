"""Signing, the TXT record, and an untouched client payload."""

import base64
from pathlib import Path

import dns.rdataclass
import dns.rdata
import dns.rdatatype
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key

from cert_issuer.config import DEFAULT_REFRESH_GRACE, ConfigError
from cert_issuer.issue import IssueError, api_url, full_key_name, issue_cert, refresh_url
from cert_issuer.jcs import canonicalize
from cert_issuer.names import verify
from cert_issuer.record import ISSUER_ALG, key_ttl
from cert_issuer.spool import decode_job
from tests.helpers import claim, issued, settings, signed_ds

_NOW = 1_700_000_000


def _body(**overrides):
    payload = claim(now=_NOW)
    if "payload" in overrides:
        payload = overrides.pop("payload")
    body = {"payload": payload}
    body.update(overrides)
    return body


def _issue(tmp_path, body, lookup=None, **overrides):
    if lookup is None:
        lookup = signed_ds
    return issued(body, settings(tmp_path, **overrides), now=_NOW, lookup=lookup)


def test_round_trip_and_record(tmp_path):
    body = _body(
        lifetime=90,
        payload={
            "domain": "signed.example",
            "until": _NOW + 1_000_000,
            "cert": ["age_18-20"],
            "permit": ["shop.example", "*.shop.example"],
            "color": "#336699",
            "label": "Age",
        },
    )
    cert, job = _issue(tmp_path, body)

    assert "alg" not in cert
    assert "lifetime" not in cert
    assert cert["issuer"] == "example.com"
    assert cert["api"] == "api"
    assert api_url(cert["api"], cert["issuer"]) == "https://api.example.com"
    assert refresh_url(cert["api"], cert["issuer"]) == "https://api.example.com/v1/refresh"
    assert cert["start"] == _NOW
    assert cert["expiry"] == _NOW + 90
    assert cert["payload"]["domain"] == "signed.example"
    assert cert["payload"]["until"] == _NOW + 1_000_000
    assert cert["payload"]["cert"] == ["age_18-20"]
    assert cert["payload"]["permit"] == ["shop.example", "*.shop.example"]
    assert cert["payload"]["color"] == "#336699"
    assert cert["payload"]["label"] == "Age"
    assert "req" not in cert["payload"]
    assert "reqid" not in cert
    label, _, rest = cert["pubkey"].partition(".")
    assert rest == "iss1"
    full = full_key_name(cert["pubkey"], cert["issuer"])
    assert full == f"{label}.iss1.example.com"
    assert verify(label, "iss1.example.com", _NOW)

    raw = base64.b64decode(cert["sig"], validate=True)
    assert ISSUER_ALG.name == "ES256"
    assert len(raw) == 64
    signed = dict(cert)
    signature = signed.pop("sig")
    assert signature == cert["sig"]
    public_key = _public_key_from_job(job, full, cert["expiry"], "ES256")
    assert public_key.curve.name == "secp256r1"
    der = encode_dss_signature(
        int.from_bytes(raw[:32], "big"),
        int.from_bytes(raw[32:], "big"),
    )
    public_key.verify(der, canonicalize(signed), ec.ECDSA(ISSUER_ALG.hash()))


def test_expiry_is_the_server_default(tmp_path):
    cert, job = _issue(tmp_path, _body(payload=claim(now=_NOW, cert=["age_21+"], permit=["shop.example"])))
    assert cert["expiry"] == _NOW + 60
    assert cert["payload"]["domain"] == "signed.example"
    assert cert["payload"]["until"] == _NOW + 1_000_000
    assert cert["payload"]["cert"] == ["age_21+"]
    decoded = decode_job(Path("job"), job)
    assert decoded.expires_at == cert["expiry"] + DEFAULT_REFRESH_GRACE

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {})
    assert caught.value.status == 400
    assert caught.value.error == "bad_request"


def test_payload_is_copied_unchanged(tmp_path):
    payload = claim(
        now=_NOW,
        cert=["age_18-20"],
        permit=["shop.example", "*.shop.example"],
        color="#0000FF",
        label="Shop",
        note={"n": 1},
    )
    cert, _job = _issue(tmp_path, {"payload": payload})
    assert cert["payload"] == payload
    assert cert["payload"]["color"] == "#0000FF"
    assert cert["payload"]["domain"] == "signed.example"
    assert cert["payload"]["until"] == _NOW + 1_000_000
    assert "cert" not in cert
    assert "permit" not in cert


def test_color_must_be_web_hex(tmp_path):
    kept = claim(now=_NOW, color="#3366Aa")
    cert, _job = _issue(tmp_path, {"payload": kept})
    assert cert["payload"]["color"] == "#3366Aa"
    assert cert["payload"] == kept
    for bad in ("blue", "#fff", "#336699aa", "336699", "#33669g", 1, None):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"payload": claim(now=_NOW, color=bad)})
        assert caught.value.status == 400
        assert caught.value.error == "bad_request"
        assert "#RRGGBB" in str(caught.value)


def test_permit_requires_a_cert_list(tmp_path):
    accepted, _job = _issue(tmp_path, {"payload": claim(now=_NOW, permit=["ebay.com", "*.ebay.com"])})
    assert accepted["payload"]["permit"] == ["ebay.com", "*.ebay.com"]
    assert accepted["payload"]["cert"] == ["age_18-20"]

    for payload in (
            claim(now=_NOW, cert=[]),
        {
            key: value
            for key, value in claim(now=_NOW).items() if key != "cert"
        },
    ):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"payload": payload})
        assert caught.value.status == 400
        assert caught.value.error == "permit_without_certs"


def test_login_and_2fa_require_a_non_empty_permit(tmp_path):
    message = "payload.permit is required and must be non-empty when payload.cert includes login or 2fa"
    for kind in ("login", "2fa"):
        missing = claim(now=_NOW, cert=[kind])
        del missing["permit"]
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"payload": missing})
        assert caught.value.status == 400
        assert caught.value.error == "missing_permit"
        assert "permit" in caught.value.message
        assert caught.value.message == message

        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"payload": claim(now=_NOW, cert=[kind], permit=[])})
        assert caught.value.status == 400
        assert caught.value.error == "bad_request"
        assert "permit" in caught.value.message
        assert caught.value.message == message

        issued_cert, _job = _issue(
            tmp_path,
            {"payload": claim(now=_NOW, cert=[kind], permit=["shop.example", "*.shop.example"])},
        )
        assert issued_cert["payload"]["cert"] == [kind]
        assert issued_cert["payload"]["permit"] == ["shop.example", "*.shop.example"]

    mixed, _job = _issue(tmp_path, {"payload": claim(now=_NOW, cert=["age_18-20", "login"], permit=["shop.example"])})
    assert mixed["payload"]["cert"] == ["age_18-20", "login"]
    assert mixed["payload"]["permit"] == ["shop.example"]

    age = claim(now=_NOW, cert=["age_18-20"])
    del age["permit"]
    plain, _job = _issue(tmp_path, {"payload": age})
    assert plain["payload"]["cert"] == ["age_18-20"]
    assert "permit" not in plain["payload"]


def test_list_field_string_is_rejected(tmp_path):
    for supplied in (
        {
            "cert": "age_18-20"
        },
        {
            "permit": "*"
        },
        {
            "cert": "age_18-20,age_21+"
        },
        {
            "permit": "ebay.com,shop.example"
        },
        {
            "cert": ["age_18-20", 1]
        },
        {
            "permit": {
                "host": "ebay.com"
            }
        },
    ):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, {"payload": supplied})
        assert caught.value.status == 400
        assert caught.value.error == "not_a_list"


def test_list_field_list_is_kept(tmp_path):
    body = _body(payload=claim(now=_NOW, cert=["age_16-17"], permit=["ebay.com", "*.ebay.com"]))
    cert, _job = _issue(tmp_path, body)
    assert cert["payload"]["cert"] == ["age_16-17"]
    assert cert["payload"]["permit"] == ["ebay.com", "*.ebay.com"]
    assert cert["payload"] == body["payload"]


def test_txt_ttl_follows_final_lifetime(tmp_path):
    wide = {"max_lifetime": 90 * 86400, "cert_default_lifetime": 90 * 86400}
    for lifetime, ttl in ((86399, 60), (86400, 300)):
        _cert, job = _issue(tmp_path, _body(lifetime=lifetime), **wide)
        decoded = decode_job(Path("job"), job)
        assert decoded.expires_at - _NOW == lifetime + DEFAULT_REFRESH_GRACE
        assert decoded.document["rrsets"][0]["ttl"] == ttl


def test_pubkey_is_relative_to_issuer(tmp_path):
    """Empty server_id: pubkey is the 4x8 id. DNS uses the Key FQDN."""
    cert, job = _issue(tmp_path, _body(), server_id="")
    assert "." not in cert["pubkey"]
    full = full_key_name(cert["pubkey"], cert["issuer"])
    assert full == cert["pubkey"] + ".example.com"
    assert verify(cert["pubkey"], "example.com", _NOW)
    _public_key_from_job(job, full, cert["expiry"])

    nested, _job = _issue(tmp_path, _body(), server_id="a.iss1")
    assert nested["pubkey"].endswith(".a.iss1")
    assert full_key_name(nested["pubkey"], "example.com") == nested["pubkey"] + ".example.com"


def test_server_id_is_relative_to_issuer(tmp_path):
    from cert_issuer.config import Settings

    plain = settings(tmp_path)
    assert plain.server_id == "iss1"
    assert plain.zone == "iss1.example.com"
    assert settings(tmp_path, server_id="").zone == "example.com"
    assert settings(tmp_path, server_id="a.iss1").zone == "a.iss1.example.com"
    assert settings(tmp_path, server_id="keys.example.net").zone == "keys.example.net.example.com"

    missing = tmp_path / "no-such.yaml"
    with pytest.raises(ConfigError) as caught:
        Settings.load(missing)
    assert "issuer is required" in str(caught.value)

    bare = Settings.load(_config(tmp_path, "issuer: example.com\n"))
    assert bare.server_id == ""
    assert bare.zone == "example.com"
    assert bare.doh_api == "https://api.isthisyou.org"
    assert bare.cert_default_lifetime == 90 * 86400
    assert bare.non_cert_default_lifetime == 3600
    assert bare.refresh_grace == DEFAULT_REFRESH_GRACE
    assert bare.alg == "ES256"

    with pytest.raises(ConfigError) as caught:
        Settings.load(_config(tmp_path, "issuer: ''\n"))
    assert "issuer is required" in str(caught.value)

    loaded = Settings.load(_config(tmp_path, "issuer: example.com\nserver_id: iss1\n"))
    assert loaded.server_id == "iss1"
    assert loaded.zone == "iss1.example.com"

    nested = Settings.load(_config(tmp_path, "issuer: example.com\nserver_id: a.iss1\n"))
    assert nested.zone == "a.iss1.example.com"

    custom = Settings.load(
        _config(tmp_path, "issuer: example.com\ndoh_api: https://resolver.example/dns\nrefresh_grace: 60\n"))
    assert custom.doh_api == "https://resolver.example/dns"
    assert custom.refresh_grace == 60

    with pytest.raises(ConfigError):
        Settings.load(_config(tmp_path, "issuer: example.com\ndoh_api: not-a-url\n"))
    with pytest.raises(ConfigError):
        Settings.load(_config(tmp_path, "issuer: example.com\nrefresh_grace: nope\n"))
    with pytest.raises(ConfigError) as caught:
        Settings.load(_config(tmp_path, f"issuer: example.com\nrefresh_grace: {366 * 86400 + 1}\n"))
    assert "refresh_grace" in str(caught.value)
    with pytest.raises(ConfigError) as caught:
        Settings.load(_config(tmp_path, "issuer: example.com.\nserver_id: iss1\n"))
    assert "dot" in str(caught.value)
    with pytest.raises(ConfigError) as caught:
        Settings.load(_config(tmp_path, "issuer: example.com\nserver_id: iss1.\n"))
    assert "dot" in str(caught.value)


def test_config_file_overrides_and_rejects(tmp_path):
    from cert_issuer.config import Settings

    path = _config(tmp_path, "issuer: example.com\ncert_default_lifetime: 120\n")
    loaded = Settings.load(path)
    assert loaded.cert_default_lifetime == 120
    assert loaded.non_cert_default_lifetime == 3600

    with pytest.raises(ConfigError) as caught:
        Settings.load(_config(tmp_path, "nope: 1\n"))
    assert "unknown key" in str(caught.value)
    with pytest.raises(ConfigError):
        Settings.load(
            _config(tmp_path, "issuer: example.com\nmin_lifetime: 10\nmax_lifetime: 20\ncert_default_lifetime: 90\n"))
    with pytest.raises(ConfigError):
        Settings.load(_config(tmp_path, "- not a mapping\n"))


def _config(tmp_path, text: str):
    path = tmp_path / "etc" / "config.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_omitted_lifetime_follows_the_payload(tmp_path):
    wide = {
        "max_lifetime": 90 * 86400,
        "cert_default_lifetime": 90 * 86400,
        "non_cert_default_lifetime": 3600,
    }
    cert, _job = _issue(tmp_path, _body(payload=claim(now=_NOW, until=_NOW + 90 * 86400 + 10)), **wide)
    assert cert["expiry"] == _NOW + 90 * 86400

    bare = claim(now=_NOW)
    del bare["cert"]
    del bare["permit"]
    del bare["until"]
    short, _job = _issue(tmp_path, {"payload": bare}, **wide)
    assert "until" not in short["payload"]
    assert short["expiry"] == _NOW + 3600

    empty_permit = claim(now=_NOW, cert=[], until=_NOW + 100)
    del empty_permit["permit"]
    capped, _job = _issue(tmp_path, {"payload": empty_permit}, **wide)
    assert capped["expiry"] == _NOW + 100

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {
            "payload": {
                key: value
                for key, value in claim(now=_NOW, cert=[], until=_NOW).items() if key != "permit"
            }
        }, **wide)
    assert caught.value.error == "contract_expired"


def test_refresh_lifetime_follows_the_original_payload(tmp_path):
    from cert_issuer.issue import refresh_cert
    from cert_issuer.names import generate
    from cert_issuer.record import public_key_txt
    from dnssec_validator import NameDoesNotExist
    from tests.test_refresh import _public_key, _request, _rows, _user_txt

    wide = {
        "max_lifetime": 90 * 86400,
        "cert_default_lifetime": 50,
        "non_cert_default_lifetime": 3600,
    }
    cert, job = _issue(tmp_path, _body(lifetime=40), **wide)
    cfg = settings(tmp_path, **wide)
    user_key = ec.generate_private_key(ec.SECP256R1())
    user_name = generate("user.example", _NOW)
    issuer_key = _public_key(job, full_key_name(cert["pubkey"], cert["issuer"]))

    def lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == full_key_name(cert["pubkey"], cert["issuer"]):
            return _rows(public_key_txt(issuer_key))
        if name == f"{user_name}.{cert['payload']['domain']}":
            return _rows(_user_txt(user_key.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    refreshed, _job = refresh_cert(_request(user_key, user_name, cert), cfg, now=_NOW + 5, lookup=lookup)
    assert refreshed["expiry"] == _NOW + 5 + 50

    bare = claim(now=_NOW)
    del bare["cert"]
    del bare["permit"]
    other, other_job = _issue(tmp_path, {"lifetime": 40, "payload": bare}, **wide)
    other_key = _public_key(other_job, full_key_name(other["pubkey"], other["issuer"]))

    def other_lookup(name, rrtype):
        if rrtype == "DS":
            return signed_ds(name, rrtype)
        if name == full_key_name(other["pubkey"], other["issuer"]):
            return _rows(public_key_txt(other_key))
        if name == f"{user_name}.{other['payload']['domain']}":
            return _rows(_user_txt(user_key.public_key()))
        raise NameDoesNotExist(403, "parent_ds_missing", "no txt")

    again, _job = refresh_cert(_request(user_key, user_name, other), cfg, now=_NOW + 5, lookup=other_lookup)
    assert "cert" not in again["payload"]
    assert again["expiry"] == _NOW + 5 + 3600


def test_configured_api_is_normalised_and_signed(tmp_path):
    from cert_issuer.config import Settings

    bare = Settings.load(_config(tmp_path, "issuer: example.com\n"))
    assert bare.api == "api"
    assert api_url(bare.api, bare.issuer) == "https://api.example.com"
    assert refresh_url(bare.api, bare.issuer) == "https://api.example.com/v1/refresh"

    stored = {
        "api": "api",
        "shop": "shop",
        "https://api": "api",
        "https://shop": "shop",
        "shop.example.com": "shop",
        "https://shop.example.com": "shop",
        "https://api.example.com": "api",
        "refresh.other.com": "refresh.other.com",
        "https://refresh.other.com": "refresh.other.com",
        "a.b.example.com": "a.b.example.com",
        "example.com": "example.com",
    }
    for raw, expected in stored.items():
        loaded = Settings.load(_config(tmp_path, "issuer: example.com\napi: " + _yaml_string(raw) + "\n"))
        assert loaded.api == expected, raw
        host = expected if "." in expected else f"{expected}.example.com"
        assert api_url(loaded.api, loaded.issuer) == "https://" + host

    issued_from = Settings.load(_config(tmp_path, 'issuer: example.com\napi: "https://shop.example.com"\n'))
    cert, _job = issue_cert(_body(), issued_from, now=_NOW, lookup=signed_ds)
    assert cert["api"] == "shop"
    assert api_url(cert["api"], cert["issuer"]) == "https://shop.example.com"
    assert "reqid" not in cert

    full, _job = _issue(tmp_path, _body(), api="refresh.other.com")
    assert full["api"] == "refresh.other.com"
    assert api_url(full["api"], "example.com") == "https://refresh.other.com"
    assert refresh_url(full["api"], "example.com") == "https://refresh.other.com/v1/refresh"

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, _body(api="shop"))
    assert caught.value.status == 400
    assert caught.value.error == "bad_request"
    assert caught.value.message == "api is not a field of this request"

    for bad in (
            "api.",
            "https://api.example.com.",
            "example.com.",
            "http://api.example.com",
            "api.example.com/v1",
            "https://api.example.com/v1",
            "https://",
            "",
            "API.example.com",
            "https://API.example.com",
            "shop.example.com.",
    ):
        with pytest.raises(ConfigError) as caught:
            Settings.load(_config(tmp_path, "issuer: example.com\napi: " + _yaml_string(bad) + "\n"))
        assert caught.value.error == "bad_api"
        assert caught.value.message == "api is not a valid host name"

    for text in ("issuer: example.com\napi: 1\n", "issuer: example.com\napi:\n  - shop\n"):
        with pytest.raises(ConfigError) as caught:
            Settings.load(_config(tmp_path, text))
        assert caught.value.error == "bad_api"
        assert caught.value.message == "api must be a string"


def _yaml_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def test_the_issuer_signs_es256_by_default_and_a_client_key_is_rejected(tmp_path):
    cert, _job = _issue(tmp_path, _body())
    assert "alg" not in cert
    assert ISSUER_ALG.name == "ES256"
    assert len(base64.b64decode(cert["sig"])) == 64
    with pytest.raises(IssueError) as caught:
        issue_cert(_body(key="AAAA"), settings(tmp_path), now=_NOW, lookup=signed_ds)
    assert caught.value.error == "bad_request"
    assert "key" in str(caught.value)


def test_unknown_top_level_key_is_rejected(tmp_path):
    for body in (
        {
            "cert": ["age_18-20"]
        },
        {
            "hours": 30
        },
        {
            "expiry": _NOW + 10
        },
        {
            "is-this-you": {
                "note": "no"
            }
        },
        {
            "payload": claim(now=_NOW),
            "note": "no"
        },
    ):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, body)
        assert caught.value.status == 400
        assert caught.value.error == "bad_request"


def test_req_is_rejected(tmp_path):
    seen = []

    def lookup(name, rrtype):
        seen.append(name)
        return signed_ds(name, rrtype)

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, _body(payload=claim(now=_NOW, req="challenge")), lookup=lookup)
    assert caught.value.status == 400
    assert caught.value.error == "bad_request"
    assert "challenge" in caught.value.message
    assert seen == []


def test_lifetime_range(tmp_path):
    cert, _job = _issue(tmp_path, _body(lifetime=1))
    assert cert["expiry"] == _NOW + 1
    assert "lifetime" not in cert

    cert, _job = _issue(tmp_path, _body(lifetime=1000))
    assert cert["expiry"] == _NOW + 1000
    assert cert["payload"]["domain"] == "signed.example"
    assert cert["payload"]["until"] == _NOW + 1_000_000

    for bad in (0, 1001, True, 10.5, "90"):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, _body(lifetime=bad))
        assert caught.value.status == 400
        assert caught.value.error == "lifetime_out_of_range"


def test_contract_end_caps_expiry(tmp_path):
    wide = {"max_lifetime": 90 * 86400, "cert_default_lifetime": 90 * 86400}
    later = _NOW + 10_000
    cert, job = _issue(
        tmp_path,
        _body(lifetime=100, payload=claim(now=_NOW, until=later, cert=["age_13-15"])),
        **wide,
    )
    assert cert["expiry"] == _NOW + 100
    assert cert["payload"]["until"] == later
    assert cert["payload"]["domain"] == "signed.example"
    assert cert["payload"]["cert"] == ["age_13-15"]
    assert decode_job(Path("job"), job).expires_at == cert["expiry"] + DEFAULT_REFRESH_GRACE

    sooner = _NOW + 10
    cert, job = _issue(tmp_path, _body(lifetime=100, payload=claim(now=_NOW, until=sooner)), **wide)
    assert cert["expiry"] == sooner
    assert cert["payload"]["until"] == sooner
    assert decode_job(Path("job"), job).expires_at == sooner + DEFAULT_REFRESH_GRACE

    exact = _NOW + 100
    cert, _job = _issue(tmp_path, _body(lifetime=100, payload=claim(now=_NOW, until=exact)), **wide)
    assert cert["expiry"] == exact

    short, _job = _issue(tmp_path, _body(lifetime=1, payload=claim(now=_NOW, until=later)))
    assert short["expiry"] == _NOW + 1
    assert short["payload"]["until"] == later

    for ended in (_NOW, _NOW - 5):
        with pytest.raises(IssueError) as caught:
            _issue(tmp_path, _body(lifetime=100, payload=claim(now=_NOW, until=ended)), **wide)
        assert caught.value.status == 400
        assert caught.value.error == "contract_expired"

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, _body(payload=claim(now=_NOW, until="soon")))
    assert caught.value.status == 400
    assert caught.value.error == "bad_request"

    supplied = claim(now=_NOW)
    del supplied["until"]
    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"payload": supplied})
    assert caught.value.status == 400
    assert caught.value.error == "missing_until"

    supplied = claim(now=_NOW)
    del supplied["domain"]
    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"payload": supplied})
    assert caught.value.status == 400
    assert caught.value.error == "missing_domain"

    supplied = claim(now=_NOW)
    del supplied["cert"]
    del supplied["permit"]
    plain, _job = _issue(tmp_path, {"payload": supplied})
    assert "cert" not in plain["payload"]
    assert plain["expiry"] == _NOW + 60

    empty_list = claim(now=_NOW, cert=[])
    del empty_list["permit"]
    empty, _job = _issue(tmp_path, _body(payload=empty_list))
    assert empty["payload"]["cert"] == []
    assert empty["expiry"] == _NOW + 60

    def no_lookup(_name, _rrtype):
        raise AssertionError("an info request with no domain does not look one up")

    info, _job = _issue(tmp_path, {"payload": {"label": "note"}}, lookup=no_lookup)
    assert "domain" not in info["payload"]
    assert info["payload"]["label"] == "note"


def test_domain_lookup_and_refusal(tmp_path):
    seen = []

    def lookup(name, rrtype):
        seen.append((name, rrtype))
        return signed_ds(name, rrtype)

    cert, _job = _issue(tmp_path, _body(), lookup=lookup)
    assert seen == [("signed.example", "DS")]
    assert cert["payload"]["domain"] == "signed.example"

    def insecure(_name, _rrtype):
        from dnssec_validator import InsecureDelegation
        raise InsecureDelegation(403, "parent_chain_invalid", "insecure delegation")

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, _body(), lookup=insecure)
    assert caught.value.status == 400
    assert caught.value.error == "domain_not_signed"

    def empty(_name, _rrtype):
        from dnssec_validator import InsecureDelegation
        raise InsecureDelegation(403, "parent_chain_invalid", "insecure delegation")

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, _body(), lookup=empty)
    assert caught.value.error == "domain_not_signed"

    from dnssec_validator import ApiError

    def down(_name, _rrtype):
        raise ApiError(503, "parent_lookup_unavailable", "timeout")

    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, _body(), lookup=down)
    assert caught.value.status == 503
    assert caught.value.error == "lookup_unavailable"


def test_payload_must_be_an_object(tmp_path):
    with pytest.raises(IssueError) as caught:
        _issue(tmp_path, {"payload": ["age_18-20"]})
    assert caught.value.status == 400
    assert caught.value.error == "bad_request"


def test_tamper_fails(tmp_path):
    cert, job = _issue(tmp_path, _body())
    raw = base64.b64decode(cert["sig"])
    signed = dict(cert)
    signed.pop("sig")
    signed["payload"] = dict(signed["payload"])
    signed["payload"]["cert"] = ["age_21+"]
    public_key = _public_key_from_job(job, full_key_name(cert["pubkey"], cert["issuer"]), cert["expiry"])
    width = ISSUER_ALG.size
    der = encode_dss_signature(
        int.from_bytes(raw[:width], "big"),
        int.from_bytes(raw[width:], "big"),
    )
    try:
        public_key.verify(der, canonicalize(signed), ec.ECDSA(ISSUER_ALG.hash()))
    except Exception:
        return
    raise AssertionError("tampered cert verified")


def _public_key_from_job(job: bytes, pubkey: str, expiry: int, alg_name: str = "ES256"):
    decoded = decode_job(Path("job"), job)
    assert decoded.expires_at == expiry + DEFAULT_REFRESH_GRACE
    item = decoded.document["rrsets"][0]
    assert item["type"] == "TXT"
    assert item["ttl"] == key_ttl(expiry - _NOW)
    assert item["name"] == pubkey + "."
    wire = base64.b64decode(item["wire"][0])
    rdata = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.TXT, wire, 0, len(wire))
    strings = [part.decode("ascii") for part in rdata.strings]
    assert strings[0] == alg_name
    return load_der_public_key(base64.b64decode(strings[1], validate=True))
