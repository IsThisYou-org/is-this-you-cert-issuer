"""HTTP behaviour for payload and alg."""

from cert_issuer.app import create_app
from dnssec_validator import ApiError, InsecureDelegation
from cert_issuer.spool import pending
from tests.helpers import app_key, claim, settings, signed_ds

# Far enough ahead of the test machine's clock that expiry is not capped.
_UNTIL = 4_000_000_000


def _claim(**overrides):
    return claim(until=_UNTIL, **overrides)


def _client(tmp_path, lookup=None, **overrides):
    app = create_app(
        settings(tmp_path, **overrides),
        check_dns=lambda: True,
        lookup=lookup or signed_ds,
    )
    return app.test_client(), app


def test_issue_over_http(tmp_path):
    client, app = _client(tmp_path)
    _private, spki, _alg = app_key("ES256")
    response = client.post(
        "/v1/certs",
        json={
            "alg": "ES256",
            "key": spki,
            "lifetime": 120,
            "payload": _claim(cert=["age_18-20"], permit=["shop.example"], color="#336699", label="Age"),
        },
    )
    assert response.status_code == 201
    cert = response.get_json()
    assert "key" not in cert
    assert "sig" not in cert
    assert cert["expiry"] - cert["start"] == 120
    assert "lifetime" not in cert
    assert cert["payload"]["domain"] == "signed.example"
    assert cert["payload"]["until"] == _UNTIL
    assert "until" not in cert
    assert "alg" not in cert
    assert cert["payload"]["permit"] == ["shop.example"]
    assert cert["payload"]["color"] == "#336699"
    assert cert["payload"]["label"] == "Age"
    assert pending(app.config["settings"].spool_dir) == []
    assert (app.config["settings"].pending_dir / cert["pubkey"].split(".", 1)[0]).is_file()


def test_unsupported_alg_is_json(tmp_path):
    client, app = _client(tmp_path)
    response = client.post("/v1/certs", json={"alg": "RS256", "payload": _claim()})
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"] == "unsupported_alg"
    assert "ES256" in body["message"]
    assert pending(app.config["settings"].spool_dir) == []


def test_wrong_case_alg(tmp_path):
    client, _app = _client(tmp_path)
    response = client.post("/v1/certs", json={"alg": "es256", "payload": _claim()})
    assert response.status_code == 400
    assert response.get_json()["error"] == "unsupported_alg"


def test_lifetime_out_of_range(tmp_path):
    client, app = _client(tmp_path,
                          min_lifetime=5,
                          max_lifetime=50,
                          cert_default_lifetime=10,
                          non_cert_default_lifetime=10)
    too_long = client.post("/v1/certs", json={"lifetime": 51, "payload": _claim()})
    assert too_long.status_code == 400
    assert too_long.get_json()["error"] == "lifetime_out_of_range"
    too_short = client.post("/v1/certs", json={"lifetime": 4, "payload": _claim()})
    assert too_short.status_code == 400
    assert too_short.get_json()["error"] == "lifetime_out_of_range"
    assert pending(app.config["settings"].spool_dir) == []

    _private, spki, _alg = app_key()
    omitted = client.post("/v1/certs", json={"key": spki, "payload": _claim()})
    cert = omitted.get_json()
    assert omitted.status_code == 201
    assert cert["expiry"] - cert["start"] == 10
    assert "lifetime" not in cert
    assert cert["payload"]["domain"] == "signed.example"
    assert cert["payload"]["until"] == _UNTIL

    _private, capped_key, _alg = app_key()
    capped = client.post(
        "/v1/certs",
        json={
            "key": capped_key,
            "lifetime": 10,
            "payload": _claim(cert=["age_21+"])
        },
    )
    assert capped.status_code == 201
    issued = capped.get_json()
    assert issued["expiry"] - issued["start"] == 10
    assert issued["payload"]["until"] == _UNTIL


def test_missing_payload_fields(tmp_path):
    client, _app = _client(tmp_path)
    missing_domain = _claim()
    del missing_domain["domain"]
    response = client.post("/v1/certs", json={"payload": missing_domain})
    assert response.status_code == 400
    assert response.get_json()["error"] == "missing_domain"

    missing_until = _claim()
    del missing_until["until"]
    response = client.post("/v1/certs", json={"payload": missing_until})
    assert response.status_code == 400
    assert response.get_json()["error"] == "missing_until"

    refused = client.post("/v1/certs", json={"payload": _claim(req="challenge")})
    assert refused.status_code == 400
    assert refused.get_json()["error"] == "bad_request"


def test_domain_not_signed_and_lookup_failure(tmp_path):

    def insecure(_name, _rrtype):
        raise InsecureDelegation(403, "parent_chain_invalid", "insecure delegation")

    client, _app = _client(tmp_path, lookup=insecure)
    response = client.post("/v1/certs", json={"payload": _claim()})
    assert response.status_code == 400
    assert response.get_json()["error"] == "domain_not_signed"

    def down(_name, _rrtype):
        raise ApiError(503, "parent_lookup_unavailable", "timeout")

    client, _app = _client(tmp_path, lookup=down)
    response = client.post("/v1/certs", json={"payload": _claim()})
    assert response.status_code == 503
    assert response.get_json()["error"] == "lookup_unavailable"


def test_claim_outside_payload_is_rejected(tmp_path):
    client, _app = _client(tmp_path)
    response = client.post("/v1/certs", json={"payload": _claim(), "permit": ["*"]})
    assert response.status_code == 400
    assert response.get_json()["error"] == "bad_request"


def test_bad_json(tmp_path):
    client, _app = _client(tmp_path)
    response = client.post("/v1/certs", data=b"[]", content_type="application/json")
    assert response.status_code == 400
    assert response.get_json()["error"] == "bad_request"

    plain = client.post("/v1/certs", data=b"{}", content_type="text/plain")
    assert plain.status_code == 400


def test_health_and_index(tmp_path):
    client, _app = _client(tmp_path)
    assert client.get("/health").status_code == 200
    assert client.get("/health").get_json()["status"] == "ok"
    assert client.get("/").get_json()["service"] == "is-this-you-cert-issuer"

    down = create_app(settings(tmp_path), check_dns=lambda: False, lookup=signed_ds).test_client()
    assert down.get("/health").status_code == 503
