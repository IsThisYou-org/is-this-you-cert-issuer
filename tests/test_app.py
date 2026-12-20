"""HTTP behaviour for payload and alg."""

from cert_issuer.app import create_app
from dnssec_validator import ApiError, InsecureDelegation
from cert_issuer.spool import pending
from tests.helpers import claim, protected_client, public_client, settings, signed_ds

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
    return protected_client(app), app


def test_issue_over_http(tmp_path):
    client, app = _client(tmp_path)
    response = client.post(
        "/v1/sign",
        json={
            "lifetime": 120,
            "payload": _claim(cert=["age_18-20"], permit=["shop.example"], color="#336699", label="Age"),
        },
    )
    assert response.status_code == 201
    cert = response.get_json()
    assert "key" not in cert
    assert isinstance(cert["sig"], str) and cert["sig"] != ""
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


def test_an_algorithm_field_is_rejected(tmp_path):
    client, app = _client(tmp_path)
    response = client.post("/v1/sign", json={"alg": "ES256", "payload": _claim()})
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"] == "bad_request"
    assert "alg" in body["message"]
    assert pending(app.config["settings"].spool_dir) == []


def test_lifetime_out_of_range(tmp_path):
    client, app = _client(tmp_path,
                          min_lifetime=5,
                          max_lifetime=50,
                          cert_default_lifetime=10,
                          non_cert_default_lifetime=10)
    too_long = client.post("/v1/sign", json={"lifetime": 51, "payload": _claim()})
    assert too_long.status_code == 400
    assert too_long.get_json()["error"] == "lifetime_out_of_range"
    too_short = client.post("/v1/sign", json={"lifetime": 4, "payload": _claim()})
    assert too_short.status_code == 400
    assert too_short.get_json()["error"] == "lifetime_out_of_range"
    assert pending(app.config["settings"].spool_dir) == []

    omitted = client.post("/v1/sign", json={"payload": _claim()})
    cert = omitted.get_json()
    assert omitted.status_code == 201
    assert cert["expiry"] - cert["start"] == 10
    assert "lifetime" not in cert
    assert cert["payload"]["domain"] == "signed.example"
    assert cert["payload"]["until"] == _UNTIL

    capped = client.post(
        "/v1/sign",
        json={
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
    response = client.post("/v1/sign", json={"payload": missing_domain})
    assert response.status_code == 400
    assert response.get_json()["error"] == "missing_domain"

    missing_until = _claim()
    del missing_until["until"]
    response = client.post("/v1/sign", json={"payload": missing_until})
    assert response.status_code == 400
    assert response.get_json()["error"] == "missing_until"

    refused = client.post("/v1/sign", json={"payload": _claim(req="challenge")})
    assert refused.status_code == 400
    assert refused.get_json()["error"] == "bad_request"

    for kind in ("login", "2fa"):
        missing = _claim(cert=[kind])
        del missing["permit"]
        response = client.post("/v1/sign", json={"payload": missing})
        assert response.status_code == 400
        body = response.get_json()
        assert body["error"] == "missing_permit"
        assert "permit" in body["message"]

        empty = client.post("/v1/sign", json={"payload": _claim(cert=[kind], permit=[])})
        assert empty.status_code == 400
        empty_body = empty.get_json()
        assert empty_body["error"] == "bad_request"
        assert "permit" in empty_body["message"]

        accepted = client.post("/v1/sign", json={"payload": _claim(cert=[kind], permit=["shop.example"])})
        assert accepted.status_code == 201
        assert accepted.get_json()["payload"]["permit"] == ["shop.example"]

    age = _claim(cert=["age_18-20"])
    del age["permit"]
    still = client.post("/v1/sign", json={"payload": age})
    assert still.status_code == 201
    assert "permit" not in still.get_json()["payload"]


def test_domain_not_signed_and_lookup_failure(tmp_path):

    def insecure(_name, _rrtype):
        raise InsecureDelegation(403, "parent_chain_invalid", "insecure delegation")

    client, _app = _client(tmp_path, lookup=insecure)
    response = client.post("/v1/sign", json={"payload": _claim()})
    assert response.status_code == 400
    assert response.get_json()["error"] == "domain_not_signed"

    def down(_name, _rrtype):
        raise ApiError(503, "parent_lookup_unavailable", "timeout")

    client, _app = _client(tmp_path, lookup=down)
    response = client.post("/v1/sign", json={"payload": _claim()})
    assert response.status_code == 503
    assert response.get_json()["error"] == "lookup_unavailable"


def test_claim_outside_payload_is_rejected(tmp_path):
    client, _app = _client(tmp_path)
    response = client.post("/v1/sign", json={"payload": _claim(), "permit": ["*"]})
    assert response.status_code == 400
    assert response.get_json()["error"] == "bad_request"


def test_bad_json(tmp_path):
    client, _app = _client(tmp_path)
    response = client.post("/v1/sign", data=b"[]", content_type="application/json")
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"] == "bad_request"
    assert body["message"] == "the request body must be a JSON object"

    plain = client.post("/v1/sign", data=b"{}", content_type="text/plain")
    assert plain.status_code == 400
    assert plain.get_json()["message"] == "the Content-Type header must be application/json"

    empty = client.post("/v1/sign", data=b"", content_type="application/json")
    assert empty.status_code == 400
    assert empty.get_json()["message"] == "the request body is empty"

    broken = client.post("/v1/sign", data=b"{", content_type="application/json")
    assert broken.status_code == 400
    assert broken.get_json()["message"] == "the request body is not JSON"

    public = public_client(_app)
    missing = public.post("/v1/sign", json={"payload": _claim()})
    assert missing.status_code == 404
    assert "POST /v1/sign" in missing.get_json()["message"]
    assert "8080" in missing.get_json()["message"]


def test_health_and_index(tmp_path):
    protected, app = _client(tmp_path)
    public = public_client(app)
    assert public.get("/health").status_code == 200
    assert public.get("/health").get_json()["status"] == "ok"
    assert protected.get("/health").status_code == 200
    assert public.get("/").get_json()["service"] == "is-this-you-cert-issuer"
    assert protected.get("/").get_json()["service"] == "is-this-you-cert-issuer"

    down = public_client(create_app(settings(tmp_path), check_dns=lambda: False, lookup=signed_ds))
    assert down.get("/health").status_code == 503
