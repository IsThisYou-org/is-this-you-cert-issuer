"""HTTP behaviour for payload and alg."""

import base64

from cert_issuer.app import create_app
from cert_issuer.record import ISSUER_ALG
from cert_issuer.spool import pending
from tests.helpers import settings


def _client(tmp_path, **overrides):
    app = create_app(settings(tmp_path, **overrides), check_dns=lambda: True)
    return app.test_client(), app


def test_issue_over_http(tmp_path):
    client, app = _client(tmp_path)
    response = client.post(
        "/v1/certs",
        json={
            "alg": "ES256",
            "lifetime": 120,
            "payload": {
                "cert:": ["age"],
                "permit:": ["shop.example"],
            },
        },
    )
    assert response.status_code == 201
    cert = response.get_json()
    assert cert["expiry"] - cert["start"] == 120
    assert "lifetime" not in cert
    assert "until" not in cert["payload"]
    assert "alg" not in cert
    assert "until" not in cert
    assert cert["payload"]["permit:"] == ["shop.example"]
    assert len(base64.b64decode(cert["sig"])) == ISSUER_ALG.size * 2
    assert len(pending(app.config["settings"].spool_dir)) == 1


def test_unsupported_alg_is_json(tmp_path):
    client, app = _client(tmp_path)
    response = client.post("/v1/certs", json={"alg": "RS256", "payload": {"cert:": ["age"]}})
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"] == "unsupported_alg"
    assert "ES256" in body["message"]
    assert pending(app.config["settings"].spool_dir) == []


def test_wrong_case_alg(tmp_path):
    client, _app = _client(tmp_path)
    response = client.post("/v1/certs", json={"alg": "es256", "payload": {"req:": "x"}})
    assert response.status_code == 400
    assert response.get_json()["error"] == "unsupported_alg"


def test_lifetime_out_of_range(tmp_path):
    client, app = _client(tmp_path, min_lifetime=5, max_lifetime=50, default_lifetime=10)
    too_long = client.post("/v1/certs", json={"lifetime": 51, "payload": {"cert:": ["age"]}})
    assert too_long.status_code == 400
    assert too_long.get_json()["error"] == "lifetime_out_of_range"
    too_short = client.post("/v1/certs", json={"lifetime": 4})
    assert too_short.status_code == 400
    assert too_short.get_json()["error"] == "lifetime_out_of_range"
    assert pending(app.config["settings"].spool_dir) == []

    omitted = client.post("/v1/certs", json={"payload": {"cert:": ["age"]}})
    cert = omitted.get_json()
    assert omitted.status_code == 201
    assert cert["expiry"] - cert["start"] == 10
    assert "lifetime" not in cert

    capped = client.post(
        "/v1/certs",
        json={
            "lifetime": 10,
            "payload": {
                "until": 4_000_000_000,
                "cert:": ["age"]
            }
        },
    )
    assert capped.status_code == 400
    assert capped.get_json()["error"] == "lifetime_too_short_for_contract"


def test_claim_outside_payload_is_rejected(tmp_path):
    client, _app = _client(tmp_path)
    response = client.post("/v1/certs", json={"payload": {"cert:": ["id"]}, "permit:": ["*"]})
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

    down = create_app(settings(tmp_path), check_dns=lambda: False).test_client()
    assert down.get("/health").status_code == 503
