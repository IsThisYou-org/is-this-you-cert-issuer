"""HTTP behaviour, including the is-this-you options object."""

import base64

from cert_issuer.app import create_app
from cert_issuer.record import KEY_ALGORITHM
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
            "is-this-you": {
                "alg": KEY_ALGORITHM,
                "lifetime": 120,
            },
            "cert:": ["age"],
            "permit:": ["shop.example"],
        },
    )
    assert response.status_code == 201
    cert = response.get_json()
    assert cert["expiry"] - cert["start"] == 120
    assert "is-this-you" not in cert
    assert "alg" not in cert
    assert "lifetime" not in cert
    assert cert["permit:"] == ["shop.example"]
    assert len(base64.b64decode(cert["sig"])) == 64
    assert len(pending(app.config["settings"].spool_dir)) == 1


def test_unsupported_alg_is_json(tmp_path):
    client, app = _client(tmp_path)
    response = client.post("/v1/certs", json={"is-this-you": {"alg": "RS256"}, "cert:": ["age"]})
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"] == "unsupported_alg"
    assert "ES256" in body["message"]
    assert pending(app.config["settings"].spool_dir) == []


def test_wrong_case_alg(tmp_path):
    client, _app = _client(tmp_path)
    response = client.post("/v1/certs", json={"is-this-you": {"alg": "es256"}, "req:": "x"})
    assert response.status_code == 400
    assert response.get_json()["error"] == "unsupported_alg"


def test_lifetime_over_max(tmp_path):
    client, app = _client(tmp_path, max_lifetime=50, default_lifetime=10)
    response = client.post("/v1/certs", json={"is-this-you": {"lifetime": 51}, "cert:": ["age"]})
    assert response.status_code == 400
    assert response.get_json()["error"] == "bad_request"
    assert pending(app.config["settings"].spool_dir) == []

    omitted = client.post("/v1/certs", json={"cert:": ["age"]})
    cert = omitted.get_json()
    assert omitted.status_code == 201
    assert cert["expiry"] - cert["start"] == 10
    assert "is-this-you" not in cert


def test_permit_absent_stays_absent(tmp_path):
    client, _app = _client(tmp_path)
    response = client.post("/v1/certs", json={"cert:": ["id"]})
    cert = response.get_json()
    assert response.status_code == 201
    assert "permit:" not in cert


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
