"""The two listeners. Sign and operator revoke are not on the public port."""

from pathlib import Path

import pytest

from cert_issuer.app import create_app
from cert_issuer.config import PROTECTED_HTTP_PORT, ConfigError, Settings
from cert_issuer.despool import run_once
from cert_issuer.pending import PendingStore
from cert_issuer.spool import decode_job, pending, submit
from tests.helpers import claim, issued, protected_client, public_client, settings, signed_ds

_NOW = 1_700_000_000
_UNTIL = 4_000_000_000
ROOT = Path(__file__).resolve().parents[1]


def _listeners(cfg):
    app = create_app(cfg, check_dns=lambda: True, lookup=signed_ds)
    return public_client(app), protected_client(app)


def _published(tmp_path, now=_NOW):
    """A cert whose job is in the spool, with ``rename_at`` still stored."""

    cfg = settings(tmp_path)
    cert, job = issued({"lifetime": 90, "payload": claim(now=now)}, cfg, now=now, lookup=signed_ds)
    path = submit(cfg.spool_dir, job)
    public, protected = _listeners(cfg)
    return cfg, cert, path, public, protected


def _live_after_rename(cfg, cert):
    """Run the de-spooler at expiry so it drops ``rename_at``."""

    run_once(cfg.spool_dir, cfg.live_dir, lambda _job, _action: None, now=cert["expiry"])
    live = [item for item in cfg.live_dir.iterdir() if item.is_file() and not item.name.startswith(".")]
    assert len(live) == 1
    stored = decode_job(live[0], live[0].read_bytes())
    assert "rename_at" not in stored.document
    return live[0]


def test_sign_is_refused_on_the_public_port_and_accepted_on_the_protected_port(tmp_path):
    cfg = settings(tmp_path)
    public, protected = _listeners(cfg)
    body = {"lifetime": 120, "payload": claim(now=_NOW, until=_UNTIL)}
    refused = public.post("/v1/sign", json=body)
    assert refused.status_code == 404
    assert refused.get_json()["error"] == "not_found"
    assert not cfg.pending_dir.exists() or list(cfg.pending_dir.iterdir()) == []

    accepted = protected.post("/v1/sign", json=body)
    assert accepted.status_code == 201
    cert = accepted.get_json()
    assert isinstance(cert["sig"], str) and cert["sig"]
    assert (cfg.pending_dir / cert["pubkey"].split(".", 1)[0]).is_file()
    assert pending(cfg.spool_dir) == []


def test_holder_routes_stay_on_the_public_port(tmp_path):
    cfg = settings(tmp_path)
    public, protected = _listeners(cfg)
    assert protected.post("/v1/refresh", json={}).status_code == 404
    assert protected.post("/v1/ack", json={}).status_code == 404
    assert public.post("/v1/refresh", json={}).status_code == 400
    assert public.post("/v1/ack", json={}).status_code == 400
    assert public.post("/v1/sign", data=b"not-json", content_type="text/plain").status_code == 404


def test_operator_revoke_before_expiry_requires_rename_at(tmp_path):
    # The cert expiry is in the past on this machine. ``rename_at`` is still
    # on the job because the de-spooler has not run, so ``expiry`` is required.
    _cfg, cert, path, _public, protected = _published(tmp_path)
    stored = decode_job(path, path.read_bytes())
    assert stored.document["rename_at"] == cert["expiry"]
    before = path.read_bytes()

    missing = protected.post("/v1/revoke", json={"pubkey": cert["pubkey"]})
    assert missing.status_code == 400
    assert missing.get_json()["error"] == "expiry_required"
    assert path.read_bytes() == before

    wrong = protected.post("/v1/revoke", json={"pubkey": cert["pubkey"], "expiry": cert["expiry"] + 1})
    assert wrong.status_code == 400
    assert wrong.get_json()["error"] == "expiry_mismatch"
    assert path.read_bytes() == before

    ok = protected.post("/v1/revoke", json={"pubkey": cert["pubkey"], "expiry": stored.document["rename_at"]})
    assert ok.status_code == 200
    assert ok.get_json() == {"pubkey": cert["pubkey"]}
    assert decode_job(path, path.read_bytes()).expires_at == 0


def test_operator_revoke_after_expiry_accepts_pubkey_only(tmp_path):
    cfg, cert, _path, _public, protected = _published(tmp_path)
    live = _live_after_rename(cfg, cert)
    response = protected.post("/v1/revoke", json={"pubkey": cert["pubkey"]})
    assert response.status_code == 200
    assert response.get_json() == {"pubkey": cert["pubkey"]}
    assert decode_job(live, live.read_bytes()).expires_at == 0


def test_operator_revoke_after_expiry_ignores_a_different_expiry(tmp_path):
    cfg, cert, _path, _public, protected = _published(tmp_path)
    live = _live_after_rename(cfg, cert)
    response = protected.post("/v1/revoke", json={"pubkey": cert["pubkey"], "expiry": cert["expiry"] + 99})
    assert response.status_code == 200
    assert response.get_json() == {"pubkey": cert["pubkey"]}
    assert decode_job(live, live.read_bytes()).expires_at == 0


def test_operator_revoke_after_expiry_still_rejects_a_non_integer(tmp_path):
    cfg, cert, _path, _public, protected = _published(tmp_path)
    live = _live_after_rename(cfg, cert)
    before = live.read_bytes()
    response = protected.post("/v1/revoke", json={"pubkey": cert["pubkey"], "expiry": "later"})
    assert response.status_code == 400
    assert response.get_json()["error"] == "bad_request"
    assert live.read_bytes() == before


def test_operator_revoke_drops_a_pending_unpublished_key(tmp_path):
    cfg = settings(tmp_path)
    _public, protected = _listeners(cfg)
    cert = protected.post("/v1/sign", json={"lifetime": 120, "payload": claim(now=_NOW, until=_UNTIL)}).get_json()
    label = cert["pubkey"].split(".", 1)[0]
    record = PendingStore(cfg.pending_dir).get(label)
    assert record is not None and record.job is not None
    assert decode_job(Path("pending"), record.job).document["rename_at"] == cert["expiry"]

    missing = protected.post("/v1/revoke", json={"pubkey": cert["pubkey"]})
    assert missing.status_code == 400
    assert missing.get_json()["error"] == "expiry_required"
    assert PendingStore(cfg.pending_dir).get(label) is not None

    wrong = protected.post("/v1/revoke", json={"pubkey": cert["pubkey"], "expiry": cert["expiry"] + 1})
    assert wrong.status_code == 400
    assert wrong.get_json()["error"] == "expiry_mismatch"
    assert PendingStore(cfg.pending_dir).get(label) is not None

    dropped = protected.post("/v1/revoke", json={"pubkey": cert["pubkey"], "expiry": cert["expiry"]})
    assert dropped.status_code == 200
    assert dropped.get_json() == {"pubkey": cert["pubkey"]}
    assert PendingStore(cfg.pending_dir).get(label) is None
    assert pending(cfg.spool_dir) == []


def test_public_port_cannot_perform_operator_revoke(tmp_path):
    cfg, cert, path, public, protected = _published(tmp_path)
    before = path.read_bytes()
    refused = public.post("/v1/revoke", json={"pubkey": cert["pubkey"], "expiry": cert["expiry"]})
    assert refused.status_code == 400
    assert refused.get_json()["error"] == "bad_request"
    assert path.read_bytes() == before

    pending_cert = protected.post(
        "/v1/sign",
        json={
            "lifetime": 90,
            "payload": claim(now=_NOW, until=_UNTIL)
        },
    ).get_json()
    label = pending_cert["pubkey"].split(".", 1)[0]
    pending_refused = public.post(
        "/v1/revoke",
        json={
            "pubkey": pending_cert["pubkey"],
            "expiry": pending_cert["expiry"]
        },
    )
    assert pending_refused.status_code == 400
    assert PendingStore(cfg.pending_dir).get(label) is not None

    holder_shaped = {
        "pubkey": cert["pubkey"],
        "issuer": "signed.example",
        "start": _NOW,
        "expiry": cert["expiry"],
        "payload": {
            "cert": cert
        },
        "sig": "AAAA",
    }
    not_operator = protected.post("/v1/revoke", json=holder_shaped)
    assert not_operator.status_code == 400
    assert path.read_bytes() == before


def test_protected_port_is_fixed_in_code():
    assert PROTECTED_HTTP_PORT == 8081
    import importlib.util

    spec = importlib.util.spec_from_file_location("gunicorn_conf", ROOT / "gunicorn.conf.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.bind == ["0.0.0.0:8080", "0.0.0.0:8081"]
    start = (ROOT / "bin/start_api").read_text(encoding="utf-8")
    command = start.split("exec su-exec", 1)[1]
    assert "--bind" not in command
    image = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "EXPOSE 8080" in image
    assert "8081" not in image


def test_protected_port_is_not_a_config_key(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("issuer: example.com\nprotected_port: 9090\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        Settings.load(path)
