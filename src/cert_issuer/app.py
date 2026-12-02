"""HTTP API. One route signs a cert. One route reports health."""

from __future__ import annotations

import logging
from pathlib import Path

import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
from flask import Flask, jsonify, request

from cert_issuer.config import DNS_PORT, MAX_BODY_BYTES, Settings
from cert_issuer.issue import IssueError, issue_cert
from cert_issuer.spool import submit

log = logging.getLogger("cert_issuer")


def create_app(settings: Settings | None = None, spool_dir: Path | None = None, check_dns=None) -> Flask:
    settings = settings or Settings.load()
    spool = spool_dir if spool_dir is not None else settings.spool_dir
    dns_ok = check_dns if check_dns is not None else (lambda: _soa_ok(settings))

    app = Flask("cert_issuer")
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
    app.config["settings"] = settings

    @app.get("/")
    def index():
        return jsonify(service="is-this-you-cert-issuer", build=_build())

    @app.get("/health")
    def health():
        body = {"status": "ok", "build": _build()}
        if dns_ok():
            return jsonify(body)
        body["status"] = "degraded"
        return jsonify(body), 503

    @app.post("/v1/certs")
    def certs():
        content_type = request.content_type or ""
        if not content_type.startswith("application/json"):
            return jsonify(error="bad_request", message="Content-Type must be application/json"), 400
        if request.content_length is not None and request.content_length > MAX_BODY_BYTES:
            return jsonify(error="payload_too_large", message="request body is too large"), 413
        body = request.get_json(silent=True)
        if body is None:
            return jsonify(error="bad_request", message="body is not JSON"), 400
        try:
            cert, job = issue_cert(body, settings)
            submit(spool, job)
        except IssueError as exc:
            log.info("cert refused error=%s", exc.error)
            return jsonify(error=exc.error, message=exc.message), exc.status
        except ValueError as exc:
            log.info("cert refused error=bad_request")
            return jsonify(error="bad_request", message=str(exc)), 400
        log.info("cert issued pubkey=%s expiry=%s", cert["pubkey"], cert["expiry"])
        return jsonify(cert), 201

    @app.errorhandler(404)
    def not_found(_exc):
        return jsonify(error="not_found", message="not found"), 404

    @app.errorhandler(413)
    def too_large(_exc):
        return jsonify(error="payload_too_large", message="request body is too large"), 413

    return app


def _build() -> str:
    path = Path("/usr/local/etc/build.txt")
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8").strip()


def _soa_ok(settings: Settings) -> bool:
    try:
        query = dns.message.make_query(settings.server_id, dns.rdatatype.SOA)
        response = dns.query.udp(query, "127.0.0.1", port=DNS_PORT, timeout=0.5)
    except Exception:
        return False
    if response.rcode() != dns.rcode.NOERROR:
        return False
    return any(rrset.rdtype == dns.rdatatype.SOA for rrset in response.answer)
