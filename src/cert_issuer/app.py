"""HTTP API. Issue and refresh sign a cert. Ack publishes its key."""

from __future__ import annotations

import logging
from dataclasses import replace
from pathlib import Path

import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
from flask import Flask, jsonify, request

from cert_issuer.config import DNS_PORT, MAX_BODY_BYTES, Settings
from cert_issuer.issue import (
    IssueError,
    ack_cert,
    hold_for_ack,
    issue_unpublished,
    refresh_unpublished,
    revoke_cert,
    revoke_pending,
)
from dnssec_validator import DohClient

log = logging.getLogger("cert_issuer")


def create_app(settings: Settings | None = None, spool_dir: Path | None = None, check_dns=None, lookup=None) -> Flask:
    settings = settings or Settings.load()
    if spool_dir is not None:
        settings = replace(settings, spool_dir=spool_dir)
    dns_ok = check_dns if check_dns is not None else (lambda: _soa_ok(settings))
    resolve = lookup if lookup is not None else DohClient(settings.doh_api, timeout=8)

    app = Flask("cert_issuer")
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
    app.config["settings"] = settings
    # A refresh is sent straight to this path. A redirect is a failed refresh.
    app.url_map.strict_slashes = False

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
        body, failed = _json_body()
        if failed is not None:
            return failed
        try:
            cert, job, holding = issue_unpublished(body, settings, lookup=resolve)
            hold_for_ack(settings, cert, job)
        except IssueError as exc:
            log.info("cert refused error=%s", exc.error)
            return jsonify(error=exc.error, message=exc.message), exc.status
        except ValueError as exc:
            log.info("cert refused error=bad_request")
            return jsonify(error="bad_request", message=str(exc)), 400
        log.info("cert issued pubkey=%s expiry=%s", cert["pubkey"], cert["expiry"])
        return jsonify(cert=cert, key=holding), 201

    @app.post("/v1/certs/refresh")
    def refresh():
        # No redirect. Callers must not follow one, and this view does not send one.
        body, failed = _json_body()
        if failed is not None:
            return failed
        try:
            cert, job, holding = refresh_unpublished(body, settings, lookup=resolve)
            hold_for_ack(settings, cert, job)
        except IssueError as exc:
            log.info("refresh refused error=%s", exc.error)
            return jsonify(error=exc.error, message=exc.message), exc.status
        except ValueError as exc:
            log.info("refresh refused error=bad_request")
            return jsonify(error="bad_request", message=str(exc)), 400
        log.info("cert refreshed pubkey=%s expiry=%s", cert["pubkey"], cert["expiry"])
        return jsonify(cert=cert, key=holding), 201

    @app.post("/v1/certs/ack")
    def acknowledge():
        # No redirect. The app posts here directly.
        body, failed = _json_body()
        if failed is not None:
            return failed
        try:
            result = ack_cert(body, settings)
        except IssueError as exc:
            log.info("ack refused error=%s", exc.error)
            return jsonify(error=exc.error, message=exc.message), exc.status
        except ValueError as exc:
            log.info("ack refused error=bad_request")
            return jsonify(error="bad_request", message=str(exc)), 400
        log.info("cert acked pubkey=%s", result["pubkey"])
        return jsonify(result), 200

    @app.post("/v1/certs/revoke")
    def revoke():
        # No redirect. Callers must not follow one, and this view does not send one.
        body, failed = _json_body()
        if failed is not None:
            return failed
        try:
            result = revoke_pending(body, settings, lookup=resolve)
            if result is None:
                result = revoke_cert(body, settings, lookup=resolve)
        except IssueError as exc:
            log.info("revoke refused error=%s", exc.error)
            return jsonify(error=exc.error, message=exc.message), exc.status
        except ValueError as exc:
            log.info("revoke refused error=bad_request")
            return jsonify(error="bad_request", message=str(exc)), 400
        log.info("cert revoke queued pubkey=%s", result["pubkey"])
        return jsonify(result), 200

    def _json_body():
        content_type = request.content_type or ""
        if not content_type.startswith("application/json"):
            return None, (jsonify(error="bad_request", message="Content-Type must be application/json"), 400)
        if request.content_length is not None and request.content_length > MAX_BODY_BYTES:
            return None, (jsonify(error="payload_too_large", message="request body is too large"), 413)
        body = request.get_json(silent=True)
        if body is None:
            return None, (jsonify(error="bad_request", message="body is not JSON"), 400)
        return body, None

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
        query = dns.message.make_query(settings.zone, dns.rdatatype.SOA)
        response = dns.query.udp(query, "127.0.0.1", port=DNS_PORT, timeout=0.5)
    except Exception:
        return False
    if response.rcode() != dns.rcode.NOERROR:
        return False
    return any(rrset.rdtype == dns.rdatatype.SOA for rrset in response.answer)
