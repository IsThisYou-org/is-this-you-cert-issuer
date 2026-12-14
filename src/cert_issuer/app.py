"""HTTP API.

Port 8080 is the public holder API: refresh, ack, and holder revoke.
Health and the index are on both ports. Port 8081 is the protected
operator API: sign and operator revoke. 8081 must not be published.
"""

from __future__ import annotations

import json
import logging
from dataclasses import replace
from pathlib import Path

import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
from flask import Flask, jsonify, request

from cert_issuer.config import DNS_PORT, HTTP_PORT, MAX_BODY_BYTES, PROTECTED_HTTP_PORT, Settings
from cert_issuer.issue import (
    IssueError,
    ack_cert,
    hold_for_ack,
    issue_cert,
    operator_revoke,
    refresh_cert,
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

    @app.post("/v1/sign")
    def sign():
        # Signing is the operator API. The public port must not issue a cert.
        if _listener() != PROTECTED_HTTP_PORT:
            return _missing()
        body, failed = _json_body()
        if failed is not None:
            return failed
        try:
            cert, job = issue_cert(body, settings, lookup=resolve)
            hold_for_ack(settings, cert, job)
        except IssueError as exc:
            log.info("cert refused error=%s", exc.error)
            return jsonify(error=exc.error, message=exc.message), exc.status
        except ValueError as exc:
            log.info("cert refused error=bad_request")
            return jsonify(error="bad_request", message=str(exc)), 400
        log.info("cert issued pubkey=%s expiry=%s", cert["pubkey"], cert["expiry"])
        return jsonify(cert), 201

    @app.post("/v1/refresh")
    def refresh():
        # No redirect. Callers must not follow one, and this view does not send one.
        if _listener() != HTTP_PORT:
            return _missing()
        body, failed = _json_body()
        if failed is not None:
            return failed
        try:
            cert, job = refresh_cert(body, settings, lookup=resolve)
            hold_for_ack(settings, cert, job)
        except IssueError as exc:
            log.info("refresh refused error=%s", exc.error)
            return jsonify(error=exc.error, message=exc.message), exc.status
        except ValueError as exc:
            log.info("refresh refused error=bad_request")
            return jsonify(error="bad_request", message=str(exc)), 400
        log.info("cert refreshed pubkey=%s expiry=%s", cert["pubkey"], cert["expiry"])
        return jsonify(cert), 201

    @app.post("/v1/ack")
    def acknowledge():
        # No redirect. The app posts here directly.
        if _listener() != HTTP_PORT:
            return _missing()
        body, failed = _json_body()
        if failed is not None:
            return failed
        try:
            result = ack_cert(body, settings, lookup=resolve)
        except IssueError as exc:
            log.info("ack refused error=%s", exc.error)
            return jsonify(error=exc.error, message=exc.message), exc.status
        except ValueError as exc:
            log.info("ack refused error=bad_request")
            return jsonify(error="bad_request", message=str(exc)), 400
        log.info("cert acked pubkey=%s", result["pubkey"])
        return jsonify(result), 200

    @app.post("/v1/revoke")
    def revoke():
        # No redirect. The port chooses holder revoke or operator revoke.
        port = _listener()
        if port not in (HTTP_PORT, PROTECTED_HTTP_PORT):
            return _missing()
        body, failed = _json_body()
        if failed is not None:
            return failed
        try:
            if port == PROTECTED_HTTP_PORT:
                result = operator_revoke(body, settings)
            else:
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

    def _listener() -> int | None:
        raw = request.environ.get("SERVER_PORT")
        try:
            return int(raw)
        except (TypeError, ValueError):
            return None

    def _missing():
        port = _listener()
        where = f"port {port}" if port is not None else "this port"
        return jsonify(error="not_found", message=f"{request.method} {request.path} is not served on {where}"), 404

    def _json_body():
        content_type = request.content_type or ""
        if not content_type.startswith("application/json"):
            return None, (jsonify(error="bad_request",
                                  message="the Content-Type header must be application/json"), 400)
        if request.content_length is not None and request.content_length > MAX_BODY_BYTES:
            return None, (jsonify(error="payload_too_large",
                                  message="the request body is larger than 8192 bytes"), 413)
        raw = request.get_data(cache=True)
        if len(raw) > MAX_BODY_BYTES:
            return None, (jsonify(error="payload_too_large",
                                  message="the request body is larger than 8192 bytes"), 413)
        if raw == b"":
            return None, (jsonify(error="bad_request", message="the request body is empty"), 400)
        try:
            body = json.loads(raw.decode("utf-8"))
        except UnicodeError:
            return None, (jsonify(error="bad_request", message="the request body is not UTF-8"), 400)
        except json.JSONDecodeError:
            return None, (jsonify(error="bad_request", message="the request body is not JSON"), 400)
        return body, None

    @app.errorhandler(404)
    def not_found(_exc):
        return jsonify(error="not_found", message=f"{request.method} {request.path} was not found"), 404

    @app.errorhandler(413)
    def too_large(_exc):
        return jsonify(error="payload_too_large", message="the request body is larger than 8192 bytes"), 413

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
