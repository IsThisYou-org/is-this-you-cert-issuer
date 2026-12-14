"""Shared fixtures for the unit tests."""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cert_issuer.config import HTTP_PORT, PROTECTED_HTTP_PORT, Settings
from cert_issuer.issue import issue_cert
from cert_issuer.jcs import canonicalize
from cert_issuer.record import ALGORITHMS, algorithm_of

_NOW = 1_700_000_000


def claim(now=_NOW, **overrides) -> dict:
    """A payload the issuer will accept when the DS lookup is mocked."""

    body = {
        "domain": "signed.example",
        "until": now + 1_000_000,
        "cert": ["age_18-20"],
        "permit": ["signed.example"],
    }
    body.update(overrides)
    return body


def signed_ds(name, rrtype):
    """Test double: the walk already decided this name has a signed DS."""

    if rrtype != "DS":
        raise AssertionError(rrtype)
    return "secure"


def app_key(alg_name="ES256"):
    """A key the app would generate. The issuer only sees the SPKI."""

    alg = ALGORITHMS[alg_name]
    private = ec.generate_private_key(alg.curve)
    der = private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return private, base64.b64encode(der).decode("ascii"), alg


def sign_cert(private, alg, cert) -> dict:
    """Add ``sig`` the way the app does, over the cert with ``sig`` left out."""

    signed = {key: value for key, value in cert.items() if key != "sig"}
    der_sig = private.sign(canonicalize(signed), ec.ECDSA(alg.hash()))
    part_r, part_s = decode_dss_signature(der_sig)
    raw = part_r.to_bytes(alg.size, "big") + part_s.to_bytes(alg.size, "big")
    signed["sig"] = base64.b64encode(raw).decode("ascii")
    return signed


def issued(body, settings, now=None, lookup=None):
    """Issue a cert. The issuer signs it and the private key is already gone."""

    prepared = dict(body)
    prepared.pop("alg", None)
    prepared.pop("key", None)
    return issue_cert(prepared, settings, now=now, lookup=lookup)


def proof(private,
          pubkey: str,
          issuer: str,
          payload: dict,
          now: int,
          window: int = 3600,
          *,
          action: str | None = None) -> dict:
    """A phone Signed Object. ``issuer`` is the domain the key is published under.

    ``action``, when set, is written into ``payload`` before signing.
    """

    signed_payload = dict(payload)
    if action is not None:
        signed_payload["action"] = action
    body = {
        "pubkey": pubkey,
        "issuer": issuer,
        "start": now,
        "expiry": now + window,
        "payload": signed_payload,
    }
    alg = algorithm_of(private)
    if alg is None:
        raise ValueError("key algorithm is not ES256 or ES384")
    body["sig"] = sign_cert(private, alg, body)["sig"]
    return body


class BoundClient:
    """Flask test client aimed at one listener port."""

    def __init__(self, app, port: int) -> None:
        self._client = app.test_client()
        self.base_url = f"http://127.0.0.1:{port}"

    def post(self, path, **kwargs):
        return self._client.post(path, base_url=self.base_url, **kwargs)

    def get(self, path, **kwargs):
        return self._client.get(path, base_url=self.base_url, **kwargs)


def public_client(app) -> BoundClient:
    """Holder API on port 8080."""

    return BoundClient(app, HTTP_PORT)


def protected_client(app) -> BoundClient:
    """Operator API on port 8081."""

    return BoundClient(app, PROTECTED_HTTP_PORT)


def settings(tmp_path, **overrides) -> Settings:
    values = {
        "issuer": "example.com",
        "server_id": "iss1",
        "min_lifetime": 1,
        "max_lifetime": 1000,
        "cert_default_lifetime": 60,
        "non_cert_default_lifetime": 60,
        "spool_dir": tmp_path / "spool",
        "live_dir": tmp_path / "live",
        "pending_dir": tmp_path / "pending",
        "tsig_path": tmp_path / "tsig.key",
        "knot_conf": tmp_path / "knot.conf",
        "zone_dir": tmp_path / "knot",
    }
    values.update(overrides)
    return Settings(**values)
